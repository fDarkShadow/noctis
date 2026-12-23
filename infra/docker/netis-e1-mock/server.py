#!/usr/bin/env python3
"""Netis E1+ mock (CVE-2020-37093 netcore_get.cgi, CVE-2020-37092 root Telnet account).

NETIS_MODE  vuln      netcore_get.cgi leaks the Wi-Fi passwords; Telnet accepts root/realtek
            patched   netcore_get.cgi asks for a login (401); the root account is disabled
            newpass   netcore_get.cgi as vuln, but the root password was changed
            catchall  every path answers the leaking body
            echo      Telnet echoes what it receives and never gives a shell
"""
import os
import re
import socketserver
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("NETIS_MODE", "patched")
BODY = ("{'time_now':'01/14/2015 09:58:51','rp_config_status':'35','rp_ap_ssid':'ExampleSSID',"
        "'rp_ap_password':'NoctisMockPass1','rp_client_ssid':'TestSSID','rp_client_password':'NoctisMockPass2'}")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if MODE == "catchall":
            return self._send(200, BODY)
        if self.path != "/netcore_get.cgi":
            return self._send(404, "Not found")
        if MODE == "patched":
            return self._send(401, "Unauthorized")
        self._send(200, BODY)


class Telnet(socketserver.StreamRequestHandler):
    def ask(self, prompt):
        self.wfile.write(prompt)
        return self.rfile.readline(256).decode("latin-1").strip()

    def handle(self):
        user = self.ask(b"\r\nrealtek login: ")
        password = self.ask(b"Password: ")
        if MODE == "echo":
            self.ask(b"# ")
            return self.wfile.write(b"echo NCT$((1*1)); exit\r\n")
        if MODE not in ("vuln", "catchall") or (user, password) != ("root", "realtek"):
            return self.wfile.write(b"Login incorrect\r\n")
        line = self.ask(b"\r\n# ")
        match = re.match(r"echo NCT\$\(\((\d+)\*(\d+)\)\)", line)
        if match:
            self.wfile.write(b"NCT%d\r\n" % (int(match.group(1)) * int(match.group(2))))


class TelnetServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    telnet = TelnetServer(("0.0.0.0", 23), Telnet)
    threading.Thread(target=telnet.serve_forever, daemon=True).start()
    serve(Handler, HTTPServer)
