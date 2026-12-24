#!/usr/bin/env python3
"""KuWFi GC111 LTE router mock (CVE-2025-43984 software version, CVE-2025-43986 open Telnet shell).

GC111_MODE  vuln      affected software version; Telnet gives a root shell without login
            patched   later software version; Telnet asks for a login
            other     another goform router (open Telnet shell included)
            catchall  every path echoes the request line; Telnet echoes what it receives
"""
import json
import os
import re
import socketserver
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("GC111_MODE", "patched")
VERSIONS = {"vuln": "GC111-GL-LM321_V3.0_20191211", "patched": "GC111-GL-LM321_V3.0_20250601",
            "other": "BD_MF79USV1.0.0B03"}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "catchall":
            return self._send(200, self.path, "text/html")
        if url.path != "/goform/goform_get_cmd_process":
            return self._send(404, "Not found", "text/plain")
        values = {"wa_inner_version": VERSIONS[MODE], "cr_version": "", "hardware_version": "CPE-LM321_V3.2"}
        wanted = parse_qs(url.query).get("cmd", [""])[0].split(",")
        self._send(200, json.dumps({k: values.get(k, "") for k in wanted}))


class Telnet(socketserver.StreamRequestHandler):
    def handle(self):
        if MODE == "patched":
            self.wfile.write(b"\r\n(none) login: ")
            self.rfile.readline(256)
            return self.wfile.write(b"Password: ")
        self.wfile.write(b"\xff\xfd\x01\xff\xfd\x1f\r\n~ # ")
        line = self.rfile.readline(256).decode("latin-1", "replace")
        self.wfile.write(line.encode("latin-1", "replace"))
        match = re.search(r"echo NCT\$\(\((\d+)\*(\d+)\)\)", line)
        if match and MODE != "catchall":
            self.wfile.write(b"NCT%d\r\nuid=0(root) gid=0(root)\r\n~ # " % (int(match.group(1)) * int(match.group(2))))


class TelnetServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    telnet = TelnetServer(("0.0.0.0", 23), Telnet)
    threading.Thread(target=telnet.serve_forever, daemon=True).start()
    serve(Handler, HTTPServer)
