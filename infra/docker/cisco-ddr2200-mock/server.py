#!/usr/bin/env python3
"""Mock for the Cisco DDR2200 ADSL2+ gateway web UI (micro_httpd).

vuln mode   : /info.html needs no login and shows serial number + system password;
              /download.conf?filename=<path> reads any file (traversal);
              /waitPingqry.cgi?...&pingAddr=<x> runs <x> through a shell and
              /PingMsg.cmd returns the output.
patched mode: every page answers 401.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote
from mocklib import serve

VULN = os.environ.get("CISCO_DDR_MODE", "patched") == "vuln"
LAST_PING = {"out": ""}

INFO = (
    '<html><body><table><tr><td><font face="sans-serif">Serial Number : 0123456789</font></td></tr>'
    "<tr><td>Model Name</td><td>DDR2200</td></tr>"
    "<tr><td>System password </td><td>mock-secret-pass</td></tr></table></body></html>"
)
PASSWD = "root:x:0:0:root:/root:/bin/sh\nnobody:x:99:99:nobody:/:/bin/false\n"


def run_injection(ping_addr):
    """Emulate the shell: evaluate `echo NOCTIS<arith>` forms the feed sends."""
    m = re.search(r"echo(?:\$\{IFS\}|\s+)NOCTIS\$\(\((\d+)-(\d+)\)\)", ping_addr)
    if m:
        return "NOCTIS%d" % (int(m.group(1)) - int(m.group(2)))
    m = re.search(r"echo(?:\$\{IFS\}|\s+)NOCTIS`expr\s+(\d+)\s+-\s+(\d+)`", ping_addr)
    if m:
        return "NOCTIS%d" % (int(m.group(1)) - int(m.group(2)))
    return "PING %s: 56 data bytes" % ping_addr  # a plain ping page reflects its target


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path, _, query = self.path.partition("?")
        if not VULN:
            return self._send(401, "Unauthorized")
        if path == "/info.html":
            return self._send(200, INFO)
        if path == "/download.conf":
            m = re.search(r"(?:^|&)filename=([^&]*)", query)
            fn = unquote(m.group(1)) if m else ""
            if fn.endswith("/etc/passwd"):
                return self._send(200, PASSWD, "application/octet-stream")
            return self._send(404, "Not found")
        if path == "/waitPingqry.cgi":
            m = re.search(r"(?:^|&)pingAddr=(.*)$", query)
            LAST_PING["out"] = run_injection(unquote(m.group(1))) if m else ""
            return self._send(200, "<html><body>Pinging...</body></html>")
        if path == "/PingMsg.cmd":
            return self._send(200, "<html><body><pre>%s</pre></body></html>" % LAST_PING["out"])
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
