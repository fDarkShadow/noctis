#!/usr/bin/env python3
"""Struts debug mode mock. STRUTS_DBG_MODE: vuln (/index.action honours debug=xml and debug=command), patched (plain
page), echo (every path answers debug=xml with the dump, whatever the query -> control suppresses it)."""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs
from mocklib import serve

MODE = os.environ.get("STRUTS_DBG_MODE", "patched")
DUMP = b"<debug>\n  <parameters>\n  </parameters>\n  <struts.actionMapping>\n    <name>index</name>\n  </struts.actionMapping>\n</debug>\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body=b""):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlparse(self.path)
        q = parse_qs(u.query)
        if MODE == "echo" or (MODE == "vuln" and u.path == "/index.action" and q.get("debug") == ["xml"]):
            return self._send(200, DUMP)
        if MODE == "vuln" and u.path == "/index.action" and q.get("debug") == ["command"]:
            m = re.fullmatch(r"\((\d+)\*(\d+)\)", (q.get("expression") or [""])[0])
            if m:
                return self._send(200, str(int(m.group(1)) * int(m.group(2))) + "\n")
        if u.path == "/index.action":
            return self._send(200, "<html>Welcome</html>")
        self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
