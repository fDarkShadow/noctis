#!/usr/bin/env python3
"""Invision Power Board debug disclosure mock.

IPBDBG_MODE
  vuln     ?debug=... appends the SQL debugger block ("SQL Debugger", "Total SQL Time") to the board page
  patched  the debug parameter is ignored
  always   the debugger block is on every page (the control must keep it clean)
Under IPBDBG_DIR (default "") the board is served; elsewhere 404.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("IPBDBG_MODE", "patched")
BASE = os.environ.get("IPBDBG_DIR", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path.rstrip("/") not in (BASE, BASE + "/index.php"):
            self._send(404, "Not found")
            return
        page = "<html><title>Invision Power Board</title><body>Board index</body></html>"
        q = parse_qs(u.query)
        if MODE == "always" or (MODE == "vuln" and "debug" in q):
            page += "<div>SQL Debugger</div><div>Total SQL Time: 0.0012</div>"
        self._send(200, page)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
