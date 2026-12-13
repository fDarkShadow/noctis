#!/usr/bin/env python3
"""Caucho Resin resin-doc viewfile source disclosure mock (no CVE).

RDV_MODE
  vuln      /resin-doc/viewfile/?file=index.jsp returns the resin-doc home page source
  patched   the viewfile servlet answers 403
  catchall  every path returns the source (the absent-file control must keep it clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("RDV_MODE", "patched")
SRC = "<%@ page session='false' %>\n<!-- resin-doc default-homepage -->\n<% String h = request.getServerName(); boolean d = hasResinDoc(); boolean o = hasOrientation(); %>\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "catchall":
            return self._send(200, SRC)
        if self.path.startswith("/resin-doc/viewfile/"):
            if MODE != "vuln":
                return self._send(403, "Forbidden")
            if self.path == "/resin-doc/viewfile/?file=index.jsp":
                return self._send(200, SRC)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
