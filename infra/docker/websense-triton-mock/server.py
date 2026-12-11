#!/usr/bin/env python3
"""Websense Triton mock — explorer_wse/websense.ini disclosure (CVE-2015-2748).

Environment:
  WEBSENSE_MODE   vuln | patched (default)
                    vuln:    /explorer_wse/websense.ini returns the configuration sections
                    patched: 404
  WEBSENSE_PAGE   default | catchall
                    catchall: every /explorer_wse/* path returns the ini
                    (the random-file control must reject it)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("WEBSENSE_MODE", "patched")
PAGE = os.environ.get("WEBSENSE_PAGE", "default")

INI = (
    "[Policy Server]\r\nIPAddress=10.0.0.5\r\nPort=55806\r\n\r\n"
    "[Communication Ports]\r\nFilteringService=15868\r\n\r\n"
    "[UserService]\r\nPort=55815\r\n"
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.partition("?")[0]
        if MODE == "vuln" and (path == "/explorer_wse/websense.ini"
                               or (PAGE == "catchall" and path.startswith("/explorer_wse/"))):
            self._send(200, INI)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
