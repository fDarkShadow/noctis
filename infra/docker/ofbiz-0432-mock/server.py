#!/usr/bin/env python3
import os
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote
from mocklib import serve

VULN_MODE = os.environ.get("OFBIZ_0432_MODE", "patched") == "vuln"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = unquote(self.path.split("?", 1)[0])
        # OFBiz request handler: "/<app>/control/<request>" - an unknown request name
        # is printed back in the error page; 9.04 prints it unencoded.
        if path.startswith("/facility/control/") and path != "/facility/control/main":
            req = path[len("/facility/control/"):]
            shown = req if VULN_MODE else escape(req)
            self._send(200, "<html><body><h1>Apache OFBiz</h1><p>Error: request "
                       "[%s] not found in controller</p></body></html>" % shown)
        else:
            self._send(404, "Not Found", ct="text/plain")

    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
