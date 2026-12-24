#!/usr/bin/env python3
"""Four-Faith router web interface. FF_MODE: vuln | patched | other (no Four-Faith server header)
| catchall (every CGI but apply.cgi answers 200)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("FF_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def version_string(self):
        return "httpd" if MODE == "other" else "httpd_four-faith"

    def _send(self, code, body, headers=()):
        data = body.encode()
        self.send_response(code)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _auth(self):
        self._send(401, "Unauthorized", [("WWW-Authenticate", 'Basic realm="Router"')])

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/apply.cgi":
            return self._auth()
        if MODE == "catchall":
            return self._send(200, "<html></html>")
        if path == "/bapply.cgi":
            if MODE == "patched":
                return self._auth()
            return self._send(200, "<html><body>Apply</body></html>")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
