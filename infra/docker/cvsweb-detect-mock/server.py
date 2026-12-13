#!/usr/bin/env python3
"""CVSweb detection mock. CVSWEB_MODE: vuln (/cgi-bin/cvsweb.cgi/ carries the revision comment), patched (404),
echo (every /cgi-bin/ .cgi path carries it -> control suppresses)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("CVSWEB_MODE", "patched")
PAGE = b"<html><!-- CVSweb $Revision: 2.0 $ --><body>Index of /</body></html>\n"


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
        path = self.path.split("?")[0]
        if MODE == "echo" and path.startswith("/cgi-bin/") and ".cgi" in path:
            return self._send(200, PAGE)
        if MODE == "vuln" and path == "/cgi-bin/cvsweb.cgi/":
            return self._send(200, PAGE)
        self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
