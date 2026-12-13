#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# EXPR_MODE: vuln (stack trace on invalid JSON), patched (generic 400), catchall (200 page that mentions the words)
MODE = os.environ.get("EXPR_MODE", "patched")
TRACE = ("<pre>SyntaxError: Unexpected token o in JSON at position 1<br> &nbsp;&nbsp;at JSON.parse (&lt;anonymous&gt;)<br> "
         "&nbsp;&nbsp;at parse (/app/node_modules/body-parser/lib/types/json.js:92:19)</pre>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        n = int(self.headers.get("Content-Length") or 0)
        data = self.rfile.read(n) if n else b""
        if MODE == "catchall":
            return self._send(200, "<html>" + TRACE + "</html>")
        if data and "json" in (self.headers.get("Content-Type") or ""):
            return self._send(400, TRACE if MODE == "vuln" else "<pre>Bad Request</pre>")
        self._send(200, "<html>Hello</html>")

    do_POST = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
