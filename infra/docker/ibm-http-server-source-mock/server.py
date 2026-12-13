#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("IBMHTTP_SRC_MODE", "patched")  # vuln | patched | always
PAGES = {"/index.html", "/index.htm", "/index.jsp", "/default.html", "/default.htm",
         "/default.jsp", "/home.html", "/home.htm", "/home.jsp"}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = self.path.split("?")[0]
        if MODE == "always":
            return self._send(200, "<% source %>", "www/unknown")
        if p in PAGES:
            return self._send(200, "<html>home</html>")
        if MODE == "vuln" and p.endswith("/") and p[:-1] in PAGES:
            return self._send(200, "<% out.println(\"source\"); %>", "www/unknown")
        self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
