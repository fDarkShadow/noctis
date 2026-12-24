#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("ZRF_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain", server=None):
        body = body.encode()
        self.send_response_only(code)
        self.send_header("Server", server or "mock")
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    XML = '''<?xml version="1.0"?>
<web-app version="3.0">
  <filter><filter-name>RestFilter</filter-name><filter-class>com.zimbra.webClient.filters.RestFilter</filter-class></filter>
</web-app>
'''

    def do_GET(self):
        path, _, query = self.path.partition("?")
        if MODE == "catchall":
            return self._send(200, self.XML, "application/xml")
        if path == "/h/rest" and MODE == "vuln" and query == "javax.servlet.include.servlet_path=/WEB-INF/web.xml":
            return self._send(200, self.XML, "application/xml")
        if path == "/h/rest":
            return self._send(400, "bad request")
        return self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
