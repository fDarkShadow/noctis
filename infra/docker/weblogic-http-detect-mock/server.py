#!/usr/bin/env python3
"""Oracle WebLogic Server HTTP detection mock (no CVE).

GET /, GET /console/login/LoginForm.jsp

WEBLOGIC_DET_MODE
  vuln     Server: WebLogic Server 12.2.1.4.0 on every path
  ctx      no Server header; the console login page on /console/login/LoginForm.jsp only
  patched  Server: Apache, 404 elsewhere
  echo     every path answers 200 with the console login page (control must suppress it)
  partial  Server: Apache and a generic 200 page on the console path
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("WEBLOGIC_DET_MODE", "patched")
PAGE = (
    "<html><head><title>Oracle WebLogic Server Administration Console</title></head>"
    "<body>WebLogic Server Version: 12.2.1.3.0</body></html>"
)


class Handler(BaseHTTPRequestHandler):
    server_version = ""
    sys_version = ""

    def log_message(self, *args):
        pass

    def version_string(self):
        return ""

    def _send(self, code, body, server=None):
        body = body.encode()
        self.send_response(code)
        if server:
            self.send_header("Server", server)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "vuln":
            return self._send(200, "<html>ok</html>", "WebLogic Server 12.2.1.4.0")
        if MODE == "echo":
            return self._send(200, PAGE)
        if MODE == "ctx" and path == "/console/login/LoginForm.jsp":
            return self._send(200, PAGE)
        if MODE == "partial" and path == "/console/login/LoginForm.jsp":
            return self._send(200, "<html><head><title>Welcome</title></head></html>", "Apache/2.4.57")
        self._send(404, "Not found", "Apache/2.4.57")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
