#!/usr/bin/env python3
"""Apache ActiveMQ web console detection mock.

AMD_MODE:
  vuln     /admin/index.jsp: console page titled "ActiveMQ Console" with a version table
  auth     /admin/index.jsp: 401 with the ActiveMQRealm Basic challenge
  patched  /admin/index.jsp: generic page
  echo     every path answers 200 and reflects the path (no title: must stay clean)
  fakeauth /admin/index.jsp: 401 with another realm (must stay clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

MODE = os.environ.get("AMD_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        path = urlsplit(self.path).path
        extra = []
        if MODE == "echo":
            code, body = 200, "<html><body>%s</body></html>" % path
        elif path == "/admin/index.jsp" and MODE == "vuln":
            code = 200
            body = ("<html><head><title>ActiveMQ Console</title></head><body><table><tr><td>Version</td>"
                    "<td><b>5.15.9</b></td><td>ID</td><td>ID:broker-1</td></tr></table></body></html>")
        elif path == "/admin/index.jsp" and MODE == "auth":
            code, body = 401, "Unauthorized"
            extra = [("WWW-Authenticate", 'basic realm="ActiveMQRealm"')]
        elif path == "/admin/index.jsp" and MODE == "fakeauth":
            code, body = 401, "Unauthorized"
            extra = [("WWW-Authenticate", 'basic realm="OtherRealm"')]
        elif path == "/admin/index.jsp":
            code, body = 200, "<html><head><title>Welcome</title></head><body>It works</body></html>"
        else:
            code, body = 404, "Not found"
        data = body.encode()
        self.send_response(code)
        for k, v in extra:
            self.send_header(k, v)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_POST = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
