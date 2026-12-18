#!/usr/bin/env python3
"""Huawei VRP web interface detection mock.

HVD_MODE:
  vuln     /copyright/info.js with a Huawei Server header + manufacturer object; /view/login.html login page
  vuln_login  only /view/loginPro.html login page (second branch)
  patched  generic 404 for every path
  echo_srv every path answers 200 with Server: AR9999 and the manufacturer script (control must suppress it)
  echo     every path answers 200 with the login markers (control request must suppress the finding)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

MODE = os.environ.get("HVD_MODE", "patched")
LOGIN = "<html><head><title>Huawei</title></head><body>Log In to AR Web Platform</body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        path = urlsplit(self.path).path
        server = "nginx"
        code, body = 404, "Not found"
        if MODE == "echo_srv":
            server = "AR9999"
            code, body = 200, 'var COPYRIGHT = {\n manufacturer: "Huawei"\n};'
        elif MODE == "echo":
            code, body = 200, LOGIN
        elif MODE == "vuln" and path == "/copyright/info.js":
            server = "HuaWei-AR2220"
            code, body = 200, 'var COPYRIGHT = {\n manufacturer: "Huawei"\n};'
        elif MODE == "vuln_login" and path == "/view/loginPro.html":
            code, body = 200, LOGIN
        data = body.encode()
        self.send_response_only(code)
        self.send_header("Server", server)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_POST = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
