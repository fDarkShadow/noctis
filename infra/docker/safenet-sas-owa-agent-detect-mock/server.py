#!/usr/bin/env python3
"""SafeNet SAS OWA Agent detected mock.

SAFENETOWA_MODE:
  vuln     /owa/auth/logon.aspx?replaceCurrent=1&url=: SafeNet SAS OWA Agent logon page
  patched  /owa/auth/logon.aspx?replaceCurrent=1&url=: generic page
  echo     every path answers 200 and reflects the path (no markers: must stay clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

MODE = os.environ.get("SAFENETOWA_MODE", "patched")
PAGE = "<html><head><title>CRYPTOCard Authentication Form - Outlook Web Access</title></head><body>CRYPTOCard Microsoft Exchange Plugin</body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo":
            code, body = 200, "CRYPTOCard Authentication Form %s" % path
        elif path == "/owa/auth/logon.aspx" and MODE == "vuln":
            code, body = 200, PAGE
        elif path == "/owa/auth/logon.aspx":
            code, body = 200, "<html><head><title>Welcome</title></head><body>It works</body></html>"
        else:
            code, body = 404, "Not found"
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_POST = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
