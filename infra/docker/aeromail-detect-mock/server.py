#!/usr/bin/env python3
"""AeroMail detection mock.

AMD_MODE:
  vuln     /aeromail/index.php: 401 with the AeroMail Basic realm and a version line
  patched  /aeromail/index.php: 401 with another realm
  echo     every path answers 200 and reflects the path (no realm header: must stay clean)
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
        realm = None
        if MODE == "echo":
            code, body = 200, "AeroMail %s" % path
        elif path == "/aeromail/index.php":
            code = 401
            realm = "AeroMail" if MODE == "vuln" else "Restricted"
            body = "<html><body>AeroMail 0.9.2<br>Authorization required</body></html>" if MODE == "vuln" else "Authorization required"
        else:
            code, body = 404, "Not found"
        data = body.encode()
        self.send_response(code)
        if realm:
            self.send_header("WWW-Authenticate", 'Basic realm="%s"' % realm)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_POST = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
