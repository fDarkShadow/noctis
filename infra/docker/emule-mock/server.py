#!/usr/bin/env python3
"""eMule web interface mock (CVE-2004-1892).

Every reply carries the real eMule web server header block
("Server: eMule", "Connection: close"); GET / returns the login page built
from the TMPL_LOGIN template, whose <title> is
"[eMuleAppName] [version] - [WebControl]".

EMULE_MODE=vuln     -> eMule 0.42d (last vulnerable release)
EMULE_MODE=patched  -> eMule 0.42e (fixed release)
EMULE_VERSION       -> override the version string in the title
EMULE_APPNAME       -> override "[eMuleAppName]" (e.g. "eMule Plus")
EMULE_SERVER        -> override the Server header (product-gate negatives)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("EMULE_MODE", "patched") == "vuln"
VERSION = os.environ.get("EMULE_VERSION") or ("0.42d" if VULN_MODE else "0.42e")
APPNAME = os.environ.get("EMULE_APPNAME", "eMule")
SERVER = os.environ.get("EMULE_SERVER", "eMule")

LOGIN = """<html>
<meta http-equiv="content-type" content="text/html; charset=ISO-8859-1">
<head>
<link rel="SHORTCUT ICON" href="favicon.ico">
<title>{app} {ver} - Web Control Panel</title>
</head>
<body>
<form action="" method="POST" name="login">
<b>Login</b><br>Enter password<br>
<input type="password" name="p" size="20"><input type="hidden" name="w" value="password">
<input type="submit" value="Login now">
</form>
</body>
</html>
"""


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def version_string(self):
        return SERVER

    def send_response(self, code, message=None):
        # eMule sends no Date header: status line, then its own block.
        self.log_request(code)
        self.send_response_only(code, message)
        self.send_header("Server", SERVER)

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Connection", "close")
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path in ("/", "/index.html"):
            self._send(200, LOGIN.format(app=APPNAME, ver=VERSION))
        else:
            self._send(404, "")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
