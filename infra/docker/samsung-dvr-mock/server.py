#!/usr/bin/env python3
"""Samsung DVR Web Viewer mock (firmware <= 1.10 cookie auth bypass,
CVE-2013-3585 / CVE-2013-3586).

SAMSUNG_DVR_MODE:
  vuln     — any Cookie header unlocks the CGIs (the bug): /cgi-bin/setup_user
             with a cookie returns the user list, without one it redirects.
  patched  — /cgi-bin/setup_user always answers the login redirect.
  open     — /cgi-bin/setup_user is served even without any cookie.
  vuln302  — like vuln, but the no-cookie login redirect is a 302 to "/"
             carrying the JavaScript redirect body.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("SAMSUNG_DVR_MODE", "patched")

INDEX = """<html>
<head>
<meta http-equiv="Content-Type" content="text/html; charset=utf-8">
<title>Web Viewer for Samsung DVR</title>
</head>
<body onload="init()">
<form name="frmLogin" method="post" action="/cgi-bin/webviewer_login_page">
<input type="text" name="login_id"> <input type="password" name="login_pwd">
</form>
</body>
</html>
"""

REDIRECT = """<html>
<head>
<script language="JavaScript">
top.document.location.href = "/";
</script>
</head>
<body></body>
</html>
"""

USER_PAGE = """<html>
<head>
<meta http-equiv="Content-Type" content="text/html; charset=utf-8">
<title>User</title>
</head>
<body>
<form name="frmUser" method="post" action="/cgi-bin/setup_user">
<input type=hidden name='admin_id' value='admin'>
<input type='hidden' name='nameUser_Name_0' value='admin'>
<input type='hidden' name='nameUser_Pw_0' value='MockAdminPw1'>
<input type='hidden' name='nameUser_Name_1' value='operator'>
<input type='hidden' name='nameUser_Pw_1' value='MockOperPw2'>
</form>
</body>
</html>
"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path in ("/", "/index.htm", "/index.html"):
            self._send(200, INDEX)
        elif path == "/cgi-bin/setup_user":
            has_cookie = bool(self.headers.get("Cookie"))
            if MODE == "open" or (MODE in ("vuln", "vuln302") and has_cookie):
                self._send(200, USER_PAGE)
            elif MODE == "vuln302":
                body = REDIRECT.encode()
                self.send_response(302)
                self.send_header("Location", "/")
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            else:
                self._send(200, REDIRECT)
        else:
            self._send(404, "<html><body>Not Found</body></html>")

    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
