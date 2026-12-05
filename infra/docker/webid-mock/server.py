#!/usr/bin/env python3
"""WeBid mock — CVE-2014-5101 (reflected XSS in the user_login.php username).

WeBid 1.1.1 (and every release up to 1.2.2) prints the POSTed username of a
failed login back into the login form unescaped:

    'USER' => (isset($_POST['username'])) ? $_POST['username'] : ''
    <input type="text" name="username" size="20" maxlength="20" value="{USER}">

The fix (WeBid master, 2018) passes it through $system->cleanvars(), which
runs htmLawed with no element allowed: the tags of this probe are removed
(quotes are not escaped, so that fix is incomplete).

WEBID_MODE:
  vuln         WeBid in the web root, username reflected raw.
  subdir       same as vuln, installed under /WeBid/ (web root answers 404).
  magicquotes  vuln under PHP magic_quotes_gpc: the quote comes back as \\".
  patched      tags stripped from the username (the master fix).
  escaped      username HTML-escaped (&quot;&gt;&lt;script&gt;...).
  static       WeBid login page that always prints the fixed string
               "><script>alert(/noctis000000000000/)</script> and never
               reflects the username.
  reflector    not WeBid: any POST body echoed raw into a form field.
"""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("WEBID_MODE", "patched")
PREFIX = "/WeBid" if MODE == "subdir" else ""

PAGE = """<!DOCTYPE html PUBLIC "-//W3C//DTD HTML 4.01 Transitional//EN">
<html>
<head><title>WeBid</title>
<meta http-equiv="Content-Type" content="text/html; charset=utf-8">
</head>
<body>
<div class="container">
<table width="100%" border="0" cellspacing="0" cellpadding="0">
<tr>
<td width="301">
<h2>Log in</h2>
{error}
<form name="user_login" action="user_login.php" method="post">
<p class="smallpadding">Username<br>
<input type="text" name="username" size="20" maxlength="20" value="{user}"></p>
<p class="smallpadding">Password<br>
<input type="password" name="password" size="20" maxlength="20" value=""></p>
<p><input type="hidden" name="action" value="login">
<input type="submit" name="input" value="Login" class="button"></p>
</form>
</td>
</tr>
</table>
<div class="footer">Powered by <a href="http://www.webidsupport.com/">WeBid</a> &copy; 2008 - 2013 <a href="http://www.webidsupport.com/">WeBid</a></div>
</div>
</body>
</html>
"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _out(self, value):
        if MODE == "patched":
            return re.sub(r"<[^>]*>", "", value)
        if MODE == "escaped":
            return html.escape(value)
        if MODE == "static":
            return '"><script>alert(/noctis000000000000/)</script>'
        if MODE == "magicquotes":
            return value.replace("\\", "\\\\").replace("'", "\\'").replace('"', '\\"')
        return value

    def _page(self, form):
        user = ""
        error = ""
        if "username" in form and "password" in form and "action" in form:
            error = '<div class="error-box">Username or password not valid</div>'
        if "username" in form:
            user = self._out(form["username"][0])
        elif MODE == "static":
            user = self._out("")
        return PAGE.format(user=user, error=error)

    def _handle(self, form):
        path = urlsplit(self.path).path
        if MODE == "reflector":
            raw = "&".join("%s=%s" % (k, v[0]) for k, v in form.items())
            self._send(200, '<html><body><input name="q" value="%s"></body></html>' % raw)
            return
        if path == PREFIX + "/user_login.php":
            self._send(200, self._page(form))
            return
        self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_GET(self):
        self._handle({})

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        data = self.rfile.read(length).decode("utf-8", "replace")
        form = {}
        if "application/x-www-form-urlencoded" in (self.headers.get("Content-Type") or ""):
            form = parse_qs(data, keep_blank_values=True)
        self._handle(form)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
