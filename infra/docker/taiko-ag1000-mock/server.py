#!/usr/bin/env python3
"""Taiko AG1000-01A SMS Alert Gateway web interface (CVE-2026-9139 / 9141).

TAIKO_MODE: vuln (client-side login, open pages), patched (server-side session)
or other (an unrelated device using the same page names).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("TAIKO_MODE", "patched")

VULN_LOGIN = """<html><head><title>AG1000 SMS Alert Gateway - Login</title>
<script language="javascript">
function validate() {
  var f = document.login;
  if (f.userid.value == "mockuser" && f.password.value == "mockpass123") {
    location.href = "index.zhtml";
    return false;
  }
  alert("Invalid login");
  return false;
}
</script></head><body>
<form name="login" onsubmit="return validate()">
<input type="text" name="userid"><input type="password" name="password">
<input type="submit" value="Login"></form></body></html>"""

PATCHED_LOGIN = """<html><head><title>AG1000 SMS Alert Gateway - Login</title>
<script language="javascript">
function validate() {
  if (document.login.password.value == "") { alert("Password required"); return false; }
  return true;
}
</script></head><body>
<form name="login" method="post" action="/login" onsubmit="return validate()">
<input type="text" name="userid"><input type="password" name="password">
<input type="submit" value="Login"></form></body></html>"""

OTHER_LOGIN = """<html><head><title>Edge Router</title>
<script>function validate() { if (f.password.value == "mockpass123") {} }</script>
</head><body><input type="password" name="password"></body></html>"""

PAGES = {
    "/index.zhtml": "<html><body><h2>AG1000 Main</h2><a href=point.zhtml>Points</a></body></html>",
    "/point.zhtml": """<html><head><script>function validate() { return true; }</script></head>
<body><h2>Point List</h2><form onsubmit="return validate()"><table><tr><th>Point</th></tr></table>
<input type="password" name="smtp_pw" value="mocksecret"></form></body></html>""",
    "/log.shtml": "<html><body><h2>Event Log</h2><table></table></body></html>",
}
# What a protected unit may answer with status 200 instead of a redirect.
EXPIRED = ('<html><head><title>Session expired</title></head><body>'
           '<a href="log.shtml">Event Log</a> <a href="point.zhtml">Point List</a>'
           ' Please sign in again.</body></html>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/login.zhtml":
            self._send(200, {"vuln": VULN_LOGIN, "other": OTHER_LOGIN}.get(MODE, PATCHED_LOGIN))
        elif path in PAGES and MODE != "patched":
            self._send(200, PAGES[path])
        elif path == "/log.shtml":
            self._send(200, EXPIRED)
        elif path in PAGES:
            self._send(302, "", {"Location": "/login.zhtml"})
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
