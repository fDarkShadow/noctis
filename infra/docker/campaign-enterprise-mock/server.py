#!/usr/bin/env python3
"""Campaign Enterprise (Arial Software, classic ASP) mock — User-Edit.asp.

CAMPAIGN_MODE:
  vuln     User-Edit.asp is served without authentication; the UID field is
           spliced into the user query: "1 AND a=b" shows the user page when
           a == b and an empty editor otherwise.
  noauth   same page without authentication but UID is validated as a number
           (any suffix ignored) — access finding only.
  patched  User-Edit.asp redirects to the login page.
  echo     not Campaign Enterprise: catch-all 200 page echoing the URL.
"""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs, unquote

from mocklib import serve

MODE = os.environ.get("CAMPAIGN_MODE", "patched")

PAGE = """<html><head><title>Campaign Enterprise - User Edit</title></head>
<body><h2>Edit User</h2>
<form method="post" action="User-Edit.asp">{body}</form>
<p>Admin Rights: <input type="checkbox" name="admin"></p>
<a href="logout.asp">Logout</a></body></html>"""

USER = "<p>User: admin1 <input name=\"UserName\" value=\"admin1\"></p>"
EMPTY = "<p>No such user.</p>"
COND = re.compile(r"^(\d+)(?:\s+and\s+(\d+)=(\d+))?$", re.I)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, extra=None):
        body = body.encode("latin-1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Server", "Microsoft-IIS/6.0")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        q = {k.lower(): v[0] for k, v in parse_qs(u.query, keep_blank_values=True).items()}
        if MODE == "echo":
            self._send(200, "<html><body>You asked for " + unquote(self.path) + "</body></html>")
            return
        if u.path.lower() != "/user-edit.asp":
            self._send(404, "<html><body>Not found</body></html>")
            return
        if MODE == "patched":
            self._send(302, "", {"Location": "/login.asp"})
            return
        uid = q.get("uid")
        if uid is None:
            self._send(200, PAGE.format(body=EMPTY))
            return
        if MODE == "noauth":
            self._send(200, PAGE.format(body=USER if re.match(r"^\d+", uid) else EMPTY))
            return
        m = COND.match(uid.strip())
        if not m:
            self._send(500, "<font>Microsoft OLE DB Provider for SQL Server error '80040e14'</font>")
            return
        ok = m.group(2) is None or m.group(2) == m.group(3)
        self._send(200, PAGE.format(body=USER if ok else EMPTY))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
