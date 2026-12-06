#!/usr/bin/env python3
"""Contec Smart Home mock — CVE-2018-9162 (user management without authentication).

CONTEC_MODE:
  vuln         /content/user.php serves the user list without a session.
  vuln_form    same, the user page also carries an add-user form (password field).
  patched      /content/user.php answers a login page with the same layout
               (class="list home" header, password field).
  patched_split  same login page, its password <input> tag split over two lines.
  redirect     /content/user.php redirects to the login page (302).
  catchall     every path answers 200 with the controller layout — TN.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("CONTEC_MODE", "patched")

HEAD = """<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<title>Contec Smart Home</title>
<link rel="stylesheet" href="../css/style.css">
</head>
<body>
<div class="top">
<ul class="menu">
<li><a class="list home" href="smarthome.php">Home</a></li>
<li><a class="list scenes" href="scenes.php">Scenes</a></li>
<li><a class="list settings" href="settings.php">Settings</a></li>
</ul>
</div>
"""

USERS = HEAD + """<div class="content">
<h2>Users</h2>
<table class="users">
<tr><th>User name</th><th>Group</th><th></th></tr>
<tr><td>admin</td><td>Administrators</td><td><a href="edit_user.php?user_name=admin">Edit</a> <a href="delete_user.php?user_name=admin">Delete</a></td></tr>
<tr><td>family</td><td>Users</td><td><a href="edit_user.php?user_name=family">Edit</a> <a href="delete_user.php?user_name=family">Delete</a></td></tr>
</table>
%FORM%</div>
</body>
</html>
"""

ADD_FORM = """<form method="get" action="new_user.php">
User name: <input type="text" name="user_name">
Password: <input type="password" name="password">
<input type="hidden" name="group_id" value="2">
<input type="submit" value="Add user">
</form>
"""

LOGIN = HEAD + """<div class="content">
<form method="post" action="login.php">
User name: <input type="text" name="user_name">
Password: <input type="password" name="password">
<input type="submit" value="Login">
</form>
</div>
</body>
</html>
"""

LOGIN_SPLIT = LOGIN.replace('<input type="password" name="password">',
                            '<input name="password"\n       type="password">')

SMARTHOME = HEAD + """<div class="content"><h2>Rooms</h2></div>
</body>
</html>
"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if MODE == "catchall":
            self._send(200, USERS.replace("%FORM%", ""))
        elif path == "/content/user.php" and MODE == "vuln":
            self._send(200, USERS.replace("%FORM%", ""))
        elif path == "/content/user.php" and MODE == "vuln_form":
            self._send(200, USERS.replace("%FORM%", ADD_FORM))
        elif path == "/content/user.php" and MODE == "patched_split":
            self._send(200, LOGIN_SPLIT)
        elif path == "/content/user.php" and MODE == "redirect":
            self._send(302, "", extra={"Location": "/content/login.php"})
        elif path in ("/content/user.php", "/content/login.php"):
            self._send(200, LOGIN)
        elif path in ("/", "/content/smarthome.php"):
            if MODE in ("vuln", "vuln_form"):
                self._send(200, SMARTHOME)
            else:
                self._send(302, "", extra={"Location": "/content/login.php"})
        else:
            self._send(404, "<html><body>Not Found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
