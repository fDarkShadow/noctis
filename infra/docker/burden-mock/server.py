#!/usr/bin/env python3
"""Burden mock — CVE-2013-7137 (burden_user_rememberme cookie authentication bypass).

Reproduces login.php / index.php / logout.php of the upstream releases
(github.com/joshf/Burden, tags 1.6, 1.8 and 1.8.1):

  BURDEN_MODE=vuln     1.7 / 1.8 — login.php trusts the burden_user_rememberme cookie:
                       a known user id -> session set, 302 Location: index.php;
                       an unknown id -> 302 Location: logout.php.
  BURDEN_MODE=vuln16   1.6 — any cookie value logs in (single configured user), and
                       the navbar carries icons (<i class="icon-off"></i> Logout).
  BURDEN_MODE=patched  1.8.1 — the cookie block is gone: login.php always shows the form.

  BURDEN_USER_IDS      comma-separated ids of the Users table (default "1").
  BURDEN_BASE          install directory ("" = web root, e.g. "/burden").
  BURDEN_LB_COOKIE     when set, every reply also sets this cookie AFTER the session
                       cookie, as a load balancer would (e.g. "AWSALB=abc123").

PHP behaviour kept: session_start() sends Set-Cookie: PHPSESSID=... when the request
carries no (known) session cookie; index.php without a logged-in session redirects to
login.php.
"""
import os
import secrets
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("BURDEN_MODE", "patched")
BASE = os.environ.get("BURDEN_BASE", "").rstrip("/")
LB_COOKIE = os.environ.get("BURDEN_LB_COOKIE", "")
USER_IDS = [i.strip() for i in os.environ.get("BURDEN_USER_IDS", "1").split(",") if i.strip()]
SESSIONS = {}  # sid -> {"burden_user": id}

LOGIN = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Burden &middot; Login</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<meta name="robots" content="noindex, nofollow">
<link href="resources/bootstrap/css/bootstrap.min.css" type="text/css" rel="stylesheet">
</head>
<body>
<!-- Content start -->
<div class="container">
<form class="form-signin" method="post">
<fieldset>
<h2 class="form-signin-heading text-center">Burden</h2>
<div class="control-group">
<label class="control-label" for="username">Username</label>
<div class="controls">
<input type="text" id="username" name="username" class="input-block-level" placeholder="Username...">
</div>
</div>
<div class="control-group">
<label class="control-label" for="password">Password</label>
<div class="controls">
<input type="password" id="password" name="password" class="input-block-level" placeholder="Password...">
</div>
</div>
%s<button type="submit" class="btn pull-right">Login</button>
</fieldset>
</form>
</div>
</body>
</html>
"""
REMEMBER = """<div class="control-group">
<div class="controls">
<label class="checkbox">
<input type="checkbox" id="rememberme" name="rememberme"> Remember Me
</label>
</div>
</div>
"""

INDEX_18 = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Burden</title>
</head>
<body>
<div class="navbar navbar-fixed-top">
<div class="navbar-inner">
<div class="container">
<a class="brand" href="#">Burden</a>
<div class="nav-collapse collapse">
<ul class="nav">
<li class="divider-vertical"></li>
<li class="active"><a href="index.php">Home</a></li>
<li><a href="add.php">Add</a></li>
<li><a href="edit.php">Edit</a></li>
</ul>
<ul class="nav pull-right">
<li class="dropdown">
<a href="#" class="dropdown-toggle" data-toggle="dropdown">Filters <b class="caret"></b></a>
<ul class="dropdown-menu">
<li><a href="index.php?filter=highpriority">High Priority Tasks</a></li>
<li><a href="index.php?filter=completed">Completed Tasks</a></li>
<li class="divider"></li>
<li class="nav-header">Categories</li>
<li><a href="index.php?filter=categories&amp;cat=none">None</a></li>
<li class="divider"></li>
<li><a href="index.php">Clear Filters</a></li>
</ul>
</li>
<li class="divider-vertical"></li>
<li class="dropdown">
<a href="#" class="dropdown-toggle" data-toggle="dropdown">admin <b class="caret"></b></a>
<ul class="dropdown-menu">
<li><a href="settings.php">Settings</a></li>
<li><a href="logout.php">Logout</a></li>
</ul>
</li>
</ul>
</div>
</div>
</div>
</div>
<div class="container"><div class="page-header"><h1>Tasks</h1></div></div>
</body>
</html>
"""

INDEX_16 = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Burden</title>
</head>
<body>
<div class="navbar navbar-fixed-top">
<div class="navbar-inner">
<div class="container">
<a class="brand" href="index.php">Burden</a>
<div class="nav-collapse collapse">
<ul class="nav">
<li class="divider-vertical"></li>
<li><a href="add.php"><i class="icon-plus-sign"></i> Add</a></li>
<li><a href="edit.php"><i class="icon-edit"></i> Edit</a></li>
</ul>
<ul class="nav pull-right">
<li class="dropdown">
<a href="#" class="dropdown-toggle" data-toggle="dropdown"><i class="icon-filter"></i> Filters <b class="caret"></b></a>
<ul class="dropdown-menu">
<li><a href="index.php?view=highpriority"><i class="icon-exclamation-sign"></i> High Priority Tasks</a></li>
<li><a href="index.php?view=completed"><i class="icon-ok"></i> Completed Tasks</a></li>
<li class="divider"></li>
<li><a href="index.php"><i class="icon-remove"></i> Clear Filters</a></li>
</ul>
</li>
<li class="divider-vertical"></li>
<li class="dropdown">
<a href="#" class="dropdown-toggle" data-toggle="dropdown"><i class="icon-user"></i> admin <b class="caret"></b></a>
<ul class="dropdown-menu">
<li><a href="settings.php"><i class="icon-cog"></i> Settings</a></li>
<li><a href="logout.php"><i class="icon-off"></i> Logout</a></li>
</ul>
</li>
</ul>
</div>
</div>
</div>
</div>
</body>
</html>
"""


def parse_cookies(header):
    jar = {}
    for part in (header or "").split(";"):
        if "=" in part:
            k, v = part.strip().split("=", 1)
            jar[k] = unquote(v)
    return jar


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _session(self, jar):
        sid = jar.get("PHPSESSID")
        if sid in SESSIONS:
            return sid, SESSIONS[sid], None
        sid = secrets.token_hex(13)
        SESSIONS[sid] = {}
        return sid, SESSIONS[sid], "PHPSESSID=%s; path=/" % sid

    def _send(self, code, body=b"", location=None, set_cookie=None, extra_cookie=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("X-Powered-By", "PHP/5.4.45")
        if set_cookie:
            self.send_header("Set-Cookie", set_cookie)
        if extra_cookie:
            self.send_header("Set-Cookie", extra_cookie)
        if LB_COOKIE:
            self.send_header("Set-Cookie", LB_COOKIE + "; Path=/")
        if location:
            self.send_header("Location", location)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        jar = parse_cookies(self.headers.get("Cookie"))
        if not path.startswith(BASE + "/"):
            return self._send(404, "Not Found")
        page = path[len(BASE):]

        if page == "/login.php":
            sid, sess, new = self._session(jar)
            if MODE != "patched" and "burden_user_rememberme" in jar:
                value = jar["burden_user_rememberme"]
                if MODE == "vuln16":
                    sess["burden_user"] = "admin"
                elif value in USER_IDS:
                    sess["burden_user"] = value
                else:
                    return self._send(302, "", "logout.php", new)
            if "burden_user" in sess:
                return self._send(302, "", "index.php", new)
            return self._send(200, LOGIN % ("" if MODE == "patched" else REMEMBER), set_cookie=new)

        if page in ("/", "/index.php"):
            sid, sess, new = self._session(jar)
            if "burden_user" not in sess:
                return self._send(302, "", "login.php", new)
            if MODE == "vuln16":
                return self._send(200, INDEX_16, set_cookie=new)
            # 1.7+ index.php: setcookie("burdenhascheckedforupdates", ...) after session_start().
            return self._send(200, INDEX_18, set_cookie=new,
                              extra_cookie="burdenhascheckedforupdates=checkedsuccessfully")

        if page == "/logout.php":
            sid, sess, new = self._session(jar)
            sess.pop("burden_user", None)
            return self._send(302, "", "login.php?logged_out=true", new)

        return self._send(404, "Not Found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
