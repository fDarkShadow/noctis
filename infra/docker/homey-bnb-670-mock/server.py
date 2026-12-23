#!/usr/bin/env python3
"""Homey BNB (Airbnb clone script) admin mock (CVE-2019-25490, CVE-2019-25494).

HOMEY_MODE    vuln      admin/edit.php runs the SLEEP subquery, the login accepts '=' 'or'
              patched   neither
              slow      patched, but every admin/edit.php reply takes 5 seconds
              open      patched login that redirects anyone to a public dashboard
              catchall  every path answers 200
              other     no admin scripts
HOMEY_PREFIX  directory the script lives under
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("HOMEY_MODE", "patched")
PREFIX = os.environ.get("HOMEY_PREFIX", "")
LOGIN = ('<html><form action="search.php"><input type="text" name="q"></form>'
         '<form method="post" action="index.php"><input type="text" name="username">'
         '<input type="password" name="password"><input type="submit" name="login" value="Login"></form>'
         '<form method="post" action="index.php"><input type="email" name="email">'
         '<input type="submit" name="forgot" value="Send"></form></html>')
DASHBOARD = '<html><h1>Dashboard</h1><a href="logout.php">Logout</a></html>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        for key, value in headers:
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(data)

    def _page(self):
        path = urlsplit(self.path).path
        return path[len(PREFIX):] if path.startswith(PREFIX + "/") else ""

    def do_GET(self):
        if MODE == "catchall":
            return self._send(200, DASHBOARD)
        page = self._page() if MODE != "other" else ""
        if page == "/admin/cms_getpagetitle.php":
            return self._send(200, "")
        if page == "/admin/edit.php":
            match = re.search(r"SLEEP\((\d+)\)", unquote(urlsplit(self.path).query))
            if MODE == "slow":
                time.sleep(5)
            elif MODE == "vuln" and match:
                time.sleep(min(int(match[1]), 5))
            return self._send(200, "<html><form></form></html>")
        if page in ("/admin/", "/admin/index.php"):
            return self._send(200, LOGIN)
        if page == "/admin/dashboard.php":
            if MODE == "open" or "PHPSESSID=admin" in self.headers.get("Cookie", ""):
                return self._send(200, DASHBOARD)
            return self._send(302, "", [("Location", "index.php")])
        self._send(404, "Not found")

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode())
        if MODE == "catchall":
            return self._send(200, DASHBOARD)
        if MODE == "other" or self._page() != "/admin/index.php" or "login" not in form or "forgot" in form or "q" in form:
            return self._send(404, "Not found")
        injected = form.get("username") == ["'=' 'or'"] and form.get("password") == ["'=' 'or'"]
        if MODE == "open" or (MODE == "vuln" and injected):
            session = "admin" if MODE == "vuln" else "guest"
            return self._send(302, "", [("Location", "dashboard.php"), ("Set-Cookie", "PHPSESSID=%s; path=/" % session)])
        self._send(200, LOGIN)


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
