#!/usr/bin/env python3
"""Exponent CMS mock — CVE-2016-9284 (users/getUsersByJSON user record disclosure).

GET /users/getUsersByJSON/sort/<col> in Exponent <= 2.4.0 renders the page and the JSON
user grid (user name, password hash, name, e-mail) without any permission check.

EXPONENT_MODE:
  vuln     user grid served to anyone.
  patched  permission checked: the login page (no user data).
  blanket  not vulnerable, every URL answers 200 with an Exponent page that echoes the path.
  other    not Exponent: a generic 200 page.
"""
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("EXPONENT_MODE", "patched")

HEAD = ('<!DOCTYPE html><html><head><title>%s</title>'
        '<meta name="Generator" content="Exponent Content Management System - v2.4.0" />'
        '</head><body>')
OTHER = "<html><head><title>Welcome</title></head><body>It works</body></html>\n"

USERS = {
    "recordsReturned": 2, "totalRecords": 2, "startIndex": 0, "sort": "", "dir": "ASC",
    "records": [
        {"id": "1", "username": "admin", "password": "5f4dcc3b5aa765d61d8327deb882cf99",
         "firstname": "Site", "lastname": "Admin", "email": "admin@example.test"},
        {"id": "2", "username": "editor", "password": "e10adc3949ba59abbe56e057f20f883e",
         "firstname": "Ed", "lastname": "Itor", "email": "editor@example.test"},
    ],
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        b = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "other":
            return self._send(200, OTHER)
        if MODE == "blanket":
            return self._send(200, (HEAD % "Exponent") + "<p>%s</p></body></html>\n" % path)
        if path.startswith("/users/getUsersByJSON/sort/"):
            if MODE == "vuln":
                data = dict(USERS, sort=path.rsplit("/", 1)[1])
                return self._send(200, (HEAD % "Users") + json.dumps(data, separators=(",", ":")) + "</body></html>\n")
            return self._send(200, (HEAD % "Login") + "<h1>Login</h1><form></form></body></html>\n")
        return self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
