#!/usr/bin/env python3
"""guardian/language-system mock: login.php, job_info.php, subtitles.php, translate.php.

GUARDIAN_MODE:
  vuln     / commit e42c395: id reaches the SQL query and the shell command without a session
  patched  / prepared statement, session required (redirect with exit)
  other    / another application answering the same paths
"""
import os
import re
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("GUARDIAN_MODE", "patched")
LOGIN = ("<html><head><title>Language System - Login Page</title></head><body>"
         "<form action='' method='post'></form></body></html>")
UNION = re.compile(r"^-1' UNION SELECT 1,CONCAT\('(\w*)',(\d+)\*(\d+)\)((?:,(?:\d+|NULL))*)-- -$")
INJECTED = re.compile(r"^</nq-\w+ ;(.*);#$")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=()):
        data = body.encode()
        self.send_response(code)
        for name, val in headers:
            self.send_header(name, val)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _shell(self, command):
        sleep = re.match(r"^sleep (\d+)$", command)
        if sleep:
            time.sleep(min(int(sleep.group(1)), 10))
            return
        fetch = re.match(r"^curl -s -m 5 (http://\S+) \|\| wget ", command)
        if fetch:
            try:
                urllib.request.urlopen(fetch.group(1), timeout=5).read()
            except OSError:
                pass

    def do_GET(self):
        url = urlsplit(self.path)
        ident = parse_qs(url.query).get("id", [""])[0]
        if MODE == "other":
            self._send(200, "<html><title>Welcome</title><body>It works</body></html>")
        elif url.path == "/login.php":
            self._send(200, LOGIN)
        elif url.path == "/job_info.php":
            match = UNION.match(ident) if MODE == "vuln" else None
            name = ""
            # the jobs table has 23 columns: id, CONCAT and the 21 that follow
            if match and match.group(4).count(",") == 21:
                name = match.group(1) + str(int(match.group(2)) * int(match.group(3)))
            self._send(200, "<html><head><title>Language System - Job Information</title></head>"
                            f"<body>Job Details<br /><br />Id: 1<br />Name: {name}<br /></body></html>")
        elif url.path in ("/subtitles.php", "/translate.php"):
            if MODE != "vuln":
                self._send(302, "", [("Location", "login.php")])
                return
            match = INJECTED.match(ident)
            if match:
                self._shell(match.group(1))
            self._send(302, "", [("Location", "job_info_get.php?id=1")])
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
