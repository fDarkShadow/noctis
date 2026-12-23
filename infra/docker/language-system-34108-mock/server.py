#!/usr/bin/env python3
"""Guardian language-system mock: the pages that pass ?id= to exec().

vuln:    anonymous requests reach exec(); the injected sleep / curl / wget runs.
patched: same answers, but id stays a plain argument, so nothing runs.
other:   an unrelated web server.
"""
import os
import re
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("LANGSYS_MODE", "patched")
PAGES = {"/text.php", "/speech.php", "/complex_start.php", "/speechmac_text.php", "/speechmac.php"}
LOGIN = ("<html><head><title>Language System - Login Page</title></head><body><h1>Login</h1>"
         "<form action='' method='post'>User Name : <input name='username'>"
         "Password : <input type='password' name='password'><input type='submit' value=' Submit '>"
         "</form></body></html>")
# A failing input redirection skips the job script, then the injected list runs; "#" drops the rest.
INJECTION = re.compile(r"^</[\w.-]+;(.*);#$")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", location=None):
        data = body.encode()
        self.send_response(code)
        if location:
            self.send_header("Location", location)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _run(self, value):
        match = INJECTION.match(value)
        if not match:
            return
        command = match.group(1)
        sleep = re.match(r"^sleep (\d+)$", command)
        if sleep:
            time.sleep(min(int(sleep.group(1)), 10))
        elif command.startswith("curl "):
            url = re.search(r"https?://\S+", command)
            if url:
                try:
                    urllib.request.urlopen(url.group(0), timeout=5)
                except OSError:
                    pass

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "other":
            self._send(200, "<html><head><title>Welcome</title></head></html>")
        elif url.path == "/login.php":
            self._send(200, LOGIN)
        elif url.path in PAGES:
            value = parse_qs(url.query).get("id", [""])[0]
            if MODE == "vuln":
                self._run(value)
            self._send(302, location="job_info_get.php?id=" + value.replace("\r", "").replace("\n", ""))
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
