#!/usr/bin/env python3
"""phpScheduleIt mock — reserve.php start_date eval injection (CVE-2008-6132).

Models reserve.php of phpScheduleIt <= 1.2.10:

    if (isset($_POST['btnSubmit']) && strstr($_SERVER['HTTP_REFERER'], $_SERVER['PHP_SELF'])) {
        process_reservation(...)   # eval('return mktime(0,0,0, \\'' . $start_date . '\\');')
    }

PSI_MODE:
  vuln      1.2.10, magic_quotes_gpc off: the injected PHP runs.
  mq        1.2.10, magic_quotes_gpc on: quotes are escaped, nothing runs;
            only the login page version remains (QoD 70 fallback).
  login     1.2.10 whose reserve.php answers with a login redirect: version only.
  patched   1.2.11: start_date is validated, nothing runs, version 1.2.11.
  reflect   another application echoing every posted value; never evaluates it.
PSI_DIR: install folder (default /phpscheduleit).
"""
import hashlib
import html
import os
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("PSI_MODE", "patched")
DIR = os.environ.get("PSI_DIR", "/phpscheduleit").rstrip("/")
VERSION = "1.2.11" if MODE == "patched" else "1.2.10"

# start_date = 1').${print(md5(A*B))}.${die};#   (the probe the feed sends)
PROBE = re.compile(r"^1'\)\.\$\{print\(md5\((\d+)\*(\d+)\)\)\}\.\$\{die\};#$")


def login_page():
    if MODE == "reflect":
        return "<html><body>Welcome. Powered by phpScheduleIt-like scheduler.</body></html>"
    return (
        "<html><head><title>phpScheduleIt</title></head><body>"
        "<h3>Log In</h3><form method='post'><input name='email'><input name='password' type='password'></form>"
        "<p><a href='http://phpscheduleit.sourceforge.net'>phpScheduleIt v%s</a></p></body></html>" % VERSION
    )


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str):
            body = body.encode("latin-1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _reserve(self, form):
        if MODE == "reflect":
            self._send(200, "<html><body>%s</body></html>" % html.escape(repr(form)))
            return
        if MODE == "login":
            self._send(302, "", extra={"Location": DIR + "/index.php"})
            return
        ref = self.headers.get("Referer", "")
        if "btnSubmit" not in form or "reserve.php" not in ref:
            self._send(200, "<html><body>Reservation form</body></html>")
            return
        start = form.get("start_date", [""])[0]
        if MODE == "vuln":
            m = PROBE.match(start)
            if m:
                # print() output, then die: the script ends here.
                self._send(200, hashlib.md5(str(int(m.group(1)) * int(m.group(2))).encode()).hexdigest())
                return
        # mq / patched / any other value: normal reservation page, no execution.
        self._send(200, "<html><body>Reservation processed</body></html>")

    def do_GET(self):
        path = urllib.parse.urlsplit(self.path).path
        if path in (DIR + "/index.php", DIR + "/", DIR):
            self._send(200, login_page())
        elif path == DIR + "/reserve.php":
            self._reserve({})
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        form = urllib.parse.parse_qs(self.rfile.read(n).decode("latin-1"), keep_blank_values=True)
        path = urllib.parse.urlsplit(self.path).path
        if path == DIR + "/reserve.php":
            self._reserve(form)
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
