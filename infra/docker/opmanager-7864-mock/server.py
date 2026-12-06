#!/usr/bin/env python3
"""ManageEngine OpManager mock — CVE-2014-7864 (FailOverHelperServlet copyfile traversal).

OPM_MODE:
  vuln      POST /servlet/<servlet>?operation=copyfile&fileName=<path> answers with the
            content of <path>, resolved against a fake root (".." and leading "\\" folded)
  patched   the servlet refuses a fileName with a traversal (403)
  blanket   200 + passwd and win.ini content for every request (blanket responder)
  honeypot  vuln, but any fileName ending in etc/passwd or windows/win.ini gets the
            fake file, absent directory or not
OPM_OS=linux|windows        which fake files exist (vuln)
OPM_SERVLET=full|short      full: both names answer; short: only FailOverHelperServlet
OPM_COOKIE=1                the servlet needs the JSESSIONID that /LoginPage.do sets
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("OPM_MODE", "patched")
OS = os.environ.get("OPM_OS", "linux")
SERVLET = os.environ.get("OPM_SERVLET", "full")
NEED_COOKIE = os.environ.get("OPM_COOKIE", "0") == "1"
SESSION = "A1B2C3D4E5F60718"

PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nnoctis:x:1000:1000::/home/noctis:/bin/sh\n"
WININI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n"
FULL = "com.adventnet.me.opmanager.servlet.FailOverHelperServlet"


def fake_file(name):
    n = name.replace("\\", "/")
    parts = [p for p in n.split("/") if p not in ("", ".", "..")]
    rel = "/".join(parts).lower()
    if OS == "linux" and rel == "etc/passwd":
        return PASSWD
    if OS == "windows" and rel == "windows/win.ini":
        return WININI
    return None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain", extra=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _route(self, method):
        u = urlsplit(self.path)
        if u.path == "/LoginPage.do":
            return self._send(200, "<html>OpManager</html>", "text/html",
                              [("Set-Cookie", "JSESSIONID=%s; Path=/" % SESSION)])
        m = re.fullmatch(r"/servlet/(.+)", u.path)
        if not m or method != "POST":
            return self._send(404, "Not Found")
        name = m.group(1)
        if name != "FailOverHelperServlet" and not (SERVLET == "full" and name == FULL):
            return self._send(404, "Not Found")
        if NEED_COOKIE and ("JSESSIONID=" + SESSION) not in self.headers.get("Cookie", ""):
            return self._send(403, "Session required")
        q = parse_qs(u.query, keep_blank_values=True)
        op = (q.get("operation") or [""])[0]
        fn = unquote((q.get("fileName") or [""])[0])
        if MODE == "blanket":
            return self._send(200, PASSWD + WININI)
        if op != "copyfile":
            return self._send(200, "")
        if MODE == "patched":
            return self._send(403, "Invalid file name")
        if MODE == "honeypot":
            low = fn.replace("\\", "/").lower()
            if low.endswith("etc/passwd"):
                return self._send(200, PASSWD)
            if low.endswith("windows/win.ini"):
                return self._send(200, WININI)
        body = fake_file(fn)
        return self._send(200, body if body is not None else "")

    def do_GET(self):
        self._route("GET")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n:
            self.rfile.read(n)
        self._route("POST")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
