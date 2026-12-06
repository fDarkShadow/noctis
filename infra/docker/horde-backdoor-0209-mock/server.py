#!/usr/bin/env python3
"""Horde mock for CVE-2012-0209 (backdoored Horde 3.3.12 source package).

vuln    (HORDE_MODE=vuln): services/javascript.php carries the backdoor: the
        href cookie is "<function>:<argument>" and the function is called with
        the argument. With passthru the argument is a shell command line; the
        mock runs the shapes the feed sends (echo <text>$((A*B))<text>) and
        returns their output ahead of the script body.
patched (HORDE_MODE=patched): clean 3.3.13+. The cookie is ignored.
reflect (HORDE_MODE=reflect): clean, but a debug layer echoes the cookie back
        verbatim (a reflecting server must not be reported).

Horde lives under /horde unless HORDE_BASE is set.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote_plus

from mocklib import serve

MODE = os.environ.get("HORDE_MODE", "patched")
BASE = os.environ.get("HORDE_BASE", "/horde").rstrip("/")

JS = "/* Horde calendar popup */\nfunction openCalendar(){}\n"
ECHO = re.compile(r"^echo\s+(\S*?)\$\(\((\d+)\*(\d+)\)\)(\S*)$")


def run_shell(cmd):
    m = ECHO.match(cmd.strip())
    if not m:
        return ""
    pre, a, b, post = m.groups()
    return "%s%d%s\n" % (pre, int(a) * int(b), post)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path != BASE + "/services/javascript.php":
            self._send(404, "<h1>Not Found</h1>")
            return
        cookie = ""
        for part in self.headers.get("Cookie", "").split(";", 1)[:1]:
            if part.strip().startswith("href="):
                cookie = unquote_plus(part.strip()[5:])
        out = ""
        if MODE == "vuln" and ":" in cookie:
            fn, arg = cookie.split(":", 1)
            if fn == "passthru":
                out = run_shell(arg)
        elif MODE == "reflect":
            out = cookie + "\n"
        self._send(200, out + JS, "application/x-javascript")

    do_POST = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
