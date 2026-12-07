#!/usr/bin/env python3
# Mock for cm3 Acora CMS (DDSN Interactive) multiple vulnerabilities
# (CVE-2013-4722 login XSS, CVE-2013-4723 track.aspx open redirect,
# CVE-2013-4728 track.aspx installation path disclosure).
#
# No source or release of Acora CMS is reachable; the mock follows the public
# CVE records and the page title the reference check expects
# ("Welcome to the Acora CMS web-based administration", ">Acora CMS").
#
# ACORA_MODE
#   vuln      : username printed unescaped, track.aspx redirects to any l URL,
#               l=.. raises a "Could not find a part of the path" error.
#   patched   : username HTML-escaped, redirect only to site-relative targets,
#               generic error for l=.. (no path).
#   reflector : the branded login page plus every .asp/.aspx path echoing its
#               parameters unescaped and redirecting any l URL — generic
#               reflector, must be rejected by the feed's absent-page controls.
# ACORA_DIR  install folder, default "" (web root); e.g. /AcoraCMS, /cms.
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("ACORA_MODE", "patched")
DIR = os.environ.get("ACORA_DIR", "")

LOGIN = """<html>
<head><title>Acora CMS - Login</title></head>
<body>
<div id="hdr">Welcome to the Acora CMS web-based administration</div>
<div id="msg">Login for user "{username}"</div>
<form method="post" action="default.asp"><input name="user"><input type="password" name="pw"></form>
<a href="http://www.acora.com">Acora CMS</a>
</body>
</html>
"""

NOT_FOUND = "<html><head><title>404 Not Found</title></head><body><h1>Not Found</h1></body></html>"

PATH_ERROR = (
    "<html><head><title>Server Error</title></head><body><h2>Server Error in '/' Application.</h2>"
    "<b>Description:</b> An unhandled exception occurred.<br>"
    "<b>Exception Details:</b> System.IO.DirectoryNotFoundException: "
    "Could not find a part of the path 'C:\\Inetpub\\wwwroot\\cm3\\tracking\\..'.</body></html>"
)


class Handler(BaseHTTPRequestHandler):
    server_version = "Microsoft-IIS/7.5"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        path = parts.path
        params = dict(parse_qsl(parts.query, keep_blank_values=True))
        lower = path.lower()

        if path == DIR + "/Admin/login/default.asp":
            user = params.get("username", "")
            if MODE != "patched":
                self._send(200, LOGIN.format(username=user))
            else:
                self._send(200, LOGIN.format(username=html.escape(user)))
            return

        if MODE != "reflector" and lower == DIR.lower() + "/track.aspx":
            target = params.get("l", "")
            if MODE == "patched":
                if ".." in target:
                    self._send(400, "<html><body>Bad request</body></html>")
                elif target.startswith("/") and not target.startswith("//"):
                    self._send(302, "", extra={"Location": target})
                else:
                    self._send(200, "<html><body>tracked</body></html>")
                return
            if ".." in target:
                self._send(500, PATH_ERROR)
            elif target.startswith("http"):
                self._send(302, "", extra={"Location": target})
            else:
                self._send(200, "<html><body>tracked</body></html>")
            return

        if MODE == "reflector" and (lower.endswith(".asp") or lower.endswith(".aspx")):
            target = params.get("l", "")
            if target.startswith("http"):
                self._send(302, "", extra={"Location": target})
            else:
                self._send(200, "<html><body>" + " ".join(params.values()) + "</body></html>")
            return

        self._send(404, NOT_FOUND)

    def do_HEAD(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
