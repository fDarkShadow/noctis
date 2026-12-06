#!/usr/bin/env python3
"""CGIScript.net csNews / csNews Pro mock — csNews.cgi Advanced Settings (CVE-2002-0923).

The real csNews.cgi (commercial Perl CGI, no public source) serves news pages
from a flat-file database (default.db) and an admin "manager" area. The
Bugtraq advisory (2002-06-11) shows that
    csNews.cgi?database=default%2edb&command=showadv&mpage=manager
returns the administrator's Advanced Settings form to anyone; its pheader /
pfooter fields name the files printed as the news header and footer (any
file — arbitrary file read).

CSNEWS_MODE
  vuln     showadv returns the Advanced Settings form (pheader/pfooter inputs)
           without a password.
  patched  every admin command (showadv, manage, save…) without a valid
           password returns the login page; the public news page still works,
           so the script exists on both images.
CSNEWS_DIR (default /cgi-bin) — where csNews.cgi lives.
No file I/O: the form is static text and saving is refused in both modes.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("CSNEWS_MODE", "patched")
VULN = MODE == "vuln"
SCRIPT = os.environ.get("CSNEWS_DIR", "/cgi-bin").rstrip("/") + "/csNews.cgi"

HEAD = "<html><head><title>csNews</title></head><body bgcolor=#FFFFFF>\n"
FOOT = "<p><font size=1>Powered by <a href=\"http://www.cgiscript.net\">csNews</a></font></p></body></html>\n"

NEWS = HEAD + (
    "<table width=100%><tr><td><b>Site launched</b><br>Welcome to our news page.</td></tr></table>\n"
) + FOOT

LOGIN = HEAD + (
    "<form method=post action=\"%s\">\n"
    "<input type=hidden name=command value=login>\n"
    "<input type=hidden name=database value=\"default.db\">\n"
    "Password: <input type=password name=password>\n"
    "<input type=submit value=\"Login\"></form>\n"
) + FOOT

ADVANCED = HEAD + (
    "<form method=post action=\"%s\">\n"
    "<input type=hidden name=command value=saveadv>\n"
    "<input type=hidden name=database value=\"default.db\">\n"
    "<b>Advanced Settings</b><br>\n"
    "<table>\n"
    "<tr><td>Page header file</td><td><input type=text name=pheader size=40 value=\"\"></td></tr>\n"
    "<tr><td>Page footer file</td><td><input type=text name=pfooter size=40 value=\"\"></td></tr>\n"
    "<tr><td>News per page</td><td><input type=text name=pnum size=5 value=\"10\"></td></tr>\n"
    "</table>\n"
    "<input type=submit value=\"Save Settings\"></form>\n"
) + FOOT

ADMIN_COMMANDS = {"showadv", "saveadv", "manage", "save", "add", "edit", "delete"}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path != SCRIPT:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        q = parse_qs(url.query)
        command = q.get("command", ["viewnews"])[0]
        if command in ADMIN_COMMANDS:
            if VULN and command == "showadv":
                self._send(200, ADVANCED % SCRIPT)
            else:
                self._send(200, LOGIN % SCRIPT)
            return
        self._send(200, NEWS)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
