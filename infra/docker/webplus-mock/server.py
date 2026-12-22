#!/usr/bin/env python3
"""Talentsoft Web+ webplus.exe error-page path disclosure mock.

WEBPLUS_MODE:
  vuln     /webplus.exe?script=<x> answers with the Web+ error page quoting the script path
  patched  /webplus.exe answers with a generic 404
  echo     honeypot: every .exe path answers with the Web+ error page
  about_echo honeypot: every path with ?about answers the about page
  about    /webplus and /webplus.exe answer ?about with the Web+ about page (version, build, host data);
           any other query gets a 404 (the .exe path-disclosure branch is unchanged)
WEBPLUS_DIR: folder holding webplus.exe, default "/cgi-bin".
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("WEBPLUS_MODE", "patched")
DIR = os.environ.get("WEBPLUS_DIR", "/cgi-bin")


ABOUT = """<html><head><title>About TalentSoft Web+</title></head><body>
<h2>TalentSoft Web+</h2>
<br><b>Version: </b>: 4.6.2</b>
<br><b>Web+ Server Compile Number</b>: 4.6.2.4510
<br><b>Web+ Client Compile Number</b>: 4.6.2.4388
<br><b>Operating System</b>: Windows NT 4.0
<center>Web+ Server Version <B>4.6.2</B>
Web+ Monitor Server Version <B>4.6.2</B>
Web+ Client Version <B>4.6.2</B>
Release Date <B>March 1999</B>
User Name <B><i>Noctis</i></B><BR>
Company Name <B><i>Example Co</i></B><BR>
Web Server IP Address <B>192.0.2.10&nbsp;</CENTER>
Web Server Domain Name www.example.test&nbsp;</CENTER>
</body></html>
"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        exe = u.path.rsplit("/", 1)[-1]
        if MODE == "about_echo" and u.query == "about":
            return self._send(200, ABOUT)
        if MODE == "about" and exe in ("webplus", "webplus.exe") and u.query == "about":
            if u.path.rsplit("/", 1)[0] != DIR:
                return self._send(404, "Not found")
            return self._send(200, ABOUT)
        if MODE == "about":
            return self._send(404, "Not found")
        folder = u.path[: len(u.path) - len(exe) - 1]
        if not exe.endswith(".exe") or folder != DIR:
            return self._send(404, "Not found")
        if MODE == "patched" or (MODE == "vuln" and exe != "webplus.exe"):
            return self._send(404, "Not found")
        script = parse_qs(u.query).get("script", [""])[0]
        self._send(200, "<html><body><h3>Web+ Error Message</h3>"
                        "<p>Unable to open script file 'C:\\Program Files\\Talentsoft\\Webplus\\scripts\\%s.wml' "
                        "and process the request.</p></body></html>" % script)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
