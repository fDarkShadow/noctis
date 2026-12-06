#!/usr/bin/env python3
"""Support Incident Tracker mock — forgotpwd.php Referer reflection (CVE-2011-5073).

Environment:
  SIT_MODE   vuln | patched (3.65: no Referer link, as upstream commit b1ea53dc)
  SIT_DIR    install path ("/sit" by default, "" = web root)
  SIT_PAGE   default | decoy
               decoy: generic page that reflects the Referer, not SiT's
  SIT_USER1  "1" (default) when user 1 exists; "0" makes userid=1 unknown
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("SIT_MODE", "patched")
DIR = os.environ.get("SIT_DIR", "/sit").rstrip("/")
PAGE = os.environ.get("SIT_PAGE", "default")
USER1 = os.environ.get("SIT_USER1", "1") == "1"

HEAD = ("<!DOCTYPE html><html><head><title>SiT! - Forgotten details</title></head>"
        "<body><div id='mainframe'>")
FOOT = ("</div><div id='statusbar'><strong>"
        "<a href='http://sitracker.org/'>Support Incident Tracker</a></strong></div>"
        "</body></html>")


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
        u = urlsplit(self.path)
        if u.path != DIR + "/forgotpwd.php":
            return self._send(404, "Not found")
        q = parse_qs(u.query)
        ref = self.headers.get("Referer", "")
        if PAGE == "decoy":
            return self._send(200, "<html><body><p class='forgotpwd'>Referer: %s</p></body></html>" % ref)
        action = q.get("action", [""])[0]
        userid = q.get("userid", [""])[0]
        if action in ("sendpwd", "forgotpwd") and userid == "1" and USER1:
            body = ("<h3 class='forgotpwd'>Information sent</h3>"
                    "<p class='forgotpwd'>Information regarding setting your password has been sent.</p>")
            if MODE == "vuln" and action == "sendpwd":
                body += "<p class='return'><a href='%s'>Return to previous page</a></p>" % ref
            else:
                body += "<p class='return'><a href='index.php'>Back to login page</a></p>"
            return self._send(200, HEAD + body + FOOT)
        self._send(200, HEAD + (
            "<h3>Invalid email address</h3>"
            "<p class='forgotpwd'>For further assistance contact support.</p>"
            "<p class='return'><a href='index.php'>Back to login page</a></p>") + FOOT)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
