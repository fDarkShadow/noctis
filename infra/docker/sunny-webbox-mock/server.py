#!/usr/bin/env python3
"""Mock for the SMA Sunny WebBox hard-coded web accounts.

Feed: tests/vulnerabilities/sunny-webbox/CVE-2015-3964.yaml

The login form (/culture/index.dml) posts "LangEN&Userlevels=<level>&password=<pw>"
to /culture/login. A good login answers with the plant page (Sunny WebBox /
My Plant frames, Logout link, Spot Values / Settings / Updates menu); a bad
one answers 200 with the login form again.
WEBBOX_MODE:
  vuln       — User/0000 and Installer/1111 log in (hard-coded passwords)
  installer  — only Installer/1111 logs in (exercises the second account)
  patched    — no hard-coded password: every login is refused
  anycred    — broken auth: any password logs in (feed must stay silent)
  dropbad    — hard-coded passwords log in, but a wrong password gets the
               connection closed with no reply (control inconclusive: QoD 75)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

MODE = os.environ.get("WEBBOX_MODE", "patched")

LOGIN_PAGE = (
    "<html><head><title>Sunny WebBox</title></head><body>"
    "<form name=\"login\" action=\"/culture/login\" method=\"post\">"
    "<select name=\"Language\"><option value=\"LangEN\">English</option></select>"
    "<select name=\"Userlevels\"><option value=\"User\">User</option>"
    "<option value=\"Installer\">Installer</option></select>"
    "<input type=\"password\" name=\"password\"><input type=\"submit\" value=\"Login\">"
    "</form>{msg}</body></html>"
)
PLANT_PAGE = (
    "<html><head><title>Sunny WebBox</title></head>"
    "<frameset rows=\"80,*\"><frame name=\"Sunny WebBox\" src=\"/culture/top.dml\">"
    "<frameset cols=\"180,*\"><frame name=\"My Plant\" src=\"/culture/menu.dml\">"
    "<frame name=\"content\" src=\"/culture/home.dml\"></frameset></frameset>"
    "<noframes><a href=\"/culture/home.dml\" title=\"Spot Values\">Spot Values</a> "
    "<a href=\"/culture/settings.dml\" title=\"Settings\">Settings</a> "
    "<a href=\"/culture/update.dml\" title=\"Updates\">Updates</a> "
    "<a href=\"/culture/logout\">Logout</a></noframes></html>"
)
HARDCODED = {"User": "0000", "Installer": "1111"}


def _accepted(level, pw):
    if MODE == "anycred":
        return True
    if MODE in ("vuln", "dropbad"):
        return HARDCODED.get(level) == pw
    if MODE == "installer":
        return level == "Installer" and pw == "1111"
    return False


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path in ("/", "/culture/index.dml"):
            return self._send(200, LOGIN_PAGE.format(msg=""))
        return self._send(404, "Not found", ct="text/plain")

    def do_POST(self):
        path = self.path.split("?")[0]
        if path != "/culture/login":
            return self._send(404, "Not found", ct="text/plain")
        n = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(n).decode("latin1"), keep_blank_values=True)
        level = (form.get("Userlevels") or [""])[0]
        pw = (form.get("password") or [""])[0]
        if _accepted(level, pw):
            return self._send(200, PLANT_PAGE)
        if MODE == "dropbad":
            self.close_connection = True
            return
        return self._send(200, LOGIN_PAGE.format(msg="<p class=\"error\">Login failed</p>"))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
