#!/usr/bin/env python3
# Mock of a Siemens SIMATIC WinCC HMI "Miniweb" web server.
#
# Both modes serve /www/start.html with the "Miniweb Start Page" marker: a
# patched Miniweb instance still exposes its start page — only the directory-
# traversal flaw is fixed. The start page is therefore a gate, not the bug.
#
# vuln:    the ..%5c backslash-traversal leaks Windows system files
#          (windows/win.ini -> "[fonts]", boot.ini -> "[boot loader]").
# patched: the same traversal request is rejected (404) — no file content.
#
# Default Administrator password (CVE-2011-4509), added for
# wincc/simatic-hmi-default-admin-password:
# vuln:    POST [/www/]FormLogin with Login=Administrator&Password=100 answers the
#          "Auth Form Response" page (meta refresh url=/start.html) and a session
#          cookie; GET /start.html with that cookie shows the logged-in page.
# patched: the Administrator password was changed — every login gets the same
#          "Auth Form Response" page but an anonymous cookie, so the start page
#          stays the anonymous one.
# WINCC_AUTH=any (container_env, manual test only): any password logs in.
#
# The traversal payload must be matched against the RAW request path so the
# %5c backslash encoding is preserved (BaseHTTPRequestHandler does not decode
# it), exactly as the verbatim tcp_connect feed sends it.
import os, secrets, ssl, threading
from urllib.parse import parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("WINCC_MODE", "patched") == "vuln"
ANY_PASSWORD = os.environ.get("WINCC_AUTH", "") == "any"
SESSIONS = set()

AUTH_FORM_RESPONSE = (
    "<html><head><title>Auth Form Response</title>"
    '<meta http-equiv="refresh" content="0;url=/start.html"></head>'
    "<body>Auth Form Response</body></html>"
)
LOGGED_IN_PAGE = (
    "<html><head><title>Miniweb Start Page</title></head>"
    "<body><h1>Miniweb Start Page</h1>"
    "<p>Welcome Administrator</p><p>You are logged in.</p>"
    "<p>SIMATIC WinCC - Miniweb</p></body></html>"
)

START_PAGE = (
    "<html><head><title>Miniweb Start Page</title></head>"
    "<body><h1>Miniweb Start Page</h1>"
    "<p>SIMATIC WinCC - Miniweb</p></body></html>"
)

# Characteristic Windows system-file contents the traversal leaks (vuln only).
WIN_INI = (
    "; for 16-bit app support\r\n"
    "[fonts]\r\n"
    "[extensions]\r\n"
    "[mci extensions]\r\n"
    "[files]\r\n"
    "[Mail]\r\n"
    "MAPI=1\r\n"
)
BOOT_INI = (
    "[boot loader]\r\n"
    "timeout=30\r\n"
    "default=multi(0)disk(0)rdisk(0)partition(1)\\WINDOWS\r\n"
    "[operating systems]\r\n"
    "multi(0)disk(0)rdisk(0)partition(1)\\WINDOWS=\"Windows\" /fastdetect\r\n"
)


class Handler(BaseHTTPRequestHandler):
    # Advertise a Miniweb-like server banner.
    server_version = "Miniweb"
    sys_version = ""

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

    def _session(self):
        for part in self.headers.get("Cookie", "").split(";"):
            name, _, value = part.strip().partition("=")
            if name == "siemens_ad_session" and value in SESSIONS:
                return True
        return False

    def do_GET(self):
        # Logged-in start page (default-password feed): only with a session
        # cookie that a successful FormLogin handed out.
        if self.path in ("/start.html", "/www/start.html") and self._session():
            self._send(200, LOGGED_IN_PAGE)
            return
        # Start page at the web root (default-password feed gate), both modes.
        if self.path == "/start.html":
            self._send(200, START_PAGE)
            return

        # Raw path — %5c backslash encoding is NOT decoded here, so the
        # traversal payload arrives verbatim as the feed sent it.
        path = self.path

        # Start page: served in BOTH modes (gate only, not the vulnerability).
        if path == "/www/start.html":
            self._send(200, START_PAGE)
            return

        # Directory traversal: only the vulnerable instance leaks file content.
        if VULN_MODE and "%5c" in path.lower():
            low = path.lower()
            if low.endswith("win.ini"):
                self._send(200, WIN_INI, "text/plain")
                return
            if low.endswith("boot.ini"):
                self._send(200, BOOT_INI, "text/plain")
                return

        self._send(404, "<html><body>404 Not Found</body></html>")

    def do_POST(self):
        if self.path in ("/FormLogin", "/www/FormLogin"):
            n = int(self.headers.get("Content-Length", "0") or 0)
            form = parse_qs(self.rfile.read(n).decode("latin-1").strip())
            login = form.get("Login", [""])[0]
            password = form.get("Password", [""])[0]
            token = secrets.token_hex(8)
            ok = login == "Administrator" and (
                ANY_PASSWORD or (VULN_MODE and password == "100"))
            if ok:
                SESSIONS.add(token)
            body = AUTH_FORM_RESPONSE.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Set-cookie", "siemens_ad_session=%s; path=/" % token)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
