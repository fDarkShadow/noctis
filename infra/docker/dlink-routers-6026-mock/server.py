#!/usr/bin/env python3
# Mock for D-Link DIR-100 / DI-524UP / DI-604+ family (Alpha Networks thttpd)
# — CVE-2013-6026, User-Agent "xmlset_roodkcableoj28840ybtide" auth backdoor.
#
# Modes (DLINKBD_MODE env):
#   vuln    — admin pages need a login (302 to /public/login.htm) unless the
#             User-Agent is exactly the backdoor string, which gets the admin
#             home page (200).
#   patched — the backdoor string is ignored: every User-Agent is redirected
#             to the login page.
#   vuln401 — thttpd-alphanetworks style: a browser gets 401 (Basic realm),
#             the backdoor User-Agent gets 200 whose body is a JavaScript
#             bounce to the admin home page.
#   vulnraw — like vuln401, but the backdoor reply is a bare JavaScript
#             redirect with no HTTP status line (the raw-socket fallback).
#   rawloose — non-vulnerable: 401 to browsers, the bare JavaScript reply to
#             every other User-Agent. The near-miss control keeps it clean.
#   rawsilent — like vulnraw for the backdoor User-Agent, but any other
#             non-browser User-Agent gets its connection closed with no reply.
#             A silent control is not a refusal: must stay clean.
#   loose   — a non-vulnerable host that lets any non-browser User-Agent in
#             (200 unless the UA starts with "Mozilla"). Proves the feed's
#             near-miss User-Agent control keeps such a host clean.
#   open    — a router with no admin password at all: every request gets the
#             home page (200). The NASL-style gate (login required first)
#             must keep it out of this feed.
#
# No subprocess / os.system / exec / eval / file I/O.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("DLINKBD_MODE", "patched")
BACKDOOR_UA = "xmlset_roodkcableoj28840ybtide"

HOME = (
    "<html><head><title>D-Link DIR-100 | Home</title></head><body>"
    "<form name=\"wan\" action=\"/Basic/Wan.htm\">Internet connection: Static IP"
    "</form><a href=\"/Tools/Admin.htm\">Tools</a></body></html>\n"
)
LOGIN = (
    "<html><head><title>D-Link DIR-100 | Login</title></head><body>"
    "<form action=\"/login.cgi\" method=\"post\">User Name <input name=\"user\">"
    "Password <input type=\"password\" name=\"pass\"></form></body></html>\n"
)


JS_BOUNCE = "<html><script>self.location.href='/Home/bsc_internet.htm';</script></html>\n"


class Handler(BaseHTTPRequestHandler):
    server_version = "thttpd-alphanetworks/2.23"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, extra=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _authorised(self):
        ua = self.headers.get("User-Agent", "")
        if MODE == "open":
            return True
        if MODE in ("vuln", "vuln401", "vulnraw", "rawsilent"):
            return ua == BACKDOOR_UA
        if MODE in ("loose", "rawloose"):
            return ua != "" and not ua.startswith("Mozilla")
        return False

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        ua = self.headers.get("User-Agent", "")
        if MODE == "rawsilent" and ua != BACKDOOR_UA and not ua.startswith("Mozilla"):
            self.close_connection = True
            return
        if path.startswith("/public/"):
            self._send(200, LOGIN)
        elif self._authorised():
            if MODE in ("vulnraw", "rawloose", "rawsilent"):
                # No status line, no headers: just the body, then close.
                self.close_connection = True
                self.wfile.write(JS_BOUNCE.encode())
            elif MODE == "vuln401":
                self._send(200, JS_BOUNCE)
            else:
                self._send(200, HOME)
        elif MODE in ("vuln401", "vulnraw", "rawloose", "rawsilent"):
            self._send(401, "401 Unauthorized\n", {"WWW-Authenticate": 'Basic realm="DIR-100"'})
        else:
            self._send(302, "", {"Location": "/public/login.htm"})

    def do_HEAD(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
