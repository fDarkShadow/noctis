#!/usr/bin/env python3
"""WordPress plugin mock for the authentication bypass checks of CVE-2024-50478/50483/50485/50486/50487.

WPL_PRODUCT  plugin slug served
WPL_TITLE    readme title and contributor (to stand for another product)
WPL_PREFIX   directory WordPress lives under (default "")
WPL_HANDLER  "" (the plugin handler follows WPL_MODE), "off" (no handler) or "catchall" (every dynamic URL,
             control requests included, gets the handler's reply)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("WPL_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("WPL_PRODUCT", "meetup")
PREFIX = os.environ.get("WPL_PREFIX", "")
HANDLER = os.environ.get("WPL_HANDLER", "")
OTHER = os.environ.get("WPL_TITLE", "")

# slug: (readme title, contributor, tags, affected version, later version)
READMES = {
    "swoop-password-free-authentication": ("1-Click Login: Passwordless Authentication", "swoopbrandon", "passwordless", "1.4.5", "1.4.6"),
    "meetup": ("Meetup", "tareq1988", "meetup, event", "trunk", "trunk"),
    "exam-matrix": ("Plugin Name", "Udit Rawat", "exam matrix, exam", "1.5", "1.6"),
    "acnoo-flutter-api": ("Acnoo Flutter API", "acnoo", "acnoo, rest", "1.0.5", "1.0.6"),
    "maanstore-api": ("MaanStore API", "maantheme", "maanstore", "1.0.1", "1.0.2"),
}
TITLE, AUTHOR, TAGS, OLD, NEW = READMES[PRODUCT]
if OTHER:
    TITLE, AUTHOR, TAGS = OTHER, "acme", "other"
README = f"=== {TITLE} ===\nContributors: {AUTHOR}\nTags: {TAGS}\nStable tag: {OLD if VULN else NEW}\n"
# The patched Meetup is a hypothetical fixed fork: every real release is affected, so it stops serving this readme.
if PRODUCT == "meetup" and not VULN:
    README = "=== Meetup Fixed ===\nContributors: acme\nStable tag: 0.2\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _reply(self):
        """(status, body) the reachable plugin handler answers."""
        if PRODUCT == "swoop-password-free-authentication":
            return 200, '{"redirect_to":"http:\\/\\/127.0.0.1"}'
        if PRODUCT == "meetup":
            return 500, "<p>There has been a critical error on this website.</p>"
        if PRODUCT == "exam-matrix":
            return 200, "Address is empty, Enter Username,  Enter Email Id,  Password should not be blank,  "
        return 400, '{"code":"invalid_login","message":"User does not exist","data":{"status":400}}'

    def _dynamic(self, form):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        route = query.get("rest_route", [""])[0]
        action = form.get("action", [""])[0]
        on = VULN and HANDLER == ""
        if HANDLER == "catchall":
            return self._send(*self._reply())
        if url.path == PREFIX + "/wp-admin/admin-ajax.php" and action:
            wanted = {"meetup": "meetup_fb_register", "exam-matrix": "register_action"}.get(PRODUCT)
            if on and action == wanted:
                return self._send(*self._reply())
            return self._send(400, "0")
        if url.path == PREFIX + "/" and route:
            if on and PRODUCT in ("acnoo-flutter-api", "maanstore-api") and route == "/maan-user/firebase_sms_login_v2":
                return self._send(*self._reply(), "application/json")
            return self._send(404, '{"code":"rest_no_route"}', "application/json")
        if url.path == PREFIX + "/":
            if on and PRODUCT == "swoop-password-free-authentication" and "token" in query:
                return self._send(*self._reply())
            return self._send(200, "<!DOCTYPE html><title>Site</title>")
        return self._send(404, "Not found")

    def do_GET(self):
        if self.path == f"{PREFIX}/wp-content/plugins/{PRODUCT}/readme.txt":
            return self._send(200, README, "text/plain")
        self._dynamic({})

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        self._dynamic(parse_qs(body))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
