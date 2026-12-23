#!/usr/bin/env python3
"""Better Auth mock, replies taken from the released 1.7.6 (vuln) and 1.7.7 (patched) packages.

BETTER_AUTH_MODE          vuln | patched
BETTER_AUTH_STATE         "database" (default) or "cookie": OAuth state storage
BETTER_AUTH_SIGNUP        "0": Magic Link sign-up disabled (same HTTP 500, the crash comes first)
BETTER_AUTH_PROXY_SECRET  "dedicated": the OAuth Proxy plugin has its own secret
BETTER_AUTH_OTHER         "1": not Better Auth, every path answers 200
BETTER_AUTH_PROVIDER      the only configured social provider (default "github")
BETTER_AUTH_RATELIMIT     "1": /sign-in allows 3 requests per 10 seconds, as in production
BETTER_AUTH_EMAIL_OTP     "legacy": only /forget-password/email-otp, "User not found" (1.3.7)
                          (email OTP: vuln = 1.7.15 replies, patched = 1.7.16 replies)
"""
import json
import os
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

VULN = os.environ.get("BETTER_AUTH_MODE", "patched") == "vuln"
COOKIE = os.environ.get("BETTER_AUTH_STATE") == "cookie"
DEDICATED = os.environ.get("BETTER_AUTH_PROXY_SECRET") == "dedicated"
OTHER = os.environ.get("BETTER_AUTH_OTHER") == "1"
STATE = "zw4zxKMjDjSdIu7JT8aPrpdsznToAq1o"
COOKIE_STATE = "c3d611102a1990475955f3a55e88e7628b080f858a3ea67f2317b575cc2a2883"
ISSUED = set()
PROVIDER = os.environ.get("BETTER_AUTH_PROVIDER", "github")
RATELIMIT = os.environ.get("BETTER_AUTH_RATELIMIT") == "1"
HITS = []
OTP_LEGACY = os.environ.get("BETTER_AUTH_EMAIL_OTP") == "legacy"

class Handler(BaseHTTPRequestHandler):
    server_version = "nginx"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _limited(self):
        now = time.monotonic()
        if HITS and now - HITS[-1] > 10:
            HITS.clear()
        if len(HITS) >= 3:
            return True
        HITS.append(now)
        return False

    def _redirect(self, location):
        self._send(302, "", headers=[("Location", location)])

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if OTHER:
            self._send(200, "<html>welcome</html>", "text/html")
        elif url.path == "/api/auth/ok":
            self._send(200, '{"ok":true}', "application/json")
        elif url.path == "/api/auth/magic-link/verify":
            token = query.get("token", [""])[0]
            if VULN and not COOKIE and token in ISSUED:
                ISSUED.discard(token)
                self._send(500, "")
            else:
                self._redirect("/?error=INVALID_TOKEN")
        elif url.path == "/api/auth/oauth-proxy-callback":
            profile = query.get("profile", [""])[0]
            error = "invalid_profile"
            if VULN and COOKIE and not DEDICATED and profile == COOKIE_STATE:
                error = "invalid_payload"
            self._redirect("/api/auth/error?error=" + error)
        else:
            self._send(404, "")

    def _email_otp(self, body):
        if OTP_LEGACY and self.path.endswith("request-password-reset"):
            self._send(404, "")
        elif not str(body.get("email", "")).isascii() and not VULN:
            self._send(400, '{"message":"Invalid email","code":"INVALID_EMAIL"}', "application/json")
        elif OTP_LEGACY:
            self._send(400, '{"message":"User not found"}', "application/json")
        else:
            self._send(200, '{"success":true}', "application/json")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        try:
            body = json.loads(self.rfile.read(length) or b"{}")
        except ValueError:
            body = {}
        if OTHER:
            self._send(200, "<html>welcome</html>", "text/html")
        elif urlsplit(self.path).path in ("/api/auth/forget-password/email-otp",
                                          "/api/auth/email-otp/request-password-reset"):
            self._email_otp(body)
        elif urlsplit(self.path).path != "/api/auth/sign-in/social":
            self._send(404, "")
        elif RATELIMIT and self._limited():
            self._send(429, json.dumps({"message": "Too many requests. Please try again later."}), "application/json")
        elif body.get("provider") != PROVIDER:
            self._send(404, json.dumps({"code": "PROVIDER_NOT_FOUND", "message": "Provider not found"}), "application/json")
        else:
            ISSUED.add(STATE)
            state = "0f" * 200 if COOKIE else STATE
            url = "https://github.com/login/oauth/authorize?response_type=code&client_id=x&state=%s&scope=user" % state
            cookie = "better-auth.oauth_state=" + COOKIE_STATE if COOKIE else "better-auth.state=%s.sig" % STATE
            self._send(200, json.dumps({"url": url, "redirect": True}, separators=(",", ":")), "application/json",
                       [("Set-Cookie", cookie + "; Max-Age=600; Path=/; HttpOnly; SameSite=Lax"),
                        ("Set-Cookie", "lb_route=a1; Path=/")])


if __name__ == "__main__":
    serve(Handler, HTTPServer)
