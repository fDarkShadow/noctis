#!/usr/bin/env python3
"""Mock for the AVTECH DVR web login (/cgi-bin/nobody/VerifyCode.cgi).

Feed: tests/vulnerabilities/avtech/avtech-dvr-captcha-bypass.yaml

The real CGI takes account=base64(user:pass) plus the CAPTCHA answer
(captcha_code) and the CAPTCHA token (verify_code). Replies are a status
line followed by a message: "0\\nOK\\n" on a good login, "-35\\n..." on bad
credentials. On vulnerable firmware the token FMUYyLOivRpgc always accepts
the answer FMUF (hard-coded CAPTCHA set, CVE-2013-4982) and login=quick
skips the CAPTCHA altogether.

AVTECH_MODE:
  vuln       — both bypasses work
  replay     — only the replayed hard-coded CAPTCHA pair is accepted
  quick      — only login=quick skips the CAPTCHA
  patched    — CAPTCHA tied to a server-side session: every supplied pair is
               wrong and login=quick is ignored
  nocaptcha  — a login CGI with no CAPTCHA at all: every request reaches the
               credential check (the feed must stay silent: no CAPTCHA to bypass)
  othererror — the CAPTCHA is enforced, and the replayed pair / login=quick get
               another error (session expired) instead of the credential check
               (the feed must stay silent)

Only "0\nOK" and "-35" (bad credentials) are on record (exploit-db 40500) and
the "Verify Code is incorrect" text (CAPTCHA rejected); the -36 / -37 codes and
the exact message wording below are invented — do not match on them.
"""
import base64
import os
from urllib.parse import parse_qs, urlsplit
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("AVTECH_MODE", "patched")
SERVER = "Linux/2.x UPnP/1.0 Avtech/1.0"
HARDCODED = ("FMUF", "FMUYyLOivRpgc")

LOGIN_PAGE = (
    "<html><head><title>::: Login :::</title></head><body>"
    "<form action='/cgi-bin/nobody/VerifyCode.cgi' method='get'>"
    "<input name='account'><input name='captcha_code'>"
    "<input type='hidden' name='verify_code' value='FMUYyLOivRpgc'>"
    "<img src='/cgi-bin/nobody/Captcha.cgi'></form></body></html>"
)
OK = "0\nOK\n"
BAD_CREDS = "-35\nERROR: Username or Password is incorrect\n"
BAD_CAPTCHA = "-36\nERROR: Verify Code is incorrect\n"
SESSION_EXPIRED = "-37\nERROR: Session expired\n"


def _creds(account):
    try:
        user, sep, pw = base64.b64decode(account + "=" * (-len(account) % 4)).decode("latin1").partition(":")
    except Exception:
        return None
    return (user, pw) if sep else None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def version_string(self):
        return SERVER

    def _send(self, code, body, ct="text/plain", extra=None):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _login(self, q):
        account = q.get("account", [""])[0]
        c = _creds(account)
        if c == ("admin", "admin"):
            return self._send(200, OK, extra={"Set-Cookie": "SSID=%s; path=/" % account})
        return self._send(200, BAD_CREDS)

    def _verify(self, q):
        quick = q.get("login", [""])[0] == "quick"
        pair = (q.get("captcha_code", [""])[0], q.get("verify_code", [""])[0])
        if MODE == "nocaptcha":
            return self._login(q)
        if MODE == "othererror" and (quick or pair == HARDCODED):
            return self._send(200, SESSION_EXPIRED)
        if quick and MODE in ("vuln", "quick"):
            return self._login(q)
        if pair == HARDCODED and MODE in ("vuln", "replay"):
            return self._login(q)
        # patched (and the bypass a mode does not have): the supplied answer
        # never matches the CAPTCHA stored in the server-side session.
        return self._send(200, BAD_CAPTCHA)

    def do_GET(self):
        u = urlsplit(self.path)
        path = "/" + u.path.lstrip("/")   # the device accepts //cgi-bin/... too
        if path in ("/", "/index.htm", "/index.html"):
            return self._send(200, LOGIN_PAGE, ct="text/html")
        if path == "/cgi-bin/nobody/VerifyCode.cgi":
            return self._verify(parse_qs(u.query, keep_blank_values=True))
        return self._send(404, "<html><body>404 Not Found</body></html>", ct="text/html")

    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
