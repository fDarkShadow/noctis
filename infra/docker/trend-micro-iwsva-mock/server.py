#!/usr/bin/env python3
"""Trend Micro IWSVA console login mock. IW_MODE: vuln (admin/adminIWSS85 logs in), patched (refused),
acceptall (every login accepted -> random-password control suppresses). CSRFGuardToken required on top.jsp."""
import os
import secrets
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("IW_MODE", "patched")
SESSIONS = {}  # session id -> csrf token


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body=b"", extra=()):
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _sid(self):
        for part in (self.headers.get("Cookie") or "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == "JSESSIONID":
                return v
        return ""

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path == "/logon.jsp":
            return self._send(200, b"<html><title>InterScan Web Security Virtual Appliance</title><form action=\"uilogonsubmit.jsp\"></form></html>")
        if u.path == "/top.jsp":
            q = parse_qs(u.query)
            sid = self._sid()
            if sid in SESSIONS and (q.get("CSRFGuardToken") or [""])[0] == SESSIONS[sid]:
                return self._send(200, b"<html><a href=\"logout.jsp\">Logout</a> Welcome,admin</html>")
            return self._send(302, extra=[("Location", "/logon.jsp")])
        self._send(404, b"Not found")

    def do_POST(self):
        if urlsplit(self.path).path != "/uilogonsubmit.jsp":
            return self._send(404, b"Not found")
        n = int(self.headers.get("Content-Length") or 0)
        f = parse_qs(self.rfile.read(n).decode("latin-1"), keep_blank_values=True)
        u = (f.get("uid") or [""])[0]
        pw = (f.get("passwd") or [""])[0]
        sid = secrets.token_hex(8)
        if MODE == "acceptall" or (MODE == "vuln" and u == "admin" and pw == "adminIWSS85"):
            tok = secrets.token_hex(8)
            SESSIONS[sid] = tok
            body = ("<html><script>location='top.jsp?summary_scan&CSRFGuardToken=%s'</script></html>" % tok).encode()
            return self._send(200, body, [("Set-Cookie", "JSESSIONID=%s; Path=/; HttpOnly" % sid)])
        self._send(200, b"<html>Logon failed (wronglogon=yes)</html>", [("Set-Cookie", "JSESSIONID=%s; Path=/; HttpOnly" % sid)])


if __name__ == "__main__":
    serve(Handler, HTTPServer)
