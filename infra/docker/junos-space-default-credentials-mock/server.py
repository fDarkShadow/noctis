#!/usr/bin/env python3
"""Junos Space web UI mock — /mainui/, /mainui/j_security_check, /mainui/?bid=N.

JUNOS_MODE:
  vuln     super/juniper123 logs the session in (the /mainui/ page then links to /mainui/?bid=N)
  patched  default password changed (every login the scanner builds is refused)
  always   every login succeeds (must stay clean)
"""
import itertools
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("JUNOS_MODE", "patched")
COUNTER = itertools.count(1)
AUTHED = set()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *args):
        pass

    def _send(self, code, body, extra=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        for k, v in extra:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _sid(self):
        for part in self.headers.get("Cookie", "").split(";"):
            part = part.strip()
            if part.startswith("JSESSIONID="):
                return part[len("JSESSIONID="):].strip('"')
        return None

    def do_GET(self):
        parts = urlsplit(self.path)
        sid = self._sid()
        if parts.path == "/mainui/" and not parts.query:
            if sid is None:
                sid = "s%d" % next(COUNTER)
                extra = [("Set-Cookie", 'JSESSIONID="%s"; Path=/mainui; HttpOnly' % sid)]
            else:
                extra = []
            if sid in AUTHED:
                return self._send(200, "<script>location='/mainui/?bid=4711'</script>", extra)
            return self._send(200, "<html><title>Login</title><script>var ipAddr = '10.1.1.1'; var code = 'ABC123';</script></html>", extra)
        if parts.path == "/mainui/" and parts.query == "bid=4711" and sid in AUTHED:
            return self._send(200, "<html><head><title>Junos Space Network Management Platform</title></head></html>")
        self._send(404, "Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        form = dict(parse_qsl(self.rfile.read(n).decode(), keep_blank_values=True))
        sid = self._sid()
        if self.path != "/mainui/j_security_check":
            return self._send(404, "Not found")
        ok = MODE == "always" or (MODE == "vuln" and form.get("j_username", "").startswith("super") and form.get("j_password") == "juniper123")
        if ok and sid:
            AUTHED.add(sid)
        self._send(302, "", [("Location", "/mainui/")])


if __name__ == "__main__":
    serve(Handler, HTTPServer)
