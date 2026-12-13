#!/usr/bin/env python3
"""Linknat VOS manager login mock (eng/login.jsp SQL injection).

VOS_MODE: vuln (a UNION SELECT in name gives its 4th column as the session user, shown on welcome.jsp) |
patched (the login query is parametrised: the injected value is never used)
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("VOS_MODE", "patched")
SESSIONS = {}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, extra=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        path = urlsplit(self.path).path
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n).decode("latin1")
        if path != "/eng/login.jsp":
            return self._send(404, "Not Found")
        sid = "%032x" % (len(SESSIONS) + 0xABC)
        user = "guest"
        m = re.search(r"union\+select\+1,2,3,0x([0-9a-fA-F]+),5,6", body)
        if MODE == "vuln" and m:
            user = bytes.fromhex(m.group(1)).decode("latin1")
        SESSIONS[sid] = user
        self._send(200, "<html>login page</html>", [("Set-Cookie", "JSESSIONID=%s; Path=/" % sid)])

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/eng/welcome.jsp":
            cookie = self.headers.get("Cookie") or ""
            m = re.search(r"JSESSIONID=([0-9a-f]+)", cookie)
            user = SESSIONS.get(m.group(1)) if m else None
            if user is None:
                return self._send(302, "", [("Location", "/eng/login.jsp")])
            return self._send(200, "<html><body>Welcome %s</body></html>" % user)
        self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
