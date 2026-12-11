#!/usr/bin/env python3
# Mock for CVE-2001-0660 — Exchange 5.5 Outlook Web Access anonymous session.
#
# EXCH0660_MODE
#   vuln    : /exchange/root.asp?acs=anon starts an anonymous session (cookie +
#             JS redirect to logonfrm.asp); logonfrm.asp with the cookie 302s
#             back; root.asp?acs=anon with the cookie serves the anon navbar.
#   patched : anonymous access disabled — root.asp redirects to the login page,
#             no cookie, no anonymous navbar.
#   blanket : every request answers with the anonymous navbar markup.
from http.server import BaseHTTPRequestHandler, HTTPServer
import os

from mocklib import serve

MODE = os.environ.get("EXCH0660_MODE", "patched")
COOKIE = "ASPSESSIONIDQQGQQQUQ=NOCTISANON0660"

START = ("<html><head><script>top.location='/exchange/logonfrm.asp'"
         "</script></head><body></body></html>")
NAVBAR = ("<html><frameset><frame src=\"/exchange/Navbar/nbAnon.asp\">"
          "</frameset></html>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path
        has_cookie = "NOCTISANON0660" in self.headers.get("Cookie", "")
        if MODE == "blanket":
            self._send(200, NAVBAR, headers={"Set-Cookie": COOKIE + "; path=/"})
            return
        if MODE == "vuln":
            if path == "/exchange/root.asp?acs=anon":
                if has_cookie:
                    self._send(200, NAVBAR)
                else:
                    self._send(200, START, headers={"Set-Cookie": COOKIE + "; path=/"})
                return
            if path == "/exchange/logonfrm.asp" and has_cookie:
                self._send(302, "", headers={"Location": "/exchange/root.asp?acs=anon"})
                return
        elif path.startswith("/exchange/root.asp"):
            self._send(302, "", headers={"Location": "/exchange/logonfrm.asp"})
            return
        self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
