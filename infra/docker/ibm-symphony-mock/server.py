#!/usr/bin/env python3
"""IBM Platform Symphony Developer Edition console mock — CVE-2013-5400.

vuln    : /symgui/framework/main.action serves the authenticated console when
          the request carries the built-in DE_GUIplatform.* credential cookies
          (the hard-coded `OG0Q3YUPHWw=` value); without them → 302 to login.
patched : the built-in cookies are rejected → 302 to login (the console only
          accepts a real login session).
noauth  : the console is served to everyone, cookie or not (no login at all) —
          not this cookie bypass; the feed's unauthenticated control must keep
          it clean.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("SYMPHONY_MODE", "patched")
BUILTIN = '"OG0Q3YUPHWw="'

LANDING = (
    "<html><head><title>IBM Platform Management Console</title></head><body>"
    "<p>>Welcome to IBM Platform Management Console<</p>"
    "<p>IBM Platform Symphony Developer Edition 6.1.1</p>"
    '<a href="/platform/dealUserLogin.do">Access Console</a>'
    "</body></html>"
)

LOGIN = (
    "<html><head><title>IBM Platform Symphony Developer Edition - Login</title></head>"
    "<body><form method=\"post\" action=\"/symgui/j_spring_security_check\">"
    "<input name=\"j_username\"/><input type=\"password\" name=\"j_password\"/>"
    "<input type=\"submit\" value=\"Log In\"/></form></body></html>"
)

CONSOLE = (
    "<html><head><title>IBM Platform Symphony Developer Edition</title>"
    "<script type=\"text/javascript\">var navTree = [{\"id\":\"workload\","
    "\"text\":\"Symphony Workload\",\"url\":\"\\/symgui\\/pmr\\/workload\\/"
    "toapplicationsummary.action\"},{\"id\":\"resources\",\"text\":\"Resources\","
    "\"url\":\"\\/symgui\\/pmr\\/resource\\/tohostsummary.action\"}];</script>"
    "</head><body><div id=\"header\">IBM Platform Symphony Developer Edition</div>"
    "<div id=\"user\">Logged in as: Admin</div>"
    "<div id=\"apps\">symping6.1.1 — Enabled</div></body></html>"
)


def cookies(header):
    out = {}
    for part in (header or "").split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            out[k.strip()] = v.strip()
    return out


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _builtin_cookies(self):
        c = cookies(self.headers.get("Cookie"))
        return (c.get("DE_GUIplatform.username") == BUILTIN
                and c.get("DE_GUIplatform.password") == BUILTIN
                and c.get("DE_GUIplatform.userrole") == "1")

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path in ("/platform/index_de.jsp", "/platform/index.jsp", "/"):
            self._send(200, LANDING)
        elif path == "/platform/login.jsp":
            self._send(200, LOGIN)
        elif path == "/symgui/framework/main.action":
            if MODE == "noauth" or (MODE == "vuln" and self._builtin_cookies()):
                self._send(200, CONSOLE)
            else:
                self._send(302, LOGIN, extra={"Location": "/platform/login.jsp"})
        else:
            self._send(404, "<html><body>HTTP Status 404 - Not Found</body></html>")

    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
