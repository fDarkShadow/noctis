#!/usr/bin/env python3
# Inert mock for CVE-2020-14750 (Oracle WebLogic Server administration console
# authentication bypass via an encoded path-traversal prefix). Pure string
# simulation of the console's behaviour as seen on vulhub/weblogic
# 12.2.1.3-2018 (bug #2457) — NO subprocess, os.system, exec, eval or file I/O.
#
# Vulnerable flow (WEBLOGIC_MODE=vuln):
#   GET /console/css/%252e%252e%252fconsole.portal (no valid session)
#       → 302, Set-Cookie: ADMINCONSOLESESSION=<new>, Location: HomePage1
#   GET /console/css/%252e%252e%252fconsole.portal?...HomePage1 + that cookie
#       → 200 console home ("WLS Console" title, Domain Structure, Log Out)
#   GET /console/console.portal (no traversal) → 302 /console/login/LoginForm.jsp
# Patched: every console.portal request redirects to the login form (the
# traversal entry also sets an unauthenticated session cookie, like a real one).
# Query parameters are never reflected (the real console drops them).
#
# WEBLOGIC_LB_COOKIE=1 adds a load-balancer cookie AFTER the console session on
# the first reply, so a feed reading only the last Set-Cookie would lose it.
import os
import re
import secrets
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

VULN_MODE = os.environ.get("WEBLOGIC_MODE", "patched") == "vuln"
LB_COOKIE = os.environ.get("WEBLOGIC_LB_COOKIE", "") == "1"

# Encoded traversal token the console auth filter mistakes for a static asset.
_TRAVERSAL = re.compile(r"%252e%252e%252f", re.IGNORECASE)
_SESSION_RE = re.compile(r"ADMINCONSOLESESSION=([^;\s]+)")

_SESSIONS = set()
_LOCK = threading.Lock()

_LOGIN_BODY = (
    "<html><head><title>Oracle WebLogic Server Administration Console 12c</title>"
    "</head><body><form id='loginData' method='post' action='j_security_check'>"
    "<label for='j_username'>Username:</label><input id='j_username' name='j_username'/>"
    "<label for='j_password'>Password:</label><input id='j_password' type='password' name='j_password'/>"
    "<input type='submit' value='Login'/></form></body></html>"
)

_HOME_BODY = (
    "<!DOCTYPE html><html><head>"
    "<title>Home Page - base_domain - WLS Console</title></head><body>"
    "<div id='header'><a href='/console/jsp/common/warnuserlockheld.jsp'>Log Out</a>"
    "<a href='/console/console.portal?_nfpb=true&amp;_pageLabel=HomePage1'>Home</a></div>"
    "<div class='frame'><h2>Domain Structure</h2><ul><li>base_domain<ul>"
    "<li>Environment</li><li>Deployments</li><li>Services</li>"
    "<li>Security Realms</li><li>Interoperability</li><li>Diagnostics</li>"
    "</ul></li></ul></div><div id='content'><h1>Home Page</h1>"
    "<h3>Information and Resources</h3></div></body></html>"
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", cookies=(), location=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for c in cookies:
            self.send_header("Set-Cookie", c)
        if location is not None:
            self.send_header("Location", location)
        self.end_headers()
        self.wfile.write(body)

    def _login_redirect(self):
        self._send(302, "", location="/console/login/LoginForm.jsp")

    def _has_cookie(self):
        return bool(_SESSION_RE.search(self.headers.get("Cookie", "") or ""))

    def _valid_session(self):
        m = _SESSION_RE.search(self.headers.get("Cookie", "") or "")
        if not m:
            return False
        with _LOCK:
            return m.group(1) in _SESSIONS

    def _handle(self):
        raw_path = urlsplit(self.path).path

        if raw_path == "/console/login/LoginForm.jsp":
            self._send(200, _LOGIN_BODY)
            return

        if "console.portal" not in raw_path:
            self._send(404, "<html><body>Error 404--Not Found</body></html>")
            return

        if not VULN_MODE and _TRAVERSAL.search(raw_path) and not self._has_cookie():
            # Patched console: the traversal is caught by the auth filter; the
            # console still hands out an (unauthenticated) session cookie with
            # its login redirect, so a feed's negative path runs end to end.
            self._send(
                302,
                "",
                cookies=[f"ADMINCONSOLESESSION={secrets.token_urlsafe(24)}; path=/console/; HttpOnly"],
                location="/console/login/LoginForm.jsp",
            )
            return

        if not (VULN_MODE and _TRAVERSAL.search(raw_path)):
            # Filter intact (patched), or the non-traversal control path.
            self._login_redirect()
            return

        if self._valid_session():
            # Bypassed filter + console session: the console home page.
            self._send(200, _HOME_BODY)
            return

        # Bypassed filter, no session yet: the console creates one and
        # redirects to the home page label (query string dropped).
        session = secrets.token_urlsafe(24) + "!" + str(secrets.randbelow(2**31))
        with _LOCK:
            _SESSIONS.add(session)
        cookies = [f"ADMINCONSOLESESSION={session}; path=/console/; HttpOnly"]
        if LB_COOKIE:
            cookies.append("LBROUTE=node1; path=/")
        self._send(
            302,
            "",
            cookies=cookies,
            location="/console/%2e%2e%2fconsole.portal?_nfpb=true&_pageLabel=HomePage1",
        )

    def do_GET(self):
        self._handle()

    def do_POST(self):
        self._handle()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
