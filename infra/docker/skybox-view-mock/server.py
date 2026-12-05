#!/usr/bin/env python3
"""Skybox View Appliance web administration mock — CVE-2014-2084.

Modes (SKYBOX_MODE):
  vuln          ISO 6.4.46-2.57: the "commands" scripts answer any request carrying
                the anonymous session cookie the landing page sets (no login).
  vuln_netinfo  same, but getSystemInformation is missing (404), so only
                getNetworkConfigurationInfo leaks — exercises the second URL.
  vuln_nocookie the landing page sets no cookie and the commands answer a request
                without any Cookie header.
  vuln_redircookie  / answers 302 to /login.html and sets the session cookie on
                that redirect; /login.html carries the title but no cookie.
  patched       fixed ISO: every command script redirects to the login page
                unless the session is logged in (never, here).

The reboot / shutdown command scripts (CVE-2014-2085) are deliberately absent.
"""
import os
import uuid
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("SKYBOX_MODE", "patched")

LOGIN_PAGE = """<!DOCTYPE html>
<html>
<head><title>SkyBox Web Administration</title></head>
<body>
<div id="login">
<form action="/login" method="post">
User name <input type="text" name="username"> Password <input type="password" name="password">
<input type="submit" value="Log In">
</form>
</div>
</body>
</html>
"""

SYSTEM_INFO = """{"APPLIANCE_VERSION":"6.4.46-2.57","APPLIANCE_STATUS":"Running","HOSTNAME":"skybox-appliance","UPTIME":"12 days"}"""

NETWORK_INFO = """[{"Name":"eth0","HardwareAddress":"00:50:56:AB:CD:EF","IPAddress":"10.0.0.15","Netmask":"255.255.255.0"},{"Name":"eth1","HardwareAddress":"00:50:56:AB:CD:F0","IPAddress":"","Netmask":""}]"""

ISSUED = set()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (extra or []):
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _has_session(self):
        cookie = self.headers.get("Cookie", "")
        for part in cookie.split(";"):
            name, _, val = part.strip().partition("=")
            if name == "JSESSIONID" and val in ISSUED:
                return True
        return False

    def _to_login(self):
        self._send(302, LOGIN_PAGE, extra=[("Location", "/")])

    def _command(self, body):
        if MODE == "vuln_nocookie" or (MODE in ("vuln", "vuln_netinfo", "vuln_redircookie") and self._has_session()):
            self._send(200, body, "application/json")
        else:
            self._to_login()

    def do_GET(self):
        path, _, _query = self.path.partition("?")
        if MODE == "vuln_redircookie" and path == "/":
            sid = uuid.uuid4().hex.upper()
            ISSUED.add(sid)
            self._send(302, "", extra=[("Location", "/login.html"),
                                       ("Set-Cookie", "JSESSIONID=%s; Path=/; Secure; HttpOnly" % sid)])
        elif MODE == "vuln_redircookie" and path == "/login.html":
            self._send(200, LOGIN_PAGE)
        elif path in ("/", "/index.html"):
            extra = []
            if MODE != "vuln_nocookie":
                sid = uuid.uuid4().hex.upper()
                ISSUED.add(sid)
                extra.append(("Set-Cookie", "JSESSIONID=%s; Path=/; Secure; HttpOnly" % sid))
            self._send(200, LOGIN_PAGE, extra=extra)
        elif path == "/scripts/commands/getSystemInformation" and MODE != "vuln_netinfo":
            self._command(SYSTEM_INFO)
        elif path == "/scripts/commands/getNetworkConfigurationInfo":
            self._command(NETWORK_INFO)
        else:
            self._send(404, "<html><body>404 Not Found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
