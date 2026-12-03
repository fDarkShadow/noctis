#!/usr/bin/env python3
"""Mock for the Vicon Industries network camera default web account.

Feed: tests/vulnerabilities/vicon/CVE-2018-14019.yaml
(NASL 2018/viconindustries/gb_vicon_industries_network_camera_default_credentials.nasl).

The settings pages sit behind HTTP Basic auth; the live view (/) is public.
VICON_MODE:
  vuln     — root:system opens /accessset.html (the security settings page)
  patched  — the default password was changed: root:system gets 401
  anycred  — broken auth: any credential opens the page (feed must stay silent)
"""
import base64
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("VICON_MODE", "patched")
REALM = 'Basic realm="IQeye"'

HOME_PAGE = (
    "<html><head><title>Vicon IQeye Live</title></head><body>"
    "<img src='/now.jpg'><a href='/accessset.html'>Settings</a></body></html>"
)
SETTINGS_PAGE = (
    "<html><head><title>Security Settings</title></head><body>"
    "<table><tr><td class=\"subtitle\">Passwords</td></tr>"
    "<tr><td><a href=\"#\" helpsub=\"Passwords\" helpbold=\"change general password\">"
    "Change general password</a></td></tr></table></body></html>"
)
DENIED_PAGE = "<html><head><title>401 Unauthorized</title></head><body>Authorization required</body></html>"


def _creds(header):
    if not header or not header.startswith("Basic "):
        return None
    try:
        user, sep, pw = base64.b64decode(header[6:].strip()).decode("latin1").partition(":")
    except Exception:
        return None
    return (user, pw) if sep else None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _authorized(self):
        c = _creds(self.headers.get("Authorization"))
        if c is None:
            return False
        if MODE == "vuln":
            return c == ("root", "system")
        if MODE == "anycred":
            return True
        return False

    def do_GET(self):
        path = self.path.split("?")[0]
        if path in ("/", "/index.html"):
            return self._send(200, HOME_PAGE)
        if path == "/accessset.html":
            if not self._authorized():
                return self._send(401, DENIED_PAGE, extra={"WWW-Authenticate": REALM})
            return self._send(200, SETTINGS_PAGE)
        return self._send(404, "Not found", ct="text/plain")

    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)   # HTTP:80 + HTTPS:443 (cert from the base image)
