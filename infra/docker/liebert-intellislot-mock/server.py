#!/usr/bin/env python3
"""Mock for the Emerson Liebert IntelliSlot default web account.

Feed: tests/vulnerabilities/liebert-intellislot/CVE-2018-12922.yaml
(NASL 2018/vertiv/gb_emerson_liebert_intellislot_default_credentials.nasl).

The settings pages sit behind HTTP Basic auth; the live view (/) is public.
LIEBERT_MODE:
  vuln     — Liebert:Liebert opens /config/configUser.htm
  patched  — the default password was changed: Liebert:Liebert gets 401
  anycred  — broken auth: any credential opens the page (feed must stay silent)
"""
import base64
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("LIEBERT_MODE", "patched")
REALM = 'Basic realm="Liebert"'

HOME_PAGE = (
    "<html><head><title>Liebert IntelliSlot Web Card</title></head><body>"
    "<a href='/config/configUser.htm'>User configuration</a></body></html>"
)
SETTINGS_PAGE = (
    "<html><head><title>User Configuration</title>"
    "<script>function init(){enableObject(\"passwordAdmin\");}</script></head>"
    "<body onload='init()'>Users</body></html>"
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
            return c == ("Liebert", "Liebert")
        if MODE == "anycred":
            return True
        return False

    def do_GET(self):
        path = self.path.split("?")[0]
        if path in ("/", "/index.html"):
            return self._send(200, HOME_PAGE)
        if path == "/config/configUser.htm":
            if not self._authorized():
                return self._send(401, DENIED_PAGE, extra={"WWW-Authenticate": REALM})
            return self._send(200, SETTINGS_PAGE)
        return self._send(404, "Not found", ct="text/plain")

    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)   # HTTP:80 + HTTPS:443 (cert from the base image)
