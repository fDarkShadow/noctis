#!/usr/bin/env python3
"""Mock for the Yealink SIP-T38G VoIP phone hardcoded web accounts.

Feed: tests/vulnerabilities/yealink/yealink-sip-t38g-default-credentials.yaml
(CVE-2013-5755..5759, NASL 2014/gb_yealink_voip_phone_mult_vuln.nasl).

The whole web UI sits behind HTTP Basic auth, realm
"Gigabit Color IP Phone SIP-T38G" (all modes).
YEALINK_MODE:
  vuln     — user:user, admin:admin and var:var open the "IP Phone" page
  patched  — the default passwords were changed: every default pair gets 401
  anycred  — broken auth: any credential opens the page (feed must stay silent)
"""
import base64
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("YEALINK_MODE", "patched")
REALM = 'Basic realm="Gigabit Color IP Phone SIP-T38G"'
DEFAULTS = {("user", "user"), ("admin", "admin"), ("var", "var")}

HOME_PAGE = (
    "<html><head><title>IP Phone</title></head><body>"
    "<h1>Yealink SIP-T38G</h1><p>Firmware Version 38.70.0.125</p>"
    "<a href='/cgi-bin/cgiServer.exx?page=status.htm'>Status</a></body></html>"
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
            return c in DEFAULTS
        if MODE == "anycred":
            return True
        return False

    def do_GET(self):
        if not self._authorized():
            return self._send(401, DENIED_PAGE, extra={"WWW-Authenticate": REALM})
        if self.path.split("?")[0] in ("/", "/index.htm"):
            return self._send(200, HOME_PAGE)
        return self._send(404, "Not found", ct="text/plain")

    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)   # HTTP:80 + HTTPS:443 (cert from the base image)
