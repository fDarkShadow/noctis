#!/usr/bin/env python3
"""Mock for the Zavio IP camera hard-coded Boa "manufacture" account.

Feed: tests/vulnerabilities/zavio/CVE-2013-2567.yaml

The manufacturing CGIs under /cgi-bin/mft/ sit behind HTTP Basic auth that
only the MFT account from boa.conf can pass.
ZAVIO_MODE:
  vuln     — manufacture:erutcafunam opens /cgi-bin/mft/wireless_mft
  patched  — the MFT account is gone: every credential gets 401
  anycred  — broken auth: any credential opens the CGI (feed must stay silent)
"""
import base64
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("ZAVIO_MODE", "patched")
SERVER = "Boa/0.94.14rc21"
REALM = 'Basic realm="MFT"'

HOME_PAGE = (
    "<html><head><title>Zavio IP Camera</title></head><body>"
    "<a href='/cgi-bin/view/index'>Live view</a></body></html>"
)
MFT_PAGE = (
    "<html><head><title>Wireless MFT</title></head><body>"
    "<form action='/cgi-bin/mft/wireless_mft' method='get'>"
    "AP: <input name='ap'><input type='submit' value='Apply'></form></body></html>"
)
DENIED_PAGE = (
    "<HTML><HEAD><TITLE>401 Unauthorized</TITLE></HEAD>\n"
    "<BODY><H1>401 Unauthorized</H1>\nYour client does not have permission to get URL "
    "/cgi-bin/mft/wireless_mft from this server.\n</BODY></HTML>\n"
)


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

    def version_string(self):
        return SERVER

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
            return c == ("manufacture", "erutcafunam")
        if MODE == "anycred":
            return True
        return False

    def do_GET(self):
        path = self.path.split("?")[0]
        if path in ("/", "/index.html"):
            return self._send(200, HOME_PAGE)
        if path in ("/cgi-bin/mft/wireless_mft", "/cgi-bin/mft/manufacture"):
            if not self._authorized():
                return self._send(401, DENIED_PAGE, extra={"WWW-Authenticate": REALM})
            return self._send(200, MFT_PAGE)
        return self._send(404, "Not found", ct="text/plain")

    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)   # HTTP:80 + HTTPS:443 (cert from the base image)
