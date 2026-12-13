#!/usr/bin/env python3
"""Plesk Panel mock — SAML /relay XML external entity injection.

PLESKXXE_MODE:
  vuln     the SAMLRequest is parsed with external entities: file:///<f> entities are resolved into saml:Issuer
  patched  entities are not resolved: the reply is a plain error page
  echo     honeypot: every relay reply carries a root line whatever the entity
"""
import base64
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("PLESKXXE_MODE", "patched")
FILES = {"etc/passwd": "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        form = parse_qs(self.rfile.read(n).decode("latin-1"), keep_blank_values=True)
        if self.path != "/relay":
            return self._send(404, "Not found")
        try:
            xml = base64.b64decode(form.get("SAMLRequest", [""])[0]).decode("utf-8", "replace")
        except Exception:
            return self._send(400, "Bad request")
        m = re.search(r'<!ENTITY\s+xxe\s+SYSTEM\s+"file:///([^"]+)"', xml)
        content = ""
        if m and MODE == "vuln":
            content = FILES.get(m.group(1), "")
        elif MODE == "echo":
            content = FILES["etc/passwd"]
        self._send(500, "<html><body>Invalid SAML request. Issuer: %s</body></html>" % content)

    def do_GET(self):
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
