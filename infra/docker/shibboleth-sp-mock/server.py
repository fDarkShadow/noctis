#!/usr/bin/env python3
"""Shibboleth SP assertion consumer service with an ODBC replay cache (CVE-2025-9943).

SHIBBOLETH_MODE
  vuln     the message ID goes unescaped into the replay lookup: a UNION SELECT that returns a row makes a new ID look
           replayed, and a query on a missing table fails the lookup
  patched  the ID is only compared with the ones already received (also the behaviour with another storage)
  replayed every message is refused as replayed (a broken cache), which must not be reported
"""
import base64
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("SHIBBOLETH_MODE", "patched")
SEEN = set()
UNION = re.compile(r"^.*\\' UNION SELECT 1 FROM DUAL WHERE (\d+)\*(\d+)=(\d+) -- -$")
MISSING = re.compile(r"^.*\\' UNION SELECT 1 FROM noctis_[0-9a-f]+ -- -$")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _page(self, code, kind, message):
        body = (f"<html><body><h2>{kind}</h2><p>The system encountered an error</p>"
                f"<p>{kind} at (/Shibboleth.sso/SAML2/POST)</p><p>{html.escape(message)}</p></body></html>").encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._page(404, "Not Found", "Not Found")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode("latin-1")
        if self.path != "/Shibboleth.sso/SAML2/POST":
            return self.do_GET()
        try:
            xml = base64.b64decode(parse_qs(raw)["SAMLResponse"][0]).decode()
            msg_id = re.search(r' ID="([^"]*)"', xml).group(1)
        except (KeyError, ValueError, AttributeError):
            return self._page(500, "opensaml::BindingException", "Request missing SAMLRequest or SAMLResponse form parameter.")
        replayed = f"Rejecting replayed message ID ({msg_id})."
        if MODE == "replayed":
            return self._page(500, "opensaml::SecurityPolicyException", replayed)
        if MODE == "vuln":
            found = UNION.match(msg_id)
            if found and int(found[1]) * int(found[2]) == int(found[3]):
                return self._page(500, "opensaml::SecurityPolicyException", replayed)
            if MISSING.match(msg_id):
                return self._page(500, "xmltooling::IOException", "ODBC StorageService search failed.")
        if msg_id in SEEN:
            return self._page(500, "opensaml::SecurityPolicyException", replayed)
        SEEN.add(msg_id)
        self._page(500, "opensaml::FatalProfileException", "Incoming message contained no SAML assertions.")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
