#!/usr/bin/env python3
"""Lunary backend mock (CVE-2024-7475, CVE-2024-8765, CVE-2024-3761/5129/5130).

Replies follow lunary-ai/lunary's backend. LUNARY_MODE:
  vuln     anonymous SAML update and dataset deletion accepted
  vuln_early  same, on a build that reads `url` in the SAML request and answers "Created"
  patched  both refused (403 on the SAML route, 500 on the deletion, as the fixes do)
  catchall not Lunary: answers 200/201 with accepting bodies everywhere
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("LUNARY_MODE", "patched")

METADATA = """<?xml version="1.0"?>
<EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="urn:lunary.ai:saml:sp">
    <Organization>
        <OrganizationName xml:lang="en-US">Lunary LLC</OrganizationName>
        <OrganizationDisplayName xml:lang="en-US">Lunary.ai</OrganizationDisplayName>
    </Organization>
</EntityDescriptor>"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _handle(self):
        request = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if MODE == "catchall":
            body = '{"success":true}' if self.command == "POST" else "{}"
            return self._send(201 if self.command == "POST" else 200, body)
        saml = re.fullmatch(r"/auth/saml/[^/]+/(metadata|download-idp-xml)", self.path)
        if saml and saml.group(1) == "metadata" and self.command == "GET":
            return self._send(200, METADATA, "application/xml")
        if saml and saml.group(1) == "download-idp-xml" and self.command == "POST":
            if MODE == "vuln":
                return self._send(201, '{"success":true}')
            if MODE == "vuln_early":
                if b'"url"' not in request:
                    return self._send(500, '{"message":"Failed to parse URL from undefined"}')
                return self._send(201, "Created", "text/plain")
            return self._send(403, '{"message":"Forbidden: Insufficient permissions"}')
        if re.fullmatch(r"/v1/datasets/[^/]+", self.path) and self.command == "DELETE":
            if MODE in ("vuln", "vuln_early"):
                return self._send(200, "OK", "text/plain")
            return self._send(500, '{"message":"Cannot read properties of undefined (reading \'role\')"}')
        if MODE == "vuln" and self.command == "GET" and "/auth/" in self.path:
            return self._send(404, '{"message":"Not Found"}')
        self._send(401, '{"message":"Invalid access token"}')

    do_GET = do_POST = do_DELETE = _handle


if __name__ == "__main__":
    serve(Handler, HTTPServer)
