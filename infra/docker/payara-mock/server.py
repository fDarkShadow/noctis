#!/usr/bin/env python3
# Inert mock for CVE-2021-41381 (Payara Micro `/.//WEB-INF/` resource
# disclosure). Pure string simulation — NO subprocess, exec, eval or file I/O:
# the "archive" below is a dict of static strings.
#
# Behaviour copied from real Payara Micro images, application deployed with
# `--deploy app.war --contextroot /`:
#   - 5.2021.1 (vulnerable): GET /.//WEB-INF/web.xml and
#     /.//WEB-INF/classes/META-INF/microprofile-config.properties -> 200 with the
#     file; /WEB-INF/web.xml, /.//web-inf/web.xml (case-sensitive),
#     //WEB-INF/web.xml and /./WEB-INF/web.xml -> 404 error page.
#   - 5.2021.7 (fixed): every spelling -> 404.
#
# PAYARA_ANNOTATIONS_ONLY=1 removes WEB-INF/web.xml from the archive (a
# web.xml-less, annotation-configured app, the norm on Payara Micro): the
# OpenVAS NASL, which only asks for web.xml, misses such a server; the noctis
# feed still finds it through microprofile-config.properties.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN_MODE = os.environ.get("PAYARA_MODE", "patched") == "vuln"
ANNOTATIONS_ONLY = os.environ.get("PAYARA_ANNOTATIONS_ONLY", "") == "1"

# The fake secrets let the test prove the feed never copies a disclosed file
# into a finding.
WEB_XML = """<?xml version="1.0" encoding="UTF-8"?>
<web-app xmlns="http://xmlns.jcp.org/xml/ns/javaee" version="4.0">
  <display-name>noctis-payara-app</display-name>
  <context-param>
    <param-name>db.password</param-name>
    <param-value>NOCTIS_MOCK_SECRET_51c2</param-value>
  </context-param>
</web-app>
"""

MP_CONFIG = (
    "payara.security.openid.default.providerURI=https://idp.example.test/\n"
    "payara.security.openid.clientSecret=NOCTIS_MOCK_SECRET_9e04\n"
    "payara.security.openid.sessionScopedConfiguration=true\n"
)

ARCHIVE = {
    "/WEB-INF/classes/META-INF/microprofile-config.properties": (MP_CONFIG, None),
}
if not ANNOTATIONS_ONLY:
    ARCHIVE["/WEB-INF/web.xml"] = (WEB_XML, "application/xml")

INDEX = "<html><head><title>noctis payara app</title></head><body>hello</body></html>"

ERROR_404 = (
    '<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Strict//EN" '
    '"http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd">'
    '<html xmlns="http://www.w3.org/1999/xhtml"><head>'
    "<title>Payara Micro #badassfish - Error report</title></head><body>"
    "<h1>HTTP Status 404 - Not Found</h1></body></html>"
)


class Handler(BaseHTTPRequestHandler):
    # PAYARA_SERVER_HEADER announces another release (version checks, CVE-2026-90908).
    server_version = os.environ.get("PAYARA_SERVER_HEADER") or "Payara Micro #badassfish"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        if ct:
            self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Frame-Options", "SAMEORIGIN")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        # The flaw: a leading `/./` + empty segment skips the WEB-INF/META-INF
        # guard while the resource lookup still resolves the file. Case matters
        # (the archive lookup is case-sensitive), exactly like the real server.
        if VULN_MODE and path.startswith("/.//") and path[3:] in ARCHIVE:
            body, ct = ARCHIVE[path[3:]]
            self._send(200, body, ct)
        elif path in ("/", "/index.html"):
            self._send(200, INDEX)
        else:
            self._send(404, ERROR_404)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
