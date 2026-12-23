#!/usr/bin/env python3
"""OpenAM /authservice (CVE-2026-62379) and XUI version page (CVE-2026-62263).
Modes (OPENAM_MODE): vuln, patched, broken (every submit is a 500), forgerock (another version line)."""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("OPENAM_MODE", "patched")
PREFIX = os.environ.get("OPENAM_PREFIX", "/openam")
VERSION = os.environ.get("OPENAM_VERSION") or ("16.1.1" if MODE == "vuln" else "16.1.2")
REPLY = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<ResponseSet vers="1.0" svcid="auth" reqid="1">\n'
         '<Response><![CDATA[<?xml version="1.0" encoding="UTF-8"?>\n<AuthContext version="1.0">%s</AuthContext>]]></Response>\n'
         '</ResponseSet>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path != PREFIX + "/XUI/":
            return self._send(404, "Not found")
        fqdn = os.environ.get("OPENAM_FQDN")
        if fqdn and self.headers.get("Host") != fqdn:
            self.send_response(302)
            self.send_header("Location", "http://%s%s" % (fqdn, self.path))
            self.send_header("Content-Length", "0")
            return self.end_headers()
        self._send(200, '<html><head><title>OpenAM</title></head><body><script>var require = {\n'
                        '    urlArgs : "v=%s",\n    deps : [\'main\'] };</script></body></html>' % VERSION)

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        if self.path != PREFIX + "/authservice":
            return self._send(404, "Not found")
        if "<NewAuthContext" in body:
            return self._send(200, REPLY % '<Response authIdentifier="AQIC5wM2LY4Sfcx.*AAJTSQACMDE.*">'
                              '<LoginStatus status="in_progress"></LoginStatus></Response>', "text/xml")
        cls = re.search(r'CustomCallback className="([^"]+)"', body)
        if not cls or "authIdentifier=\"AQIC5" not in body:
            return self._send(400, "Bad request")
        if MODE == "broken" or (MODE == "vuln" and cls.group(1) == "com.sun.security.auth.module.NTSystem"):
            return self._send(500, "<h1>HTTP Status 500</h1>")
        self._send(200, REPLY % '<Response authIdentifier="AQIC5wM2LY4Sfcx.*AAJTSQACMDE.*"><LoginStatus status="failed">'
                                '</LoginStatus><Exception message="Login Failed" errorCode="102"></Exception></Response>',
                   "text/xml")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
