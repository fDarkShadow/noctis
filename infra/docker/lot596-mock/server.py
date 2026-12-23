#!/usr/bin/env python3
"""Mock for Langflow (CVE-2026-132193), ServiceNow (CVE-2026-138442), SonicWall SMA1000
(CVE-2026-152654) and Lantronix EDS5000 (CVE-2026-147700), selected by LOT596_PRODUCT."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("LOT596_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("LOT596_PRODUCT", "langflow")
VARIANT = os.environ.get("LOT596_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if PRODUCT == "langflow" and self.path == "/api/v1/version":
            version = "1.13.1" if VULN else "1.13.2"
            if VARIANT == "old":
                version = "1.9.0"
            if VARIANT == "nokey":
                version = "1.6.0"
            if VARIANT == "post":
                version = "1.5.0.post2"
            package = "Langflow Nightly" if VARIANT == "nightly" else "Langflow"
            return self._send(200, '{"version":"%s","main_version":"%s","package":"%s"}'
                              % (version, version, package), "application/json")
        if PRODUCT == "servicenow" and self.path == "/stats.do":
            patch = {"": "patch10-hotfix4a" if VULN else "patch10-hotfix4b",
                     "p11": "patch11-hotfix2"}.get(VARIANT, "patch10-hotfix4a")
            return self._send(200, "<html><body>Servlet statistics<br/>Build name: Zurich<br/>"
                              "Build tag: glide-zurich-07-01-2026__%s-09-30-2026<br/></body></html>" % patch)
        if PRODUCT == "sma1000" and self.path == "/appliance/login":
            version = "12.4.3-03670" if VULN else "12.4.3-04052"
            if VARIANT == "line125":
                version = "12.5.0-03000"
            title = "Router login" if VARIANT == "other" else "SMA1000 Appliance Management Console"
            return self._send(200, "<html><head><title>%s</title></head><body>"
                              "<span class='version'>%s</span></body></html>" % (title, version))
        if PRODUCT == "eds" and self.path == "/cgi-bin/luci/":
            release = "2.3.0.0R7" if VULN else "2.3.0.1R1"
            model = "Lantronix EDS3000PS" if VARIANT == "other" else "Lantronix EDS5000"
            # Markup of the factory login page (403, LuCI theme "rosy") of firmware 2.3.0.0R7.
            return self._send(403, '<!DOCTYPE html><html><body><form method="post" action="/cgi-bin/luci/">'
                              '<input type="text" name="luci_username" value="root" />'
                              '<input type="password" name="luci_password" /></form><footer>'
                              '<a href="https://www.lantronix.com">Powered by %s %s</a></footer></body></html>'
                              % (model, release))
        self._send(404, "Not found", "text/plain")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(length)
        if PRODUCT == "langflow" and self.path.startswith("/api/v1/webhook/"):
            flow = self.path.rsplit("/", 1)[1]
            # "old": releases before 1.10.0 look the flow up before the key, whatever the setting.
            if VARIANT == "auth" or not VULN:
                return self._send(403, '{"detail":"API key required when webhook authentication is enabled"}',
                                  "application/json")
            return self._send(404, '{"detail":"Flow identifier %s not found"}' % flow, "application/json")
        self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
