#!/usr/bin/env python3
"""miniOrange component manifests. Modes: vuln, patched, saml65 (fixed ADFS release), other."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("MINIORANGE_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        versions = {
            "vuln": {"com_miniorange_oauth/miniorange_oauth": "3.2.0"},
            "patched": {"com_miniorange_oauth/miniorange_oauth": "3.2.5",
                        "com_miniorange_saml/miniorange_saml": "11.0.7"},
            "saml65": {"com_miniorange_saml/miniorange_saml": "6.5"},
            "other": {"com_miniorange_oauth/miniorange_oauth": "3.2.0"},
        }.get(MODE, {})
        for path, version in versions.items():
            if self.path == "/administrator/components/" + path + ".xml":
                name = "COM_SOMETHING_ELSE" if MODE == "other" else path.split("/")[0].upper()
                self._send(200, '<?xml version="1.0"?><extension type="component" method="upgrade">'
                           "<name>" + name + "</name><version>" + version + "</version></extension>", "text/xml")
                return
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
