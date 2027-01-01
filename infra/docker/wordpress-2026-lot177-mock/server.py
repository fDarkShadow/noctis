#!/usr/bin/env python3
"""WordPress endpoints for CVE-2026-12227 (Visual Composer) and CVE-2026-77193 (eesy_ID2WP).

LOT177_TARGET: vc, vcbypass (incomplete fix, 45.16.7) or eesy. MOCK_VARIANT: other (another plugin), patchedproof (affected version whose
proof is blocked), nopub (eesy without any publication), everywhere (every URL returns passwd or OPML)."""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

from mocklib import serve

VULN = os.environ.get("LOT177_MODE", "patched") == "vuln"
TARGET = os.environ.get("LOT177_TARGET", "")
VARIANT = os.environ.get("MOCK_VARIANT", "")
PLUGINS = {
    "vcbypass": ("visualcomposer", "Visual Composer Website Builder", "45.16.7", "45.16.8"),
    "vc": ("visualcomposer", "Visual Composer Website Builder", "45.15.0", "45.16.7"),
    "eesy": ("eesy-id2wp-publish-indesign-html5", "eesy_ID2WP \u2013 Publish InDesign HTML5", "1.0.3", "1.0.4"),
}
PASSWD = "root:x:0:0:root:/root:/bin/bash\n"
OPML = '<?xml version="1.0"?>\n<opml version="1.0">\n<head></head>\n<body></body>\n</opml>\n'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        slug, name, affected, fixed = PLUGINS[TARGET]
        url = urlparse(self.path)
        query = parse_qs(url.query)
        if url.path == f"/wp-content/plugins/{slug}/readme.txt":
            if VARIANT == "other":
                name = "Some Other Plugin"
            self._send(200, f"=== {name} ===\nContributors: x\nStable tag: {affected if VULN else fixed}\n",
                       "text/plain")
        elif VARIANT == "everywhere" and url.query:
            self._send(200, OPML if TARGET.startswith("vc") else PASSWD, "text/plain")
        elif url.path != "/":
            self._send(404, "Not found")
        elif (TARGET == "vc" and VULN and VARIANT != "patchedproof"
              and query.get("vcv-template") == ["theme:../../../wp-links-opml.php"]):
            self._send(200, OPML, "text/xml")
        elif (TARGET == "vcbypass" and VULN and VARIANT != "patchedproof"
              and query.get("vcv-template") == ["..theme:/..theme:/..theme:/wp-links-opml.php"]):
            self._send(200, OPML, "text/xml")
        elif (TARGET == "eesy" and VULN and VARIANT not in ("nopub", "patchedproof")
              and query.get("id2wp_project") == ["5"]
              and query.get("id2wp_path", [""])[0].endswith("/etc/passwd")):
            self._send(200, PASSWD, "text/plain")
        else:
            self._send(200, "<html><body>WordPress home</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
