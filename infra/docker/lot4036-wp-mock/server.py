#!/usr/bin/env python3
"""WordPress mock for the CVE-2024-4186 (Edwiser Bridge) and CVE-2024-4223 (Tutor LMS) tests.

LOT4036_PRODUCT picks the plugin, LOT4036_MODE (vuln|patched) its release,
LOT4036_VARIANT: "setting_off" (Email Verification disabled), "generator_only"
(readme blocked, version only in the generator tag), "other" (another plugin's readme).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("LOT4036_PRODUCT", "")
VULN = os.environ.get("LOT4036_MODE", "patched") == "vuln"
VARIANT = os.environ.get("LOT4036_VARIANT", "")

# product -> (title, vulnerable version, fixed version)
PLUGINS = {
    "edwiser-bridge": ("Edwiser Bridge - WordPress Moodle LMS Integration", "3.0.5", "3.0.6"),
    "tutor": ("Tutor LMS - eLearning and online course solution", "2.7.0", "2.7.1"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        title, old, new = PLUGINS[PRODUCT]
        version = old if VULN else new
        if url.path == f"/wp-content/plugins/{PRODUCT}/readme.txt":
            if VARIANT == "generator_only":
                return self._send(403, "Forbidden")
            if VARIANT == "other":
                title = "Some Other Plugin"
            return self._send(200, f"=== {title} ===\nStable tag: {version}\n\n== Changelog ==\n\n= {version} =\n* x\n", "text/plain")
        if url.path != "/":
            return self._send(404, "Not found")
        head = ""
        if PRODUCT == "tutor" and VARIANT != "other":
            head = f'<meta name="generator" content="TutorLMS {version}" />'
        query = parse_qs(url.query)
        if PRODUCT == "edwiser-bridge" and VARIANT != "setting_off" and query.get("action") == ["eb_user_email_verification"]:
            head += '<script>var eb_user_email_verification = {"message":"Your email verification link is invalid."};</script>'
        return self._send(200, f"<html><head>{head}</head><body>Home</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
