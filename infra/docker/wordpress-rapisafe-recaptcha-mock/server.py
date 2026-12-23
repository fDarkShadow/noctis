#!/usr/bin/env python3
"""WordPress plugin readme mock for CVE-2026-14484 (RapiSafe) and CVE-2026-16145
(Invisible Anti-Spam & CAPTCHA).

WPLOT_MODE: vuln (RapiSafe 1.0.4, Anti-Spam 5.1), patched (1.0.5, 5.2), subdir (vuln
releases under /blog), other (readmes of other plugins at the same paths).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("WPLOT_MODE", "patched")
ROOT = "/blog" if MODE == "subdir" else ""
PLUGINS = {
    "rapisafe-multi-file-cf7": ("RapiSafe - Secure Multi File Upload for Contact Form 7", "1.0.4", "1.0.5"),
    "gdpr-compliant-recaptcha-for-all-forms": (
        "Invisible Anti-Spam & CAPTCHA \u2014 reCAPTCHA Alternative for All Forms", "5.1", "5.2"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/plain; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        for slug, (name, affected, fixed) in PLUGINS.items():
            if self.path == f"{ROOT}/wp-content/plugins/{slug}/readme.txt":
                if MODE == "other":
                    name, affected = "Another Plugin", "1.0.0"
                version = fixed if MODE == "patched" else affected
                return self._send(200, f"=== {name} ===\nContributors: x\nStable tag: {version}\n")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
