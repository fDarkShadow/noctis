#!/usr/bin/env python3
"""WordPress mock for CVE-2025-14844, CVE-2025-15521, CVE-2025-14533 and CVE-2025-10484."""
import os
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# vuln | patched | other (no plugin) | blocked (readme served, POST refused) | echo (same text to any POST)
MODE = os.environ.get("WP_MODE", "patched")
OLD = MODE in ("vuln", "blocked")
# slug -> (readme title, vulnerable version, fixed version)
PLUGINS = {
    "restrict-content": ("Membership Plugin - Restrict Content", "3.2.16", "3.2.17"),
    "academy": ("Academy LMS \u2013 WordPress LMS Plugin for Complete eLearning Solution", "3.5.0", "3.5.1"),
    "acf-extended": ("Advanced Custom Fields: Extended", "0.9.2.1", "0.9.2.2"),
    "registration-login-with-mobile-phone-number":
        ("Registration & Login with Mobile Phone Number for WooCommerce", "1.3.1", "1.4.0"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = self.path.split("/")
        if MODE != "other" and len(parts) == 5 and parts[1:3] == ["wp-content", "plugins"] \
                and parts[4] == "readme.txt" and parts[3] in PLUGINS:
            title, old, new = PLUGINS[parts[3]]
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (title, old if OLD else new), "text/plain")
        self._send(404, "Not found")

    def do_POST(self):
        form = urllib.parse.parse_qs(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode())
        if MODE == "echo":
            return self._send(200, '{"success":false,"data":"Missing membership ID."} Security check failed')
        if MODE == "blocked":
            return self._send(403, "Forbidden")
        if self.path == "/wp-admin/admin-ajax.php":
            if MODE == "other" or form.get("action") != ["rcp_stripe_create_setup_intent_for_saved_card"]:
                return self._send(400, "0")
            if MODE == "patched":
                return self._send(403, "-1")
            return self._send(200, '{"success":false,"data":"Missing membership ID."}', "application/json")
        if self.path == "/":
            if MODE != "other" and "academy_reset_submit" in form:
                return self._send(500, "<p>%s</p>" % ("Security check failed" if OLD else "Invalid request"))
            return self._send(200, "<html><body>home</body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
