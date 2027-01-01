#!/usr/bin/env python3
"""Mock of a WordPress running IDonate, Survey Maker or Import WP (CVE-2025-12877, -12891, -12892, -12894).

MOCK_MODE: vuln | patched. MOCK_PRODUCT: idonate | survey-maker | import-wp.
MOCK_VARIANT: "" | quiet (no readme) | readme-only (the readme, nothing else) | other (another plugin's readme)
              | catchall (admin-ajax answers every action the same, every export name is served)
              | listing (import-wp: the export folder is listed, numbers above the probed range)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("MOCK_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("MOCK_PRODUCT", "idonate")
VARIANT = os.environ.get("MOCK_VARIANT", "")

PLUGINS = {
    "idonate": ("idonate", "readme.txt", "iDonate \u2013 Blood Donation, Request And Donor Management System",
                "2.1.15", "2.1.16"),
    "survey-maker": ("survey-maker", "README.txt", "Survey Maker", "5.1.9.4", "5.1.9.5"),
    "import-wp": ("jc-importer", "readme.txt", "Import WP \u2013 Export and Import CSV and XML files to WordPress",
                  "2.14.17", "2.14.18"),
}
SLUG, README, TITLE, OLD, FIXED = PLUGINS[PRODUCT]


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/html; charset=UTF-8", extra=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for name, value in extra:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == f"/wp-content/plugins/{SLUG}/{README}" and VARIANT != "quiet":
            title = "Another Plugin" if VARIANT == "other" else TITLE
            version = OLD if VULN else FIXED
            self._send(200, f"=== {title} ===\nStable tag: {version}\n", "text/plain")
            return
        if PRODUCT == "import-wp" and path.startswith("/wp-content/uploads/exportwp/"):
            name = path.rsplit("/", 1)[1]
            if VARIANT == "catchall":
                self._send(200, "a,b\n", "text/csv")
            elif VARIANT == "listing" and VULN and name == "":
                self._send(200, '<h1>Index of /wp-content/uploads/exportwp</h1><a href="4812.csv">4812.csv</a>')
            elif VARIANT == "" and name == "14.csv":
                if VULN:
                    self._send(200, "user_login,user_email\n", "text/csv")
                else:
                    self._send(403, "Forbidden")
            else:
                self._send(404, "Not found")
            return
        self._send(404, "Not found")

    do_HEAD = do_GET

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode(errors="replace"))
        action = form.get("action", [""])[0]
        noindex = [("X-Robots-Tag", "noindex")]
        if urlsplit(self.path).path != "/wp-admin/admin-ajax.php":
            self._send(404, "Not found")
        elif VARIANT == "catchall":
            body = '{"status":false,"rows":""}0' if PRODUCT == "survey-maker" else ""
            self._send(200, body, extra=noindex)
        elif VARIANT in ("other", "readme-only"):
            self._send(400, "0", extra=noindex)
        elif PRODUCT == "idonate" and action == "panding_blood_request_action" and VULN:
            # The mock never receives an operation from the test; one would be a state change.
            self._send(500 if "target" in form else 200, extra=noindex)
        elif PRODUCT == "survey-maker" and action == "ays_survey_show_results":
            # With a submission id the real handler marks it read: the test must never send one.
            if "submission_id" in form:
                self._send(500, extra=noindex)
            elif VULN:
                self._send(200, '{"status":false,"rows":""}0', extra=noindex)
            else:
                self._send(403, "-1", extra=noindex)
        else:
            self._send(400, "0", extra=noindex)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
