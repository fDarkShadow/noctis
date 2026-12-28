#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("WPM_MODE", "patched")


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
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if MODE == "catchall":
            return self._send(200, "<div id=\"onboarding-wizard-app\"></div> giveOnboardingWizardData")
        if url.path == "/wp-content/plugins/give/readme.txt" and MODE != "other":
            tag = "3.14.0" if MODE == "patched" else "3.13.0"
            return self._send(200, "=== GiveWP - Donation Plugin and Fundraising Platform ===\nStable tag: %s\n" % tag,
                              "text/plain")
        if url.path == "/wp-admin/admin-ajax.php":
            if MODE == "blocked":
                return self._send(403, "Forbidden")
            if MODE == "vuln" and query.get("page") == ["give-onboarding-wizard"]:
                return self._send(200, "<title>GiveWP &rsaquo; Onboarding Wizard</title>"
                                  "<div id=\"onboarding-wizard-app\"></div>"
                                  "<script>var giveOnboardingWizardData = {};</script>")
            return self._send(400, "0")
        self._send(404, "Not found")


    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
