#!/usr/bin/env python3
"""WordPress mock for CVE-2024-35668 / 35679 / 35693 / 35694 / 35696 (LOT5059_APP)."""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT5059_VARIANT", "patched") == "vuln"
APP = os.environ.get("LOT5059_APP", "brevo")
MODE = os.environ.get("LOT5059_MODE", "")
DIR = os.environ.get("LOT5059_DIR", "")

# app: (slug, readme title, last affected, first fixed)
APPS = {
    "brevo": ("mailin", "Newsletter, SMTP, Email marketing and Subscribe forms by Brevo (formely Sendinblue)", "3.1.77", "3.1.78"),
    "give": ("give", "GiveWP - Donation Plugin and Fundraising Platform", "3.12.0", "3.12.1"),
    "meeting": ("12-step-meeting-list", "12 Step Meeting List", "3.14.33", "3.14.34"),
    "mobile": ("wpappninja", "WPMobile.App – Android and iOS App Builder", "11.41", "11.42"),
    "docs": ("wp-docs", "WP Docs", "2.1.3", "2.1.4"),
}
SLUG, TITLE, OLD, NEW = APPS[APP]


def addslashes(s):
    return s.replace("\\", "\\\\").replace("'", "\\'").replace('"', '\\"')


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

    def _catchall(self):
        # The same page for every URL, repeating the version line without the readme title.
        self._send(200, f"<html><body>Welcome\nStable tag: {OLD}\n</body></html>")

    def do_GET(self):
        if MODE == "catchall":
            return self._catchall()
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if MODE == "echo":
            # Not the plugin: repeats every query value unescaped.
            return self._send(200, "".join(f"<p value=\"{v}\">'{v}'</p>" for vs in query.values() for v in vs))
        if url.path == f"{DIR}/wp-content/plugins/{SLUG}/readme.txt":
            title = "Some Other Plugin" if MODE == "other" else TITLE
            stable = "trunk" if APP == "mobile" else (OLD if VULN else NEW)
            log = f"\n== Changelog ==\n\n= {OLD if VULN else NEW} =\n* Change\n\n= 1.0 =\n* First\n"
            return self._send(200, f"=== {title} ===\nStable tag: {stable}\n{log}", "text/plain")
        if MODE in ("other", "readme_only") or url.path not in (f"{DIR}/", f"{DIR}/docs/"):
            return self._send(404, "Not found")
        if APP == "give" and query.get("action") == ["checkout_processing"] and "session" in query:
            session = query["session"][0]
            if not VULN:
                session = html.escape(session, quote=True)
            return self._send(200, '<div id="give-stripe-checkout-processing"></div>\n'
                                   f"<script>stripe.redirectToCheckout({{ sessionId: '{session}' }})</script>")
        if APP == "meeting" and query.get("post_type") == ["tsml_meeting"]:
            value = query.get("tsml-query", [""])[0]
            if not VULN:
                value = html.escape(value, quote=True)
            return self._send(200, '<div id="meetings"><form><input type="search" name="query" '
                                   f'class="form-control" value="{value}"></form></div>')
        if APP == "docs" and query.get("rest_route") == ["/wp/v2/pages"]:
            host = self.headers.get("Host", "localhost")
            link = f"http://{host}{DIR}/docs/".replace("/", "\\/")
            return self._send(200, f'[{{"link":"{link}"}}]', "application/json")
        return self._send(200, "<html><body>Home</body></html>")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        form = parse_qs(self.rfile.read(length).decode())
        if MODE == "catchall":
            return self._catchall()
        if MODE == "echo":
            return self._send(200, "".join(f'<input class="wpd_home_id" value="{addslashes(v)}">' for vs in form.values() for v in vs))
        path = urlsplit(self.path).path
        if APP != "docs" or MODE in ("other", "readme_only") or path != f"{DIR}/docs/":
            return self._send(404, "Not found")
        if not VULN:
            return self._send(200, "Sorry, your nonce did not verify.")
        # WordPress adds slashes to POST data; a backslash does not escape a quote in HTML.
        home = addslashes(form.get("wpd_home_id", ["0"])[0])
        return self._send(200, f'<div class="container-fluid wpdoc_container" data-home="{home}">\n'
                               f'<input type="hidden" class="wpd_home_id" value="{home}" /></div>')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
