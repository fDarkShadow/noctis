#!/usr/bin/env python3
"""WordPress-like mock for the lot 6036 CVE tests (two active XSS sinks and the version files)."""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("LOT_MODE", "patched")
PRODUCT = os.environ.get("LOT_PRODUCT", "")
# "1": only the version file answers (the pages carrying the flaw are not reachable).
VERSION_ONLY = os.environ.get("LOT_VERSION_ONLY", "") == "1"

SGSR = "/wp-content/plugins/stylish-google-sheet-reader"
THEME = "/wp-content/themes/my-white"

# product -> (path, template, affected version, fixed version)
FILES = {
    "CVE-2025-22632": (
        "/wp-content/plugins/woo-pricing-table/readme.txt",
        "=== WooCommerce Pricing - Product Pricing ===\nStable tag: %s\n",
        "1.0.9",
        "1.1.0",
    ),
    "CVE-2025-22635": ("/wp-content/plugins/eventer/readme.txt", "=== Eventer ===\nStable tag: %s\n", "3.9.8", "3.9.9"),
    "CVE-2025-22679": (
        "/wp-content/plugins/job-board-manager/readme.txt",
        "=== Job Board Manager ===\n\tStable tag: %s\n",
        "2.1.61",
        "2.1.62",
    ),
    "CVE-2025-22651": (SGSR + "/readme.txt", "=== Stylish Google Sheet Reader ===\nStable tag: %s\n", "4.0", "4.1"),
    "CVE-2025-22678": (THEME + "/style.css", "/*  \nTheme Name: my white\nVersion: %s\n*/\n", "2.0.8", "2.0.9"),
}


def other(product):
    """Same path, a different product carrying an old version number."""
    if product == "CVE-2025-22678":
        return "/*\nTheme Name: Twenty Twenty\nVersion: 1.0\n*/\n"
    if product == "CVE-2025-22635":
        return "=== Eventer ===\nStable tag: 0.1.1\nShortcodes\n* [eventer_submit_form]\n"
    return "=== Some Other Plugin ===\nStable tag: 1.0.0\n"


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

    def _page(self, body):
        return self._send(200, body, "text/html")

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        vuln = MODE == "vuln"

        def out(value):
            return value if vuln else html.escape(value)

        if PRODUCT in FILES and url.path == FILES[PRODUCT][0]:
            _, template, old, new = FILES[PRODUCT]
            if MODE == "other":
                return self._send(200, other(PRODUCT))
            # A patched site whose pages answer keeps the affected number: the active check must win.
            active = PRODUCT in ("CVE-2025-22651", "CVE-2025-22678") and not VERSION_ONLY
            return self._send(200, template % (old if vuln or active else new))
        if not VERSION_ONLY and MODE != "other":
            if PRODUCT == "CVE-2025-22651" and url.path == SGSR + "/player/app.php":
                uid = out(query.get("uid", [""])[0])
                return self._page('<script type="text/javascript">function project_id(){return "%s";}</script>' % uid)
            if PRODUCT == "CVE-2025-22651" and url.path == SGSR + "/Pages/success.php":
                code = out(query.get("sgsr_code", [""])[0])
                return self._page('<div class="sgsr-short-code"><xmp>[sgsr-table id="%s"]</xmp></div>' % code)
            if PRODUCT == "CVE-2025-22678" and url.path == "/" and "s" in query:
                return self._page(
                    '<link rel="stylesheet" href="' + THEME + '/style.css?ver=6.1.1">\n'
                    '<h1>Search results for "%s"</h1>\n' % out(query["s"][0])
                )
        if url.path == "/":
            return self._page("<html><body>Home</body></html>")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
