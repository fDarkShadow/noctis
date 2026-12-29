#!/usr/bin/env python3
"""WordPress mock for lot 6034: Super Slider stylesheet script and plugin readme.txt files."""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

VULN_MODE = os.environ.get("MOCK_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("MOCK_PRODUCT", "")
# "": the real product; "other": another product at the same path; "catchall": one page for every path, echoing the
# decoded request; "css": super-slider only, the reflection is served as a stylesheet
VARIANT = os.environ.get("MOCK_VARIANT", "")

# slug, readme title, header lines, vulnerable release, hypothetical fixed release
READMES = {
    "site-pin": ("site-pin", "Site PIN", "Stable tag: trunk", "1.3", "1.4"),
    "scan-external-links": ("scan-external-links", "Plugin Name",
                            "Contributors: anshulsojatia\nStable tag: trunk", "1.0", "1.1"),
    "wpex-replace": ("wpex-replace", "WPEX Replace DB Urls", "Stable tag: %s", "0.4.0", "0.4.1"),
    "scanventory": ("woocommerce-inventory-management", "Scanventory ", "Stable tag: %s", "1.1.3", "1.1.4"),
}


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
        if VARIANT == "catchall":
            return self._send(200, "<html><body>You asked for %s</body></html>" % unquote(self.path))
        if PRODUCT == "super-slider":
            if url.path != "/wp-content/plugins/super-slider/css/style.php":
                return self._send(404, "Not found")
            value = parse_qs(url.query).get("urlcss", [""])[0]
            if not VULN_MODE:
                value = html.escape(value)
            folder = "other-slider" if VARIANT == "other" else "super-pro"
            body = ".shadow2 {\n\t background-image:url('%s/wp-content/plugins/%s/images/shadow.png');\n}\n" % (value, folder)
            return self._send(200, body, "text/css" if VARIANT == "css" else "text/html; charset=UTF-8")
        slug, title, head, vuln, fixed = READMES[PRODUCT]
        version = vuln if VULN_MODE else fixed
        if url.path != "/wp-content/plugins/%s/readme.txt" % slug:
            return self._send(404, "Not found")
        head = head.replace("%s", version)
        about = "The plugin helps to find all the external links within a blog."
        if VARIANT == "other":
            title, head, about = "Some Other Plugin", "Stable tag: %s" % version, "Does something else."
        return self._send(200, "=== %s ===\n%s\n\n%s\n\n== Changelog ==\n\n= %s =\n* Release\n"
                          % (title, head, about, version), "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
