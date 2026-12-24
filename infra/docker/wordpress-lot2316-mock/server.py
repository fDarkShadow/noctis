#!/usr/bin/env python3
"""WordPress theme stylesheets and the YouTube Showcase plugin. MOCK_MODE: <mode>-<product>"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE, _, PRODUCT = os.environ.get("MOCK_MODE", "patched-xinterio").partition("-")

# slug: (theme name, last affected version, fixed version)
THEMES = {
    "xinterio": ("Xinterio", "4.2", "4.3"),
    "sala": ("Sala", "1.1.6", "1.1.7"),
    "ireca": ("Ireca", "1.8.5", "1.8.6"),
    "indutri": ("Indutri", "1.2.9", "1.3.0"),
}

CRITICAL = ('<p>There has been a critical error on this website.</p><p><a href="https://wordpress.org/'
            'documentation/article/faq-troubleshooting/">Learn more about troubleshooting WordPress.</a></p>')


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
        if PRODUCT == "youtube":
            return self._youtube()
        name, old, fixed = THEMES[PRODUCT]
        if urlsplit(self.path).path != "/wp-content/themes/%s/style.css" % PRODUCT:
            return self._send(404, "Not found")
        if MODE == "other":
            name += "ia Shop"  # same directory, another theme
        version = fixed if MODE == "patched" else old
        self._send(200, "/*\nTheme Name: %s\nVersion: %s\n*/\n" % (name, version), "text/css")

    def _youtube(self):
        url = urlsplit(self.path)
        if url.path == "/wp-content/plugins/youtube-showcase/readme.txt":
            title = "Another Video Gallery" if MODE == "other" else "YouTube Showcase"
            version = "3.5.2" if MODE == "patched" else "3.5.1"
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (title, version), "text/plain")
        query = parse_qs(url.query)
        if url.path != "/wp-admin/admin-ajax.php" or query.get("action") != ["emd_get_widg_pagenum"]:
            return self._send(404, "Not found")
        if MODE == "inactive":
            return self._send(400, "0")
        if MODE == "broken":
            return self._send(500, CRITICAL)  # every admin-ajax call fails
        div_id = query.get("div_id", [""])[0].split("-")
        # 3.5.1 instantiates whatever class div_id names; 3.5.2 only its own widgets.
        if MODE == "verbose" and len(div_id) > 1:  # PHP display_errors and html_errors on
            return self._send(200, "<b>Fatal error</b>: Uncaught Error: Class &quot;%s&quot; not found" % div_id[1])
        if MODE != "patched" and len(div_id) > 1:
            return self._send(500, CRITICAL)
        self._send(200, "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
