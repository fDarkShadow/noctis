#!/usr/bin/env python3
# Mock for the cross-site scripting tests of Kama SpamBlock (CVE-2024-9647), Locatoraid (CVE-2024-9652),
# Restaurant Menu - Food Ordering System (CVE-2024-9653), Seriously Simple Podcasting (CVE-2024-9667) and
# 2D Tag Cloud (CVE-2024-9670). MOCK_PRODUCT is the plugin slug; MOCK_MODE: vuln, patched or other (a
# catch-all application). MOCK_INACTIVE: the plugin files are there but the plugin is not running.
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "locatoraid")
MODE = os.environ.get("MOCK_MODE", "patched")
PREFIX = os.environ.get("MOCK_PREFIX", "")
INACTIVE = os.environ.get("MOCK_INACTIVE", "")
NO_README = os.environ.get("MOCK_NO_README", "")

# slug: (readme title, stable tag when vulnerable, stable tag when fixed). The titles and tags are those of
# the real readme files; 2D Tag Cloud has no fixed release, its patched number stands for a later one.
PLUGINS = {
    "kama-spamblock": ("Plugin Name", "trunk", "trunk"),
    "locatoraid": ("Locatoraid Store Locator", "3.9.47", "3.9.48"),
    "menu-ordering-reservations": ("Restaurant Menu - Food Ordering System - Table Reservation", "2.4.2", "2.4.3"),
    "seriously-simple-podcasting": ("Seriously Simple Podcasting", "3.5.0", "3.6.0"),
    "2d-tag-cloud-widget-by-sujin": ("2D Tag Cloud", "6.0.2", "6.0.3"),
}


def esc(value):
    return value if MODE == "vuln" else html.escape(value)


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

    def _path(self):
        url = urlsplit(self.path)
        if not url.path.startswith(PREFIX):
            return None, {}
        return url.path[len(PREFIX):], dict(parse_qsl(url.query, keep_blank_values=True))

    def do_GET(self):
        if MODE == "other":
            return self._send(200, "<html><title>Welcome</title><body>" + html.escape(self.path) + "</body></html>")
        path, query = self._path()
        if path is None:
            return self._send(404, "Not found")
        title, vulnerable, fixed = PLUGINS[PRODUCT]
        if path == f"/wp-content/plugins/{PRODUCT}/readme.txt" and not NO_README:
            version = vulnerable if MODE == "vuln" else fixed
            return self._send(200, f"=== {title} ===\r\nStable tag: {version}\r\n", "text/plain")
        if PRODUCT == "kama-spamblock" and path == "/":
            if query.get("rest_route") == "/wp/v2/posts":
                return self._send(200, '[{"id":7,"comment_status":"open"}]', "application/json")
            if query.get("p") == "7":
                script = "<p>The hidden field is named ksbn_code.</p>" if INACTIVE else "<script id=\"kama_spamblock\">input.name = 'ksbn_code';</script>"
                return self._send(200, "<html><body><form><input type='hidden' name='comment_post_ID' value='7' />"
                                  "</form>" + script + "</body></html>")
        self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
        if MODE == "other":
            return self._send(200, "<html><title>Welcome</title><body>" + html.escape(body) + "</body></html>")
        path, query = self._path()
        fields = parse_qsl(body, keep_blank_values=True)
        if PRODUCT == "kama-spamblock" and path == "/wp-comments-post.php":
            # A running plugin blocks the comment; without it WordPress would save it and redirect. The
            # inactive host reflects raw to show that the test never posts there.
            shown = "".join(f'<textarea style="display:none;" name="{k if INACTIVE else esc(k)}">{html.escape(v)}</textarea>'
                            for k, v in fields)
            return self._send(500, "<h1>Antispam block your comment!</h1><form><input type=\"text\" name=\"ksbn_code\" />"
                              + shown + "</form>")
        if PRODUCT == "locatoraid" and path == "/" and query.get("hcs") == "locatoraid" and not INACTIVE:
            for key, _ in fields:
                if key.startswith("hc-") and any(c in key for c in '"<>'):
                    return self._send(200, f'Disallowed Key Characters on: "{esc(key)}"<br>')
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
