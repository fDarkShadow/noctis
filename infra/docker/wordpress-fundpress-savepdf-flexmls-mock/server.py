#!/usr/bin/env python3
"""WordPress mock for the PHP object injection tests of FundPress, Save as PDF by Pdfcrowd and Flexmls IDX."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote
from mocklib import serve

VULN = os.environ.get("WPD_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("WPD_PRODUCT", "fundpress")
VARIANT = os.environ.get("WPD_VARIANT", "")
PREFIX = os.environ.get("WPD_PREFIX", "")
GOOD = "YTc2MDlkZDFjNjYzN2RlZoWTodRmCp0zfuTDXT9aSgfVhabcyRW5tCD8LP/ZCORZpMdSuIHNHKDLoyvLkrIOh3BduWF8GoeMLzLDyYtyAW8="
CRITICAL = "<p>There has been a critical error on this website.</p>"
OBJECT = 'O:8:"DateTime":0:{}'

PRODUCTS = {
    "fundpress": ("fundpress/readme.txt", "FundPress - WordPress Donation Plugin", "2.0.6", "2.0.7"),
    "savepdf": ("save-as-pdf-by-pdfcrowd/README.txt", "Save as PDF Plugin by Pdfcrowd", "4.4.0", "4.4.1"),
    "flexmls": ("flexmls-idx/README.txt", "Flexmls\u00ae IDX Plugin", "3.14.27", "3.14.28"),
}
README, TITLE, OLD, NEW = PRODUCTS[PRODUCT]


def readme():
    version = OLD if VULN else NEW
    title = "Another Plugin" if VARIANT == "other" else TITLE
    if VARIANT == "entity":
        title = "FlexMLS&reg; IDX Plugin"
    # Save as PDF of that period ships "Stable tag: trunk", so only the changelog gives its version.
    tag = "trunk" if PRODUCT == "savepdf" else version
    return f"=== {title} ===\nStable tag: {tag}\n\n== Changelog ==\n\n= {version} =\n* Release.\n"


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

    def _value(self, value, ok):
        """Answer a request that reaches the deserialization sink with `value`."""
        if VARIANT == "all500" or (VARIANT == "waf" and "DateTime" in value):
            return self._send(500, CRITICAL)
        if VULN and VARIANT != "closed" and value == OBJECT:
            return self._send(500, CRITICAL)
        return self._send(200, ok)

    def _path(self):
        path = self.path.split("?")[0]
        if PREFIX:
            return path[len(PREFIX):] if path.startswith(PREFIX + "/") else None
        return path

    def do_GET(self):
        path = self._path()
        if path == "/wp-content/plugins/" + README:
            return self._send(200, readme(), "text/plain")
        if path == "/":
            if VARIANT == "redirect" and not self.headers.get("Cookie", "").startswith("thimpress_donate_cart=O%3A8%3A"):
                return self._send(301, "")
            cookie = self.headers.get("Cookie", "")
            if PRODUCT == "fundpress" and cookie.startswith("thimpress_donate_cart="):
                return self._value(unquote(cookie.split("=", 1)[1]), "<html>home</html>")
            return self._send(200, "<html>home</html>")
        return self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("utf-8", "replace")
        if self._path() != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        fields = dict(p.split("=", 1) for p in body.split("&") if "=" in p)
        action = fields.get("action")
        if PRODUCT == "flexmls" and action == "fmcPhotos_additional_slides":
            if VARIANT == "closed":
                return self._send(400, "0")
            return self._value(unquote(fields.get("settings", "")), "This widget is temporarily unavailable.")
        if PRODUCT == "savepdf" and action == "save_as_pdf_pdfcrowd":
            value = unquote(fields.get("options", ""))
            if VARIANT == "all500":
                return self._send(500, CRITICAL)
            if VARIANT == "backport" and value == GOOD:
                # A fix without a version change: the conversion runs and fails with the plugin's own page.
                return self._send(500, '<body class="save-as-pdf-pdfcrowd-err">PDF Download Failed</body>')
            if VARIANT != "closed" and value == GOOD:
                # 4.4.1 ignores a value that is not JSON and goes on to the conversion.
                return self._send(500, CRITICAL) if VULN else self._send(200, "%PDF-1.4 mock")
            return self._send(200, "Configuration error. Refresh page and retry.")
        return self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
