#!/usr/bin/env python3
"""Mock of two WordPress plugins: Posti Shipping (CVE-2024-50512) and CubeWP Forms (CVE-2024-51651).

MOCK_PRODUCT: posti | cubewp. MOCK_MODE: "" | subdir (WordPress under /blog) | noscript (examples
blocked, readme only) | other (another plugin's files).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("MOCK_VULN") == "1"
PRODUCT = os.environ.get("MOCK_PRODUCT", "posti")
MODE = os.environ.get("MOCK_MODE", "")
EXAMPLE = "/wp-content/plugins/posti-shipping/vendor/pakettikauppa/api-library/examples/get-shipment-status.php"


def readme():
    if MODE == "other":
        return "=== Another Plugin ===\nStable tag: 1.0.0\n"
    if PRODUCT == "posti":
        top = "3.10.2" if VULN else "3.10.3"
        return f"=== Posti Shipping ===\nStable tag: trunk\n\n== Changelog ==\n\n= {top} =\n* Change\n\n= 3.10.1 =\n* Change\n"
    top = "1.1.14" if VULN else "1.1.15"
    return f"=== CubeWP Forms - All-in-One Form Builder ===\nStable tag: {top}\n"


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

    def do_GET(self):
        path = self.path.split("?")[0]
        if MODE == "subdir":
            if not path.startswith("/blog/"):
                return self._send(404, "Not found")
            path = path[len("/blog"):]
        slug = "posti-shipping" if PRODUCT == "posti" else "cubewp-forms"
        if path == f"/wp-content/plugins/{slug}/readme.txt":
            return self._send(200, readme())
        if PRODUCT == "posti" and path == EXAMPLE and VULN and MODE not in ("noscript", "other"):
            file = "/var/www/html" + EXAMPLE
            return self._send(200, (
                f"<br />\n<b>Warning</b>:  require(../vendor/autoload.php): Failed to open stream in <b>{file}</b> on line <b>9</b><br />\n"
                f"<br />\n<b>Fatal error</b>:  Uncaught Error: Failed opening required '../vendor/autoload.php' (include_path='.:/usr/share/php') in {file}:9\n"
                f"  thrown in <b>{file}</b> on line <b>9</b><br />\n"), "text/html")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
