#!/usr/bin/env python3
"""WordPress plugins of CVE 2024 lot 4187: DigiPass, Ai Auto Tool, Bootscraper, Opal Woo Custom Product Variation.

MOCK_PRODUCT picks the plugin. MOCK_MODE: vuln, patched, other (another plugin's readme), catchall (the same
file content or reply for every request), removed (plugin absent), trunk (readme announces trunk), fail-open (Opal
1.1.4 reply before any upload),
windows (DigiPass: only win.ini readable), no-nonce (Opal: cart page without the token).
Nothing is ever read from disk or deleted."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

SLUG = os.environ.get("MOCK_PRODUCT", "digipass")
MODE = os.environ.get("MOCK_MODE", "patched")
PREFIX = os.environ.get("MOCK_PREFIX", "")
NONCE = "8573825e6b"
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
WININI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n"
PRODUCTS = {
    "digipass": ("=== Plugin Name ===\nContributors: labs64, Rudkovskiy\n", "0.3.0", "0.3.0"),
    "ai-auto-tool": ("=== Ai Auto Tool Content Writing Assistant (Gemini Writer, ChatGPT ) All in One ===\nContributors: KCT\n", "2.1.2", "2.1.3"),
    "wp-bootscraper": ("\ufeff=== WordPress Bootscraper ===\nContributors: navzme\n", "3.0.0", "3.0.0"),
    "opal-woo-custom-product-variation": ("=== Opal Woo Custom Product Variation ===\nContributors: khanhhv2240\n", "1.1.3", "1.1.4"),
}
DEBUG_SERVER = "/wp-content/plugins/digipass/vendor/php-curl-class/php-curl-class/tests/PHPCurlClass/server.php"


def readme():
    if MODE == "other":
        return "=== Some Other Plugin ===\nContributors: someone\nStable tag: 0.1.0\n"
    head, vuln, patched = PRODUCTS[SLUG]
    version = {"patched": patched, "fail-open": patched, "trunk": "trunk"}.get(MODE, vuln)
    return "%sStable tag: %s\n" % (head.replace("\n", "\r\n"), version)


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

    def _handle(self, form):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if MODE == "catchall":
            return self._send(200, PASSWD + WININI + "This file is no longer exists")
        if MODE == "removed" or not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = url.path[len(PREFIX):]
        if path == "/wp-content/plugins/%s/readme.txt" % SLUG:
            return self._send(200, readme(), "text/plain")
        if SLUG == "digipass" and path == DEBUG_SERVER and MODE in ("vuln", "windows"):
            if self.headers.get("X-Debug-Test") != "download_response":
                return self._send(200, "", "text/plain")
            wanted = query.get("file_path", [""])[0]
            files = {"C:/Windows/win.ini": WININI} if MODE == "windows" else {"/etc/passwd": PASSWD}
            return self._send(200, files.get(wanted, ""), "image/png")
        if SLUG == "opal-woo-custom-product-variation":
            if path == "/" and query.get("pagename") == ["cart"]:
                if MODE == "no-nonce":
                    return self._send(200, "<html><body>Cart</body></html>")
                return self._send(200, '<script>var opalwoocu = {"plugin_name":"Opal Woo Custom Product Variation",'
                                  '"security_nonce":"%s"};</script>' % NONCE)
            if path == "/wp-admin/admin-ajax.php" and form.get("action") == ["owcpv_delete_fineuploader"]:
                if form.get("ajax_nonce_parameter") != [NONCE]:
                    return self._send(403, "-1")
                msg = "Hey! What are you looking for?" if MODE == "patched" else "This file is no longer exists"
                return self._send(200, '{"success":false,"error":"%s"}' % msg, "application/json")
        if path == "/wp-admin/admin-ajax.php":
            return self._send(400, "0")
        return self._send(404, "Not found")

    def do_GET(self):
        self._handle({})

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self._handle(parse_qs(self.rfile.read(length).decode("utf-8", "replace")))


if __name__ == "__main__":
    serve(Handler, HTTPServer)   # HTTP:80 + HTTPS:443
