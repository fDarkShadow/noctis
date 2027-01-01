#!/usr/bin/env python3
"""Amazon Products to WooCommerce <= 1.2.7 SSRF mock (CVE-2025-5817). MOCK_MODE: vuln (anonymous fetch action),
patched (plugin absent: admin-ajax answers 400 "0"), subdir (vulnerable WordPress under /blog), echo (a catch-all that
reflects the request body), protected (REST route that anonymous visitors may not POST to, CVE-2025-5813)."""
import json
import os
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self):
        # CVE-2025-5813: WordPress answers OPTIONS on a REST route with the methods this visitor is allowed to use
        url = urllib.parse.urlsplit(self.path)
        root = "/blog/" if MODE == "subdir" else "/"
        route = urllib.parse.parse_qs(url.query).get("rest_route", [""])[0]
        if MODE == "echo":
            return self._send(200, self.path)
        if url.path != root or route != "/wct-get-amazon-product/v1/keyword" or MODE == "patched":
            return self._send(404, '{"code":"rest_no_route","data":{"status":404}}')
        body = '{"namespace":"wct-get-amazon-product\\/v1","methods":["POST"],"endpoints":[{"methods":["POST"],"args":[]}]}'
        self.send_response(200)
        if MODE != "protected":
            self.send_header("Allow", "POST")
        self.send_header("Content-Type", "application/json; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body.encode())

    def do_GET(self):
        self._send(404, "Not found")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin1")
        if MODE == "echo":
            return self._send(200, raw)
        path = "/blog/wp-admin/admin-ajax.php" if MODE == "subdir" else "/wp-admin/admin-ajax.php"
        if self.path != path:
            return self._send(404, "Not found")
        form = urllib.parse.parse_qs(raw)
        if MODE == "patched" or form.get("action") != ["wcta2w_f711_get_page_results"]:
            return self._send(400, "0")
        url = form.get("search_keyword", [""])[0]
        data = ""
        if url.startswith("http://"):
            try:
                with urllib.request.urlopen(url, timeout=5) as resp:
                    data = resp.read(4096).decode("latin1").replace("<", "::::")
            except OSError:
                pass
        # same shape as PHP json_encode (no spaces, escaped slashes)
        self._send(200, json.dumps({"total": 0, "url": url, "data": data}, separators=(",", ":")).replace("/", "\\/"))


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
