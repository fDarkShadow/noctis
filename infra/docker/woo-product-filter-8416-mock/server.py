#!/usr/bin/env python3
"""Product Filter by WBW 2.9.7 (vuln) / 2.9.8 (patched); vuln honours SLEEP(n) in an attribute filter's term list.

WBW_MODE: vuln | patched | noattr (old readme, shop without product attribute) | other (not this plugin).
"""
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("WBW_MODE", "patched")
TERM = "16"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        route = parse_qs(url.query).get("rest_route", [""])[0]
        attrs = [] if MODE == "noattr" else [{"id": 1, "name": "Color", "taxonomy": "pa_color"}]
        if MODE == "other":
            self._send(404, "Not Found")
        elif url.path == "/wp-content/plugins/woo-product-filter/readme.txt":
            v = "2.9.8" if MODE == "patched" else "2.9.7"
            self._send(200, f"=== Product Filter by WBW ===\nContributors: woobewoo\nStable tag: {v}\n")
        elif route == "/wc/store/v1/products/attributes":
            self._send(200, json.dumps(attrs, separators=(",", ":")), "application/json")
        elif route == "/wc/store/v1/products/attributes/1/terms" and attrs:
            self._send(200, '[{"id":%s,"name":"Red","slug":"red"}]' % TERM, "application/json")
        else:
            self._send(404, "Not Found")

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("utf-8", "replace")
        form = parse_qs(data)
        if MODE == "other" or urlsplit(self.path).path != "/wp-admin/admin-ajax.php" or form.get("action") != ["filtersFrontend"]:
            return self._send(400, "0")
        try:
            flt = json.loads(form["filtersDataBackend"][0])[0]
            by_var = json.loads(form["filterSettings"][0]).get("filtering_by_variations") == "1"
            term, value = flt["settings"]
        except (KeyError, IndexError, ValueError, TypeError):
            return self._send(400, "0")
        m = re.fullmatch(r"0\) OR \(SELECT 1 FROM \(SELECT SLEEP\((\d+)\)\)x\) OR \(1=0", value)
        reached = by_var and term == TERM and flt.get("id") == "wpfAttribute" and flt.get("logic") == "not"
        if m and reached and MODE == "vuln":
            time.sleep(min(int(m.group(1)), 10))
        self._send(200, '{"code":0,"error":false,"data":{"productHtml":""}}', "application/json")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
