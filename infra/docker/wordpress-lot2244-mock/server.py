#!/usr/bin/env python3
"""WordPress mock for CVE-2025-31911, 31914, 32303, 32565 and 32603 (MOCK_PRODUCT picks the plugin)."""
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT2244_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("MOCK_PRODUCT", "")
# "other": another plugin on every readme path. "echo": echoes each request. "no-proof": readme only.
VARIANT = os.environ.get("MOCK_VARIANT", "")

PLUGINS = {
    # product: (folder, readme title, affected release, later release)
    "arsocial": ("social-share-and-social-locker-arsocial",
                 "Social Share and Social Locker - ARSocial", "1.4.2", "1.4.3"),
    "pixel": ("pixel-formbuilder", "Pixel WordPress Form BuilderPlugin & Autoresponder", "1.0.2", "1.0.3"),
    "wpchurch": ("church-management", "WPCHURCH - Church Management", "2.7.0", "2.7.1"),
    "neon": ("neon-product-designer-for-woocommerce", "Neon Product Designer", "2.2.0", "2.2.1"),
    "online": ("wp-online-users-stats", "WP Online Users Stats", "1.0.0", "1.0.1"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code, data):
        self._send(code, json.dumps(data, separators=(",", ":")), "application/json; charset=UTF-8")

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if VARIANT == "echo":
            return self._send(200, self.path)
        folder, title, affected, later = PLUGINS[PRODUCT]
        name = "README.txt" if PRODUCT in ("neon", "online") else "readme.txt"
        if url.path == f"/wp-content/plugins/{folder}/{name}":
            release = affected if VULN else later
            if PRODUCT == "online":
                if not VULN:
                    return self._send(404, "Not found")
                release = "5.1"
            if VARIANT == "other":
                title = "Some Other Plugin"
            return self._send(200, f"=== {title} ===\nStable tag: {release}\n", "text/plain")
        if PRODUCT == "neon" and VARIANT != "other":
            route = query.get("rest_route", [""])[0]
            if route == "/wc/store/v1/products":
                return self._json(200, [{"id": 10, "name": "Neon sign"}])
            if route == "/wp/v2/pages":
                if "search" not in query:
                    return self._json(200, [{"id": 2, "link": "/sample-page/"}, {"id": 12, "link": "/design-page/"}])
                if VARIANT == "auto":
                    return self._json(200, [])
                return self._send(200, 'Error: Invalid product: <br>[{"id":12,"slug":"design-page"}]', "application/json")
            if url.path == "/" and query.get("page_id") == ["2"]:
                return self._send(200, "<p>Sample page</p>")
            if url.path == "/" and query.get("page_id") == ["12"]:
                return self._design_page(query.get("vcid", [""])[0])
        return self._send(404, "Not found")

    def _design_page(self, vcid):
        sleep = re.fullmatch(r"0 UNION SELECT SLEEP\((\d)\)#", vcid)
        if VULN and sleep and VARIANT != "no-proof":
            time.sleep(int(sleep.group(1)))
        self._send(200, "<div class='npd-editor'><script>var npd; var npd_design_data = {};</script></div>")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0) or 0)).decode("latin-1")
        if VARIANT == "echo":
            return self._send(200, body)
        form = {k: v[0] for k, v in parse_qs(body).items()}
        if urlsplit(self.path).path != "/wp-admin/admin-ajax.php" or VARIANT in ("other", "no-proof"):
            return self._send(400, "0")
        if PRODUCT == "arsocial" and form.get("action") == "arsocial_lite_get_more_networks":
            return self._arsocial(form.get("network_id", ""))
        if PRODUCT == "online" and VULN and form.get("action") == "hk_dataset_results":
            return self._online(form.get("table_name", ""))
        return self._send(400, "0")

    def _arsocial(self, network_id):
        found = False
        match = re.fullmatch(r"0 UNION SELECT 1,IF\((\d+)\*(\d+)=(\d+),0x([0-9a-f]+),0x([0-9a-f]+)\),2,3,4", network_id)
        if VULN and match:
            a, b, c = (int(match.group(i)) for i in (1, 2, 3))
            settings = bytes.fromhex(match.group(4 if a * b == c else 5))
            found = b'"facebook"' in settings
        if not found:
            return self._json(200, {"status": False})
        self._json(200, {"status": True, "content": "<div class='arsocialshare_button facebook' data-network='facebook'></div>"})

    def _online(self, table):
        row = {"user_login": "admin", "user_login_status": None, "user_registered": "2025-01-01", "user_email": "a@example.com"}
        match = re.search(r"SELECT (\d+)\*(\d+) user_login", table)
        if VULN and match:
            row["user_login"] = int(match.group(1)) * int(match.group(2))
        self._json(200, {"draw": 0, "recordsTotal": 1, "recordsFiltered": 1, "data": [row]})


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
