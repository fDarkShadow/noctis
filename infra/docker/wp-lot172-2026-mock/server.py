#!/usr/bin/env python3
"""WordPress mock for CVE-2026-87963 / -87767 / -87770 / -62104 (LOT172_PRODUCT picks the plugin)."""
import base64
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("LOT172_PRODUCT", "yo")
VULN = os.environ.get("LOT172_MODE", "patched") == "vuln"
# vuln release whose injection or installer log is filtered out: only the version remains
BLOCKED = os.environ.get("LOT172_BLOCKED", "") == "1"

READMES = {
    "yo": ("yo/readme.txt", "Yo", "1.3.1", "1.3.2"),
    "shortcut": ("wp-shortcut-link/readme.txt", "wp shortcut link and advertisement baner", "1.2.0", "1.2.1"),
    "pricedrop": ("woo-price-drop-alert/readme.txt", "Price Drop Alert for Woo Commerce", "1.1", "1.2"),
    "migratico": ("migratico-lite/README.txt", "Migratico Lite", "2.6.8", "2.7.1"),
}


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
        url = urlsplit(self.path)
        if PRODUCT in READMES:
            path, name, vuln, fixed = READMES[PRODUCT]
            if url.path == "/wp-content/plugins/" + path:
                version = vuln if VULN else fixed
                return self._send(200, f"=== {name} ===\nStable tag: {version}\n", "text/plain")
        if PRODUCT == "migratico" and VULN and not BLOCKED \
                and url.path == "/wp-content/plugins/migratico-lite/installer/installer-log.txt":
            return self._send(200, "[2026-01-30 16:26:10] ==== Spuštění instalačního skriptu: 2026-01-30 ====\n",
                              "text/plain; charset=utf-8")
        if url.path == "/":
            username = parse_qs(url.query).get("username", [""])[0]
            m = re.search(r"' UNION SELECT SLEEP\((\d)\),0,0,1-- ", username)
            if PRODUCT == "yo" and VULN and not BLOCKED and m:
                time.sleep(int(m.group(1)))
            return self._send(200, "<html><body>Just another WordPress site</body></html>")
        self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        form = {k: v[0] for k, v in parse_qs(self.rfile.read(length).decode()).items()}
        if urlsplit(self.path).path != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        action = form.get("action")
        live = VULN and not BLOCKED
        if PRODUCT == "shortcut" and action == "wpslab_get_list_cat_client":
            rows = []
            m = re.search(r"CONCAT\(0x6e6f63746973,(\d+)\*(\d+)\)", form.get("url", ""))
            if live and m and "'/**/UNION/**/SELECT/**/" in form["url"]:
                rows = [{"id": "1", "classel": "noctis%d" % (int(m.group(1)) * int(m.group(2)))}]
            return self._send(200, json.dumps({"status": 200, "wpslab": [], "wpslab_client": rows}))
        if PRODUCT == "pricedrop" and action == "wpda_GetuserDetail":
            sql = base64.b64decode(form.get("product", "")).decode("latin1")
            if live and "' UNION SELECT 1,2,3,4,5,6" in sql and "1=0" not in sql:
                msg = "You have already applied for the same product before!"
            else:
                msg = "We will notify once product price get down by current price!"
            return self._send(200, json.dumps({"MSG": msg, "FLAG": True}))
        self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
