#!/usr/bin/env python3
"""GamiPress / GeoDirectory / Purolator quotes mock (CVE-2024-13495, 13496, 13499, 13507, 13532).

LOT2450_MODE: vuln, patched, blind (vulnerable releases, probes ignored) or other (no such plugin).
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote_plus, urlsplit

from mocklib import serve

MODE = os.environ.get("LOT2450_MODE", "patched")
NONCE = "a1b2c3d4e5"
PURO = "small-package-quotes-purolator-edition"
VERSIONS = {
    "gamipress": ("GamiPress", "7.2.1", "8.2.8"),
    "geodirectory": ("GeoDirectory - WP Business Directory Plugin", "2.8.97", "2.8.98"),
    PURO: ("Small Package Quotes - Purolator Edition", "3.6.4", "3.6.5"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _sleep(self, value):
        m = re.search(r"SLEEP\((\d+)\)", value)
        if m:
            time.sleep(min(int(m.group(1)), 10))

    def do_GET(self):
        url = urlsplit(self.path)
        m = re.fullmatch(r"/wp-content/plugins/([a-z-]+)/readme\.txt", url.path)
        if m and MODE != "other" and m.group(1) in VERSIONS:
            name, old, new = VERSIONS[m.group(1)]
            v = new if MODE == "patched" else old
            if m.group(1) == "gamipress":
                v = os.environ.get("LOT2450_GAMIPRESS_VERSION", v)
            # The patched mode announces releases past every fix (GamiPress 7.2.2 and 7.3.2).
            return self._send(200, f"\ufeff=== {name} ===\nStable tag: {v}\n\n== Changelog ==\n\n= {v} =\n", "text/plain")
        if url.path == "/":
            query = parse_qs(url.query)
            if "geodir_search" in query:
                if MODE == "vuln":
                    self._sleep(query.get("dist", [""])[0])
                return self._send(200, "<html><title>Places search results</title></html>")
            if MODE == "other":
                return self._send(200, "<html>Welcome</html>")
            return self._send(200, '<html><script>var gamipress = {"ajaxurl":"\\/wp-admin\\/admin-ajax.php","nonce":"%s"};</script></html>' % NONCE)
        self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = {k: v[0] for k, v in parse_qs(self.rfile.read(length).decode("latin-1")).items()}
        if urlsplit(self.path).path != "/wp-admin/admin-ajax.php" or MODE == "other":
            return self._send(404, "Not found")
        action = form.get("action", "")
        if action in ("gamipress_get_logs", "gamipress_get_user_earnings"):
            if form.get("nonce") != NONCE:
                return self._send(403, "-1")
            if MODE == "vuln" and action == "gamipress_get_logs":
                self._sleep(form.get("orderby", ""))
            shortcode = re.search(r"\]\[caption width=\d+ caption=(\w+)\]", form.get("exclude", ""))
            extra = ""
            if MODE == "vuln" and shortcode:
                extra = '<figure class=\\"wp-caption\\">x<figcaption class=\\"wp-caption-text\\">%s<\\/figcaption><\\/figure>' % shortcode.group(1)
            return self._send(200, '{"success":true,"data":"<div class=\\"gamipress-logs\\"><\\/div>%s"}' % extra, "application/json")
        columns = {"en_wd_edit_warehouse": "edit_id", "en_wd_edit_dropship": "dropship_edit_id"}
        if action in columns:
            if MODE == "patched":
                return self._send(400, "0")
            value = form.get(columns[action], "")
            marker = re.match(r"-1 UNION SELECT CONCAT\(0x6e63,(\d+)\*(\d+)\),", value)
            count = 16 if action == "en_wd_edit_warehouse" else 17
            if MODE == "vuln" and marker and len(value.split(",")) == count + 1:
                number = int(marker.group(1)) * int(marker.group(2))
                return self._send(200, '[{"id":"nc%d","city":"2"}]' % number)
            return self._send(200, "[]")
        self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
