#!/usr/bin/env python3
"""WordPress mock for CVE-2024-12157, 12269, 12404, 12416 and 12612. WP_PRODUCT picks the plugin; no database, and the
export route is never implemented as an action."""

import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlparse

from mocklib import serve

VULN = os.environ.get("LOT2443_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("WP_PRODUCT", "")
VARIANT = os.environ.get("WP_VARIANT", "")  # "", "noreadme" or "other"

# slug, readme file, readme title, vulnerable version, patched version
PLUGINS = {
    "popup": ("ultimate-popup-creator", "readme.txt", "Popup - MailChimp, GetResponse and ActiveCampaign Intergrations", "3.2.6", "3.2.7"),
    "safeai": ("safe-ai-malware-protection-for-wp", "README.txt", "Safe Ai Malware Protection for WP", "1.0.17", "1.0.20"),
    "cfil": ("internal-link-shortcode", "README.txt", "CF Internal Link Shortcode", "1.1.0", "1.1.1"),
    "woomotiv": ("woomotiv", "readme.txt", "Live Sales Notification for Woocommerce - Woomotiv", "3.6.1", "3.6.3"),
    "school": ("school-management", "readme.txt", "School Management", "93.2.0", "93.2.1"),
}
SLUG, README, TITLE, OLD, NEW = PLUGINS.get(PRODUCT, ("none", "readme.txt", "none", "0", "0"))
VERSION = OLD if VULN else NEW
NONCE = "fcca18b0bd"
SITE_HASH = "9fac8d79062b8ae209703bf36389f5d2"


# only the non-deleting id and the row-less 6-column UNION delay: any other payload answers at once
POPUP_ID = r"0-1-\(SELECT a FROM \(SELECT SLEEP\((\d)\) a\) t\)"
UNION = r"999999999\) UNION SELECT 1,1,1,1,1,1 FROM DUAL WHERE SLEEP\((\d)\)-- -"


def sleep_of(pattern, sql):
    m = re.fullmatch(pattern, sql)
    return int(m.group(1)) if m else 0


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

    def _home(self):
        assets = f"/wp-content/plugins/{SLUG}"
        extra = ""
        if PRODUCT == "woomotiv":
            extra = (f'<script>var woomotivObj = {{"site_hash":"{SITE_HASH}","nonce":"{NONCE}","limit":"30"}};</script>'
                     f'<script src="{assets}/js/front.min.js?ver={VERSION}"></script>')
        elif PRODUCT == "popup":
            extra = f'<script src="{assets}/js/script.js?ver=1.0"></script>'
        return f'<html><head><meta name="generator" content="WordPress 6.7.1"></head><body>{extra}</body></html>'

    def _lookup(self, title):
        # the vulnerable query concatenates the title into LIKE '%<title>%', so a quote breaks out of it
        m = re.fullmatch(r"zq\w+%' OR (\d+)\*(\d+)=(\d+) OR post_title LIKE 'zq\w+", title)
        if VULN and m and int(m[1]) * int(m[2]) == int(m[3]):
            return "<ul><li class=\"1\" title=\"[link id='1']\">Hello world!</li></ul>"
        return "<ul><li>Sorry, no matches.</li></ul>"

    def do_GET(self):
        url = urlparse(self.path)
        query = parse_qs(url.query)
        if VARIANT == "other":
            return self._send(200, "<html><body>Welcome</body></html>")
        if PRODUCT == "cfil" and query.get("cf_action") == ["cfplsc_id_lookup"]:
            return self._send(200, self._lookup(query.get("post_title", [""])[0]))
        rest = query.get("rest_route", [""])[0] or url.path.removeprefix("/wp-json")
        if PRODUCT == "safeai" and rest == "/mvsp/v1":
            # 1.0.18 drops the route and 1.0.19+ restores it behind authentication: patched mimics the latter
            routes = {"/mvsp/v1": {}, "/mvsp/v1/authentication": {}, "/mvsp/v1/export-db": {"methods": ["POST"]}}
            return self._send(200, json.dumps({"namespace": "mvsp/v1", "routes": routes}, separators=(",", ":")).replace("/", "\\/"),
                              "application/json")
        if url.path == f"/wp-content/plugins/{SLUG}/{README}" and VARIANT != "noreadme":
            return self._send(200, f"\ufeff=== {TITLE} ===\r\nStable tag: {VERSION}\r\n", "text/plain")
        if url.path == "/":
            return self._send(200, self._home())
        self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode(errors="replace"))
        action = form.get("action", [""])[0]
        if VARIANT == "other" or urlparse(self.path).path != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        if PRODUCT == "popup" and action == "upc_delete_db_record":
            record = form.get("id", [""])[0]
            if VULN:
                time.sleep(sleep_of(POPUP_ID, record))
            return self._send(200, "")
        if PRODUCT == "woomotiv" and action == "woomotiv_get_items":
            if form.get("nonce") != [NONCE]:
                return self._send(200, '{"success":false,"data":[]}', "application/json")
            cookie = self.headers.get("Cookie", "")
            m = re.search(rf"woomotiv_seen_products_{SITE_HASH}=([^;]*)", cookie)
            if VULN and m:
                time.sleep(sleep_of(UNION, unquote(m[1])))
            return self._send(200, '{"success":true,"data":[]}', "application/json")
        self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
