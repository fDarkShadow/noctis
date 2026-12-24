#!/usr/bin/env python3
"""WordPress-like mock for the lot 2252 CVE-2025 tests (three plugins)."""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit
from mocklib import serve

MODE = os.environ.get("LOT_MODE", "patched")
VULNERABLE = MODE in ("vuln", "version_only", "tax")

# slug: (readme file, readme title, vulnerable version, fixed version)
PLUGINS = {
    "postapanduri": ("README.txt", "PostaPanduri", "2.1.3", "2.1.4"),
    "sms-alert": ("readme.txt", "SMS Alert - WooCommerce", "3.8.5", "3.8.6"),
    "click-pledge-wpjobboard": ("readme.txt", "WordPress-WPJobBoard",
                                "25.07010000-WP6.8.1-JB5.11.5", "25.09000000-WP6.8.2-JB5.12.0"),
}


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
        path = urlsplit(self.path).path
        for slug, (readme, title, old, new) in PLUGINS.items():
            if path == "/wp-content/plugins/%s/%s" % (slug, readme):
                if MODE == "other":
                    return self._send(200, "=== Another Plugin ===\nStable tag: %s\n" % old)
                if slug == "click-pledge-wpjobboard" and not VULNERABLE:
                    title = "Click & Pledge WPJobBoard"
                return self._send(200, "=== %s ===\nStable tag: %s\n" % (title, old if VULNERABLE else new))
        return self._send(404, "Not found")

    def do_POST(self):
        if urlsplit(self.path).path != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        length = int(self.headers.get("Content-Length", "0"))
        form = {k: v[0] for k, v in parse_qs(self.rfile.read(length).decode()).items()}
        action = form.get("action")
        if MODE == "other":
            return self._send(400, "0", "text/html")
        if action == "ajax_get_pachetomat":
            m = re.fullmatch(r"-1 OR (\d+)=(\d+)", form.get("pachetomat", ""))
            if MODE in ("vuln", "tax") and m and m.group(1) == m.group(2):
                return self._send(200, '{"pachetomat":{"dp_id":"1","dp_denumire":"Locker A"}}', "text/html")
            return self._send(200, "", "text/html")
        if action == "process_campaign":
            m = re.search(r"SELECT SLEEP\((\d)\)", form.get("post_ids", ""))
            if MODE in ("vuln", "tax") and m and form.get("type") == "abandoned_data" and form.get("phone") == "x":
                time.sleep(int(m.group(1)))
            return self._send(200, "0", "text/html")
        if action == "cnp_jbcnpgettotal":
            inner = dict(p.split("=", 1) for p in form.get("cnpfrmid", "").split("&") if "=" in p)
            code = unquote(inner.get("clickandpledge_coupon_code", ""))
            m = re.search(r'^x" AND 1=0 UNION SELECT -\((\d+)\*(\d+)\),2 -- a$', code)
            if MODE in ("vuln", "tax") and m:
                rate = 120 if MODE == "tax" else 100
                return self._send(200, str(int(m.group(1)) * int(m.group(2)) * rate), "text/html")
            return self._send(200, "0", "text/html")
        return self._send(400, "0", "text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
