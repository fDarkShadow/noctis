#!/usr/bin/env python3
"""WordPress mock for lot 2149. MOCK_PRODUCT picks the plugin, MOCK_MODE vuln|patched.
MOCK_VARIANT: other (another plugin), noactive (readme only), slow (patched, every AJAX reply late)."""
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "")
VULN = os.environ.get("MOCK_MODE") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")

# product -> (readme path, readme header, vulnerable version, fixed version)
READMES = {
    "livesales": ("live-sales-notifications-for-woocommerce/README.txt", "=== Live sales notification for WooCommerce ===", "2.3.39", "2.3.40"),
    "postx": ("ultimate-post/readme.txt", "=== Post Grid Gutenberg Blocks for News, Magazines, Blog Websites - PostX ===", "5.0.3", "5.0.4"),
    "payamito": ("payamito-sms-woocommerce/README.txt", "=== Payamito ===\r\nTags: sms payamito", "1.3.5", "1.3.6"),
    "wdk": ("wpdirectorykit/README.txt", "=== WP Directory Kit ===", "1.4.7", "1.4.8"),
    "wpforo": ("wpforo/readme.txt", "\ufeff=== wpForo Forum ===", "2.4.12", "2.4.13"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=utf-8"):
        if not isinstance(body, str):
            body, ct = json.dumps(body, separators=(",", ":")), "application/json"
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        readme = READMES.get(PRODUCT)
        if VARIANT == "other":
            if urlsplit(self.path).path.endswith((".txt", ".TXT")):
                return self._send(200, "=== Another Plugin ===\r\nStable tag: 1.0.0\r\n")
            return self._send(200, "<html>Welcome</html>", "text/html")
        if readme and self.path == "/wp-content/plugins/" + readme[0]:
            version = readme[2] if VULN else readme[3]
            return self._send(200, f"{readme[1]}\r\nStable tag: {version}\r\n")
        return self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        if VARIANT == "other":
            return self._send(200, "<html>Welcome</html>", "text/html")
        if VARIANT == "noactive":
            return self._send(404, "Not found")
        url = urlsplit(self.path)
        if PRODUCT == "postx" and url.path == "/":
            route = parse_qs(url.query).get("rest_route", [""])[0]
            if route != "/ultp/v2/get_dynamic_content/":
                return self._send(404, {"code": "rest_no_route", "data": {"status": 404}})
            if VULN:
                return self._send(200, {"data": ""})
            return self._send(401, {"code": "rest_forbidden", "data": {"status": 401}})
        if url.path != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        if VARIANT == "slow":
            time.sleep(4)
        form = {k: v[0] for k, v in parse_qs(body).items()}
        action = form.get("action")
        if PRODUCT == "payamito" and action == "payamito_export":
            sleep = re.match(r"SLEEP\((\d)\) AS .* HAVING .* -- ", form.get("columns[]", ""))
            if VULN and sleep:
                time.sleep(int(sleep.group(1)))
            return self._send(200, {"download": False, "messege": "There is no records", "0": "payamito"})
        if PRODUCT == "wpforo" and action == "wpforo_load_ajax_widget_RecentPosts":
            orderby = json.loads(form.get("post_args", "{}")).get("orderby", "")
            sleep = re.search(r"SLEEP\((\d)\)", orderby)
            if VULN and sleep:
                time.sleep(int(sleep.group(1)))
            return self._send(200, {"success": True, "data": {"html": "<ul></ul>"}})
        if PRODUCT == "wdk" and action == "wdk_public_action" and form.get("function") == "treefieldid":
            if not VULN:
                return self._send(403, "-1")
            sql = ("SELECT category_title, idcategory, level FROM wp_wdk_categories WHERE  "
                   f"{form.get('attr_search', '')} GROUP BY idcategory LIMIT 1 OFFSET 0 ")
            return self._send(200, {"message": "No message returned!", "results": [], "sql": sql})
        return self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
