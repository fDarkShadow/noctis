#!/usr/bin/env python3
# WordPress plugins with a missing authorization check (lot 6298). WPMA_PRODUCT picks the plugin, WPMA_MODE the case:
#   (unset)     the release named by the image: vulnerable (:vuln) or fixed (:patched)
#   other       another plugin's readme at the same path, no action registered
#   readme-only the vulnerable readme, admin-ajax.php blocked (403)
#   catchall    every POST gets the same reply as the probe, readme.txt is not served
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

VULN = os.environ.get("WPMA_VERSION", "patched") == "vuln"
MODE = os.environ.get("WPMA_MODE", "")
PRODUCT = os.environ.get("WPMA_PRODUCT", "")

# readme title, vulnerable release, later release
README = {
    "local-magic": ("===Local Magic===", "2.9.0", "2.9.1"),
    "site-notify": ("=== Site Notify  ===", "1.0", "1.1"),
    "hive-support": ("=== Hive Support | AI-Powered Help Desk ===", "1.2.5", "1.2.6"),
    "internal-link-finder": ("=== WordPress Internal Link Optimiser ===", "5.1.2", "5.1.3"),
    "seo-help": ("=== QC SEO Help for llms.txt, AI Analytics, AI Content Writer ===", "6.7.9", "7.0.0"),
}

AGENT_KEYS = ["ID", "first_name", "last_name", "hs_agent_slack_id", "hs_agent_telegram_id",
              "hs_agent_permissions", "hs_agent_job_title"]


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=None):
        body = body.encode()
        self.send_response(code)
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if MODE != "catchall" and PRODUCT in README and path == f"/wp-content/plugins/{PRODUCT}/readme.txt":
            title, old, new = README[PRODUCT]
            if MODE == "other":
                title = "=== Simple Contact Box ==="
            version = old if VULN else new
            self._send(200, f"{title}\nContributors: someone\nStable tag: {version}\n", "text/plain")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = {k: v[0] for k, v in parse_qs(self.rfile.read(length).decode(), keep_blank_values=True).items()}
        if self.path != "/wp-admin/admin-ajax.php":
            self._send(404, "Not found")
            return
        if MODE == "catchall":
            if PRODUCT == "hive-support":
                self._send(200, json.dumps(form))
            else:
                self._send(200, "10" if PRODUCT == "local-magic" else "0")
            return
        if MODE == "readme-only":
            self._send(403, "Forbidden")
            return
        action = form.get("action", "")
        if VULN and not MODE:
            if PRODUCT == "local-magic" and action == "mrylm-manage-news":
                if form.get("LM_SSL"):
                    self._send(200, "10")
                else:
                    self._send(301, "", headers={"Location": "../404"})
                return
            if PRODUCT == "site-notify" and action == "siteNotify_add_items_into_post":
                self._send(200, "0")
                return
            if PRODUCT == "hive-support" and action == "hive_lite_support_update_agent":
                data = {k: form.get(k, "") for k in AGENT_KEYS}
                self._send(200, json.dumps({"success": True, "data": data}, separators=(",", ":")),
                           "application/json; charset=UTF-8")
                return
        # WordPress: no handler registered for an anonymous visitor
        self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
