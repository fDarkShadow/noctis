#!/usr/bin/env python3
"""WordPress mock: Bot for Telegram on WooCommerce, vTables, GlobalPayments and Chat AI with Dispatcher."""
import base64
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("WP_VULN", "patched") == "vuln"
# other: none of the plugins. noroute: REST route missing. empty: no saved table.
# catchall: every sort expression returns rows. blocked: vendor PHP denied.
# echo: parameter echoed with quotes escaped. noexec: uploads are not executed.
# subdir: WordPress installed under /news, the front page configuration says so.
MODE = os.environ.get("WP_MODE", "")

READMES = {
    "bot-for-telegram-on-woocommerce": ("Bot for Telegram on WooCommerce", "1.3.0", "1.3.1"),
    "vtables": ("vTables", "0.2.1", "0.3"),
    "global-payments-woocommerce": ("GlobalPayments WooCommerce", "1.23.3", "1.23.4"),
    "chat-ai-with-dispatcher": ("Chat AI with Dispatcher", "2.3", "2.4.0"),
}
NONCE = "d57fcd9a79"
FILES = {}
GP_PAGE = ("/wp-content/plugins/global-payments-woocommerce/vendor/globalpayments/php-sdk/"
           "examples/gp-api/end-to-end/methodNotificationUrl.php")
ROW = {"id": "1", "title": "a"}


def readme(slug, name, version):
    """Header shaped like the plugin's own readme.txt."""
    if slug == "vtables":
        return ("=== Data table plugin: Spreadsheets | Google Sheets | WooCommerce product tables ===\n"
                f"Contributors: iamvs\nStable tag: {version}\n")
    if slug == "global-payments-woocommerce":
        return ("=== GlobalPayments Gateway Provider for WooCommerce ===\nContributors: globalpayments\n"
                f"Stable tag: trunk\n\n== Changelog ==\n= {version} (10/22/26)\n* Bug Fix\n\n= 1.23.2 (10/1/26)\n")
    if slug == "chat-ai-with-dispatcher":
        return f"# {name}\n**Contributors:** vrcs66\n**Stable tag:** {version}\n"
    return f"=== {name} ===\nStable tag: {version}\n"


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

    def _json(self, code, obj):
        self._send(code, json.dumps(obj, separators=(",", ":")).replace("/", "\\/"), "application/json")

    def do_GET(self):
        url = urlsplit(self.path)
        path, query = url.path, parse_qs(url.query)
        if MODE == "other":
            return self._send(200 if path == "/" else 404, "<h1>Another site</h1>")
        if MODE == "subdir":
            if path == "/":
                return self._front("http://wp.example/news")
            if not path.startswith("/news/"):
                return self._send(404, "Not found")
            path = path[len("/news"):]
        m = re.fullmatch(r"/wp-content/plugins/([a-z-]+)/readme\.txt", path)
        if m and m[1] in READMES:
            name, old, new = READMES[m[1]]
            if MODE == "catchall" and m[1] == "vtables":
                return self._send(404, "Not found")
            return self._send(200, readme(m[1], name, old if VULN else new), "text/plain")
        route = query.get("rest_route", [""])[0]
        if route == "/woo-telegram/v1":
            routes = {"/woo-telegram/v1": {}}
            if MODE != "noroute":
                routes["/woo-telegram/v1/main"] = {}
            return self._json(200, {"namespace": "woo-telegram/v1", "routes": routes})
        if route == "/vtables/v1/tables":
            return self._tables(query.get("orderby", [""])[0])
        if path == GP_PAGE:
            return self._notification(query.get("threeDSMethodData", [""])[0])
        if path == "/":
            return self._front("")
        m = re.fullmatch(r"/wp-content/uploads/chataiwd_temp/([^/]+)", path)
        if m and m[1] in FILES:
            content = FILES[m[1]]
            prod = re.search(r"'NOCTIS'\.\((\d+)\*(\d+)\)\.'END'", content)
            if MODE == "noexec" or not prod:
                return self._send(200, content, "text/plain")
            del FILES[m[1]]
            return self._send(200, f"GIF89aNOCTIS{int(prod[1]) * int(prod[2])}END")
        self._send(404, "Not found")

    def _front(self, site):
        config = {"prompt": "p", "thumbnail_url": site + "/wp-admin/admin-ajax.php?action=chataiwd_upload_thumbnail",
                  "nonce": NONCE}
        data = json.dumps(config, separators=(",", ":")).replace("/", "\\/")
        self._send(200, f"<html><script>\nvar config = {data};\n</script></html>")

    def _tables(self, orderby):
        if not VULN and MODE != "catchall":
            return self._json(404, {"code": "rest_no_route", "message": "No route was found."})
        rows, total, ok = [ROW], 1, True
        if MODE == "empty":
            rows, total, ok = [], 0, False
        elif MODE != "catchall":
            m = re.fullmatch(r"IF\((\d)=(\d),id,\(SELECT 1 UNION SELECT 2\)\)", orderby)
            if m and m[1] != m[2]:
                rows, ok = [], False
        self._json(200, {"success": ok, "data": {"tables": rows, "total": total}})

    def _notification(self, data):
        if MODE == "blocked":
            return self._send(403, "Forbidden")
        try:
            value = json.loads(base64.b64decode(data))["threeDSServerTransID"]
        except (ValueError, KeyError, TypeError):
            return self._send(200, "<script></script>")
        if VULN and MODE != "echo":
            value = value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            literal = f'"{value}"'
        else:
            literal = json.dumps(value).replace('\\"', "\\u0022")
        self._send(200, f"<script>\nGlobalPayments.ThreeDSecure.handleMethodNotification({literal});\n</script>")

    def do_POST(self):
        url = urlsplit(self.path)
        if MODE == "subdir":
            if not url.path.startswith("/news/"):
                return self._send(404, "Not found")
            url = url._replace(path=url.path[len("/news"):])
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0) or 0)).decode("utf-8", "replace")
        action = parse_qs(url.query).get("action", [""])[0]
        if MODE == "other" or url.path != "/wp-admin/admin-ajax.php" or action != "chataiwd_upload_thumbnail":
            return self._send(404, "Not found")
        if f'name="nonce"\r\n\r\n{NONCE}\r\n' not in raw:
            return self._send(403, "-1")
        part = re.search(r'filename="([^"/]+)"\r\nContent-Type: [^\r]+\r\n\r\n(.*?)\r\n--', raw, re.S)
        if not part:
            return self._json(200, {"success": False, "error": "No file uploaded or upload error."})
        if not VULN:
            return self._json(200, {"success": False, "error": "Invalid file extension."})
        if not part[2].startswith("GIF89a"):
            return self._json(200, {"success": False, "error": "Invalid image format."})
        FILES[f"{int(time.time())}-{part[1]}"] = part[2]
        self._json(200, {"success": False, "error": "Image resizing error."})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
