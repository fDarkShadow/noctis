#!/usr/bin/env python3
# Mock of five WordPress plugins with cross-site scripting flaws: Namaste! LMS (CVE-2024-50407), Church Admin
# (CVE-2024-50438), YITH WooCommerce Product Add-Ons (CVE-2024-50448), Jigoshop - Store Exporter (CVE-2024-50519) and
# WeChat Subscribers Lite (CVE-2024-50522). MOCK_PRODUCT picks one. MOCK_MODE: vuln, patched, readme (vulnerable
# version but the probed screen is not available), echo (fixed version, but echostr is echoed by any file of the plugin / course_payment is not the
# plugin's), other (another plugin's readme), catchall (every path answers the same page).
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "yith")
MODE = os.environ.get("MOCK_MODE", "patched")
PREFIX = os.environ.get("MOCK_PREFIX", "")

PLUGINS = {
    "namaste": ("namaste-lms", "Namaste! LMS", "2.6.2", "2.6.3"),
    "church": ("church-admin", "Church Admin", "4.5.0", "5.0.0"),
    "yith": ("yith-woocommerce-product-add-ons", "YITH WooCommerce Product Add-Ons", "4.14.1", "4.14.2"),
    "jigo": ("jigoshop-exporter", "Jigoshop - Store Exporter", "1.5.8", "1.5.9"),
    "wechat": ("wechat-subscribers-lite", "WeChat Subscribers Lite", "1.6.6", "1.6.7"),
}
SLUG, TITLE, VULN_VERSION, FIXED_VERSION = PLUGINS[PRODUCT]
VERSION = FIXED_VERSION if MODE in ("patched", "echo") else VULN_VERSION
PAGE = "<!DOCTYPE html><html><head><title>Home</title></head><body><p>Home</p></body></html>"


def readme():
    if MODE == "other":
        return "=== Some Other Plugin ===\nStable tag: 1.0\n\n== Changelog ==\n\n= 1.0 =\n* First release\n"
    if PRODUCT == "wechat":
        # The real file announces 4.2.1 as its stable tag whatever the release is.
        return f"=== {TITLE} 微信公众订阅号插件 ===\nStable tag: 4.2.1\n\n== Changelog ==\n\n2016年5月3日 更新到 {VERSION}\n\n1. Changes\n\n2015年4月1日 更新到 1.60\n\n2015年3月1日 更新到 1.58\n"
    return f"=== {TITLE} ===\nStable tag: {VERSION}\n\n== Changelog ==\n\n= {VERSION} =\n* Changes\n"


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

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        path = url.path
        if MODE == "catchall":
            return self._send(200, PAGE)
        if not path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = path[len(PREFIX):]
        plugin = f"/wp-content/plugins/{SLUG}/"
        if path == plugin + "readme.txt":
            return self._send(200, readme(), "text/plain")
        if PRODUCT == "wechat":
            echo = query.get("echostr", [""])[0]
            if MODE == "echo":
                return self._send(200, echo)
            if path == plugin + "__wechatsucks__.php" and MODE in ("vuln", "patched"):
                return self._send(200, echo if MODE == "vuln" else html.escape(echo))
        if PRODUCT == "namaste" and path == "/wp-admin/admin-ajax.php" and query.get("type") == ["course_payment"]:
            student = query.get("student_id", [""])[0]
            if MODE == "echo":
                return self._send(200, f"<p>Unknown request {student}</p>")
            if MODE in ("vuln", "patched"):
                if MODE == "patched":
                    student = "0"
                return self._send(200, f'<div class="wrap"><div class="namaste-payment"><p>Reference {student}-</p></div></div>')
            return self._send(400, "0")
        if path == "/":
            return self._send(200, PAGE)
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
