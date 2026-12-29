#!/usr/bin/env python3
"""WordPress mock: Content Control, Order Tip, Finale Lite, NextMove Lite, Advanced Forms and Otter Blocks.

WPL_MODE: vuln (default), patched, other (a site without these plugins), catchall (same replies everywhere),
          finale (Finale Lite only), nextmove (NextMove Lite only)
"""
import base64
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("WPL_MODE", "vuln")
PNG = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==")
JPEG = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00\xff\xd9"

READMES = {
    "content-control": ("Content Control - The Ultimate Content Restriction Plugin! Restrict Content", "2.5.0", "2.6.0"),
    "woo-thank-you-page-nextmove-lite": ("NextMove Lite - Thank You Page for WooCommerce", "2.17.0", "2.25.1"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _attachment(self, name, body, ct):
        self._send(200, body, ct, [("Content-Disposition", "attachment; filename=" + name)])

    def do_GET(self):
        url = urlsplit(self.path)
        q = parse_qs(url.query)
        if MODE == "catchall":
            if "rest_route" in q:
                return self._send(200, PNG, "image/png")
            return self._send(200, "<html><body>Welcome</body></html>")
        if MODE == "other":
            return self._send(404, "Not found")

        parts = url.path.split("/")
        if len(parts) == 5 and parts[1:3] == ["wp-content", "plugins"] and parts[4] == "readme.txt" and parts[3] in READMES:
            title, old, new = READMES[parts[3]]
            if MODE == "finale" or (MODE == "nextmove" and parts[3] != "woo-thank-you-page-nextmove-lite"):
                return self._send(404, "Not found")
            version = new if MODE == "patched" else old
            return self._send(200, f"=== {title} ===\nStable tag: {version}\n\nDescription.\n", "text/plain")

        if url.path == "/wp-admin/admin-post.php":
            if MODE == "vuln" and q.get("a") == ["export"] and "from" in q and "to" in q:
                name = f'"order-tips-{q["from"][0]}-{q["to"][0]}.csv"'
                return self._attachment(name, '"Order ID","Tip name","Tip value","Order date"\n', "application/excel")
            if q.get("form_id") and q.get("export_json"):
                if MODE == "vuln":
                    return self._attachment(".json", "false", "application/json")
                if MODE == "patched":
                    return self._send(500, "<div class=\"wp-die-message\">You do not have sufficient permissions to export forms.</div>")
            return self._send(200, "")

        if url.path == "/" and q.get("rest_route") == ["/otter/v1/dynamic"]:
            fallback = q.get("fallback", [""])[0]
            if MODE == "vuln" and fallback == "wp-admin/images/w-logo-blue.png":
                return self._send(200, PNG + b'"\\u0089PNG"', "image/png")
            if MODE in ("vuln", "patched"):
                return self._send(200, JPEG, "image/jpeg")

        self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("latin-1"))
        if MODE in ("catchall", "other") or urlsplit(self.path).path != "/wp-admin/admin-post.php":
            return self.do_GET()
        setting = form.get("xl_tools_export_setting", [""])[0]
        files = {
            "finale-lite": ("finale_lite.json", ("vuln", "finale")),
            "nextmove-lite": ("xl-thankyou-lite-pages.json", ("vuln", "nextmove")),
        }
        if form.get("xl_tools_system_info") and setting in files and MODE in files[setting][1]:
            return self._attachment(files[setting][0], '{"php":{"phpversion":"8.3.6"}}', "text/html; charset=UTF-8")
        self._send(200, "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
