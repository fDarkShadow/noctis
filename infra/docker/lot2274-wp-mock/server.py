#!/usr/bin/env python3
"""WordPress stand-in for FAT Event Lite, Cookie Monster and the Navian, Atlas and Moody themes.

WP_PRODUCT picks the product, WP_MODE selects vuln/patched, WP_MODE_OVERRIDE adds: other (another product),
catchall (every request answers the OPML document), windows (Cookie Monster includes the file), child (a
child theme stylesheet that only names its parent)."""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

PRODUCT = os.environ.get("WP_PRODUCT", "fat")
MODE = os.environ.get("WP_MODE_OVERRIDE") or os.environ.get("WP_MODE", "patched")
BASE = os.environ.get("WP_BASE", "")
VERSION = os.environ.get("WP_VERSION", "1.0.0")
THEMES = {"navian": ("navian", "Navian"), "atlas": ("atlas", "Atlas"), "moody": ("tm-moody", "Moody")}
OPML = ('<?xml version="1.0"?>\n<opml version="1.0">\n<head><title>Links for Blog</title>\n'
        '<!-- generator="WordPress/6.8" -->\n</head>\n<body>\n</body>\n</opml>\n')
FAT_LAYOUT = "../../../../../wp-links-opml"
CM_TYPE = "/../../../../../../wp-links-opml"
CM_DIR = "/var/www/html/wp-content/plugins/cookie-monster/admin//partials/cookie-monster-config-"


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

    def _route(self, params):
        url = urlsplit(self.path)
        if MODE == "catchall":
            return self._send(200, OPML, "text/xml")
        if not url.path.startswith(BASE + "/"):
            return self._send(404, "Not found")
        path = url.path[len(BASE):]
        if PRODUCT == "fat" and MODE != "other":
            if path == "/wp-content/plugins/fat-event-lite/readme.txt":
                return self._send(200, "=== FAT Event Lite ===\nStable tag: 1.1\n", "text/plain")
            if path == "/wp-admin/admin-ajax.php" and params.get("action") == "fat_event_filter":
                if MODE == "vuln" and params.get("sc_id", "")[:1] not in ("", "0") and not params["sc_id"].isdigit() and params["sc_id"][0].isdigit() and params.get("layout") == FAT_LAYOUT:
                    return self._send(200, OPML, "text/xml")
                return self._send(200, "")
        if PRODUCT == "cookie" and path == "/wp-admin/admin-ajax.php":
            if MODE != "other" and self.command == "POST" and params.get("action") == "cookie_monster_alert_type":
                kind = params.get("type", "")
                if MODE == "windows" and kind == CM_TYPE:
                    return self._send(200, OPML, "text/xml")
                if MODE == "patched":
                    kind = kind.replace("/", "").replace(".", "")
                return self._send(200, "Error " + CM_DIR + kind + ".php")
        if PRODUCT in THEMES:
            slug, name = THEMES[PRODUCT]
            if path == "/wp-content/themes/%s/style.css" % slug:
                if MODE == "other":
                    name = "Twenty Ten"
                elif MODE == "child":
                    name += " Child"
                return self._send(200, "/*\nTheme Name: %s\nVersion: %s\n*/\n" % (name, VERSION), "text/css")
        if path == "/wp-admin/admin-ajax.php":
            return self._send(400, "0")
        self._send(404, "Not found")

    def do_GET(self):
        self._route({k: v[0] for k, v in parse_qs(urlsplit(self.path).query).items()})

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        data = self.rfile.read(length).decode("utf-8", "replace")
        self._route({k: v[0] for k, v in parse_qs(data).items()})


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
