#!/usr/bin/env python3
"""WordPress plugins whose AJAX actions run without a login (CVE-2025-23958, -24583, -24588).

WPM_PLUGIN   ewbc | tsml | patreon | other
WPM_AJAX     vuln     the action runs for an anonymous request
             patched  WordPress refuses it ("0"), as for a fixed or inactive plugin
             blocked  admin-ajax.php answers 403
             catchall every path answers an empty 200
             info_only tsml_info answers, tsml_geocodes does not exist (3.14.12 - 3.14.34)
WPM_VERSION  release announced by the plugin readme.txt
WPM_PREFIX   directory WordPress lives under
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PLUGIN = os.environ.get("WPM_PLUGIN", "other")
AJAX = os.environ.get("WPM_AJAX", "patched")
VERSION = os.environ.get("WPM_VERSION", "1.0")
PREFIX = os.environ.get("WPM_PREFIX", "")
PLUGINS = {
    "ewbc": ("editor-wysiwyg-background-color", "Editor Wysiwyg Background Color"),
    "tsml": ("12-step-meeting-list", "12 Step Meeting List"),
    "patreon": ("patreon-connect", "Patreon WordPress"),
    "other": ("hello-dolly", "Hello Dolly"),
}
SLUG, TITLE = PLUGINS[PLUGIN]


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

    def _handle(self, form):
        url = urlsplit(self.path)
        if AJAX == "catchall":
            return self._send(200, "")
        if url.path == f"{PREFIX}/wp-content/plugins/{SLUG}/readme.txt":
            return self._send(200, f"=== {TITLE} ===\nStable tag: {VERSION}\n\n== Changelog ==\n\n= {VERSION} =\n", "text/plain")
        if url.path != f"{PREFIX}/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        if AJAX == "blocked":
            return self._send(403, "Forbidden")
        action = (parse_qs(url.query).get("action") or parse_qs(form).get("action") or [""])[0]
        if AJAX == "vuln":
            if PLUGIN == "ewbc" and self.command == "POST" and action == "ewbc_get_data":
                return self._send(200, "")
        if AJAX == "vuln" and PLUGIN == "tsml" and action == "tsml_geocodes":
            return self._send(200, '{"1 Main St":{"formatted_address":"1 Main St"}}', "application/json")
        if AJAX in ("vuln", "info_only"):
            if PLUGIN == "tsml" and action == "tsml_info":
                doc = {"language": "en-US", "log": [], "plugins": [SLUG], "settings": {"sharing": "restricted"},
                       "theme": "twentytwentyfour", "versions": {"php": "8.1.31", "tsml": VERSION, "wordpress": "6.6.2"}}
                return self._send(200, json.dumps(doc, separators=(",", ":")), "application/json")
            if PLUGIN == "patreon" and action == "patreon_wordpress_disconnect_patreon_account" \
                    and parse_qs(form).get("patreon_disconnect_user_id") == ["0"]:
                return self._send(200, "\t\t\n\t\t\tOoops! Disconnect failed - could not find matching user account!\n\t\t\n")
        return self._send(400, "0")

    def do_GET(self):
        self._handle("")

    def do_POST(self):
        self._handle(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1"))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
