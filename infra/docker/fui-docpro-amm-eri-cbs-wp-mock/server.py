#!/usr/bin/env python3
"""WordPress mock for CVE-2025-11996, -11997, -11999, -12041 and -12042 (five plugins).

LOT_MODE: vuln | patched | inactive (vulnerable files present, plugins not loaded) |
empty (Algolia keys not configured) | absent (no such plugin) | catchall (same reply to everything).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("LOT_MODE", "patched")
CSV_HEADER = "ID;Course;Date;\x7fFirst name\x7f;\x7fLast name\x7f;Email;Address;Postcode;City\n"

PLUGINS = {
    "find-unused-images": ("Find Unused Images", "1.0.7", "1.0.8"),
    "document-pro-elementor": ("Document Pro Elementor - Documentation & Knowledge Base", "1.0.9", "1.1.0"),
    "add-multiple-marker": ("Add Multiple Marker", "1.2", "1.3"),
    "eri-file-library": ("ERI File Library", "1.1.0", "1.1.1"),
    "course-booking-system": ("Course Booking System", "6.1.5", "6.1.6"),
}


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

    def _ajax(self, action):
        if MODE == "vuln" and action == "fui_delete_all_images":
            self._send(200, "0")
        elif MODE == "vuln" and action == "amm_save_map_api":
            self._send(200, '{"result":"0","message":"Please Enter Valid Google Map Api Key"}')
        else:
            self._send(400, "0")

    def _home(self):
        body = "<html><head><title>lab</title></head><body>"
        if MODE in ("vuln", "empty", "patched"):
            body += ('<link rel="stylesheet" href="/wp-content/plugins/course-booking-system/'
                     'includes/../assets/css/style.css?ver=6.9">')
        if MODE in ("vuln", "empty"):
            key = "mocksearchkey0123456789" if MODE == "vuln" else ""
            body += ('<script>var dpet_params = {"ajax_doc_pro_url":"/wp-admin/admin-ajax.php",'
                     '"nonce":"0123456789","init_index":"","app_ID_Key":"MOCKAPPID1",'
                     '"search_api_key":"%s"};</script>' % key)
        self._send(200, body + "</body></html>")

    def _route(self, form):
        url = urlsplit(self.path)
        path = url.path
        if MODE == "catchall":
            # a server answering every action and every path alike
            if path == "/wp-admin/admin-ajax.php":
                action = (form.get("action") or parse_qs(url.query).get("action") or [""])[0]
                amm = action.startswith("amm_") or form.get("action")
                self._send(200, '{"result":"0","message":"no"}' if amm else "0")
            else:
                self._send(200, CSV_HEADER)
            return
        if path == "/":
            self._home()
        elif path == "/wp-admin/admin-ajax.php":
            self._ajax((form.get("action") or parse_qs(url.query).get("action") or [""])[0])
        elif path == "/wp-content/plugins/course-booking-system/includes/csv-export.php" and MODE != "absent":
            if MODE == "patched":
                self._send(500, '<div class="wp-die-message">Not allowed to access to this ressource.</div>')
            else:
                self._send(200, CSV_HEADER, "text/csv;charset=UTF-8")
        elif path.startswith("/wp-content/plugins/") and path.endswith("/readme.txt") and MODE != "absent":
            entry = PLUGINS.get(path.split("/")[3])
            if entry:
                name, vuln, fixed = entry
                version = fixed if MODE == "patched" else vuln
                self._send(200, "=== %s ===\nStable tag: %s\n" % (name, version), "text/plain")
            else:
                self._send(404, "Not found")
        else:
            self._send(404, "Not found")

    def do_GET(self):
        self._route({})

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self._route(parse_qs(self.rfile.read(length).decode("utf-8", "replace")))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
