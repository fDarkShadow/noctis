#!/usr/bin/env python3
"""Easy Form Builder mock for CVE-2026-13439.

vuln    : 4.0.11 readme, short recovery token looked up (200 success:false)
patched : 4.0.12 readme, short token rejected with 400
norest  : 4.0.11 readme, REST API closed (version-only finding)
other   : WordPress without the plugin, every unknown path answers the home page
CVE-2025-54678 (tracking page + confirmation code route):
sqli       : 3.8.15 readme, UNION row echoed
sqlifixed  : 3.8.16 readme, confirmation code bound (not found)
sqlinopage : 3.8.15 readme, no tracking page (version-only finding)
sqliecho   : 3.8.16 readme, the route echoes the request body back
CVE-2025-67577 (public REST routes without authorization):
authz        : 3.8.20 readme, the confirmation code route answers an anonymous request
authznoreadme: same without a readme
authzfixed   : 3.8.21 readme, the route refuses a request without X-WP-Nonce (403)
authzback    : 3.8.20 readme, route refused (fix backported)
authzold     : 3.8.20 readme, REST API closed (version-only finding)
authzlate    : 4.3.1 readme, route refused
"""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("EFB_MODE", "patched")
VERSION = "4.0.12" if MODE == "patched" else "4.0.11"
VERSION = {"sqli": "3.8.15", "sqlifixed": "3.8.16", "sqlinopage": "3.8.15", "sqliecho": "3.8.16"}.get(MODE, VERSION)
VERSION = {"authz": "3.8.20", "authzfixed": "3.8.21", "authzback": "3.8.20", "authzold": "3.8.20",
           "authzlate": "4.3.1"}.get(MODE, VERSION)
AUTHZ_REFUSED = {"authzfixed": "rest_forbidden", "authzback": "rest_forbidden", "authzlate": "efb_nonce_missing"}
SQLI_PAGE = MODE in ("sqli", "sqlifixed", "sqliecho")
SID = "261224120000abcdef012"
README = (f"=== Easy Form Builder by WhiteStudio — Drag & Drop Form Builder ===\n"
          f"Stable tag: {VERSION}\n")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        if not isinstance(body, str):
            body = json.dumps(body)
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = unquote(self.path)
        if MODE == "other":
            return self._send(200, "<html><title>Just another WordPress site</title></html>", "text/html")
        if path == "/wp-content/plugins/easy-form-builder/readme.txt" and MODE != "authznoreadme":
            return self._send(200, README, "text/plain")
        if SQLI_PAGE and path.startswith("/?rest_route=/wp/v2/pages&search=confirmation_code_finder"):
            return self._send(200, [{"id": 7}])
        if SQLI_PAGE and path == "/?page_id=7":
            return self._send(200, f'<script>var ajax_object_efm = {{"ajax_url":"x","sid":"{SID}"}};</script>', "text/html")
        if path == "/?rest_route=/Emsfb/v1/nonce/refresh" and MODE != "norest":
            return self._send(200, {"nonce": "0123456789"})
        self._send(404, "Not found", "text/plain")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        path = unquote(self.path)
        if SQLI_PAGE and path == "/?rest_route=/Emsfb/v1/forms/response/get":
            return self._track(body)
        if MODE.startswith("authz") and path == "/?rest_route=/Emsfb/v1/forms/response/get":
            return self._authz()
        if path == "/?rest_route=/Emsfb/v1/forms/recovery/efb_set_password" and MODE in ("vuln", "patched"):
            refused = {"success": False, "data": "Error! Please try again later."}
            return self._send(200 if MODE == "vuln" else 400, refused)
        self._send(404, "Not found", "text/plain")

    def _authz(self):
        code = AUTHZ_REFUSED.get(MODE)
        if code and "X-WP-Nonce" not in self.headers:
            return self._send(403, {"code": code, "message": "X-WP-Nonce header is missing", "data": {"status": 403}})
        if MODE in ("authz", "authznoreadme"):
            m = "Something went wrong. Please refresh the page and try again.<br>Error Code: 403"
            return self._send(200, {"success": True, "data": {"success": False, "m": m}})
        self._send(404, {"code": "rest_no_route", "message": "No route was found"})

    def _track(self, body):
        if MODE == "sqliecho":
            return self._send(200, body)
        try:
            data = json.loads(body)
        except ValueError:
            return self._send(400, {"code": "rest_invalid_json"})
        hit = re.search(r"' UNION SELECT 0x5b5d,0,(\d+)\*(\d+),1#$", data.get("value", ""))
        if MODE == "sqli" and data.get("sid") == SID and hit:
            row = {"content": "[]", "msg_id": "0", "track": str(int(hit[1]) * int(hit[2])), "date": "1"}
            return self._send(200, {"success": True, "data": {"success": True, "value": row, "content": []}})
        self._send(200, {"success": True, "data": {"success": False, "m": "Confirmation code not found"}})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
