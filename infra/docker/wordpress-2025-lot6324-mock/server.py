#!/usr/bin/env python3
"""WordPress mock for lot 6324 (WDV One Page Docs, designthemes Reservation, Simply Schedule
Appointments, Ovatheme Events Manager, AI Engine).

LOT_MODE: vuln | patched
PRODUCT:  wdv | dtres | ssa | ova | aiengine
VARIANT:  "", subdir (under /blog), other (another plugin), catchall (every REST call answers [] /
          success), refused (patched code behind an old readme), silent (route gives no answer),
          theme / assets (no readme), fixedsilent (fixed release, route gives no answer),
          plain (AI Engine under plain permalinks), noreadme (under /blog with the readme blocked)
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("PRODUCT", "")
VARIANT = os.environ.get("VARIANT", "")
BASE = "/blog" if VARIANT in ("subdir", "noreadme") else ""
NONCE = "a1b2c3d4e5"

SLUGS = {
    "wdv": ("wdv-one-page-docs", "WDV One Page Docs", "trunk", "trunk"),
    "dtres": ("dt-reservation-plugin", "DesignThemes Reservation Plugin", "1.7", "1.8"),
    "ssa": ("simply-schedule-appointments", "Appointment Booking Calendar - Simply Schedule Appointments", "1.6.9.15", "1.6.9.17"),
    "ova": ("ova-events-manager", "Ovatheme Events Manager", "1.8.6", "1.8.7"),
    "aiengine": ("ai-engine", "AI Engine - The Chatbot and AI Framework", "2.9.5", "2.9.6"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        if not isinstance(body, str):
            body = json.dumps(body, separators=(",", ":"))
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _missing(self):
        self._send(404, {"code": "rest_no_route", "data": {"status": 404}})

    def _forbidden(self):
        self._send(401, {"code": "rest_forbidden", "message": "Sorry, you are not allowed to do that.", "data": {"status": 401}})

    def _route(self):
        url = urlsplit(self.path)
        if not url.path.startswith(BASE + "/"):
            return None, None
        path = url.path[len(BASE):]
        return path, parse_qs(url.query).get("rest_route", [""])[0]

    def do_GET(self):
        path, route = self._route()
        if path is None or PRODUCT not in SLUGS:
            return self._missing()
        slug, name, old, new = SLUGS[PRODUCT]
        version = old if VULN or VARIANT in ("refused", "silent") else new
        if VARIANT == "other":
            slug_served, name = slug, "Another Plugin"
        else:
            slug_served = slug
        if path == f"/wp-content/plugins/{slug_served}/readme.txt" and VARIANT not in ("theme", "assets", "catchall", "noreadme"):
            return self._send(200, f"=== {name} ===\nContributors: noctis\nStable tag: {version}\n\nSample readme.\n", "text/plain")
        if VARIANT == "catchall" and route:
            return self._send(200, "[]")
        if path == "/" and not route:
            if VARIANT == "theme":
                return self._send(200, '<link href="/wp-content/plugins/ova-events-manager/assets/frontend.css?ver=6.8">', "text/html")
            if VARIANT == "assets":
                return self._send(200, f'<link href="/wp-content/plugins/{slug}/css/reservation.css?ver={version}">', "text/html")
            return self._send(200, "<html><body>WordPress</body></html>", "text/html")
        if PRODUCT == "ova" and VARIANT == "theme" and path == "/wp-content/themes/em4u/style.css":
            return self._send(200, f"/*\nTheme Name: EM4U\nVersion: {'1.8.6' if VULN else '1.8.7'}\n*/\n", "text/css")
        if PRODUCT == "wdv" and VARIANT == "other" and route:
            return self._send(200, {"namespace": "another-plugin/v1", "routes": {"/another-plugin/v1/shortcodes": {}}})
        if PRODUCT == "wdv" and VARIANT != "other":
            if route == "/wdv-one-page-docs/v1":
                return self._send(200, {"namespace": "wdv-one-page-docs/v1", "routes": {"/wdv-one-page-docs/v1/wdvshortcodes": {}}})
            if route == "/wdv-one-page-docs/v1/wdvshortcodes":
                if not VULN:
                    return self._forbidden()
                return self._send(200, [{"id": "1", "title": "Guide", "shortcode": "[wdvdoc id=1]"}])
        if PRODUCT == "ssa" and VARIANT != "other" and route == "/ssa/v1/embed-inner-admin":
            if VARIANT in ("silent", "fixedsilent"):
                return self._send(503, "Service unavailable", "text/plain")
            if not VULN:
                return self._forbidden()
            return self._send(200, '<html><body><div id="ssa-admin-app"></div><script>var ssa = {"api":{"prefix":"wp-json"}};</script></body></html>', "text/html")
        return self._missing()

    def do_POST(self):
        path, route = self._route()
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length)
        if path is None or PRODUCT != "aiengine" or VARIANT == "other":
            return self._missing()
        if VARIANT == "catchall":
            return self._send(200, {"success": True})
        if VARIANT == "plain":
            path = route if path == "/index.php" else None
        elif path.startswith("/wp-json/"):
            path = path[len("/wp-json"):]
        else:
            path = None
        if path == "/mwai/v1/start_session":
            return self._send(200, {"success": True, "sessionId": "6b333ff1b1d65", "restNonce": NONCE})
        if path == "/mwai-ui/v1/files/delete":
            if VARIANT in ("silent", "fixedsilent"):
                return self._send(503, "Service unavailable", "text/plain")
            if self.headers.get("X-WP-Nonce") != NONCE:
                return self._forbidden()
            try:
                files = json.loads(body or b"{}").get("files")
            except ValueError:
                files = None
            if files != ["0"]:
                return self._send(400, {"success": False, "message": "unexpected probe"})
            if not VULN:
                return self._send(403, {"success": False, "message": "No authorized files to delete"})
            return self._send(200, {"success": True})
        return self._missing()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
