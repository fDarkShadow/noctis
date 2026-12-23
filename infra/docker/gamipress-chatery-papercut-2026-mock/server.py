#!/usr/bin/env python3
"""Mock for GamiPress, ProfilePress, Chatery WhatsApp API and PaperCut NG (lot 584)."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("MOCK584_MODE", "patched") == "vuln"
OTHER = os.environ.get("MOCK584_OTHER") == "1"
CATCHALL = os.environ.get("MOCK584_CATCHALL") == "1"
NOPROBE = os.environ.get("MOCK584_NOPROBE") == "1"

# slug: (readme first line, vulnerable release, fixed release)
PLUGINS = {
    "gamipress": ("\ufeff=== GamiPress - Gamification plugin to reward points, badges & ranks ===", "8.1.8", "8.2.0"),
    "wp-user-avatar": ("=== ProfilePress - Paid Membership, User Registration & Login Form ===", "4.18.1", "4.18.2"),
}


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

    def _json(self, code, data):
        self._send(code, json.dumps(data, separators=(",", ":")), "application/json")

    def do_GET(self):
        url = urlsplit(self.path)
        path, query = url.path, parse_qs(url.query)
        if CATCHALL:
            return self._send(200, "<html><body>Welcome</body></html>")
        if OTHER:
            if path.endswith("/readme.txt"):
                return self._send(200, "=== Some Other Plugin ===\nStable tag: 1.0.0\n", "text/plain")
            if path == "/api-docs.json":
                return self._json(200, {"info": {"title": "Another API"}})
            if path == "/api/websocket/stats":
                return self._json(200, {"success": True, "data": {"totalConnections": 0, "sessionRooms": {}}})
            return self._send(404, "Not found")
        for slug, (title, old, new) in PLUGINS.items():
            if path == f"/wp-content/plugins/{slug}/readme.txt":
                return self._send(200, f"{title}\r\nStable tag: {old if VULN else new}\r\n", "text/plain")

        # Chatery
        if path == "/api-docs.json":
            return self._json(200, {"openapi": "3.0.0", "info": {"title": "Chatery WhatsApp API", "version": "1.0.0"}})
        if path == "/api/websocket/stats":
            if VULN:
                return self._json(200, {"success": True, "data": {"totalConnections": 1, "sessionRooms": {"mock": 1}}})
            return self._json(401, {"success": False, "message": "Unauthorized"})

        # PaperCut
        if path == "/app" and query.get("service") == ["page/Error"]:
            release = "24.1.9 (Build 73376)" if VULN else "24.1.10 (Build 76611)"
            return self._send(200, "<html><body id=\"loginBody\"><b>Version Details:</b><br />\n"
                                   f"<div>\nPaperCut NG  {release} </div></body></html>")

        # GamiPress
        if NOPROBE:
            return self._send(404, "Not found")
        route = query.get("rest_route", [""])[0]
        if path == "/" and route == "/wp/v2":
            return self._json(200, {"namespace": "wp/v2", "routes": {"/wp/v2/gamipress-posts": {}}})
        if path == "/" and route == "/wp/v2/gamipress-posts":
            if VULN or query.get("context") != ["edit"]:
                return self._json(200, [])
            return self._json(401, {"code": "rest_forbidden_context", "data": {"status": 401}})
        if path == "/":
            return self._send(200, '<script>var gamipress = {"ajaxurl":"\\/wp-admin\\/admin-ajax.php",'
                                   '"nonce":"0a1b2c3d4e","achievement_fields":["id"]};</script>')
        return self._send(404, "Not found")

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1"))
        get = lambda k: form.get(k, [""])[0]
        if CATCHALL:
            return self._send(200, "<html><body>Welcome</body></html>")
        if OTHER or NOPROBE or self.path != "/wp-admin/admin-ajax.php" or get("action") != "gamipress_get_user_earnings":
            return self._send(400, "0")
        if get("nonce") != "0a1b2c3d4e":
            return self._send(403, "-1")
        if not VULN:
            return self._json(403, {"success": False, "data": "You are not allowed to view user earnings."})
        uid = get("user_id")
        return self._json(200, {"success": True, "data": '<div class="gamipress-earnings">'
                                f'<input type="hidden" name="user_id" value="{uid}"></div>'})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
