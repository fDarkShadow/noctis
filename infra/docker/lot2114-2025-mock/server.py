#!/usr/bin/env python3
"""Mock for the avideo, greaterwms, jmb0150 and database-toolset feeds (LOT2114_APP).

Modes (LOT2114_MODE): vuln, patched, catchall. database-toolset also has
"nodir" (affected version, no backup directory); jmb0150 also has "login" and "redirect"
(/HOME.php shows a login form or bounces to it).
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

APP = os.environ.get("LOT2114_APP", "avideo")
MODE = os.environ.get("LOT2114_MODE", os.environ.get("LOT2114_BUILD", "patched"))
OPENID = "3a6360ebbbea348042658934ad1bee24"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code, obj):
        self._send(code, json.dumps(obj, separators=(",", ":")), "application/json")

    def do_GET(self):
        url = urlsplit(self.path)
        getattr(self, "_" + APP.replace("-", "_"))(url.path, parse_qs(url.query, keep_blank_values=True))

    def _avideo(self, path, query):
        if MODE == "catchall":
            return self._send(200, "<html><body>This media is not an image, type=[]</body></html>")
        if path != "/plugin/ImageGallery/delete.json.php":
            return self._send(404, "Not found")
        msg = "This media is not an image, type=[]" if MODE == "vuln" else "You must be logged in to delete images"
        self._json(403, {"error": True, "msg": msg, "forbiddenPage": True})

    def _greaterwms(self, path, query):
        staff = {"count": 1, "results": [{"staff_name": "Aaron", "staff_type": "Inbound", "check_code": 1234}]}
        if MODE == "catchall":
            return self._json(200, {"results": [{"warehouse_name": "x", "openid": OPENID, "staff_name": "x", "check_code": 1}]})
        if path == "/warehouse/multiple/":
            if MODE == "patched":
                return self._json(200, {"detail": "Please Add Token To Your Request Headers", "status_code": 500})
            return self._json(200, {"count": 1, "results": [{"id": 1, "warehouse_name": "Center Warehouse", "openid": OPENID}]})
        if path == "/staff/":
            token = self.headers.get("token")
            if MODE == "vuln" and token == OPENID:
                return self._json(200, staff)
            return self._json(200, {"detail": "User Does Not Exists", "status_code": 500})
        self._send(404, "Not found")

    def _jmb0150(self, path, query):
        login = '<html><body><form><input name="id"><input type="password" name="pw"></form></body></html>'
        if MODE == "catchall":
            return self._send(200, '<html><body>{"admin_user_id":"a","admin_user_pw":"b"}</body></html>')
        if path == "/LOGIN_DB.php":
            if MODE == "patched":
                return self._send(403, "Forbidden")
            return self._json(200, {"admin_user_id": "mockadmin", "admin_user_pw": "mockpw",
                                    "guest_user_id": "mockguest", "guest_user_pw": "mockguest"})
        if path == "/HOME.php":
            if MODE == "vuln":
                return self._send(200, '<html><body><h1>Device administration</h1><form><input name="frequency"></form></body></html>')
            if MODE == "redirect":
                return self._send(200, "<html><script>window.location.href='index.php';</script></html>")
            return self._send(200, login)
        self._send(404, "Not found")

    def _database_toolset(self, path, query):
        deleted = ("Location", "/wp-admin/admin.php?page=database-toolset-table&action=deleted")
        if MODE == "catchall":
            return self._send(302, "", headers=[deleted])
        if path == "/wp-content/plugins/database-toolset/README.txt":
            version = "1.8.5" if MODE == "patched" else "1.8.3"
            return self._send(200, f"=== Database Toolset ===\nStable tag: {version}\n", "text/plain")
        if path == "/":
            if MODE == "vuln" and query.get("action") == ["remove"] and query.get("backup") == [""]:
                return self._send(302, "", headers=[deleted])
            return self._send(200, "<html><body>WordPress</body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
