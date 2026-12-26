#!/usr/bin/env python3
"""WordPress + REST API TO MiniProgram CVE-2024-8485 mock.

MP_MODE: vuln (4.7.1), plain (no pretty permalinks), norest (route refused, vulnerable readme),
patched (4.7.6: route removed, readme tag still 4.7.1), catchall (500 error everywhere), other.
"""
import json
import os
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("MP_MODE", "patched")
PREFIX = os.environ.get("MP_MODE_PREFIX", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json; charset=UTF-8"):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _json(self, code, obj):
        self._send(code, json.dumps(obj, separators=(",", ":")))

    def _no_route(self):
        self._json(404, {"code": "rest_no_route", "message": "No route was found matching the URL and request method.", "data": {"status": 404}})

    def _target(self):
        """(path below PREFIX, REST route or None, reached through ?rest_route=)"""
        url = urllib.parse.urlsplit(self.path)
        if not url.path.startswith(PREFIX + "/"):
            return "", None, False
        path = url.path[len(PREFIX):]
        route = urllib.parse.parse_qs(url.query).get("rest_route", [None])[0]
        if route is not None:
            return path, route, True
        if path.startswith("/wp-json/") and MODE != "plain":
            return path, path[len("/wp-json"):], False
        return path, None, False

    def do_GET(self):
        path, _, _ = self._target()
        if MODE == "catchall":
            return self._send(500, '{"code":"error","message":"Internal error"}')
        if path == "/wp-content/plugins/rest-api-to-miniprogram/readme.txt" and MODE != "other":
            entry = "= 4.7.6=\n* Fix.\n\n" if MODE == "patched" else ""
            body = "=== REST API TO MiniProgram ===\nStable tag: 4.7.1\n\n== Changelog ==\n\n%s= 4.7.1=\n* Release.\n" % entry
            return self._send(200, body, "text/plain")
        self._no_route()

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = urllib.parse.parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
        _, route, _ = self._target()
        if MODE == "catchall":
            return self._send(500, '{"code":"error","message":"Internal error"}')
        if route != "/watch-life-net/v1/weixin/updateuserinfo" or MODE in ("patched", "other"):
            return self._no_route()
        if MODE == "norest":
            return self._json(401, {"code": "rest_not_logged_in", "message": "Login required.", "data": {"status": 401}})
        if not all(k in form for k in ("openid", "nickname", "avatarUrl")):
            return self._json(400, {"code": "rest_missing_callback_param", "data": {"status": 400}})
        # "no such user", escaped the way WordPress encodes it
        return self._send(500, '{"code":"error","message":"\\u6b64\\u7528\\u6237\\u4e0d\\u5b58\\u5728","data":{"status":500}}')

if __name__ == "__main__":
    serve(Handler, HTTPServer)
