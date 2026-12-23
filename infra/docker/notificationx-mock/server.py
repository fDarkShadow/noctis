#!/usr/bin/env python3
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
import hashlib
import json
from urllib.parse import parse_qs, urlparse

from mocklib import serve

VULN = os.environ.get("NOTIFICATIONX_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")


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

    def do_GET(self):
        query = parse_qs(urlparse(self.path).query)
        route = query.get("rest_route", [""])[0]
        home = "http://blog.example.test"
        if route == "/":
            names = ["wp/v2"] if VARIANT == "absent" else ["wp/v2", "notificationx/v1"]
            return self._send(200, json.dumps({"home": home, "namespaces": names}, separators=(",", ":")).replace("/", "\\/"), "application/json")
        if route != "/notificationx/v1/notification/1" or VARIANT == "absent":
            return self._send(404, "{}", "application/json")
        if not VULN:
            return self._send(400, '{"code":"rest_invalid_type","message":"id is not of type integer."}', "application/json")
        if query.get("api_key", [""])[0] != hashlib.md5(home.encode()).hexdigest():
            return self._send(401, '{"success":false,"data":{"message":"Error: API Key Invalid!"}}', "application/json")
        sql = query.get("id[1]", [""])[0]
        # "always": a server answering true to anything, the false clause must catch it.
        if VARIANT == "always":
            return self._send(200, "true", "application/json")
        width = 10 if VARIANT == "old" else 11
        m = re.fullmatch(r"-1 UNION SELECT ((?:NULL,)*NULL) FROM DUAL WHERE (\d+)\*(\d+)=(\d+)", sql)
        if m and m[1].count("NULL") == width and int(m[2]) * int(m[3]) == int(m[4]):
            return self._send(200, "true", "application/json")
        self._send(401, '{"success":false,"data":{"message":"There is no notification created with this id:Array"}}', "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
