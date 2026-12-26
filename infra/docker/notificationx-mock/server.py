#!/usr/bin/env python3
import os
import re
import time
from http.server import BaseHTTPRequestHandler, HTTPServer, ThreadingHTTPServer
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

    # CVE-2024-1698: the analytics route. 2.8.2 passes `type` to the UPDATE as a column name.
    def do_POST(self):
        query = parse_qs(urlparse(self.path).query)
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1"))
        if query.get("rest_route", [""])[0] != "/notificationx/v1/analytics" or VARIANT == "absent":
            return self._send(404, '{"code":"rest_no_route"}', "application/json")
        m = re.fullmatch(r"clicks` = IF\((\d+)\*(\d+)=(\d+),SLEEP\((\d+)\),0\) \+ `clicks", form.get("type", [""])[0])
        if VARIANT == "slow" and form.get("type", [""])[0] != "views":
            time.sleep(3)
        elif VULN and m and int(m[1]) * int(m[2]) == int(m[3]):
            time.sleep(int(m[4]))
        self._send(200, '{"success":true}', "application/json")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
