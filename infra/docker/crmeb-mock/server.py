#!/usr/bin/env python3
"""CRMEB public API mock: basic_config, image_base64 and store_list.

CRMEB_MODE: vuln, patched, catchall (returns /etc/passwd for any image and echoes latitude).
CRMEB_SITE: the site_url setting (default http://shop.noctis.test).
"""
import base64
import json
import os
import posixpath
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("CRMEB_MODE", "patched")
SITE = os.environ.get("CRMEB_SITE", "http://shop.noctis.test")
PASSWD = b"root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"


def read_image(url):
    url = url.replace("https", "http")
    parts = urlsplit(url)
    if MODE == "catchall":
        return PASSWD
    if f"{parts.scheme}://{parts.hostname}" != SITE:
        return None
    if MODE == "patched" and ".." in parts.path:
        return None
    path = posixpath.normpath("/var/www/public/" + parts.path[1:])
    return PASSWD if path == "/etc/passwd" else None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, obj):
        body = json.dumps(obj, separators=(",", ":")).replace("/", "\\/").encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        if parts.path == "/api/basic_config":
            return self._send({"status": 200, "msg": "success", "data": {
                "site_url": SITE, "wap_login_logo": SITE + "/statics/system_images/login_logo.jpeg"}})
        if parts.path == "/api/store_list":
            lat = parse_qs(parts.query).get("latitude", [""])[0]
            found = re.search(r"extractvalue\(1,concat\(0x7e,0x([0-9a-f]+),(\d+)\*(\d+)\)\)", lat)
            if MODE == "vuln" and found:
                word = bytes.fromhex(found[1]).decode()
                value = int(found[2]) * int(found[3])
                return self._send({"status": 400, "msg": "SQLSTATE[HY000]: General error: 1105 XPATH "
                                   f"syntax error: '~{word}{value}'", "data": []})
            data = {"list": [], "tengxun_map_key": ""}
            if MODE == "catchall":
                data["echo"] = lat
            return self._send({"status": 200, "msg": "success", "data": data})
        self._send({"status": 404, "msg": "not found"})

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")
        if self.path != "/api/image_base64":
            return self._send({"status": 404, "msg": "not found"})
        url = parse_qs(raw).get("image", [""])[0]
        if MODE != "catchall" and urlsplit(url).hostname != self.headers.get("Host", ""):
            return self._send({"status": 200, "msg": "success", "data": {"code": False, "image": False}})
        content = read_image(url)
        image = "data:image/jpeg;base64," + base64.b64encode(content).decode() if content else False
        self._send({"status": 200, "msg": "success", "data": {"code": False, "image": image}})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
