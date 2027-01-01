#!/usr/bin/env python3
"""Mock of four WordPress plugins: MyD Delivery, Hype (pico), Flowbox and DELUCKS SEO.

LOT_PRODUCT: myd | pico | flowbox | delucks
LOT_STATE:   vuln | patched | catchall (answers everything alike) | readme (DELUCKS without the comment)
             | inactive (Flowbox tables dropped) | warning (Hype reply preceded by a PHP warning)
LOT_PREFIX:  subdirectory WordPress is installed in, e.g. /blog
"""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("LOT_PRODUCT", "myd")
STATE = os.environ.get("LOT_STATE", "patched")
PREFIX = os.environ.get("LOT_PREFIX", "")
FORBIDDEN = {"code": "rest_forbidden", "message": "Sorry, you are not allowed to do that.", "data": {"status": 401}}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        if isinstance(body, dict):
            body, ct = json.dumps(body), "application/json; charset=UTF-8"
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _handle(self):
        data = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        url = urlsplit(self.path)
        if not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path, query = url.path[len(PREFIX):], parse_qs(url.query)
        getattr(self, "_" + PRODUCT)(path, query, data)

    def _myd(self, path, query, data):
        if STATE == "catchall":
            return self._send(200, {"success": True, "data": {"status": ""}})
        if path != "/" or query.get("rest_route") != ["/myd-delivery/v1/order"] or self.command != "GET":
            return self._send(404, "Not found")
        if "fields" not in query or "hash" not in query:
            return self._send(400, {"code": "rest_missing_callback_param", "message": "Missing parameter(s): fields, hash",
                                    "data": {"status": 400, "params": ["fields", "hash"]}})
        if STATE != "vuln":
            return self._send(401, FORBIDDEN)
        self._send(200, {"success": True, "data": {"status": ""}})

    def _pico(self, path, query, data):
        if STATE == "catchall":
            return self._send(200, data)
        if path != "/" or query.get("rest_route") != ["/pico/v1/check"] or self.command != "POST":
            return self._send(404, "Not found")
        form = parse_qs(data)
        if "publisher_id" not in form or "key" not in form:
            return self._send(400, {"code": "rest_missing_callback_param", "data": {"status": 400}})
        if STATE not in ("vuln", "warning"):
            return self._send(401, FORBIDDEN)
        reply = json.dumps({"endpoints": {"api": "https://api.pico.tools", "rest": "http://mock/wp-json/"},
                         "versions": {"plugin": "1.0.5", "widget": "01.01.27.17.54", "wp": "6.9"},
                         "active_plugins": ["pico", "akismet"], "taxonomies": ["category"],
                         "url": "http://mock", "connected": False})
        if STATE == "warning":
            reply = "<br />\n<b>Warning</b>:  Trying to access array offset on value of type null<br />\n" + reply
        self._send(200, reply, "application/json; charset=UTF-8")

    def _flowbox(self, path, query, data):
        if STATE == "catchall":
            return self._send(200, data)
        if path != "/wp-content/plugins/flowbox/includes/crud.php" or self.command != "POST":
            return self._send(404, "Not found")
        if STATE not in ("vuln", "inactive"):
            return self._send(403, "Forbidden")
        form = parse_qs(data)
        if form.get("type") != ["update"] or form.get("data[userflowid]") != ["-1"]:
            return self._send(200, "")
        out = "array(%d) {\n" % sum(k.startswith("data[") for k in form)
        for key, value in form.items():
            m = re.fullmatch(r"data\[(\w+)\]", key)
            if m:
                out += '  ["%s"]=>\n  string(%d) "%s"\n' % (m.group(1), len(value[0]), value[0])
        self._send(200, out + ("}\nQuery  :: query2 " if STATE == "inactive" else "}\nQuery 0 :: query2 0"))

    def _delucks(self, path, query, data):
        version = "2.6.0" if STATE == "patched" else "2.5.9"
        if self.command != "GET":
            return self._send(404, "Not found")
        if path == "/":
            comment = "" if STATE == "readme" else (
                "\n\n<!-- Optimized by DELUCKS SEO Plugin for WordPress Version: %s -->\n\n" % version)
            return self._send(200, "<html><head><title>Blog</title>%s</head><body></body></html>" % comment)
        if path == "/wp-content/plugins/delucks-seo/readme.txt":
            return self._send(200, "=== DELUCKS SEO ===\nStable tag: 2.5.8\n\n== Changelog ==\n= %s =\n* notes\n\n"
                                   "= 2.5.8 =\n* notes\n" % version, "text/plain")
        self._send(404, "Not found")

    do_GET = do_POST = _handle


if __name__ == "__main__":
    serve(Handler, HTTPServer)
