#!/usr/bin/env python3
"""GD Rating System 3.6.2 / 3.7 mock. MODE: vuln, patched, blocked, noblock (no rating block), postonly (block on a post, not on the home page), other."""
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")
README = "/wp-content/plugins/gd-rating-system/readme.txt"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _readme(self):
        version = "3.7" if MODE == "patched" else "3.6.2"
        name = "Some Other Plugin" if MODE == "other" else "GD Rating System"
        return self._send(200, "=== %s ===\nVersion: %s\n" % (name, version))

    def _page(self):
        block = ('<script class="gdrts-rating-data" type="application/json">{"item":{"entity":"posts","name":"post",'
                 '"id":19,"item_id":3,"nonce":"a269574a3a"}}</script>')
        return self._send(200, "<html>%s</html>" % ("" if MODE == "noblock" else block), "text/html")

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == README:
            return self._readme()
        args = parse_qs(url.query)
        if args.get("rest_route") == ["/wp/v2/posts"]:
            return self._send(200, '[{"id":19}]', "application/json")
        if url.path == "/" and "p" in args:
            return self._page()
        if url.path == "/":
            if MODE == "postonly":
                return self._send(200, "<html>home</html>", "text/html")
            return self._page()
        self._send(404, "Not found")

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
        if urlsplit(self.path).path != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        req = json.loads(parse_qs(data).get("req", ["{}"])[0])
        if req.get("nonce") != "a269574a3a" or req.get("item") != 3:
            return self._send(200, "-1")
        m = re.search(r"SLEEP\((\d)\)", req.get("method", ""))
        if m and MODE in ("vuln", "other", "postonly"):
            time.sleep(int(m.group(1)))
        self._send(400, '{"status":"error","message":"Invalid rating method processing.","uid":"%s"}' % req.get("uid"), "application/json")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
