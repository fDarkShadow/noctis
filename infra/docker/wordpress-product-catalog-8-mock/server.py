#!/usr/bin/env python3
import os, re, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit, unquote
from mocklib import serve

MODE = os.environ.get("PC8_MODE", "patched")
PREFIX = os.environ.get("MOCK_PREFIX", "")


ACTION = "UpdateCategoryList"
PARAM = "selectedCategory"
NORMAL = "[]"


def injected(value):
    return ('[{"id":"1","subcategory_name":"noc%dtis","subcategory_description":"3",'
            '"subcategory_category":"4","catalog":"5","position":"6"}]' % value)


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

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("utf-8", "replace")
        form = {k: v[0] for k, v in parse_qs(body).items()}
        if MODE == "echo":
            return self._send(200, "<pre>" + unquote(body) + "</pre>")
        if urlsplit(self.path).path != PREFIX + "/wp-admin/admin-ajax.php" or form.get("action") != ACTION:
            return self._send(400, "0")
        value = form.get(PARAM, "")
        found = re.search(r"(\d+)\*(\d+)", value)
        if MODE == "vuln" and "UNION SELECT" in value and found:
            return self._send(200, injected(int(found.group(1)) * int(found.group(2))))
        self._send(200, NORMAL)

    def do_GET(self):
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
