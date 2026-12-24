#!/usr/bin/env python3
"""UNA CMS mock (CVE-2025-66571). UNA_MODE: vuln (profile_id unserialized: a serialized Closure throws) / patched
(json_decode, same refusal for every value) / legacy (9.0: reads
acl_level_id only and answers the refusal as plain text) / waf (500 on any serialized object) / catchall (500 on every POST)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("UNA_MODE", "patched")
REFUSAL = """{"code":1,"msg":"Not logged in users can't 'Set membership level'."}"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send(self, code, body, ct="text/html; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1"))
        url = urlsplit(self.path)
        if MODE == "catchall":
            return self.send(500, "")
        if url.path != "/menu.php" or parse_qs(url.query).get("o") != ["sys_set_acl_level"]:
            return self.send(404, "Not found")
        value = form.get("profile_id", [""])[0]
        if MODE == "waf" and value.startswith("O:"):
            return self.send(500, "")
        if MODE == "vuln" and value.startswith('O:7:"Closure"'):
            return self.send(500, "")
        level = "acl_level_id" if MODE == "legacy" else "level_id"
        if level not in form:
            return self.send(200, "<div class=\"bx-menu\"></div>")
        if MODE == "legacy" and value.startswith('O:7:"Closure"'):
            return self.send(500, "")
        if self.headers.get("X-Requested-With") != "XMLHttpRequest":
            return self.send(200, "")
        if MODE == "legacy":
            return self.send(200, "Not logged in users can't 'Set membership level'.")
        self.send(200, REFUSAL, "application/json; charset=utf-8")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
