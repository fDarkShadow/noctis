#!/usr/bin/env python3
"""WordPress admin-ajax.php with the Sneeit Framework compact menu action (CVE-2026-106125).

SNEEIT_MODE: vuln (8.7), patched (8.8: empty reply without a registered menu location), absent (action not registered),
echo (sends the request body back), vuln83 (8.3, article pagination action calls the named function,
CVE-2025-6389).
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlencode

from mocklib import serve

MODE = os.environ.get("SNEEIT_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(404, "Not found")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        form = {k: v[0] for k, v in parse_qs(raw).items()}
        if self.path != "/wp-admin/admin-ajax.php":
            self._send(404, "Not found")
        elif MODE == "echo":
            self._send(200, raw + " " + json.dumps(form))
        elif form.get("action") == "sneeit_articles_pagination" and MODE != "absent":
            if MODE == "vuln83" and form.get("callback") == "print_r":
                args = json.loads(form.get("args") or "{}")
                self._send(200, "Array\n(\n%s)\n" % "".join("    [%s] => %s\n" % kv for kv in args.items()))
            else:
                self._send(200, "")
        elif MODE == "absent" or form.get("action") != "sneeit_compact_menu_mega_content":
            self._send(400, "0")
        elif MODE == "patched" or form.get("callback") != "http_build_query":
            self._send(200, "")
        else:
            args = json.loads(form.get("args") or "{}")
            args["block_id"] = "sneeit-menu-mega-content-%s" % args.get("item_id")
            self._send(200, urlencode(args))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
