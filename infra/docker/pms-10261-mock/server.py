#!/usr/bin/env python3
"""Paid Member Subscriptions Divi AJAX mock (CVE-2024-10261).

PMS_MODE
  vuln     2.13.0: the anonymous AJAX action renders the injected [caption] shortcode
  hidden   2.13.0 whose action is blocked: only readme.txt answers
  patched  2.13.1: the action is refused as WordPress refuses an unknown one
  echo     repeats the request body, no plugin"""
import os
import json
import re
from urllib.parse import parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("PMS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")

    def do_GET(self):
        if MODE not in ("other", "echo") and self.path == "/wp-content/plugins/paid-member-subscriptions/readme.txt":
            version = "2.13.1" if MODE.startswith("patched") else "2.13.0"
            self._send(200, "=== Paid Membership Subscriptions ===\nContributors: mock\nStable tag: " + version + "\n", "text/plain")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        body = self._body()
        if MODE == "echo":
            self._send(200, "pms-divi-editor-container " + body + " " + parse_qs(body).get("redirect_url", [""])[0])
            return
        if self.path != "/wp-admin/admin-ajax.php":
            self._send(404, "Not found")
            return
        form = parse_qs(body)
        found = re.fullmatch(r"x\]\[caption width=1 caption=(\w+)\]z\[/caption\]", form.get("redirect_url", [""])[0])
        if MODE == "vuln" and form.get("action") == ["pms_divi_extension_ajax"] and form.get("form_type") == ["rp"] and found:
            html = '<div class="pms-divi-editor-container">\n<form></form><figure class="wp-caption alignnone">z<figcaption class="wp-caption-text">' + found.group(1) + "</figcaption></figure></div>"
            self._send(200, json.dumps(html).replace("</", "<\\/"), "application/json")
        else:
            self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
