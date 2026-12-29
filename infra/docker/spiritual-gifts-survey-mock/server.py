#!/usr/bin/env python3
"""Spiritual Gifts Survey gifts-email.php and readme, as used by the CVE-2025-0687 test. The probe answers only when the
request keeps the mail guard (blank line in the sender name), so a feed that drops it finds nothing.

MODE: "vuln" or "patched". BEHAVIOR: "noreflect" (probe answers 404, readme only), "other" (readme of another
plugin), "catchall" (every URL answers 200 and echoes the request and its body). PREFIX: site subdirectory.
"""
import base64
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

VULN = os.environ.get("SG_MODE") == "vuln"
BEHAVIOR = os.environ.get("BEHAVIOR", "")
PREFIX = os.environ.get("PREFIX", "")
BASE = PREFIX + "/wp-content/plugins/spiritual-gifts-survey/"
HEAD = "=== Some Other Plugin ===" if BEHAVIOR == "other" else "=== Plugin Name ===\nTags: spiritual gifts, survey"
README = f"{HEAD}\nStable tag: {'0.9.10' if VULN else '0.9.11'}\n"


def probe(form):
    name = form.get("userName", "")
    if "\r\n\r\n" not in name:
        return "mail sent"
    value = form.get("typeTitle0", "")
    if not VULN:
        value = html.escape(value)
    return ("to: , <br /><br />subject: Spiritual Gifts Survey<br /><br />header: From: " + name + " <><br /><br />message: <br />"
            f"<p><div style='display: inline-block; width: 110px'>{value} </div></p>ERROR")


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

    def do_GET(self):
        if BEHAVIOR == "catchall":
            self._send(200, f"<html><body>{self.path}</body></html>")
        elif self.path == BASE + "readme.txt":
            self._send(200, README, "text/plain")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
        if BEHAVIOR == "catchall":
            self._send(200, f"<html><body>{self.path} {body}</body></html>")
        elif self.path == BASE + "gifts-email.php" and BEHAVIOR not in ("noreflect", "other"):
            self._send(200, probe({k: v[0] for k, v in parse_qs(body, keep_blank_values=True).items()}))
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
