#!/usr/bin/env python3
"""WordPress + vcita booking plugin mock for CVE-2024-37262 (reflected XSS on the auth REST route).

VCITA_MODE:
  vuln      4.4.2: the message of the base64 "d" parameter is echoed raw as HTML
  patched   4.4.3: the message is HTML-escaped
  inactive  readme of 4.4.2 present, plugin not active (rest_no_route)
  blocked   readme of 4.4.2 present, REST API refused (403)
  echo      catch-all that reflects the request line, decodes nothing
  subdir    like vuln, installed under /wordpress
"""
import base64
import html
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("VCITA_MODE", "patched")
BASE = "/wordpress" if MODE == "subdir" else ""
VERSION = "4.4.3" if MODE == "patched" else "4.4.2"
README = (
    "=== Online Booking & Scheduling Calendar for WordPress by vcita  ===\n"
    f"Stable tag: {VERSION}\n\n== Changelog ==\n= {VERSION} =\n* release\n"
)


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

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if MODE == "echo":
            return self._send(200, f"<html>You asked for {self.path}</html>")
        if url.path == BASE + "/wp-content/plugins/meeting-scheduler-by-vcita/readme.txt":
            return self._send(200, README, "text/plain")
        if url.path == BASE + "/" and query.get("rest_route") == ["/vcita-wordpress/v1/actions/auth"]:
            if MODE == "inactive":
                return self._send(404, '{"code":"rest_no_route","data":{"status":404}}', "application/json")
            if MODE == "blocked":
                return self._send(403, "Forbidden")
            try:
                data = json.loads(base64.b64decode(query["d"][0]))
                message = str(data["message"])
            except (KeyError, ValueError, TypeError):
                return self._send(200, "")
            return self._send(200, html.escape(message) if MODE == "patched" else message)
        return self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
