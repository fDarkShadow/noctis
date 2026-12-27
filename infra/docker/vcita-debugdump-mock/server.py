#!/usr/bin/env python3
"""WordPress + vcita booking plugin mock for CVE-2024-47638 (debug dump of the POST body on the auth REST route).

VCITA_MODE:
  vuln      4.4.6: with WPSHD_DEBUG=true the POST body is printed print_r style, as application/json
  patched   4.5: the body only goes to the PHP log, the response is empty
  inactive  readme of 4.4.6 present, plugin not active (rest_no_route)
  blocked   readme of 4.4.6 present, REST API refused (403)
  echo      catch-all that reflects the request line and the body, without the plugin's debug dump
  subdir    like vuln, installed under /wordpress
  silent    4.2.4: the route answers but prints nothing
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("VCITA_MODE", "patched")
BASE = "/wordpress" if MODE == "subdir" else ""
VERSION = {"patched": "4.5", "silent": "4.2.4"}.get(MODE, "4.4.6")
README = (
    "=== Online Booking & Scheduling Calendar for WordPress by vcita  ===\n"
    f"Stable tag: {VERSION}\n\n== Changelog ==\n= {VERSION} =\n* release\n"
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _route(self, body):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if MODE == "echo":
            return self._send(200, f"<html>You asked for {self.path} with {body}</html>", "text/html")
        if url.path == BASE + "/wp-content/plugins/meeting-scheduler-by-vcita/readme.txt":
            return self._send(200, README, "text/plain")
        if url.path != BASE + "/" or query.get("rest_route") != ["/vcita-wordpress/v1/actions/auth"]:
            return self._send(404, "Not found", "text/plain")
        if MODE == "inactive":
            return self._send(404, '{"code":"rest_no_route","data":{"status":404}}')
        if MODE == "blocked":
            return self._send(403, "Forbidden", "text/html")
        if MODE in ("patched", "silent") or self.command != "POST" or query.get("WPSHD_DEBUG") != ["true"]:
            return self._send(200, "")
        try:
            data = json.loads(body)
            dump = "".join(f"    [{k}] => {'' if v is False else v}\n" for k, v in data.items())
        except (ValueError, AttributeError):
            dump = ""
        return self._send(200, f"Printing request body:\nArray\n(\n{dump})\n")

    def do_GET(self):
        self._route("")

    def do_POST(self):
        self._route(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("utf-8", "replace"))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
