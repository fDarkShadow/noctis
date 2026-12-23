#!/usr/bin/env python3
"""Discourse CVE-2026-26265: home page, /site.json and /directory_items.json.

DISCOURSE_NOVALUE=1: no listed user filled the private field. DISCOURSE_OTHER=1: another forum.
DISCOURSE_VERSION overrides the announced version."""
import os
import json
from urllib.parse import parse_qs, urlparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

VULN = os.environ.get("DISCOURSE_MODE", "patched") == "vuln"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlparse(self.path)
        if os.environ.get("DISCOURSE_OTHER") == "1":
            return self._send(200, '<meta name="generator" content="Flarum 1.8.0">', "text/html")
        version = os.environ.get("DISCOURSE_VERSION", "2026.1.0" if VULN else "2026.1.1")
        if url.path == "/":
            return self._send(200, f'<html><head><meta name="generator" content="Discourse {version} - https://github.com/discourse/discourse version abc"></head></html>', "text/html")
        fields = [
            {"id": 1, "name": "Website", "field_type": "text", "editable": True, "show_on_profile": True, "show_on_user_card": False},
            {"id": 2, "name": "Phone", "field_type": "text", "editable": True, "show_on_profile": False, "show_on_user_card": False},
        ]
        if url.path == "/site.json":
            return self._send(200, json.dumps({"default_archetype": "regular", "user_fields": fields}, separators=(",", ":")), "application/json")
        if url.path == "/directory_items.json":
            asked = [int(x) for x in parse_qs(url.query).get("user_field_ids", [""])[0].split("|") if x.isdigit()]
            if not VULN:
                asked = [x for x in asked if x == 1]
            values = {1: "https://example.org"}
            if os.environ.get("DISCOURSE_NOVALUE") != "1":
                values[2] = "000-0000"
            user = {"id": 5, "username": "member"}
            if asked:
                user["user_fields"] = {str(i): {"value": [values[i]], "searchable": False} for i in sorted(asked) if i in values}
            return self._send(200, json.dumps({"directory_items": [{"id": 5, "likes_received": 0, "user": user}]}, separators=(",", ":")), "application/json")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
