#!/usr/bin/env python3
# WordPress site with InstaWP Connect (CVE-2024-2667): plugin readme and REST route index.
# INSTAWP_MODE: vuln (0.1.0.22) or patched (0.1.0.23, adds the post-cleanup route).
# INSTAWP_VARIANT: noreadme = readme blocked, REST through /wp-json; plain = readme blocked, REST
# only through ?rest_route=; other = a different plugin.
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("INSTAWP_MODE", "patched")
VARIANT = os.environ.get("INSTAWP_VARIANT", "")
VERSION = "0.1.0.22" if MODE == "vuln" else "0.1.0.23"
TITLE = "Some Other Plugin" if VARIANT == "other" else "InstaWP Connect - 1-click WP Staging & Migration"
SLUG = "other-connect" if VARIANT == "other" else "instawp-connect"
NS = f"{SLUG}/v3"
ROUTES = ["site-usage", "pull", "push", "debug"] + ([] if MODE == "vuln" else ["post-cleanup"])
# WordPress escapes slashes in JSON
INDEX = json.dumps({"namespace": NS, "routes": {f"/{NS}/{r}": {"methods": ["POST"]} for r in ROUTES}},
                   separators=(",", ":")).replace("/", "\\/")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, code, content_type, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/wp-content/plugins/instawp-connect/readme.txt" and VARIANT not in ("noreadme", "plain"):
            return self.reply(200, "text/plain", f"=== {TITLE} ===\nStable tag: {VERSION}\n")
        pretty = url.path == "/wp-json/instawp-connect/v3" and VARIANT != "plain"
        plain = url.path == "/" and parse_qs(url.query).get("rest_route") == ["/instawp-connect/v3"]
        if VARIANT != "other" and (pretty or plain):
            return self.reply(200, "application/json", INDEX)
        self.reply(404, "text/html", "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
