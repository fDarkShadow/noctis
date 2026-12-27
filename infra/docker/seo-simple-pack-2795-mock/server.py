#!/usr/bin/env python3
"""WordPress + SEO SIMPLE PACK mock for CVE-2024-2795.

SSP_MODE: vuln (3.2.1, locked page quotes its body) | noprotected (3.2.1, no locked post)
          | readme (3.2.1 readme only) | theme (3.2.1, only the theme describes the locked page) | patched (3.3.0) | other (another SEO plugin)
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("SSP_MODE", "patched")
VERSION = "3.3.0" if MODE == "patched" else "3.2.1"


def head(description):
    if MODE == "other":
        return '<!-- Other SEO 3.2.1 --><meta name="description" content="site">'
    meta = '<meta name="description" content="%s">\n' % description if description else ""
    return "<!-- SEO SIMPLE PACK %s -->\n<title>lab</title>\n%s<!-- / SEO SIMPLE PACK -->\n" % (VERSION, meta)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/":
            return self.send(200, "<html>%s</html>" % ("home" if MODE == "readme" else head("Home")))
        if self.path == "/wp-content/plugins/seo-simple-pack/readme.txt" and MODE != "other":
            return self.send(200, "=== SEO SIMPLE PACK ===\nStable tag:  %s\n" % VERSION, "text/plain")
        if self.path.startswith("/?rest_route=/wp/v2/"):
            items = [{"link": "http://wp.test/?p=1", "content": {"protected": False}}]
            if MODE != "noprotected" and "/posts&" in self.path:
                items.append({"link": "http://wp.test/?p=4", "content": {"protected": True}})
            return self.send(200, json.dumps(items), "application/json")
        if self.path == "/?p=4":
            desc = "" if MODE in ("patched", "theme") else "Secret \U0001f512 words"
            return self.send(200, "<html>%s<form class=\"post-password-form\"></form></html>"
                             % (head(desc) + ('<meta name="description" content="theme">' if MODE == "theme" else "")))
        return self.send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
