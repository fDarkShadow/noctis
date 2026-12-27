#!/usr/bin/env python3
"""Blossom Spa theme (CVE-2024-2107). BLOSSOM_MODE: vuln (1.3.3, protected post leaks), nopost (1.3.3, no
protected post), yoast (1.3.3, Yoast writes the description), empty (1.3.3, protected post without text),
patched (1.3.4), other (Blossom Spa Pro), catchall (same page everywhere)."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("BLOSSOM_MODE", "patched")
NAME = "Blossom Spa Pro" if MODE == "other" else "Blossom Spa"
VERSION = "1.3.4" if MODE == "patched" else "1.3.3"


def post_page(host):
    head = '<link rel="stylesheet" href="/wp-content/themes/blossom-spa/style.css?ver=%s">' % VERSION
    if MODE == "yoast":
        head += '<script type="application/ld+json" class="yoast-schema-graph">{}</script>'
    if MODE != "patched":
        schema = {"@context": "http://schema.org", "@type": "Blog",
                  "mainEntityOfPage": {"@type": "WebPage", "@id": "http://%s/?p=6" % host},
                  "headline": "Protected: Offer", "author": {"@type": "Person", "name": ""},
                  "description": "" if MODE == "empty" else 'Text of the "private" offer'}
        schema["publisher"] = {"@type": "Organization", "description": "Just another WordPress site"}
        head += '<script type="application/ld+json">%s</script>' % json.dumps(schema, indent=4)
    return ('<html><head>%s</head><body><form class="post-password-form" method="post">'
            '</form></body></html>' % head)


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
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        host = self.headers.get("Host", "localhost")
        if MODE == "catchall":
            return self._send(200, post_page(host))
        if url.path == "/wp-content/themes/blossom-spa/style.css":
            return self._send(200, "/*\nTheme Name: %s\nVersion: %s\n*/\n" % (NAME, VERSION), "text/css")
        if query.get("rest_route") == ["/wp/v2/posts"]:
            posts = [{"link": "http://%s/?p=1" % host, "content": {"rendered": "Hello", "protected": False}}]
            if MODE != "nopost":
                posts.insert(0, {"link": "http://%s/?p=6" % host, "content": {"rendered": "", "protected": True}})
            return self._send(200, json.dumps(posts, separators=(",", ":")).replace("/", "\\/"), "application/json")
        if query.get("p") == ["6"]:
            return self._send(200, post_page(host))
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
