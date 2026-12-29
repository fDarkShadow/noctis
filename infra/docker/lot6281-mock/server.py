#!/usr/bin/env python3
"""Mock for lot 6281: four WordPress plugin readmes and an Astro site with a server island.

L6281_PRODUCT: wplikes | popping | ual | hpbseo | astro
L6281_VARIANT: vuln | patched (set by the Dockerfile)
L6281_MODE:    "" | subdir (WordPress under /blog) | other (another product) | deeppage (Astro island on a linked page)
               | echo (a catch-all that echoes the decoded query)
               | slash (Astro built with trailingSlash: always)
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("L6281_PRODUCT", "")
VULN = os.environ.get("L6281_VARIANT", "patched") == "vuln"
MODE = os.environ.get("L6281_MODE", "")

# slug, readme title, vulnerable release, first release outside the affected range
PLUGINS = {
    "wplikes": (
        "wp-likes",
        "WP likes",
        "3.1.1",
        "3.1.2"
    ),
    "popping": (
        "popping-sidebars-and-widgets-light",
        "Popping Sidebars and Widgets Light",
        "1.27",
        "1.28"
    ),
    "ual": (
        "ultimate-ajax-login",
        "Ultimate AJAX Login",
        "1.2.1",
        "1.2.2"
    ),
    "hpbseo": (
        "hpbseo",
        "hpb seo plugin for WordPress",
        "3.0.1",
        "3.0.2"
    )
}

ISLAND = ('<link rel="preload" as="fetch" href="/_server-islands/ServerTime?e=default&p=&s=" crossorigin="anonymous">')


def readme():
    slug, title, old, new = PLUGINS[PRODUCT]
    version = old if VULN else new
    if MODE == "other":
        title = "Another Plugin"
    # as in the real readmes: Popping Sidebars lists 1.9 below 1.27, Ultimate AJAX Login has no heading for 1.2.1
    headings = {"popping": [version, "1.9", "1.0"], "ual": ["1.2", "1.1"]}.get(PRODUCT, [version, "1.0"])
    tag = "trunk" if PRODUCT == "wplikes" else version
    return (f"=== {title} ===\nRequires at least: 3.0\nStable tag: {tag}\n\nA plugin.\n\n"
            f"== Changelog ==\n\n" + "".join(f"= {v} =\n* Release.\n\n" for v in headings))


def page(head, body="<p>..</p>"):
    return f'<!DOCTYPE html><html><head><meta name="generator" content="Astro v{"5.15.7" if VULN else "5.15.8"}">{head}</head><body>{body}</body></html>'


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
        if PRODUCT in PLUGINS:
            prefix = "/blog" if MODE == "subdir" else ""
            if url.path == f"{prefix}/wp-content/plugins/{PLUGINS[PRODUCT][0]}/readme.txt":
                return self._send(200, readme(), "text/plain")
            return self._send(404, "Not found")
        if PRODUCT == "astro":
            return self.astro(url)
        return self._send(404, "Not found")

    def astro(self, url):
        if MODE == "echo":
            if "_server-islands/" in url.path:
                return self._send(200, f"<p>{unquote(url.query)}</p>")
            return self._send(200, page(ISLAND))
        slash = "/" if MODE == "slash" else ""
        island = ISLAND.replace("ServerTime?", f"ServerTime{slash}?")
        if url.path == "/":
            if MODE == "other":
                return self._send(200, "<html><body>Hello</body></html>")
            if MODE == "deeppage":
                return self._send(200, page("", '<a href="/account">Account</a>'))
            return self._send(200, page(island))
        if url.path == "/account" and MODE == "deeppage":
            return self._send(200, page(ISLAND))
        if url.path == f"/_server-islands/ServerTime{slash}" and MODE != "other":
            query = parse_qs(url.query, keep_blank_values=True)
            slots = query.get("s", [""])[0]
            component = "/app/src/components/ServerTime.astro"
            if VULN:
                try:
                    data = json.loads(slots)
                except ValueError:
                    return self._send(400, "")
                inner = "".join(str(v) for v in data.values())
            elif slots:
                # 5.15.8 only accepts encrypted slots
                return self._send(500, "")
            else:
                inner = ""
            if query.get("e", [""])[0] != "file":
                return self._send(200, "<p>island</p>")
            # the real reply: the component path used as a tag name, both ends written as closing tags
            return self._send(200, f"</{component}>{inner}</{component}>")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
