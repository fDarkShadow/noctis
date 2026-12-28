#!/usr/bin/env python3
"""WordPress mock for lot 6129. LOT6129_MODE = <vuln|nopage|noreadme|patched|elsewhere|other>-<plugin slug>."""
import html
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve  # provided by noctis/py-mock-base

MODE, _, SLUG = os.environ.get("LOT6129_MODE", "patched-gnupress").partition("-")

# slug: (readme file, readme title, contributors, affected version, later version)
PLUGINS = {
    "gnupress": ("readme.txt", "GNUPress", "kagla", "0.2.9", "0.3.0"),
    "in-stock-mailer-for-woocommerce": ("readme.txt", "In Stock Mailer for WooCommerce", "frankspress", "2.1.1", "2.1.2"),
    "display-post-meta": ("readme.txt", "Display Post Meta", "BrashRebel", "1.5", "2.4.5"),
    "wp-simple-slideshow": ("readme.txt", "Plugin Name", "takumin", "1.0", "1.1"),
    "rizzi-guestbook": ("README.txt", "Rizzi Guestbook", "jamrizzi", "4.0.1", "4.0.2"),
}


def readme():
    _, title, who, old, new = PLUGINS[SLUG]
    version = new if MODE == "patched" else old
    if MODE == "other":
        title, who = "Another Plugin", "someoneelse"
    # The Rizzi Guestbook readme carries a Stable tag unrelated to its releases.
    tag = "4.7" if SLUG == "rizzi-guestbook" else version
    return (f"=== {title} ===\nContributors: {who}\nStable tag: {tag}\n\n"
            f"== Changelog ==\n\n= {version} (2017-05-12) =\n* Release\n"
            if SLUG == "rizzi-guestbook" else
            f"=== {title} ===\nContributors: {who}\nStable tag: {tag}\n\n== Changelog ==\n\n= {version} =\n* Release\n")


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

    def _guestbook(self, query):
        """The affected header echoes parameter names decoded; a corrected one escapes them."""
        name = unquote(query.rsplit("&", 1)[-1].split("=", 1)[0])
        raw = name
        if MODE not in ("vuln", "noreadme"):
            name = html.escape(name)
        # "elsewhere": the header is escaped but another part of the page echoes the name unescaped.
        other = f'\n<a href="/share?{raw}=1">Share</a>' if MODE == "elsewhere" else ""
        return ('<div class="rizzi-guestbook-header">\n'
                f'<a href="/guestbook/?{name}=1&sign=1">Sign Guestbook</a> | Show Guestbook </div>' + other)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == f"/wp-content/plugins/{SLUG}/{PLUGINS[SLUG][0]}" and MODE != "noreadme":
            return self._send(200, readme(), "text/plain")
        if SLUG == "rizzi-guestbook" and MODE in ("vuln", "noreadme", "patched", "elsewhere"):
            if url.query.startswith("rest_route="):
                link = f"http://{self.headers['Host']}/?page_id=5"
                return self._send(200, json.dumps([{"link": link}]), "application/json")
            # Without a readme, only the page returned by the page search carries the guestbook.
            paths = ("/",) if MODE == "noreadme" else ("/", "/guestbook/")
            if url.path in paths and url.query and (MODE != "noreadme" or url.query.startswith("page_id=5&")):
                return self._send(200, self._guestbook(url.query))
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)  # HTTP:80 + HTTPS:443 (cert from the base image)
