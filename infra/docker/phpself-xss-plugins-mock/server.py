#!/usr/bin/env python3
"""WordPress plugins of CVE-2025-14125, -14127, -14128, -14129 and -14130.

PRODUCT: complag, testimonial, stumble, ldv or pld. MODE: vuln (last release, affected), patched (hypothetical next
release, path escaped). PREFIX: subdirectory WordPress is installed in. OTHER: another product under the same paths.
NO_README: readme.txt answers 404. BLOCK: POST answers 403. ESCAPE: the path is HTML-escaped (always in patched mode).
REDIRECT: / redirects to PREFIX/. OWN_DIR: the home page is at /, WordPress files under PREFIX.
VERSION_OVERRIDE: version to publish instead of the MODE one.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve

VULN = os.environ.get("MODE") == "vuln"
PRODUCT = os.environ.get("PRODUCT", "complag")
PREFIX = os.environ.get("PREFIX", "")
OTHER = os.environ.get("OTHER")
NO_README = os.environ.get("NO_README")
BLOCK = os.environ.get("BLOCK")
REDIRECT = os.environ.get("REDIRECT")
OWN_DIR = os.environ.get("OWN_DIR")
ESCAPE = os.environ.get("ESCAPE") or not VULN

# product: (slug, readme name, contributor, last release, next release)
PRODUCTS = {
    "complag": ("omplag", "Complag", "andru1", "1.0.2", "1.0.3"),
    "testimonial": ("testimonial-master", "Testimonial Master", "fpcorso", "0.2.1", "0.2.2"),
    "stumble": ("stumble-for-wordpress", "Stumble! for WordPress", "bbosh", "1.1.1", "1.1.2"),
    "ldv": ("like-dislike-voting", "Like DisLike Voting", "Wasiul Alam Biswas", "1.0.2", "1.0.3"),
    "pld": ("post-like-dislike", "Post Like Dislike", "CuvixSystem", "1.0", "1.1"),
}
SLUG, NAME, AUTHOR, LAST, NEXT = PRODUCTS[PRODUCT]
VERSION = os.environ.get("VERSION_OVERRIDE") or (LAST if VULN else NEXT)
if OTHER:
    SLUG, NAME, AUTHOR = "bookstore", "Bookstore", "someone"
BASE = f"{PREFIX}/wp-content/plugins/{SLUG}/"
LIKES = PRODUCT in ("ldv", "pld")


def page(self_path):
    links = ""
    if LIKES and not OTHER:
        links = "".join(
            f'<a href="{self_path}?q=1&#038;act={act}&#8221;><img class="likepostimg" src="{BASE}img/{act}.png"></a> 0 '
            for act in ("like", "unlike"))
    return f"<html><head></head><body><article>Hello world!<div><p>{links}</p></div></article></body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/" and REDIRECT:
            self.send_response(302)
            self.send_header("Location", f"{PREFIX}/")
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif path == f"{PREFIX}/" or (path == "/" and OWN_DIR):
            self._send(200, page(f"{PREFIX}/index.php"))
        elif path == BASE + "readme.txt" and not NO_README:
            self._send(200, f"=== {NAME} ===\nContributors: {AUTHOR}\nStable tag: {VERSION}\n", "text/plain")
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        path = urlsplit(self.path).path
        if not path.startswith(f"{PREFIX}/index.php/"):
            self._send(404, "Not found", "text/plain")
        elif BLOCK:
            self._send(403, "Forbidden", "text/plain")
        else:
            # WordPress adds slashes to $_SERVER, so the quote comes back as \"
            self_path = unquote(path).replace('"', '\\"')
            self._send(200, page(html.escape(self_path) if ESCAPE else self_path))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
