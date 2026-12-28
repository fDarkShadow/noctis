#!/usr/bin/env python3
"""Mock of five WordPress plugins (CVE-2025-25157, -25158, -25159, -25161, -25164).

WP_PLUGIN  wp-church-center | uncomplicated-seo | wpdoodlez | wp-find-your-nearest | meta-accelerator
WP_MODE    vuln      affected release (Church Center and Find Your Nearest also reflect)
           version   affected release, no card archive / no search form
           noreadme  reflects, readme.txt blocked
           oldfooter Church Center 1.0 to 1.2 footer markup, readme.txt blocked
           patched   later release, values escaped
           catchall  unrelated server echoing every value, no readme
WP_PREFIX  optional directory the site lives under (e.g. /blog)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PLUGIN = os.environ.get("WP_PLUGIN", "wp-church-center")
MODE = os.environ.get("WP_MODE", "patched")
PREFIX = os.environ.get("WP_PREFIX", "")
PATCHED = MODE == "patched"
REFLECTS = MODE in ("vuln", "noreadme", "oldfooter", "patched")

# title, contributor, last affected release, hypothetical later release
README = {
    "wp-church-center": ("=== WP Church Center ===", "jordesign", "1.3.3", "1.4"),
    "uncomplicated-seo": ("=== Uncomplicated SEO ===", "antsanchez", "1.2", "1.3"),
    "wpdoodlez": ("=== Plugin Name ===", "robert_kolatzek", "1.0.10", "1.0.11"),
    "wp-find-your-nearest": ("===  WP Find Your Nearest ===", "SocialEvolution", "0.3.1", "0.3.2"),
    "meta-accelerator": ("=== Meta Accelerator ===", "Yuichiro ABE", "1.0.4", "1.0.5"),
}


def readme():
    title, contributor, last, later = README[PLUGIN]
    version = later if PATCHED else last
    return (f"{title}\nContributors: {contributor}\nStable tag: {version}\n\n"
            f"== Changelog ==\n\n= {version} =\n* Fix\n\n= 0.1 =\n* First release\n")


def as_wordpress(value):
    """WordPress adds slashes to request values before the plugin reads them."""
    value = value.replace('"', '\\"')
    return html.escape(value) if PATCHED else value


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

    def _handle(self, form):
        url = urlsplit(self.path)
        query = {k: v[0] for k, v in parse_qs(url.query).items()}
        if MODE == "catchall":
            echo = " ".join(f'{k}="{v}" value="{v}"' for k, v in {**query, **form}.items())
            return self._send(200, f"<html><body><div {echo}></div></body></html>")
        if not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = url.path[len(PREFIX):]
        if path == f"/wp-content/plugins/{PLUGIN}/readme.txt" and MODE not in ("noreadme", "oldfooter"):
            return self._send(200, readme(), "text/plain")
        if path != "/":
            return self._send(404, "Not found")
        if PLUGIN == "wp-church-center" and REFLECTS and query.get("post_type") == "card":
            layout = as_wordpress(query.get("layout", "list"))
            css = f"{PREFIX}/wp-content/plugins/{PLUGIN}/templates/wpcc_style.css"
            footer = "footer" if MODE == "oldfooter" else "wpccFooter"
            return self._send(200, f'<html><head><link rel="stylesheet" href="{css}"></head><body><div class="cardHolder"></div>\n  <div class="{footer} {layout}">\n'
                                   "  <p>(c) Church</p>\n  </div></body></html>")
        if PLUGIN == "wp-find-your-nearest" and REFLECTS:
            form_html = (f'<form id="form1" name="form1" method="post" action="http://wp.example{PREFIX}/?page_id=4">'
                         '<label><input name="fyn_postalcode" type="text" class="formfield" id="fyn_postalcode_field" value="Enter Postal Code" /></label></form>')
            if query.get("page_id") == "4" and "fyn_postalcode" in form:
                value = as_wordpress(form["fyn_postalcode"])
                return self._send(200, '<html><body><div id="search_results">\n'
                                  f'<input type="hidden" id="fyn_postalcode" name="fyn_postalcode" value="{value}" />\n'
                                  f"</div>{form_html}</body></html>")
            return self._send(200, f"<html><body>{form_html}</body></html>")
        return self._send(200, "<html><body>WordPress</body></html>")

    def do_GET(self):
        self._handle({})

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode(errors="replace")
        self._handle({k: v[0] for k, v in parse_qs(body).items()})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
