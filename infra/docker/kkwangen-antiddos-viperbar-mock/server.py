#!/usr/bin/env python3
"""Mock of five WordPress plugins (CVE-2025-26556, -26557, -26560, -26563, -26564).

WP_PLUGIN  wpantiddos | viperbar | wp-contact-form-iii | rocket-wp-mobile | gnucommerce
WP_MODE    vuln      affected release, default page reflects the value unescaped
           version   affected release, the reflecting feature is off or absent
           patched   later release, values escaped
           escaped   affected release number, hand-patched output
           catchall  unrelated server echoing every value, no readme
WP_PREFIX  optional directory the site lives under (e.g. /blog)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

PLUGIN = os.environ.get("WP_PLUGIN", "wpantiddos")
MODE = os.environ.get("WP_MODE", "patched")
PREFIX = os.environ.get("WP_PREFIX", "")
ESCAPED = MODE in ("patched", "escaped")
# name in readme.txt, last affected release, a later release
RELEASES = {
    "wpantiddos": ("WP AntiDDOS", "2.0", "2.1"),
    "viperbar": ("ViperBar", "2.1", "2.2"),
    "wp-contact-form-iii": ("WP Contact Form III", "1.6.2d", "1.6.2e"),
    "rocket-wp-mobile": ("WP Mobile Plugin", "0.4", "1.3.4"),
    "gnucommerce": ("GNUCommerce", "1.5.4", "1.5.5"),
}
# Recent POSTs seen by the WP AntiDDOS rate limit.
POSTS = []


def readme():
    name, affected, later = RELEASES[PLUGIN]
    version = later if MODE == "patched" else affected
    return (f"=== {name} ===\nContributors: mock\nStable tag: {version}\n\n"
            f"== Changelog ==\n\n= {version} =\n* Release\n\n= 0.1 =\n* First release\n")


def shown(value):
    return html.escape(value) if ESCAPED else value


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _route(self):
        url = urlsplit(self.path)
        query = {k: v[0] for k, v in parse_qs(url.query, keep_blank_values=True).items()}
        if not url.path.startswith(PREFIX + "/"):
            return None, query
        return url.path[len(PREFIX):], query

    def _echo(self, values):
        echo = " ".join(f'{k}="{v}" value="{v}"' for k, v in values.items())
        self._send(200, f"<html><body><form id='form'>{echo}</form></body></html>")

    def do_GET(self):
        path, query = self._route()
        if MODE == "catchall":
            return self._echo(query)
        if path is None:
            return self._send(404, "Not found")
        if path == f"/wp-content/plugins/{PLUGIN}/readme.txt":
            return self._send(200, readme(), "text/plain")
        if path != "/":
            return self._send(404, "Not found")
        active = MODE != "version"
        if query.get("rest_route") == "/wp/v2/pages":
            return self._send(200, '[{"id":7}]' if active else "[]", "application/json")
        if active and PLUGIN == "gnucommerce" and query.get("page_id") == "7":
            # add_query_arg() keeps the address encoded, the skin decodes it again.
            query_string = urlsplit(self.path).query
            action = f"{PREFIX}/?{query_string if ESCAPED else unquote(query_string)}&view=orderinquiry"
            return self._send(200, '<form name="forderinquiry" method="post" '
                                   f'action="{action}" autocomplete="off"></form>')
        if (active and PLUGIN == "rocket-wp-mobile" and query.get("wp-mobile-switch") == "desktop"
                and "iPhone" in self.headers.get("User-Agent", "")):
            names = "&".join(f"{shown(k)}={v}" for k, v in query.items() if k != "wp-mobile-switch")
            return self._send(200, '<div id="wpmp-switch-footer">\n'
                                   f'<a href="{PREFIX}/?wp-mobile-switch=mobile&{names}" title="SWITCH TO MOBILE SITE">'
                                   'SWITCH TO MOBILE SITE</a>\n</div>')
        return self._send(200, "<html><body>WordPress</body></html>")

    def do_POST(self):
        path, query = self._route()
        length = int(self.headers.get("Content-Length") or 0)
        form = {k: v[0] for k, v in parse_qs(self.rfile.read(length).decode("utf-8", "replace")).items()}
        if MODE == "catchall":
            return self._echo(form)
        if path != "/":
            return self._send(404, "Not found")
        if PLUGIN == "wp-contact-form-iii" and MODE != "version" and query.get("page_id") == "7":
            message = shown(form.get("wpcf_msg", ""))
            return self._send(200, f'<link rel="stylesheet" href="{PREFIX}/wp-content/plugins/{PLUGIN}/wp-contactform-iii.css" />'
                                   '<form id="contactform" method="post"><textarea class="textarea" '
                                   f'name="wpcf_msg" id="wpcf_msg" tabindex="5">{message}</textarea></form>')
        if PLUGIN == "wpantiddos" and MODE != "version":
            POSTS.append(1)
            if len(POSTS) % 2 == 0:
                fields = "".join(f'<input type="hidden" name="{k}" value="{shown(v)}" />\n' for k, v in form.items())
                return self._send(503, '<html><body><form method="post" id="form" accept-charset="UTF-8">\n'
                                       f'{fields}</form><h2>Your request will be repeated automatically</h2></body></html>')
        return self._send(200, "<html><body>WordPress</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
