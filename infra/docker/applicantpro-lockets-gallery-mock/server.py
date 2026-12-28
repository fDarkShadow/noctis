#!/usr/bin/env python3
"""Mock of five WordPress plugins (CVE-2025-23905, -23920, -23923, -23956, -23959).

WP_PLUGIN  admin-options-pages | applicantpro | lockets | wp-mailer | good-old-gallery
WP_MODE    vuln      affected release (applicantpro: listing page writes keyword back unescaped)
           version   applicantpro only: affected release, no listing page
           noreadme  applicantpro only: listing page reflects, readme.txt blocked
           patched   later release, keyword escaped
           catchall  unrelated server echoing every value, no readme
WP_PREFIX  optional directory the site lives under (e.g. /blog)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PLUGIN = os.environ.get("WP_PLUGIN", "applicantpro")
MODE = os.environ.get("WP_MODE", "patched")
PREFIX = os.environ.get("WP_PREFIX", "")
PATCHED = MODE == "patched"


def readme():
    if PLUGIN == "admin-options-pages":
        later = "= 0.9.8 =\n* XSS fixed\n\n" if PATCHED else ""
        return ("=== Plugin Name ===\nContributors: poolghost\nStable tag: trunk\n\n"
                "Admin Options Pages is a WordPress plugin.\n\n== Changelog ==\n\n"
                f"{later}= 0.9.7 =\n*Release Date - 5 July 2021*\n\n= 0.9.5 =\n* 0 is saved\n")
    if PLUGIN == "applicantpro":
        if PATCHED:
            return "=== Isolved Talent Acquisition ===\nContributors: careersitepro\nStable Tag: 1.4.2\n"
        return "=== ApplicantPro ===\nContributors: applicantpro\nStable Tag: 1.3.9\n\n== Changelog ==\n1.3.9\n"
    if PLUGIN == "lockets":
        return f"=== Lockets ===\nContributors: wackey\nStable tag: {'1.0' if PATCHED else '0.999'}\n"
    if PLUGIN == "wp-mailer":
        later = "= 0.65\n* Escape output\n\n" if PATCHED else ""
        return ("=== WP Easy Post Mailer ===\nContributors: webfwd, mozza912\nStable tag: trunk\n\n"
                f"== Changelog ==\n\n{later}= 0.64\n* Fix\n\n= 0.63\n* Fix\n")
    version = "2.1.3" if PATCHED else "2.1.2"
    return f"=== Good Old Gallery ===\nContributors: linuslundahl\nStable tag: {version}\n"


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
        url = urlsplit(self.path)
        query = {k: v[0] for k, v in parse_qs(url.query).items()}
        if MODE == "catchall":
            echo = " ".join(f'{k}="{v}" value="{v}"' for k, v in query.items())
            return self._send(200, f"<html><body><div class='applicantpro'>{echo}</div></body></html>")
        if not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = url.path[len(PREFIX):]
        if path == f"/wp-content/plugins/{PLUGIN}/readme.txt" and MODE != "noreadme":
            return self._send(200, readme(), "text/plain")
        listing = PLUGIN == "applicantpro" and MODE != "version"
        if listing and path == "/" and query.get("rest_route") == "/wp/v2/pages":
            return self._send(200, '[{"id":7}]', "application/json")
        if listing and path == "/" and query.get("page_id") == "7":
            # WordPress adds slashes to request values before the plugin reads them.
            value = query.get("keyword", "").replace('"', '\\"')
            if PATCHED:
                value = html.escape(value)
            return self._send(200, '<div id="applicantpro"><div class="applicantpro_main">'
                              f'<input name="keyword" type="text" value="{value}"></div></div>')
        return self._send(200 if path == "/" else 404, "<html><body>WordPress</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
