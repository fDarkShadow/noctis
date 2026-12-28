#!/usr/bin/env python3
"""Reflected XSS mock for three WordPress plugins (CVE-2025-23542, -23543, -23545).

XSS_PLUGIN  rdp | fomo | wsb
XSS_MODE    vuln     parameter written back unescaped, readme present
            version  readme present, parameter not reflected (page blocked, or plugin inactive for rdp and wsb)
            patched  parameter written back HTML-escaped, readme of a later release
            echo     unrelated site that writes every parameter back unescaped, no readme
XSS_PREFIX  optional directory the site lives under (e.g. /blog)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PLUGIN = os.environ.get("XSS_PLUGIN", "rdp")
MODE = os.environ.get("XSS_MODE", "patched")
PREFIX = os.environ.get("XSS_PREFIX", "")

READMES = {
    "rdp": ("rdp-linkedin-login", "=== Plugin Name ===\nContributors: rpayne7264\nTags: linkedin,rdp linkedin,rdp ll\n", "1.7.0", "1.7.1"),
    "fomo": ("fomo-payment-gateway-for-woocommerce", "=== FOMO Pay Chinese Payment Solution ===\n", "2.0.4", "2.0.5"),
    "wsb": ("wp-social-broadcast", "=== WP Social Broadcast ===\n", "2.0.0", "2.0.1"),
}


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
        if MODE == "echo":
            return self._send(200, "<html><body>" + " ".join(f"{k}={v}" for k, v in query.items()) + "</body></html>")
        if not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = url.path[len(PREFIX):]
        slug, header, affected, later = READMES[PLUGIN]
        if path == f"/wp-content/plugins/{slug}/readme.txt":
            version = later if MODE == "patched" else affected
            return self._send(200, f"{header}{'Stable Tag' if PLUGIN == 'wsb' else 'Stable tag'}: {version}\n\nSample plugin readme.\n", "text/plain")
        show = {"vuln": str, "patched": html.escape}.get(MODE)
        if show and PLUGIN == "rdp" and path == "/" and "/rdpllaction/authorize" in self.path and "error" in query:
            return self._send(200, f"{show(query['error'])}: {show(query.get('error_description', ''))}")
        if show and PLUGIN == "fomo" and path == f"/wp-content/plugins/{slug}/form.php":
            return self._send(200, '<html><body onLoad="document.fomopay.submit();">'
                              f'<form name="fomopay" action="{show(query.get("url", ""))}" method="post"></form></body></html>')
        if (show and PLUGIN == "wsb" and path == "/" and query.get("action") == "wsi_authenticate"
                and query.get("provider") == "live" and query.get("wsi_hook") == "anyone"):
            return self._send(200, "<html><head><title>Select your Friends - Wordpress Social Broadcast</title>"
                              f"<script>$('#{show(query.get('widget_id', ''))} #live-provider').addClass('completed');</script>"
                              "</head><body></body></html>")
        return self._send(200 if path == "/" else 404, "<html><body>WordPress</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
