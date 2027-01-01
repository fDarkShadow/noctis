#!/usr/bin/env python3
"""WordPress mock for four plugins (WP AutoKeyword, Direct Checkout Lite, CF7 Mailchimp Add-on, Top Bar).

WPL_APP     autokeyword (CVE-2025-28997), checkout (CVE-2025-29006), cf7mc (CVE-2025-29012),
            topbar (CVE-2025-30581)
WPL_MODE    vuln | patched | other, plus catchall (autokeyword, topbar: every request gets what the probe
            looks for)
WPL_PREFIX  sub-directory WordPress is installed in, e.g. /blog
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

APP = os.environ.get("WPL_APP", "")
MODE = os.environ.get("WPL_MODE", "patched")
PREFIX = os.environ.get("WPL_PREFIX", "")
PAGER = ("<p><label>Total Result:</label><input type='text' disabled value='0'/></p>"
         "<div id=\"paginationPages\"><a onclick='wpak_searchGet(1,20);wpak_changeClass(this)'>First Page</a></div>")
ATTACHMENT = ("Content-disposition", "attachment; filename=sm_subcribers-list.csv")

# app: slug, readme title, affected release, later release
PLUGINS = {
    "autokeyword": ("wp-autokeyword", "WP AutoKeyword", "trunk", "trunk"),
    "checkout": ("woo-direct-checkout-lite", "Direct Checkout for WooCommerce Lite", "1.0.3", "1.0.4"),
    "cf7mc": ("CF7-mailchimp-addon", "CF7 7 Mailchimp Add-on", "2.3", "2.4"),
    "topbar": ("ultimate-bar", "Ultimate Bar", "3.3", "3.4"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/html; charset=UTF-8", extra=None):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        if extra:
            self.send_header(*extra)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _handle(self):
        url = urlsplit(self.path)
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode(errors="replace")) if length else {}
        if not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = url.path[len(PREFIX):]
        slug, name, affected, later = PLUGINS[APP]
        if MODE == "other":
            if path.endswith("/readme.txt") or path.endswith("/README.txt"):
                return self._send(200, "=== Another Plugin ===\nStable tag: 1.0\n", "text/plain")
            return self._send(200, "<html><body>Welcome</body></html>")
        if MODE == "catchall":
            if APP == "topbar":
                return self._send(200, "", "application/csv", ATTACHMENT)
            return self._send(200, PAGER)
        if path == "/wp-content/plugins/%s/readme.txt" % slug:
            # a fixed copy keeps a stale Stable tag: only the changelog tells the later release
            latest = affected if MODE == "vuln" else later
            heading = latest if APP == "checkout" else "= %s =" % latest
            return self._send(200, "=== %s ===\nContributors: noctis\nStable tag: %s\n\n== Changelog ==\n\n"
                                   "%s\n* Release.\n" % (name, affected, heading), "text/plain")
        if APP == "autokeyword" and path == "/wp-admin/admin-ajax.php":
            if MODE == "vuln" and form.get("action") == ["wpakPaginationData"]:
                return self._send(200, PAGER)
            return self._send(400, "0")
        if APP == "topbar" and path == "/wp-content/plugins/ultimate-bar/subscriber-list-download.php":
            if MODE == "vuln":
                return self._send(200, "", "application/csv", ATTACHMENT)
            return self._send(403, "Forbidden")
        return self._send(404, "Not found")

    do_GET = do_POST = do_HEAD = _handle


if __name__ == "__main__":
    serve(Handler, HTTPServer)
