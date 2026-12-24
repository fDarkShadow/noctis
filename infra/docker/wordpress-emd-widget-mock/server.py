#!/usr/bin/env python3
"""emarket-design widget pagination action (CVE-2025-53583, CVE-2025-53584).

EMD_SLUG picks the plugin readme served. EMD_MODE:
  vuln         the class named in div_id is instantiated (unknown class -> fatal error)
  vuln_noajax  affected readme, admin-ajax closed (version finding only)
  vuln_fixed_action  affected readme, action served by a fixed plugin (stray newline in its empty reply)
  patched      fixed readme, only known widgets are instantiated
  other        not this plugin
  catchall     every path answers the same error page
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

SLUG = os.environ.get("EMD_SLUG", "employee-spotlight")
MODE = os.environ.get("EMD_MODE", "patched")
PLUGINS = {
    "employee-spotlight": ("Employee Spotlight - Team Member Showcase", "5.1.1", "5.1.2"),
    "wp-ticket": ("Customer Support Ticket System & Helpdesk Plugin", "6.0.1", "6.0.3"),
}
# Body WordPress 6.8 sends for a fatal error inside admin-ajax.php.
FATAL = ('<p>There has been a critical error on this website.</p><p><a href="https://wordpress.org/documentation/'
         'article/faq-troubleshooting/">Learn more about troubleshooting WordPress.</a></p>')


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

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        name, vuln, fixed = PLUGINS[SLUG]
        if MODE == "catchall":
            self._send(500, FATAL)
        elif MODE == "other":
            self._send(404, "Not found")
        elif url.path == f"/wp-content/plugins/{SLUG}/readme.txt":
            tag = fixed if MODE == "patched" else vuln
            self._send(200, f"=== {name} ===\nContributors: emarket-design,safiye\nStable tag: {tag}\n", "text/plain")
        elif url.path == "/wp-admin/admin-ajax.php" and query.get("action") == ["emd_get_widg_pagenum"] and MODE != "vuln_noajax":
            parts = query.get("div_id", [""])[0].split("-")
            if MODE == "vuln" and len(parts) > 1:
                self._send(500, FATAL)
            else:
                # stray output from another plugin must not hide the empty reply
                self._send(200, "\n")
        else:
            self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
