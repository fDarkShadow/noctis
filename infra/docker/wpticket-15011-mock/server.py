#!/usr/bin/env python3
"""Mock of WordPress with WP Ticket (CVE-2026-15011). Replies copied from a WordPress 6.8 lab.

WPT_MODE: vuln (6.0.5), patched (6.1.0), noform (6.0.5 without a public ticket form), subdir
(6.0.5 under /blog), other (another plugin answering the same paths), echo (catch-all)."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("WPT_MODE", "patched")
VERSION = "6.1.0" if MODE == "patched" else "6.0.5"
NAME = "Some Other Plugin" if MODE == "other" else "Customer Support Ticket System & Helpdesk"
README = f"=== {NAME} ===\nContributors: emarket-design\nStable tag: {VERSION}\n"
NONCE = "0b006f3e2a"
FORM = ('<html><body><script>var emd_form_vars = {"emd_ticket_attachment":{"path":"WP_TICKET_COM_PLUGIN_DIR",'
        f'"nonce":"a8bb4a44c3","del_nonce":"{NONCE}"}}}};</script></body></html>')
CREDITS = '<!DOCTYPE html><html><body><h1>PHP Credits</h1>\n<table><tr><th>PHP Group</th></tr></table></body></html>'
CRITICAL = "<p>There has been a critical error on this website.</p>"
FRONT = "<html><head><title>Blog</title></head><body>Welcome</body></html>"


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
        if MODE == "echo":
            return self._send(200, FORM + CREDITS)
        prefix = "/blog" if MODE == "subdir" else ""
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if url.path == prefix + "/wp-content/plugins/wp-ticket/readme.txt":
            return self._send(200, README, "text/plain")
        if url.path != prefix + "/":
            return self._send(404, "Not found")
        if query.get("rest_route") == ["/wp/v2/pages"]:
            # The wizard page holds [submit_tickets]; a search for another term does not find it.
            links = [] if MODE == "noform" or query.get("search") != ["submit_tickets"] else [{"link": f"http://wp.example{prefix}/?page_id=6"}]
            return self._send(200, json.dumps(links, separators=(",", ":")).replace("/", "\\/"), "application/json")
        if query.get("page_id") == ["6"] and MODE != "noform":
            return self._send(200, FORM)
        self._send(200, FRONT)

    def do_POST(self):
        if MODE == "echo":
            return self._send(200, CREDITS)
        prefix = "/blog" if MODE == "subdir" else ""
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("latin-1"))
        if urlsplit(self.path).path != prefix + "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        if form.get("action") != ["emd_delete_file"] or form.get("nonce") != [NONCE]:
            return self._send(200, "-1")
        if MODE in ("patched", "other"):
            return self._send(200, "1")
        if form.get("path") == ["phpcredits"]:
            return self._send(200, CREDITS + CRITICAL)
        self._send(500, CRITICAL)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
