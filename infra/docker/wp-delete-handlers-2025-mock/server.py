#!/usr/bin/env python3
"""Readmes and file-deletion handlers of five WordPress plugins (CVE 2025 lot 2266). Nothing is ever deleted.

MOCK_PRODUCT picks the plugin. MOCK_MODE: vuln, patched, version-only (handler closed, old readme), other (another
plugin's readme) or catchall (the same page for every request)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

PRODUCTS = {
    "opal-woo-custom-product-variation": {'name': 'Opal Woo Custom Product Variation', 'vuln': '1.2.0', 'patched': '1.2.1', 'probe': None},
    "buddypress-xprofile-image-field": {'name': 'BuddyPress XProfile Custom Image Field', 'vuln': '3.0.1', 'patched': '3.1.0', 'probe': None},
    "wp-pipes": {'name': 'WP Pipes', 'vuln': '1.4.2', 'patched': '1.4.3', 'probe': 'pipes'},
    "fw-gallery": {'name': 'FW Gallery', 'vuln': '6.6.3', 'patched': '9.0.3', 'probe': 'fwmgajax'},
    "fw-food-menu": {'name': 'FW Food Menu', 'vuln': '4.8.4', 'patched': '6.0.1', 'probe': 'fwajax'},
}

SLUG = os.environ.get("MOCK_PRODUCT", "wp-pipes")
MODE = os.environ.get("MOCK_MODE", "patched")
PREFIX = os.environ.get("MOCK_PREFIX", "")
P = PRODUCTS[SLUG]


def readme():
    version = P["patched"] if MODE == "patched" else P["vuln"]
    if MODE == "other":
        return "=== Some Other Plugin ===\nStable tag: 0.1.0\n\n== Changelog ==\n= 0.1.0 =\n"
    if SLUG == "wp-pipes":
        return ("=== Plugin Name ===\nDonate link: http://thimpress.com/\nStable tag: trunk\n\nhttps://thimpress.com/pipes\n\n"
                "== Changelog ==\n\n= %s (2025-05-09) =\n~ Fixed.\n\n= 1.4.1 =\n" % version)
    return "=== %s ===\nStable tag: %s\n\n== Changelog ==\n= %s =\n" % (P["name"], version, version)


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

    def _handle(self, form):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if MODE == "catchall":
            return self._send(200, "File not exists!")
        if not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = url.path[len(PREFIX):]
        if path == "/wp-content/plugins/%s/readme.txt" % SLUG:
            return self._send(200, readme(), "text/plain")
        is_admin = path in ("/wp-admin/admin-ajax.php", "/wp-admin/admin-post.php")
        if is_admin and MODE == "vuln" and P["probe"] == "pipes":
            task = query.get("task", query.get("action", [""]))[0]
            if query.get("page") == ["pipes.pipe"] and task == "delete_template" and self.command == "POST":
                notice = "<br />\n<b>Deprecated</b>:  Optional parameter in <b>common.php</b><br />\n"
                return self._send(200, notice + ("File not exists!" if "filename" in form else "false"))
        elif is_admin and MODE == "vuln" and P["probe"]:
            if query.get("action") == [P["probe"]] and query.get("layout") == ["backup_delete"]:
                msg = "File not found to delete" if query.get("filename") else "No filename to delete"
                return self._send(200, '{"result":null,"msg":"%s"}' % msg, "application/json")
        if is_admin:
            return self._send(400, "0")
        return self._send(404, "Not found")

    def do_GET(self):
        self._handle({})

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self._handle(parse_qs(self.rfile.read(length).decode("utf-8", "replace")))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
