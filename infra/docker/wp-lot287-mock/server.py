#!/usr/bin/env python3
"""WordPress plugin mock: PhotoStack Gallery, Business Directory Plugin and WPNakama.

WP_PRODUCT selects the plugin (photostack, bdp, nakama). WP_MODE is vuln, patched,
blocked (vulnerable version, connection dropped on the injection), other (another plugin) or catchall.
WP_PREFIX is the directory WordPress lives under (default: the web root).
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("WP_PRODUCT", "photostack")
MODE = os.environ.get("WP_MODE", "patched")
PREFIX = os.environ.get("WP_PREFIX", "")

README = {
    "photostack": ("/wp-content/plugins/photostack-gallery/readme.txt", "PhotoStack Gallery", "trunk", "trunk"),
    "bdp": ("/wp-content/plugins/business-directory-plugin/README.TXT",
            "Business Directory Plugin - Easy Listing Directories for WordPress", "6.4.2", "6.4.22"),
    "nakama": ("/wp-content/plugins/wpnakama/readme.txt",
               "WPNakama - Team and multi-Client Collaboration", "0.6.5", "0.6.6"),
}


def sleep_of(text):
    found = re.search(r"SLEEP\((\d)\)", text)
    return int(found.group(1)) if found else 0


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

    def _path(self):
        """Request path relative to the WordPress directory, None outside of it."""
        path = urlsplit(self.path).path
        return path[len(PREFIX):] if path.startswith(PREFIX + "/") else None

    def _drop(self, text):
        """In blocked mode a filter in front of the site closes injection requests."""
        if MODE != "blocked" or "SLEEP(" not in text:
            return False
        self.close_connection = True
        return True

    def _catchall(self):
        if MODE != "catchall":
            return False
        self._send(200, "<html><body>[null] Invalid Payment ID/key</body></html>")
        return True

    def do_GET(self):
        if self._catchall():
            return
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        path, title, vulnerable, fixed = README[PRODUCT]
        if self._path() == path:
            if MODE == "other":
                title = "Hello Dolly"
            stable = fixed if MODE == "patched" else vulnerable
            self._send(200, f"=== {title} ===\nContributors: x\nStable tag: {stable}\n", "text/plain")
        elif (PRODUCT == "nakama" and self._path() == "/" and MODE != "other"
              and query.get("rest_route") == ["/WPNakama/v1/boards"]):
            if self._drop(unquote(url.query)):
                return
            order = query.get("order", [""])[0]
            if MODE == "patched":
                self._send(403, '{"code":"rest_cookie_invalid_nonce"}', "application/json")
                return
            if MODE == "vuln":
                time.sleep(sleep_of(order))
            self._send(200, "[]", "application/json")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        if self._catchall():
            return
        form = parse_qs(body)
        action = form.get("action", [""])[0]
        if self._drop(unquote(body)):
            return
        if self._path() != "/wp-admin/admin-ajax.php" or MODE == "other":
            self._send(400, "0")
        elif PRODUCT == "photostack" and action == "myajax-submit":
            postid = form.get("postid", [""])[0]
            injected = MODE == "vuln" and "UNION SELECT" in postid and "WHERE 1=2" not in postid
            self._send(200, "[null]" if injected else "")
        elif PRODUCT == "bdp" and action == "wpbdp_ajax":
            if MODE == "vuln":
                time.sleep(sleep_of(unquote(form.get("payment[]", [""])[0])))
            self._send(200, "Invalid Payment ID/key")
        else:
            self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
