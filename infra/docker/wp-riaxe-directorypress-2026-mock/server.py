#!/usr/bin/env python3
"""Mock of WordPress with Riaxe Product Customizer (CVE-2026-3599) and DirectoryPress (CVE-2026-3489).

WPRD_MODE: vuln, patched (fixed versions, no delay), noinject (old version, probe blocked),
nononce (no AJAX nonce on the home page), slow (every probe delayed), other (not the plugin).
WPRD_DIR: WordPress sub-directory.
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("WPRD_MODE", "patched")


ROOT = os.environ.get("WPRD_DIR", "")
PLUGINS = [
    ("riaxe-product-customizer", "Riaxe Product Customizer", "readme.txt", "2.1.2", "2.1.3"),
    ("directorypress", "DirectoryPress - Business Directory And Classified Ad Listing", "README.txt", "3.6.26", "3.7.0"),
]


def pause(payload):
    """Delay like the database would: by the SLEEP() of an injected payload."""
    m = re.search(r"SLEEP\((\d+)\)", payload)
    if MODE == "slow":
        time.sleep(5)
    elif MODE in ("vuln", "nononce") and m:
        time.sleep(min(int(m.group(1)), 6))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "other":
            return self._send(200, "<html><title>Blog</title></html>")
        for slug, name, fname, old, new in PLUGINS:
            if path == "%s/wp-content/plugins/%s/%s" % (ROOT, slug, fname):
                ver = new if MODE in ("patched", "slow") else old
                return self._send(200, "=== %s ===\nContributors: x\nStable tag: %s\n" % (name, ver), "text/plain")
        if path == ROOT + "/":
            nonce = "" if MODE == "nononce" else 'var directorypress_js_instance = {"ajaxurl":"a","nonce":"c0ca6208f8"};'
            return self._send(200, "<html><head><script>%s</script></head></html>" % nonce)
        self._send(404, "Not found")

    def do_POST(self):
        u = urlsplit(self.path)
        body = self._body()
        if MODE == "other":
            return self._send(404, "Not found")
        if parse_qs(u.query).get("rest_route") == ["/InkXEProductDesignerLite/add-item-to-cart"]:
            if MODE == "noinject":
                return self._send(403, "Blocked")
            pause(body)
            return self._send(200, '{"status":1,"message":"Record saved into application","customDesignId":0}', "application/json")
        form = parse_qs(body)
        if u.path == ROOT + "/wp-admin/admin-ajax.php" and form.get("action") == ["directorypress_handler_request"]:
            if MODE == "noinject" or form.get("dp_ajax_nonce") != ["c0ca6208f8"]:
                return self._send(200, "No Kiddies!")
            pause(form.get("packages", [""])[0])
            return self._send(200, '{"html":"<div id=\\"directorypress-handler-noctis\\"></div>"}', "application/json")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
