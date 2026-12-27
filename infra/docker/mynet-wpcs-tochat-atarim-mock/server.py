#!/usr/bin/env python3
"""Mock for the TOCHAT.BE, Atarim, WPCS and MyNET feeds (MOCK_PRODUCT).

MOCK_MODE: vuln | patched | other (site without the product) | catchall (echoes every request)
           | blocked (WPCS: AJAX refused, readme only) | slow (MyNET: every page is slow)
           | tarpit (MyNET: any stacked SELECT is held 6 s, whatever its argument)
MOCK_PREFIX mounts WordPress under a sub-directory.
"""
import html
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit
from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "tochat")
MODE = os.environ.get("MOCK_MODE", "patched")
PREFIX = os.environ.get("MOCK_PREFIX", "")

# product: (slug, readme title, affected version, fixed version)
PLUGINS = {
    "tochat": ("tochat-be", "TOCHAT.BE", "1.3.0", "1.3.2"),
    "atarim": ("atarim-visual-collaboration", "Visual Website Collaboration, Feedback & Project Management - Atarim", "4.0", "4.0.1"),
    "wpcs": ("currency-switcher", "WPCS - WordPress Currency Switcher Professional", "1.2.0.3", "1.2.0.4"),
}
CAPTION = re.compile(r"\]\[caption width=\d+ caption=(\w+)\]")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _route(self):
        url = urlsplit(self.path)
        path, query = url.path, parse_qs(url.query)
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("utf-8", "replace")) if length else {}
        if MODE == "catchall":
            echo = html.escape(unquote(self.path) + str(form))
            return self._send(200, f"<html>TOCHAT.BE Atarim WPCS wp-caption-text {echo}</html>")
        if PRODUCT == "mynet":
            return self._mynet(path)
        if PREFIX:
            if not path.startswith(PREFIX + "/"):
                return self._send(404, "Not found")
            path = path[len(PREFIX):]
        slug, title, old, new = PLUGINS[PRODUCT]
        if path == f"/wp-content/plugins/{slug}/readme.txt" and MODE != "other":
            version = new if MODE == "patched" else old
            return self._send(200, f"=== {title} ===\nStable tag: {version}\n", "text/plain")
        if PRODUCT == "wpcs" and path == "/wp-admin/admin-ajax.php" and self.command == "POST":
            if MODE == "blocked":
                return self._send(403, "Forbidden")
            action = (query.get("action") or form.get("action") or [""])[0]
            if MODE != "other" and action == "wpcs_rates_current_currency":
                found = CAPTION.search(form.get("exclude", [""])[0])
                shown = ""
                if MODE == "vuln" and found:
                    shown = (f'<figure class="wp-caption alignnone">x<figcaption class="wp-caption-text">'
                             f'{found.group(1)}</figcaption></figure>')
                return self._send(200, f'<div class="wpcs_rates_shortcode"></div>{shown}')
            return self._send(400, "0")
        return self._send(404, "Not found")

    def _mynet(self, path):
        if MODE == "other" or path != "/MyNetFormBD.asp":
            return self._send(404, "Not found")
        if MODE == "slow":
            time.sleep(6)
        value = parse_qs(urlsplit(self.path).query).get("intmenu", [""])[0]
        found = re.search(r";SELECT PG_SLEEP\((\d+)\)", value)
        if MODE == "vuln" and found:
            time.sleep(min(int(found.group(1)), 10))
        if MODE == "tarpit" and ";SELECT" in value:
            time.sleep(6)
        return self._send(200, "<html><body><form name='registar'></form></body></html>")

    do_GET = _route
    do_POST = _route


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
