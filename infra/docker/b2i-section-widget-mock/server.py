#!/usr/bin/env python3
# Mock of five WordPress plugins (lot 6199): their readme files and the post handler of B2i Investor Tools.
# MOCK_MODE: vuln | patched. MOCK_PRODUCT selects one plugin, MOCK_VARIANT a special case (catchall, other, noreadme, redirect...), MOCK_PREFIX a subfolder.
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

# slug: (readme file name, readme of an affected release, readme of a later release)
PRODUCTS = {
    "wp-auto-spinner": ("readme.txt",
        "=== Wordpress Auto Spinner ===\nStable tag: 3.26.0\n",
        "=== Wordpress Auto Spinner ===\nStable tag: 3.27.0\n"),
    "category-widget": ("Readme.txt",
        "=== Category Widget ===\nContributors: vinoth06, buffercode\nStable tag: 2.0.2\n",
        "=== Category Widget ===\nContributors: vinoth06, buffercode\nStable tag: 2.0.3\n"),
    "mycustomwidget": ("readme.txt",
        "=== Plugin Name ===\nContributors: Janek Niefeldt\nDonate link: http://www.janek-niefeldt.de/blog/mycustomwidget\nStable tag: 2.0.5\n",
        "=== Plugin Name ===\nContributors: Janek Niefeldt\nDonate link: http://www.janek-niefeldt.de/blog/mycustomwidget\nStable tag: 2.0.6\n"),
    "section-widget": ("readme.txt",
        "=== Section Widget ===\nContributors: oltdev, godfreykfc, enej\nStable tag: trunk\n\n== Changelog ==\n\n= Version 3.2.4 =\n* Fixes\n",
        "=== Section Widget ===\nContributors: oltdev, godfreykfc, enej\nStable tag: trunk\n\n== Changelog ==\n\n= Version 3.4 =\n* Fixes\n"),
    "b2i-investor-tools": ("readme.txt",
        "=== B2i Investor Tools ===\nContributors: b2ijoe\nStable tag: 1.0.7.9\n",
        "=== B2i Investor Tools ===\nContributors: b2ijoe\nStable tag: 1.0.8\n"),
}
MODE = os.environ.get("MOCK_MODE", "patched")
SLUG = os.environ.get("MOCK_PRODUCT", "b2i-investor-tools")
VARIANT = os.environ.get("MOCK_VARIANT", "")
PREFIX = os.environ.get("MOCK_PREFIX", "")
README, AFFECTED, LATER = PRODUCTS[SLUG]


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urlsplit(self.path).path
        if VARIANT == "catchall":
            return self._send(200, f"<html><body>Welcome {unquote(self.path)}</body></html>", "text/html")
        if VARIANT == "redirect":
            # The readme URL sends the client elsewhere; the readme found there is not this site's.
            if path == "/elsewhere/readme.txt":
                return self._send(200, AFFECTED)
            if path == f"{PREFIX}/wp-content/plugins/{SLUG}/{README}":
                self.send_response(302)
                self.send_header("Location", "/elsewhere/readme.txt")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return None
            return self._send(404, "Not found")
        if path != f"{PREFIX}/wp-content/plugins/{SLUG}/{README}" or VARIANT == "noreadme":
            return self._send(404, "Not found")
        if VARIANT == "other":
            return self._send(200, "=== Another Plugin ===\nContributors: someone\nStable tag: 1.0\n")
        return self._send(200, AFFECTED if MODE == "vuln" else LATER)

    def do_POST(self):
        url = urlsplit(self.path)
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        if VARIANT == "catchall":
            return self._send(200, f"<html><body>You sent {raw} {unquote(raw)}</body></html>", "text/html")
        # "nopost": a firewall refuses the POST, the readme is still served
        if VARIANT == "nopost":
            return self._send(403, "Forbidden")
        form = parse_qs(raw)
        if VARIANT == "other":
            return self._send(404, "Not found")
        if SLUG != "b2i-investor-tools" or url.path != f"{PREFIX}/" or "bizid" not in form:
            return self._send(404, "Not found")
        page = "text/html; charset=UTF-8"
        if not form.get("postkey"):
            return self._send(200, "No postkey", page)
        if VARIANT == "handpatched":
            return self._send(200, "BizID Failed match " + html.escape(form["bizid"][0]), page)
        if MODE != "vuln":
            return self._send(200, "Fail B", page)
        return self._send(200, "BizID Failed match " + form["bizid"][0], page)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
