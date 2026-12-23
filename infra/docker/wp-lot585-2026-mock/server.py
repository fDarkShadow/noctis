#!/usr/bin/env python3
"""Mock of a WordPress site for the lot 585 tests: LocateAndFilter, Shibboleth, Infocob CRM Forms and
Easy Upload Files During Checkout.

MOCK selects the plugin (laf, shib, infocob, eufdc), MODE is vuln, patched or other. "subdir" serves the vulnerable
site under /blog. eufdc also takes "nowoo" (affected readme, handler not loaded), "redirect" (every eufdc request is
redirected to the login page) and "reflect" (every eufdc request echoes the raw parameter in Location).
"""
import base64
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("MODE", "patched")
MOCK = os.environ.get("MOCK", "laf")
PREFIX = "/blog" if MODE == "subdir" else ""

# slug, readme name, title, contributor, affected release, release served when patched
PLUGINS = {
    "laf": ("locateandfilter", "README.txt", "LocateAndFilter", "dgamoni", "1.7", "1.7.2"),
    "shib": ("shibboleth", "readme.txt", "Shibboleth", "michaelryanmcneill", "2.5.4", "2.5.5"),
    "infocob": ("infocob-crm-forms", "readme.txt", "Infocob CRM Forms", "laforgej", "2.7.0", "2.7.1"),
    "eufdc": ("easy-upload-files-during-checkout", "readme.txt", "Easy Upload Files During Checkout",
              "fahadmahmood", "3.0.3", "3.0.4"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", location=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        if location:
            self.send_header("Location", location)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "other":
            return self._send(200 if url.path == "/" else 404, "<title>Another site</title>")
        slug, readme, title, author, old, new = PLUGINS[MOCK]
        if url.path == f"{PREFIX}/wp-content/plugins/{slug}/{readme}":
            version = new if MODE == "patched" else old
            return self._send(200, f"=== {title} ===\nContributors: {author}\nStable tag: {version}\n", "text/plain")
        query = parse_qs(url.query)
        if MOCK == "eufdc" and url.path == PREFIX + "/" and "eufdc" in query:
            value = query["eufdc"][0]
            if MODE == "redirect":
                return self._send(302, "", location="/wp-login.php")
            if MODE == "reflect":
                return self._send(302, "", location="/?next=" + value)
            if MODE in ("vuln", "subdir"):
                sql = base64.b64decode(value).decode("utf-8", "replace")
                found = re.search(r"UNION SELECT .*CONCAT\(0x2f6e6f637469732d,(\d+)\*(\d+)\)", sql)
                if found:
                    return self._send(302, "", location="/noctis-%d" % (int(found[1]) * int(found[2])))
        return self._send(200 if url.path == PREFIX + "/" else 404, "<title>Shop</title>")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
