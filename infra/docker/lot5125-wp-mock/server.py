#!/usr/bin/env python3
# WordPress mock for the lot 5125 plugin version tests.
# MOCK_PRODUCT: plugin slug. MOCK_MODE: "" | other | subdir | noreadme (readme blocked, page trace only).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

VULN = os.environ.get("LOT5125_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("MOCK_PRODUCT", "")
MODE = os.environ.get("MOCK_MODE", "")

# slug -> (readme title, plugin name, affected release, later release), shaped like the wordpress.org packages
PLUGINS = {
    "posts-date-ranges": ('=== Posts Date Ranges ===', 'Posts Date Ranges', "3.0", "3.1"),
    "taggator": ('=== Plugin Name ===', 'TagGator', "1.54", "3.1.0"),
    "increase-sociability": ('=== Plugin Name ===', 'Increase Sociability', "1.3.0", "1.4"),
    "visual-recent-posts": ('=== Visual Recent Posts ===', 'Visual Recent Posts', "1.2.3", "1.3"),
    "comments-on-feed": ('=== Plugin Name ===', 'Comments On Feed', "1.2.1", "1.3"),
}
CONTRIBUTORS = {
    "posts-date-ranges": "Contributors: jaytesh\n",
    "taggator": "Contributors: PsMan\n",
    "increase-sociability": "Contributors: preblogging\n",
    "visual-recent-posts": "Contributors: oktoberfive\n",
    "comments-on-feed": "Contributors: moallemi\n",
}
# page traces the plugin leaves when it is active
PAGES = {
    "increase-sociability": ("/", "<html><body><p>Blog</p>\n<!-- Increase Socialability %s - http://www.preblogging.com/increase-sociability/ -->\n </body></html>"),
    "comments-on-feed": ("/?cof_list=1", "<html><body dir=''>\n<!-- Comments On Feed %s Developed By Reza Moallemi - http://www.moallemi.ir/blog -->\n<div id=\"comments\"></div></body></html>"),
}


def readme(slug, version):
    title, name, _, _ = PLUGINS[slug]
    if slug == "taggator" and version != PLUGINS[slug][2]:
        title = "=== TagGator ==="  # the rewritten release renamed its readme heading
    # Comments On Feed ships a quoted "trunk" stable tag: the release is only in the changelog.
    stable = '"trunk"' if slug == "comments-on-feed" else version
    return "\ufeff%s\n%sStable tag: %s\n\n%s lets your feed visitors write comments.\n\n== Changelog ==\n\n= %s =\n* Release.\n" % (
        title, CONTRIBUTORS[slug], stable, name, version)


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
        path = url.path
        if MODE == "subdir":
            if not path.startswith("/blog/"):
                return self._send(404, "<html><body>Not found</body></html>")
            path = path[len("/blog"):]
        if PRODUCT not in PLUGINS:
            return self._send(404, "<html><body>Not found</body></html>")
        _, _, old, new = PLUGINS[PRODUCT]
        version = old if VULN else new
        if path == "/wp-content/plugins/%s/readme.txt" % PRODUCT and MODE != "noreadme":
            if MODE == "other":
                return self._send(200, "=== Another Plugin ===\nStable tag: 0.1\n", "text/plain")
            return self._send(200, readme(PRODUCT, version), "text/plain; charset=UTF-8")
        if PRODUCT in PAGES and MODE != "other":
            page, html = PAGES[PRODUCT]
            if path + ("?" + url.query if url.query else "") == page:
                return self._send(200, html % version)
        self._send(404, "<html><body>Not found</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
