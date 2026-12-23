#!/usr/bin/env python3
"""style.css of the Qode/Mikado/Elated WordPress themes (static pages only).

QTP_PRODUCT: luxedrive | ashtanga | easymeals | roisin | techlink
QTP_MODE:    vuln (last affected version) | patched (next version)
QTP_VARIANT: "" | other (same path, another theme)
QTP_PREFIX:  WordPress sub-directory, e.g. /wordpress
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# product -> (slug, theme name, last affected version, next version, author)
THEMES = {
    "luxedrive": ("luxedrive", "LuxeDrive", "1.4", "1.5", "Mikado Themes"),
    "ashtanga": ("ashtanga", "Ashtanga", "1.2", "1.3", "Mikado Themes"),
    "easymeals": ("easymeals", "EasyMeals", "1.5.1", "1.6", "Mikado Themes"),
    "roisin": ("roisin", "Roisin", "1.4", "1.5", "Elated Themes"),
    "techlink": ("techlink", "TechLink", "1.3", "1.4", "Mikado Themes"),
}
SLUG, NAME, LAST, NEXT, AUTHOR = THEMES[os.environ.get("QTP_PRODUCT", "luxedrive")]
VERSION = LAST if os.environ.get("QTP_MODE", "patched") == "vuln" else NEXT
if os.environ.get("QTP_VARIANT", "") == "other":
    NAME = "Twenty Twenty-Four"
PATH = "%s/wp-content/themes/%s/style.css" % (os.environ.get("QTP_PREFIX", ""), SLUG)
CSS = "/*\n  Theme Name: %s\n  Author: %s\n  Version: %s\n*/\n" % (NAME, AUTHOR, VERSION)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        found = self.path == PATH
        body = (CSS if found else "Not found").encode()
        self.send_response(200 if found else 404)
        self.send_header("Content-Type", "text/css" if found else "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
