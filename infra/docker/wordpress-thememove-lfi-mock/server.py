#!/usr/bin/env python3
"""style.css of ThemeMove WordPress themes (static pages only).

TM_PRODUCT: mitech | healsoul | makeaholic | unicamp | maxcoach | smilepure | businext
TM_MODE:    vuln (highest affected version) | patched (first version outside the range)
TM_VARIANT: "" | other (same path, another theme) | starred (" * " header lines)
TM_PREFIX:  WordPress sub-directory, e.g. /wordpress
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# slug -> (theme name, highest affected version, first version outside the range)
THEMES = {"mitech": ("Mitech", "2.3.4", "2.3.5"), "healsoul": ("HealSoul", "2.2.3", "2.2.4"), "makeaholic": ("Makeaholic", "1.8.4", "1.8.5"), "unicamp": ("Unicamp", "2.6.3", "2.6.4"), "maxcoach": ("MaxCoach", "3.2.5", "3.2.6"), "smilepure": ("SmilePure", "1.8.4", "1.8.5"), "businext": ("Businext", "2.4.3", "2.4.4")}

PRODUCT = os.environ.get("TM_PRODUCT", "mitech")
NAME, AFFECTED, FIXED = THEMES[PRODUCT]
VERSION = AFFECTED if os.environ.get("TM_MODE", "patched") == "vuln" else FIXED
VARIANT = os.environ.get("TM_VARIANT", "")
PREFIX = os.environ.get("TM_PREFIX", "")
PATH = PREFIX + "/wp-content/themes/%s/style.css" % PRODUCT


def style():
    name = "Twenty Twenty-Four" if VARIANT == "other" else NAME
    if VARIANT == "starred":
        return "/**\n * Theme Name: %s\n * Version: %s\n */\n" % (name, VERSION)
    return "/*\nTheme Name: %s\nAuthor: Example\nVersion: %s\n*/\n" % (name, VERSION)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        found = self.path.split("?", 1)[0] == PATH
        data = (style() if found else "Not found").encode()
        self.send_response(200 if found else 404)
        self.send_header("Content-Type", "text/css" if found else "text/plain")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
