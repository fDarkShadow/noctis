#!/usr/bin/env python3
"""Version markers of commercial WordPress products (static pages only).

LOT433_PRODUCT: digits | jawn | freightco
LOT433_MODE:    vuln (last affected version) | patched (next version)
LOT433_VARIANT: "" | other (another product) | libs (digits: only bundled libraries) |
                core (digits: assets carrying the WordPress version)
LOT433_PREFIX:  WordPress sub-directory, e.g. /wordpress
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

PRODUCT = os.environ.get("LOT433_PRODUCT", "digits")
VULN = os.environ.get("LOT433_MODE", "patched") == "vuln"
VARIANT = os.environ.get("LOT433_VARIANT", "")
PREFIX = os.environ.get("LOT433_PREFIX", "")

# product -> (last affected version, next version)
VERSIONS = {"digits": ("9.2", "9.3"), "jawn": ("1.4.2", "1.4.3"), "freightco": ("1.1.15", "1.1.16")}
NAMES = {"jawn": "Jawn", "freightco": "FreightCo"}
VERSION = VERSIONS[PRODUCT][0 if VULN else 1]


def link(path, ver):
    return "<link rel='stylesheet' href='%s/wp-content/%s?ver=%s' media='all' />\n" % (PREFIX, path, ver)


def files():
    if PRODUCT == "digits":
        assets = "plugins/digits/assets/"
        if VARIANT == "other":
            page = link("plugins/other/assets/css/login.min.css", VERSION)
        elif VARIANT == "libs":
            page = link(assets + "css/bootstrap.min.css", "4.0.0") + link(assets + "js/select2.min.js", "4.0.13")
            page += link("themes/x/style.css", "6.9")
        elif VARIANT == "core":
            page = '<meta name="generator" content="WordPress 7.0" />' + link(assets + "css/login.min.css", "7.0")
        else:
            page = link(assets + "css/login.min.css", VERSION) + link(assets + "css/main.min.css", VERSION)
        return {"/": "<html><head>%s</head></html>" % page}
    name = "Twenty Twenty-Four" if VARIANT == "other" else NAMES[PRODUCT]
    css = "/*\nTheme Name: %s\nAuthor: Example\nVersion: %s\n*/\n" % (name, VERSION)
    return {"/wp-content/themes/%s/style.css" % PRODUCT: css}


FILES = files()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        body = FILES.get(path[len(PREFIX):]) if path.startswith(PREFIX + "/") else None
        data = (body if body is not None else "Not found").encode()
        self.send_response(200 if body is not None else 404)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
