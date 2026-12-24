#!/usr/bin/env python3
"""Static files of a WordPress site running one commercial theme or plugin.

WP_PRODUCT: amely (theme) | wpams | storefinder | modalsurvey | smartnotification (plugins)
WP_VERSION: version the product announces
WP_VARIANT: "" (style.css / readme.txt) | other (same path, another product)
            | assets (no readme, versioned assets on the home page) | libs (only bundled libraries versioned)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

PRODUCT = os.environ.get("WP_PRODUCT", "amely")
VERSION = os.environ.get("WP_VERSION", "")
VARIANT = os.environ.get("WP_VARIANT", "")

# product -> (plugin slug, readme title)
PLUGINS = {
    "wpams": ("apartment-management", "WPAMS apartment management"),
    "storefinder": ("superstorefinder-wp", "Super Store Finder"),
    "modalsurvey": ("modal-survey", "Modal Survey"),
    "smartnotification": ("smio-push-notification", "Smart Notification"),
}


def home():
    tags = ['<meta name="generator" content="WordPress 6.8.1" />',
            '<script src="/wp-includes/js/jquery/jquery.min.js?ver=3.7.1"></script>']
    if PRODUCT in PLUGINS:
        base = "/wp-content/plugins/%s/assets" % PLUGINS[PRODUCT][0]
        if VARIANT == "assets":
            tags.append('<link rel="stylesheet" href="%s/css/style.css?ver=%s">' % (base, VERSION))
            tags.append('<script src="%s/js/functions.js?ver=%s"></script>' % (base, VERSION))
            tags.append('<script src="%s/js/select2.min.js?ver=4.0.3"></script>' % base)
        elif VARIANT == "libs":
            tags.append('<link rel="stylesheet" href="%s/css/select2.css?ver=1.1.3">' % base)
            tags.append('<script src="%s/js/jquery.validate.js?ver=1.1.3"></script>' % base)
            tags.append('<script src="%s/js/functions.js?ver=6.8.1"></script>' % base)
            tags.append('<link rel="stylesheet" href="%s/css/toastr.css?ver=2.1.3">' % base)
            tags.append('<script src="%s/js/smoothscroll.js?ver=2.1.3"></script>' % base)
    return "<!DOCTYPE html><html><head>%s</head><body></body></html>" % "".join(tags)


def files():
    out = {"/": (home(), "text/html")}
    if PRODUCT == "amely":
        name = "Twenty Twenty-Four" if VARIANT == "other" else "Amely"
        css = "/*\nTheme Name: %s\nAuthor: ThemeMove\nVersion: %s\n*/\n" % (name, VERSION)
        out["/wp-content/themes/amely/style.css"] = (css, "text/css")
    elif VARIANT in ("", "other"):
        slug, title = PLUGINS[PRODUCT]
        if VARIANT == "other":
            title = "Hello Dolly"
        readme = "=== %s ===\nContributors: example\nStable tag: %s\n" % (title, VERSION)
        out["/wp-content/plugins/%s/readme.txt" % slug] = (readme, "text/plain")
    return out


FILES = files()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        body, ctype = FILES.get(self.path.split("?", 1)[0], (None, "text/plain"))
        data = (body if body is not None else "Not found").encode()
        self.send_response(200 if body is not None else 404)
        self.send_header("Content-Type", ctype + "; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
