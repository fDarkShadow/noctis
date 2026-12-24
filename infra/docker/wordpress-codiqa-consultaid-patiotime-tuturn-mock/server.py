#!/usr/bin/env python3
"""Version files of commercial WordPress products (static only).

WPC_PRODUCT: codiqa | consultaid | patiotime | tuturn
WPC_MODE:    vuln | patched
WPC_VARIANT: "" | other (same path, another product) | assets (tuturn without readme) |
             libs (tuturn loading only bundled libraries and core-versioned files)
WPC_PREFIX:  WordPress sub-directory, e.g. /wordpress
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

PRODUCT = os.environ.get("WPC_PRODUCT", "codiqa")
VULN = os.environ.get("WPC_MODE", "patched") == "vuln"
VARIANT = os.environ.get("WPC_VARIANT", "")
PREFIX = os.environ.get("WPC_PREFIX", "")

# product -> (vulnerable version, fixed version, theme name)
PRODUCTS = {
    "codiqa": ("1.2.7", "1.2.8", "Codiqa"),
    "consultaid": ("1.4.3", "1.4.4", "Consult Aid"),
    "patiotime": ("2.0.0", "2.1.0", "PatioTime"),
    "tuturn": ("3.5", "3.6", "Tuturn"),
}
VULN_V, FIXED_V, NAME = PRODUCTS[PRODUCT]
VERSION = VULN_V if VULN else FIXED_V
if VARIANT == "other":
    NAME = "Twenty Twenty-Four"


def files():
    if PRODUCT != "tuturn":
        css = "/*\nTheme Name: %s\nAuthor: Example\nVersion: %s\n*/\n" % (NAME, VERSION)
        return {"/wp-content/themes/%s/style.css" % PRODUCT: css}
    base = PREFIX + "/wp-content/plugins/tuturn"
    head = '<meta name="generator" content="WordPress 2.9" />'
    links = ['<script src="%s/wp-includes/js/jquery/jquery.min.js?ver=2.9"></script>' % PREFIX,
             '<link href="%s/public/css/select2.min.css?ver=1.0.1" rel="stylesheet">' % base,
             '<script src="%s/public/js/vendor/swiper-bundle.min.js?ver=2.0.1"></script>' % base,
             '<link href="%s/public/css/no-version.css?ver=2.9" rel="stylesheet">' % base]
    links.insert(1, '<script src="%s/public/js/nice-select.min.js?ver=1.1.0"></script>' % base)
    if VARIANT != "libs":
        links.append('<script src="%s/public/js/tuturn-public.js?ver=%s"></script>' % (base, VERSION))
    out = {"/": "<html><head>%s%s</head><body></body></html>" % (head, "".join(links))}
    if VARIANT in ("", "other"):
        out["/wp-content/plugins/tuturn/readme.txt"] = "=== %s ===\nStable tag: %s\n" % (NAME, VERSION)
        if VARIANT == "other":
            out["/"] = "<html><body>another site</body></html>"
    return out


FILES = files()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        body = None
        if path.startswith(PREFIX + "/"):
            body = FILES.get(path[len(PREFIX):])
        data = (body if body is not None else "Not found").encode()
        ctype = "text/html" if path.endswith("/") else "text/plain"
        self.send_response(200 if body is not None else 404)
        self.send_header("Content-Type", ctype + "; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
