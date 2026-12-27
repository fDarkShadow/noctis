#!/usr/bin/env python3
# Mock of WordPress version files for CE21 Suite, the AI Hub theme and Felan Framework.
# LOT_PRODUCT: ce21 | aihub | felan; LOT_MODE: vuln | patched; LOT_VARIANT: assets (no readme, the
# version is only on the home page), libs (home page carries bundled libraries only), other (another
# product under the same paths), mixed (assets disagree on the version).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("LOT_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("LOT_PRODUCT", "")
VARIANT = os.environ.get("LOT_VARIANT", "")
FELAN = "/wp-content/plugins/felan-framework/"


def pages():
    out = {}
    if PRODUCT == "ce21":
        name = "Another Suite" if VARIANT == "other" else "CE21 Suite"
        ver = ("2.2.0" if VARIANT == "old" else "2.3.1") if VULN else "2.3.8"
        out["/wp-content/plugins/ce21-suite/README.txt"] = "=== %s ===\nStable tag:        %s\n" % (name, ver)
        if VARIANT == "log":
            # CVE-2025-11008: the sign-on log written by 2.3.1, left in the site root (made-up token)
            out["/plugin-log.txt"] = ("Updated on December 24, 2026, 8:00:00 pm\n TOKEN: not-a-real-token\n try\n"
                                      "catch: \n ======================\n")
        elif VARIANT == "catchall":
            out["/plugin-log.txt"] = "<html>Updated on our site. TOKEN: none, try again.</html>\n"
    elif PRODUCT == "aihub":
        name = "Another Theme" if VARIANT == "other" else "AI Hub"
        ver = "1.3.7" if VULN else "1.3.8"
        out["/wp-content/themes/aihub/style.css"] = "/*\nTheme Name: %s\nVersion: %s\n*/\n" % (name, ver)
    elif PRODUCT == "felan":
        ver = "1.1.4" if VULN else "1.1.5"
        if VARIANT not in ("assets", "libs", "mixed"):
            name = "Another Framework" if VARIANT == "other" else "Felan Framework"
            out[FELAN + "readme.txt"] = "=== %s ===\nStable tag: %s\n" % (name, ver)
        libs = ('<script src="/wp-includes/js/jquery/jquery.min.js?ver=3.7.1"></script>\n'
                '<link href="%sassets/libs/select2/select2.min.css?ver=1.0.0">\n'
                '<script src="%sassets/js/swiper.min.js?ver=1.1.0"></script>\n') % (FELAN, FELAN)
        own = '<script src="%sassets/js/frontend.min.js?ver=%s"></script>\n' % (FELAN, ver)
        if VARIANT == "assets":
            out["/"] = "<html>\n" + libs + own + "</html>\n"
        elif VARIANT == "mixed":
            # an unlisted bundled library next to the plugin's own asset
            lib = '<script src="%sassets/js/unlisted-widget.js?ver=1.0.0"></script>\n' % FELAN
            out["/"] = "<html>\n" + lib + own + "</html>\n"
        elif VARIANT == "libs":
            out["/"] = "<html>\n" + libs + "</html>\n"
    return out


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        body = pages().get(self.path)
        data = (body if body is not None else "Not found").encode()
        self.send_response(200 if body is not None else 404)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
