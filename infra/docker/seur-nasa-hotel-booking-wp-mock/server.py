#!/usr/bin/env python3
# WordPress sites carrying one of the plugins of CVE-2025-39506/39526/4414/46444/46474.
# MOCK_PRODUCT selects the slug. MOCK_MODE: vuln or patched (first version outside the range).
# MOCK_VARIANT: "home" (no readme, version only on a home page asset), "libs" (no readme, only bundled
# libraries on the home page), "other" (another product's readme), "echo" (catch-all: the same proof text
# for every request), "noajax" (readme only, the AJAX action answers 0). MOCK_PREFIX: sub-directory install.
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "seur")
MODE = os.environ.get("MOCK_MODE", "patched")
VARIANT = os.environ.get("MOCK_VARIANT", "")
PREFIX = os.environ.get("MOCK_PREFIX", "")

TITLE, BAD, GOOD, ASSET = {
    "nasa-core": ("Nasa Core", "6.3.2", "6.3.3", "assets/js/min/nasa-core.min.js"),
    "nd-booking": ("Hotel Booking", "3.6", "3.7", "assets/js/script.js"),
    "cmsmasters-content-composer": ("CMSMasters Content Composer", "2.5.6", "2.5.7", "js/cmsmasters-content-composer.js"),
    "ap-plugin-scripteo": ("Ads Pro - Multi-Purpose WordPress Advertising Manager", "4.89", "4.90", "frontend/js/script.js"),
    "seur": ("SEUR Oficial", "2.2.23", "2.2.24", "assets/js/seur.js"),
}[PRODUCT]
VERSION = GOOD if MODE == "patched" else BAD

OPML = '<?xml version="1.0"?>\n<opml version="1.0">\n<head>\n<!-- generator="WordPress/6.8.3" -->\n</head>\n<body>\n</body>\n</opml>\n'
STATE = '<input title="Type State" type="text" name="state" class="form-control" placeholder="EX : State" value="">'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _echo(self):
        self._send(200, OPML + "Example PHP Ad")

    def do_GET(self):
        if VARIANT == "echo":
            return self._echo()
        path = urlsplit(self.path).path
        root = f"{PREFIX}/wp-content/plugins/{PRODUCT}"
        if path == f"{root}/readme.txt" and VARIANT not in ("home", "libs"):
            title = "Some Other Product" if VARIANT == "other" else TITLE
            return self._send(200, f"=== {title} ===\nContributors: x\nStable tag: {VERSION}\n", "text/plain")
        if path == f"{PREFIX}/" and VARIANT in ("home", "libs"):
            asset, ver = (ASSET, VERSION) if VARIANT == "home" else ("assets/swiper/swiper-bundle.min.js", "2.0.1")
            return self._send(200, f'<html><script src="{root}/{asset}?ver={ver}"></script>'
                                   '<script src="/wp-includes/js/jquery/jquery.min.js?ver=3.7.1"></script>'
                                   '<link href="/wp-includes/css/dist/block-library/style.min.css?ver=6.8.3"></html>')
        self._send(404, "Not found")

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1"))
        if VARIANT == "echo":
            return self._echo()
        action = form.get("action", [""])[0]
        if urlsplit(self.path).path != f"{PREFIX}/wp-admin/admin-ajax.php" or VARIANT:
            return self._send(400, "0")
        if PRODUCT == "seur" and action == "seur_country_state_process":
            if MODE == "vuln" and form.get("country", [""])[0] == "../../../../../../wp-links-opml":
                # the real plugin prints the OPML, then dies on asort() of the include result
                return self._send(500, OPML + "<p>There has been a critical error on this website.</p>", "text/xml")
            return self._send(200, STATE)
        if PRODUCT == "ap-plugin-scripteo" and action == "bsa_preview_callback":
            found = MODE == "vuln" and form.get("bsa_template", [""])[0] == "../php/example"
            return self._send(200, "Example PHP Ad" if found else "")
        self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
