#!/usr/bin/env python3
"""Five WordPress plugins: readme files, one AJAX action or REST route each (static replies).

CVE_PRODUCT: plugin slug (see PLUGINS)
CVE_MODE:    vuln (last affected release) | patched (first release without the flaw)
CVE_VARIANT: "" | other (another plugin's readme, nothing else) | catchall (same reply to every URL)
             | readme_only (action and route closed, readme still served)
             | assets (ListingPro Lead Form: no readme, versioned assets on the home page)
             | libraries (ListingPro Lead Form: no readme, only bundled library assets)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

# slug -> (readme title, contributors, last affected release, first release without the flaw)
PLUGINS = {
    "media-library-assistant": ("Media Library Assistant", "dglingren", "3.29", "3.30"),
    "master-addons": ("Master Addons For Elementor - White Label, Free Widgets", "jwthemeltd, litonice13", "2.0.9.9.4",
                      "2.1.0"),
    "quiz-master-next": ("Quiz and Survey Master (QSM) - Easy Quiz and Survey Maker", "quizsurvey,expresstech",
                         "10.3.2", "10.3.3"),
    "wp-yandex-metrika": ("Yandex.Metrica", "yandexmetrika", "1.2.4", "1.2.5"),
    "listingpro-lead-form": ("ListingPro Lead Form", "cridiostudio", "1.0.7", "1.0.8"),
}
SLUG = os.environ.get("CVE_PRODUCT", "media-library-assistant")
TITLE, AUTHOR, LAST, FIXED = PLUGINS[SLUG]
VULN = os.environ.get("CVE_MODE", "patched") == "vuln"
VARIANT = os.environ.get("CVE_VARIANT", "")
VERSION = LAST if VULN else FIXED
if VARIANT == "other":
    TITLE, AUTHOR = "Hello Dolly", "matt"
# The same reply to every URL, shaped like the positive answer of each test.
CATCHALL = {"master-addons": "true", "wp-yandex-metrika": '{"isSent":false}'}
FORBIDDEN = '{"code":"rest_forbidden","message":"Sorry, you are not allowed to do that.","data":{"status":401}}'
MEDIA = ('[{"slug":"noctis-image","source_url":'
         '"http:\\/\\/wp.invalid\\/wp-content\\/uploads\\/2025\\/01\\/noctis-image.png"}]')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json; charset=UTF-8", headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _not_found(self):
        self._send(404, "Not found", "text/plain")

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if VARIANT == "catchall":
            return self._send(200, CATCHALL.get(SLUG, "OK"))
        if url.path == "/wp-content/plugins/%s/readme.txt" % SLUG:
            if VARIANT in ("assets", "libraries"):
                return self._not_found()
            return self._send(200, "=== %s ===\nContributors: %s\nStable tag: %s\n" % (TITLE, AUTHOR, VERSION),
                              "text/plain")
        if url.path == "/" and not query:
            page = "<html><body>%s</body></html>"
            asset = '<script src="http://wp.invalid/wp-content/plugins/listingpro-lead-form/%s"></script>'
            if VARIANT == "assets":
                return self._send(200, page % (asset % ("assets/js/lead-form.js?ver=" + VERSION)), "text/html")
            if VARIANT == "libraries":
                return self._send(200, page % (asset % "assets/js/select2.min.js?ver=1.0.3"), "text/html")
            return self._send(200, page % "", "text/html")
        if VARIANT in ("other", "readme_only"):
            return self._not_found()
        route = query.get("rest_route", [""])[0]
        action = query.get("action", [""])[0]
        if SLUG == "master-addons" and route.startswith("/masteraddons/v2/ma-template/"):
            if not VULN:
                return self._send(401, FORBIDDEN)
            if route == "/masteraddons/v2/ma-template/get/999999999/":
                return self._send(200, "true")
            return self._send(200, "")
        if SLUG == "media-library-assistant" and route == "/wp/v2/media":
            return self._send(200, MEDIA)
        if url.path == "/wp-admin/admin-ajax.php":
            if SLUG == "media-library-assistant" and action == "mla_named_transfer":
                if VULN and query.get("mla_item") == ["noctis-image"]:
                    return self._send(200, "PNG", "image/png",
                                      [("Content-Disposition", 'attachment; filename="noctis-image.png"')])
                return self._send(200, "<html><head><title>Download Error</title></head>"
                                       "<body>ERROR: mla_item not found.</body></html>", "text/html")
            if SLUG == "wp-yandex-metrika" and action == "yam_get_purchase":
                if VULN:
                    return self._send(200, '{"isSent":false}', "text/html")
                return self._send(403, "-1", "text/html")
            return self._send(400, "0", "text/html")
        return self._not_found()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
