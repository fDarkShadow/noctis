#!/usr/bin/env python3
"""Mock for noctis CVE 2024 lot 5337 (WordPress: Drag and Drop upload for CF7, SimpleShop, Last Viewed
Posts, Jupiter X Core). Replies copy the ones read on the real plugins (Jupiter X Core: readme/asset only).

LOT5337_MODE: vuln or patched. LOT5337_PRODUCT: cf7del, cf7list, simpleshop, lvp, jupiterx.
LOT5337_VARIANT: other, noreadme, readme (no active surface), echo, catchall, nginx,
json (later releases answer the refusal in JSON).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT5337_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("LOT5337_PRODUCT", "")
VARIANT = os.environ.get("LOT5337_VARIANT", "")

CF7 = ("drag-and-drop-multiple-file-upload-contact-form-7",
       "Drag and Drop Multiple File Upload - Contact Form 7")
# product -> (plugin slug, readme title, vulnerable version, fixed version)
WP = {
    "cf7del": CF7 + ("1.3.8.5", "1.3.8.6"),
    "cf7list": CF7 + ("1.3.7.7", "1.3.7.8"),
    "simpleshop": ("simpleshop-cz", "SimpleShop", "2.10.2", "2.10.3"),
    "lvp": ("last-viewed-posts", "Last Viewed Posts by WPBeginner", "1.0.1", "1.0.2"),
    "jupiterx": ("jupiterx-core", "Jupiter X Core", "4.8.5", "4.8.6"),
}
CSS = "/wp-content/plugins/jupiterx-core/includes/extensions/raven/assets/css/frontend.min.css"
LIB = "/wp-content/plugins/jupiterx-core/lib/assets/dist/css/swiper.min.css"
LISTING = "/wp-content/uploads/wp_dndcf7_uploads/"
NONCE = "a1b2c3d4e5"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        cookie = unquote(self.headers.get("Cookie") or "")
        if VARIANT == "echo":
            self._send(200, self.path + cookie)
            return
        if VARIANT == "catchall":
            self._send(200, "<title>Index of %s</title>" % path)
            return
        slug, title, vuln, fixed = WP[PRODUCT]
        version = vuln if VULN else fixed
        if VARIANT == "other":
            slug, title = "other-plugin", "Other Plugin"
        if path == "/wp-content/plugins/%s/readme.txt" % slug and VARIANT != "noreadme":
            self._send(200, "=== %s ===\nContributors: x\nStable tag: %s\n" % (title, version), "text/plain")
        elif path == "/":
            self.home(cookie, version)
        elif PRODUCT == "cf7list" and path == LISTING + "wpcf7-files/" and VULN and VARIANT == "nginx":
            self._send(200, "<html><head><title>Index of %s</title></head><body><a href=\"cv.pdf\">cv.pdf</a>"
                       "</body></html>" % path)
        else:
            self._send(404, "Not found")

    def home(self, cookie, version):
        body = "WordPress"
        if PRODUCT == "jupiterx":
            links = [LIB + "?ver=4.5.0"]
            if VARIANT == "noreadme":
                links.append(CSS + "?ver=" + version)
            body = "".join('<link rel="stylesheet" href="%s" />' % x for x in links)
        elif PRODUCT == "lvp" and VARIANT not in ("readme", "other"):
            legacy = ""
            ids = re.search(r"WP-LastViewedPosts=a:1:\{i:0;i:(\d+);\}", cookie)
            if VULN and ids:
                legacy = '"legacy":{"path":"\\/","domain":".127.0.0.1","posts":[{"id":%s,"url":false,"title":""}]},' % ids[1]
            body = ('<script>amViewLastPosts = window.amViewLastPosts || {};\namViewLastPosts.settings = '
                    '{"save_url":false,%s"posts_to_store":10};</script>' % legacy)
        self._send(200, "<html><body>%s</body></html>" % body)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = {k: v[0] for k, v in parse_qs(self.rfile.read(length).decode()).items()}
        if VARIANT == "echo":
            self._send(200, str(form))
            return
        if PRODUCT != "cf7del" or VARIANT in ("readme", "other") or urlsplit(self.path).path != "/wp-admin/admin-ajax.php":
            self._send(400, "0")
        elif form.get("action") == "_wpcf7_check_nonce":
            self._send(200, '{"success":true,"data":"%s"}' % NONCE, "application/json")
        elif form.get("action") == "dnd_codedropz_upload_delete" and form.get("security") == NONCE:
            # No file of that name exists, on either build.
            if VARIANT == "json":
                self._send(200, '{"success":false,"data":"Error: Unauthorized Request!"}', "application/json")
                return
            self._send(200, "It's not a valid upload directory" if VULN else "Error: Unauthorized Request!")
        else:
            self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
