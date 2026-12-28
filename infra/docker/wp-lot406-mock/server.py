#!/usr/bin/env python3
"""WordPress mock for the Staff Training, Super Socializer, WPBruiser, 69 Clothing and A.Williams checks."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

# vuln | patched | catchall | noreadme | libsonly | stalecache | nosuccess (the sort action answers 200 without the success marker)
MODE = os.environ.get("WPLOT406_MODE", "patched")
VULN = MODE != "patched"
# stalecache: patched readme, home page still cached with the old asset URLs
STALE = MODE == "stalecache"

SORT = "mystaff_training_staff_training_sort_learning_section"
THEMES = {
    "clothing69": ("69 Clothing", "1.2.11.1", "1.2.11.2"),
    "alisha-williams": ("A.Williams", "1.3.1", "1.3.2"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        for slug, (name, old, new) in THEMES.items():
            if path == f"/wp-content/themes/{slug}/style.css":
                version = old if VULN else new
                self._send(200, f"/*\nTheme Name: {name}\nVersion: {version}\nText Domain: {slug}\n*/\n", "text/css")
                return
        if path == "/wp-content/plugins/goodbye-captcha/readme.txt":
            version = "3.1.43" if VULN else "3.7.3"
            title = "WPBruiser {no- Captcha anti-Spam}"
            self._send(200, f"=== {title} ===\nContributors: mihche\nStable tag: {version}\n")
        elif path == "/wp-content/plugins/super-socializer/readme.txt" and MODE not in ("noreadme", "libsonly"):
            version = "7.14.5" if VULN and not STALE else "7.14.6"
            title = "Social Share, Social Login and Social Comments Plugin - Super Socializer"
            self._send(200, f"\ufeff=== {title} ===\nContributors: Heateor\nStable tag: {version}\n")
        elif path == "/":
            version = "7.14.5" if VULN else "7.14.6"
            if MODE == "libsonly":
                assets = ["/wp-includes/js/thickbox/thickbox.js?ver=3.1",
                          "/wp-content/plugins/other/swiper/swiper.min.js?ver=6.8.3"]
            else:
                assets = [f"/wp-content/plugins/super-socializer/css/front.css?ver={version}",
                          f"/wp-content/plugins/super-socializer/js/front/combined.js?ver={version}"]
            tags = "".join(f'<script src="{a}"></script>' for a in assets)
            self._send(200, f"<html><head>{tags}</head><body>WordPress</body></html>", "text/html")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode(errors="replace"), keep_blank_values=True)
        action = form.get("action", [""])[0]
        if self.path != "/wp-admin/admin-ajax.php":
            self._send(404, "Not found")
        elif MODE == "catchall":
            self._send(200, "success")
        elif MODE == "nosuccess" and action == SORT:
            self._send(200, "<html><body>Please log in</body></html>", "text/html")
        elif action == SORT and VULN and form.get("sortingorder") == [""]:
            # PHP 8 with display_errors warns about the empty list before answering.
            warning = "<br />\n<b>Warning</b>:  foreach() argument must be of type array|object, string given in <b>functions.php</b><br />\n"
            self._send(200, warning + "success", "text/html")
        else:
            self._send(400, "0", "text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
