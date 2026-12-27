#!/usr/bin/env python3
"""Photo Gallery by 10Web lightbox and share page, as used by the CVE-2024-32583 test.

PG_MODE=vuln keeps the quotes of current_url (1.8.21), patched strips them (1.8.22).
BEHAVIOR: "noshare" (share page never created; the lightbox then reflects in both modes, so a probe sent without the share
page shows up as a finding), "noreadme", "catchall" (every URL answers 200 and echoes it). PREFIX: site subdirectory.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

VULN = os.environ.get("PG_MODE") == "vuln"
BEHAVIOR = os.environ.get("BEHAVIOR", "")
PREFIX = os.environ.get("PREFIX", "")
VERSION = "1.8.21" if VULN else "1.8.22"
IMAGE_ID = "7"
README = f"=== Photo Gallery by 10Web - Mobile-Friendly Image Gallery ===\nContributors: webdorado,10web\nStable tag: {VERSION}\n"
HOME = f'<html><body><a class="bwg-a bwg_lightbox" data-image-id="{IMAGE_ID}">photo</a></body></html>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if PREFIX and not url.path.startswith(PREFIX + "/"):
            self._send(404, "Not found")
            return
        url = url._replace(path=url.path[len(PREFIX):])
        if BEHAVIOR == "catchall":
            self._send(200, f"<html><body data-image-id=\"1\">{unquote(self.path)}</body></html>")
        elif url.path.endswith("/wp-content/plugins/photo-gallery/readme.txt"):
            if BEHAVIOR == "noreadme" or url.path != "/wp-content/plugins/photo-gallery/readme.txt":
                self._send(404, "Not found")
            else:
                self._send(200, README, "text/plain")
        elif url.path == "/wp-admin/admin-ajax.php" and query.get("action") == ["GalleryBox"]:
            if query.get("image_id") != [IMAGE_ID]:
                self._send(200, '<div class="wd_error"><p>The image has been deleted.</p></div>')
                return
            current = query.get("current_url", [""])[0]
            if not VULN and BEHAVIOR != "noshare":
                current = current.replace("'", "").replace('"', "")
            share = f"http://x/?bwg_share=image&curr_url=http://{current}".replace("/", "\\/")
            self._send(200, f"<script>var gallery_box_data = JSON.parse('{{\"bwg_share_url\":\"{share}\"}}');</script>")
        elif url.path == "/" and "bwg_share" in query:
            if query["bwg_share"] == ["image"] and BEHAVIOR != "noshare":
                self._send(200, "")
            else:
                self._send(404, "Not found")
        elif url.path == "/":
            self._send(200, HOME)
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
