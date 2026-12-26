#!/usr/bin/env python3
"""WordPress mocks for Contest Gallery (CVE-2024-10687), Ultimate Member (CVE-2024-1071) and the
version checks of User Extra Fields, WooCommerce Upload Files and WooCommerce Support Ticket System.
PRODUCT picks one; MODE vuln|patched.
VARIANT: '' (full behaviour), 'readme' (version only: the flaw does not answer), 'asset' (only the
?ver= of the plugin's script), 'libs' (only bundled libraries), 'other' (nothing of the product),
'foreign' (another plugin's readme under the same slug), 'echo' (returns every request body),
'slow' (every POST answers late), 'throttle' (every POST after the first answers late) or
'noreadme' (readme.txt refused, the home page links the plugin)."""
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

VULN = os.environ.get("MODE", "patched") == "vuln"
PRODUCT = os.environ.get("PRODUCT", "")
VARIANT = os.environ.get("VARIANT", "")
POSTS = 0

# product: (slug, readme title, affected version, later version)
PLUGINS = {
    "contest-gallery": ("contest-gallery", "Contest Gallery", "24.0.3", "24.0.4"),
    "ultimate-member": ("ultimate-member", "Ultimate Member", "2.8.2", "2.8.3"),
    "user-extra-fields": ("wp-user-extra-fields", "User Extra Fields", "16.6", "16.7"),
    "upload-files": ("woocommerce-upload-files", "WooCommerce Upload Files", "84.3", "84.4"),
    "support-ticket": ("woocommerce-support-ticket-system", "WooCommerce Support Ticket System", "17.7", "17.8"),
}
MEMBERS = (
    '<html><body><div class="um um-directory um-8" data-hash="98ab9"></div>'
    '<script>var um_scripts = {"max_upload_size":"2097152","nonce":"5a223492ec"};</script></body></html>'
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        core = '<script src="/wp-includes/js/jquery.js?ver=6.8.1"></script>'
        if VARIANT != "other" and PRODUCT in PLUGINS:
            slug, title, old, new = PLUGINS[PRODUCT]
            ver = old if VULN else new
            base = f"/wp-content/plugins/{slug}/"
            if VARIANT in ("", "readme", "echo", "slow", "foreign") and path == base + "readme.txt":
                name = "Another Plugin" if VARIANT == "foreign" else title
                return self._send(200, f"=== {name} ===\nContributors: someone\nStable tag: {ver}\n")
            if VARIANT == "noreadme":
                core += f'<link rel="stylesheet" href="{base}v10/v10-css/style.css?ver={ver}">'
            if VARIANT == "asset":
                core += f'<script src="{base}assets/js/frontend.js?ver={ver}"></script>'
            if VARIANT == "libs":
                core += f'<script src="{base}assets/js/select2.min.js?ver=2.1.0"></script>'
                core += f'<script src="{base}vendor/swiper/main.js?ver=8.4.5"></script>'
            if PRODUCT == "ultimate-member" and path == "/members/":
                return self._send(200, MEMBERS, "text/html")
        if path == "/":
            return self._send(200, f"<html><head>{core}</head><body>WordPress</body></html>", "text/html")
        self._send(404, "Not found")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        if VARIANT == "echo":
            return self._send(200, raw, "text/html")
        if VARIANT == "slow":
            time.sleep(6)
        if VARIANT == "throttle":
            global POSTS
            POSTS += 1
            if POSTS > 1:
                time.sleep(10)
        form = parse_qs(raw)
        action = form.get("action", [""])[0]
        if self.path != "/wp-admin/admin-ajax.php" or VARIANT == "other":
            return self._send(400, "0")
        if PRODUCT == "contest-gallery" and action == "post_cg_get_raw_data_from_galleries":
            return self._contest_gallery(form)
        if PRODUCT == "ultimate-member" and action == "um_get_members":
            return self._ultimate_member(form)
        self._send(400, "0")

    def _contest_gallery(self, form):
        rows = "[]"
        value = form.get("realGidsAndIdsDeletedOrFromOtherGalleries[1][]", [""])[0]
        union = re.search(r"UNION SELECT (.*) -- -$", value)
        # 26 columns, as on the current releases; 24.0.4 casts the id with absint()
        if VULN and VARIANT != "readme" and union:
            cols = union.group(1).split(",")
            if len(cols) == 26:
                product = re.fullmatch(r"(\d+)\*(\d+)", cols[1])
                pid = str(int(product.group(1)) * int(product.group(2))) if product else cols[1]
                rows = json.dumps({"1": {pid: {"id": cols[0], "pid": pid, "GalleryID": None}}}, separators=(",", ":"))
        self._send(200, '<script data-cg-processing="true">cgJsClass.gallery.vars.ecommerce.'
                        f"EcommerceFilesDataEachGallery = {rows};</script>", "text/html")

    def _ultimate_member(self, form):
        if form.get("nonce", [""])[0] != "5a223492ec" or form.get("directory_id", [""])[0] != "98ab9":
            return self._send(200, '{"success":false,"data":"Wrong Nonce"}', "application/json")
        sleep = re.search(r"SLEEP\((\d+)\)", form.get("sorting", [""])[0])
        # 2.8.3 only accepts known sorting keys; 'readme' stands for the custom usermeta table left off
        if VULN and VARIANT != "readme" and sleep:
            time.sleep(min(int(sleep.group(1)), 10))
        self._send(200, '{"success":true,"data":{"pagination":{"total_users":3},"users":[]}}', "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
