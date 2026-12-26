#!/usr/bin/env python3
"""WordPress with Hash Form, WPZOOM Addons for Elementor and Login with phone number
(CVE-2024-5084, -5147, -5150). HZP_MODE: vuln, patched, vuln_nononce (affected releases, no public nonce),
vuln_subpage (posts grid only on an inner page),
vuln_noexec (upload accepted, PHP not run), catchall."""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("HZP_MODE", "patched")
VULN = MODE.startswith("vuln")
NONCE = "a1b2c3d4e5"
UPLOADS = {}
README = {
    "hash-form": "=== Hash Form - Drag & Drop Form Builder ===\nStable tag: %s\n" % ("1.1.0" if VULN else "1.1.1"),
    "wpzoom-elementor-addons": "=== WPZOOM Addons for Elementor ===\nStable tag: %s\n" % ("1.1.37" if VULN else "1.1.38"),
    "login-with-phone-number": "=== Login With Phone Number ===\nContributors: glboy\nStable tag: %s\n"
                               % ("1.7.25" if VULN else "1.7.27"),
}
GRID = ('<div class="wpz-posts-grid-load-more"></div><input type="hidden" id="wpz_posts_grid_load_moreab12cd3" '
        'name="wpz_posts_grid_load_moreab12cd3" value="%s" />' % NONCE)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _home(self):
        page = '<html><head><link href="/wp-content/themes/x/style.css"></head><body>'
        if MODE != "vuln_nononce":
            page += ('<script>var idehweb_lwp = {"ajaxurl":"x","nonce":"%s"};</script>\n'
                     '<script>var hashform_vars = {"ajaxurl":"x","ajax_nounce":"%s","preview_img":""};</script>\n'
                     % (NONCE, NONCE))
            if MODE == "vuln_subpage":
                page += '<a href="/blog-grid/">Blog</a>'
            else:
                page += GRID
        return page + "</body></html>"

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query, keep_blank_values=True)
        if MODE == "catchall":
            return self._send(200, "<html><body>%s</body></html>" % self.path)
        m = re.fullmatch(r"/wp-content/plugins/([a-z-]+)/readme\.txt", url.path)
        if m and m.group(1) in README:
            return self._send(200, README[m.group(1)], "text/plain")
        if url.path == "/":
            return self._send(200, self._home())
        if url.path == "/blog-grid/" and MODE == "vuln_subpage":
            return self._send(200, "<html><body>%s</body></html>" % GRID)
        if UPLOADS.pop(url.path, False):
            return self._send(200, "noctis-4011")
        if url.path == "/wp-admin/admin-ajax.php" and query.get("action") == ["lwp_ajax_register"]:
            if query.get("nonce") != [NONCE]:
                return self._send(200, "Busted!")
            if not VULN and not query.get("secod", [""])[0]:
                return self._send(200, '{"success":false,"message":"secod is required!"}')
            return self._send(200, '{"success":false,"phone_number":null,"message":"user does not exist!"}')
        return self._send(404, "Not found")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        if MODE == "catchall":
            return self._send(200, "<html><body>%s %s</body></html>" % (self.path, raw))
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        form = {k: v[0] for k, v in parse_qs(raw).items()}
        if url.path != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        if form.get("action") == "wpz_posts_grid_load_more":
            if form.get("nonce") != NONCE:
                return self._send(403, "-1")
            style = json.loads(form["posts_data"]).get("grid_style")
            inner = ""
            if not VULN:
                inner = "<article>post</article>"
            elif str(style).endswith("/wp-links-opml"):
                inner = '<?xml version="1.0"?>\n<opml version="1.0"></opml>'
            return self._send(200, '<div class="wpzoom-ajax-posts">%s</div>' % inner)
        if query.get("action") == ["hashform_file_upload_action"]:
            if query.get("file_uploader_nonce") != [NONCE]:
                return self._send(200, "")
            if not VULN:
                return self._send(500, "<p>There has been a critical error on this website.</p>")
            name = query["qqfile"][0]
            if not re.fullmatch(r"noctis[0-9a-f]+\.php", name) or "unlink(__FILE__)" not in raw:
                return self._send(200, '{"error":"unexpected probe"}')
            path = "/wp-content/uploads/hashform/temp/" + name
            UPLOADS[path] = MODE != "vuln_noexec"
            url_json = ("http://lab" + path).replace("/", "\\/")
            return self._send(200, '{"success":true,"url":"%s","path":"x"}' % url_json, "application/json")
        return self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
