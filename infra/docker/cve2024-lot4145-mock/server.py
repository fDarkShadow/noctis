#!/usr/bin/env python3
"""Mock of WordPress with one of the five lot 4145 plugins for noctis."""
import base64
import hashlib
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("LOT4145_PRODUCT", "wdes")  # wdes, lis, nix, mgp, team
VULN = os.environ.get("LOT4145_MODE", "patched") == "vuln"
VARIANT = os.environ.get("LOT4145_VARIANT", "")  # other, catchall, noproof, waf

# product: (slug, readme)
README = {
    "wdes": ("wdes-responsive-mobile-menu",
             "=== WDES Responsive Mobile Menu ===\nVersion: {v}\nStable tag: 1.2.5\n", "1.2.7", "5.3.19"),
    "lis": ("lis-video-gallery",
            "=== Plugin Name ===\nStable tag: {v}\n\nSimple video gallery based on youtube or/and vimeo videos.\n",
            "0.2.1", "0.2.2"),
    "nix": ("nix-anti-spam-light",
            "=== NIX Anti-Spam Light ===\nStable tag: /trunk/\n\n== Changelog ==\n\n= {v} =\n\nSome bugs were fixed\n",
            "0.0.4", "0.0.5"),
    "mgp": ("my-geo-posts-free", "=== My Geo Posts Free ===\nStable tag: {v}\n", "1.2", "1.3"),
    "team": ("team-rosters", "=== Team Rosters ===\nStable tag: {v}\n", "4.8.2", "4.8.3"),
}
ITEM = '<div class="col-lg-3 col-md-4 col-sm-4 col-xs-6 grid-video" style=""></div>'
CRITICAL = '<body id="error-page"><div class="wp-die-message"><p>There has been a critical error on this website.</p></div></body>'
FIELDS = ('<form action="/wp-comments-post.php"><input type="hidden" name="ZG59bNWxwUqeMPVkSDQo0vHRF" value="YToxOnt9" />\n'
          '<input type="hidden" name="d6YyIqGFP5jrpNSh1Htcm832z" value="5792a7f30d5d2cef36e8c798bcc1b717" />'
          "<input type='hidden' name='comment_post_ID' value='1' id='comment_post_ID' /></form>")


def closure(value):
    try:
        return base64.b64decode(value).startswith(b'O:7:"Closure"')
    except ValueError:
        return False


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _handle(self, form):
        url = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(url.query).items()}
        slug, readme, old, fixed = README[PRODUCT]
        if VARIANT == "catchall":
            # the same answer to everything, plugin markers included
            self._send(200, ITEM + FIELDS + "noctismarks")
            return
        if VARIANT == "other":
            self._send(400 if form else 404, "0" if form else "Not found")
            return
        if url.path == "/wp-content/plugins/%s/readme.txt" % slug:
            self._send(200, readme.format(v=old if VULN else fixed), "text/plain")
            return
        if VARIANT == "waf":
            # a real readme, then the same error page for every other request
            self._send(500, CRITICAL + ITEM + "noctismarks")
            return
        live = VULN and VARIANT != "noproof"
        if url.path == "/wp-admin/admin-ajax.php":
            action = form.get("action")
            if PRODUCT == "wdes" and action == "import_options" and live and "dataoptions" not in form:
                self._send(200, "")
            elif PRODUCT == "lis" and action == "loadmore" and live:
                self._send(200, ITEM if '"any"' in form.get("query", "") else "")
            else:
                self._send(400, "0")
            return
        if PRODUCT == "nix" and url.path == "/wp-comments-post.php":
            data = form.get("nfas_data", "")
            signed = hashlib.md5(data.encode()).hexdigest() == form.get("nfas_hash")
            if form.get("comment_post_ID") != "1":
                self._send(200, "")
            elif live and signed and closure(data):
                self._send(500, CRITICAL)
            else:
                self._send(302, "")
            return
        if url.path == "/" and PRODUCT == "nix" and q.get("p") == "1":
            self._send(200, FIELDS if VULN else "<form></form>")
            return
        if url.path == "/" and PRODUCT == "mgp":
            cookie = self.headers.get("Cookie", "")
            if live and cookie.startswith("mgpf_geo_coockie=") and closure(unquote(cookie.split("=", 1)[1])):
                self._send(500, CRITICAL)
                return
        if url.path == "/" and PRODUCT == "team":
            if q.get("sitemap") == "posts" and q.get("sitemap-subtype") == "mstw_tr_player":
                self._send(200, "<urlset><url><loc>http://lab.example/player/john-doe/</loc></url></urlset>",
                           "application/xml")
                return
        if url.path == "/player/john-doe/" and PRODUCT == "team":
            args = ""
            if live and q.get("roster_type") == "custom" and q.get("args"):
                sent = base64.b64decode(q["args"]).decode()
                merged = 'a:2:{s:13:"sp_show_title";i:1;' + sent[len("a:1:{"):]
                args = base64.b64encode(merged.encode()).decode()
            self._send(200, '<form id="single-player-profile" method="POST" action= "/player/john-doe/?roster_type=custom&#038;team=unknown'
                            '&#038;mstw-tr-nonce=54eeecc5e6&#038;args=%s"></form>' % args)
            return
        self._send(200, "<html><body>Just another WordPress site</body></html>")

    def do_GET(self):
        self._handle({})

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        self._handle({k: v[0] for k, v in parse_qs(raw).items()})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
