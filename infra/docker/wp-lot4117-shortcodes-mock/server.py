#!/usr/bin/env python3
"""WordPress with one shortcode plugin (CVE-2024-8481, -8623, -9061, -9581, -9772).

PLUGIN_SLUG picks the plugin. WP_MODE=vuln runs anonymous shortcodes; patched announces the fixed release
(when there is one) and prints or refuses them. MOCK_MODE=other: the plugin is not installed.
MOCK_MODE=inert: the readme shows an affected release but shortcodes never run.
MOCK_MODE=samever: a fixed MDTF build that still announces 1.3.3.3.
MOCK_MODE=refused: affected readme, the AJAX action answers 403 (WP Popup Builder 1.3.5 nonce check)."""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("WP_MODE", "patched") == "vuln"
SLUG = os.environ.get("PLUGIN_SLUG", "uix-shortcodes")
MODE = os.environ.get("MOCK_MODE", "")
HASH = "887e32d704883a21893ce512896f2b44"
# title, affected Stable tag, fixed Stable tag
PLUGINS = {
    "wp-special-textboxes": ("=== Special Text Boxes ===", "6.2.4", "6.2.5"),
    "wp-meta-data-filter-and-taxonomy-filter": ("=== MDTF - Meta Data and Taxonomies Filter ===", "1.3.3.3", "1.3.3.4"),
    "wp-popup-builder": ("====== WP Popup Builder - Popup Forms and Marketing Lead Generation ========", "1.3.2", "1.3.6"),
    "shortcodes-anywhere": ("=== Shortcodes AnyWhere ===", "1.0.1", None),
    "uix-shortcodes": ("=== Uix Shortcodes - Compatible with Gutenberg ===", "1.9.9", "2.0.0"),
}
# slug -> (AJAX action, POST field, the field holds the shortcode without its outer brackets)
AJAX = {
    "wp-meta-data-filter-and-taxonomy-filter": ("mdf_get_ajax_auto_recount_data", "shortcode_txt", True),
    "wp-popup-builder": ("shortcode_Api_Add", "shortcode", False),
}
COMMENT_PLUGINS = ("wp-special-textboxes", "shortcodes-anywhere", "uix-shortcodes")
CAPTION = re.compile(r"\[caption width=99 caption=(\w+)\]x\[/caption\]|"
                     r'\[caption width="99" caption="(\w+)"\]x\[/caption\]')
COMMENTS = {}


def readme():
    title, tag, fixed = PLUGINS[SLUG]
    if not VULN and fixed:
        tag = fixed
    if MODE == "samever":
        tag = PLUGINS[SLUG][1]
    if MODE == "refused":
        tag = "1.3.5"
    return "%s\r\nContributors: someone\r\nStable tag: %s\r\n\r\nText.\r\n" % (title, tag)


def installed():
    # Shortcodes AnyWhere has no fixed release: its patched site has removed the plugin.
    return MODE != "other" and (VULN or PLUGINS[SLUG][2] is not None)


def render(text):
    return CAPTION.sub(lambda m: '<figure class="wp-caption alignnone">x<figcaption class="wp-caption-text">%s'
                                 '</figcaption></figure>' % (m.group(1) or m.group(2)), text)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct + "; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if url.path == "/wp-content/plugins/%s/readme.txt" % SLUG and installed():
            return self._send(200, readme(), "text/plain")
        if query.get("rest_route") == ["/wp/v2/posts"]:
            return self._send(200, '[{"id":7,"comment_status":"open"}]', "application/json")
        if url.path == "/" and "unapproved" in query:
            number = query["unapproved"][0]
            if number not in COMMENTS or query.get("moderation-hash") != ["hash" + number]:
                return self._send(200, "<html><body>Hello</body></html>")
            author, text = COMMENTS[number]
            cookie = self.headers.get("Cookie", "")
            out = render(text) if VULN and MODE == "" else html.escape(text, quote=False)
            if "comment_author_%s=%s" % (HASH, author) not in cookie or "comment_author_email_" + HASH not in cookie:
                out = re.sub(r"<[^>]*>", "", out)
            return self._send(200, '<html><body><div class="comment-content"><p>%s</p></div></body></html>' % out)
        return self._send(404, "<html><body>Not found</body></html>")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        form = {k: v[0] for k, v in parse_qs(self.rfile.read(length).decode()).items()}
        path = urlsplit(self.path).path
        if path == "/wp-admin/admin-ajax.php":
            return self.ajax(form)
        if SLUG in COMMENT_PLUGINS and path == "/wp-comments-post.php" and form.get("comment_post_ID") == "7":
            number = str(len(COMMENTS) + 1)
            COMMENTS[number] = (form.get("author", ""), form.get("comment", ""))
            host = self.headers.get("Host", "localhost")
            return self._send(302, "", headers=[
                ("Set-Cookie", "comment_author_url_%s=deleted; path=/" % HASH),
                ("Location", "http://%s/?p=7&unapproved=%s&moderation-hash=hash%s#comment-%s"
                             % (host, number, number, number)),
            ])
        return self._send(404, "Not found")

    def ajax(self, form):
        action, field, bare = AJAX.get(SLUG, (None, None, False))
        if not installed() or form.get("action") != action:
            return self._send(400, "0")
        if MODE == "refused":
            return self._send(403, "-1")
        code = form.get(field, "")
        if bare:
            code = "[%s]" % code
        out = render(code) if VULN and MODE == "" else ""
        if MODE == "inert":
            return self._send(500, "error")
        if bare:
            body = '{"form":"","content":"%s"}' % out.replace('"', '\\"').replace("/", "\\/")
            return self._send(200, body, "application/json")
        return self._send(200, out)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
