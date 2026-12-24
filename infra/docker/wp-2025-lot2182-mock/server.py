#!/usr/bin/env python3
"""WordPress with one comment-shortcode plugin (CVE-2025-2802, -2803, -2805, -2809).

PLUGIN_SLUG picks the plugin. WP_MODE=vuln runs shortcodes in comments; patched announces a newer
release and prints comments verbatim. MOCK_MODE=other: the plugin is not installed. MOCK_MODE=redirect:
ORDER POST on a site whose comment submission redirects (no notification e-mail ran the shortcode).
MOCK_MODE=inert: the readme is there but comments are printed verbatim. MOCK_MODE=widget: the post already
shows an empty ORDER POST list and comments are refused."""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("WP_MODE", "patched") == "vuln"
SLUG = os.environ.get("PLUGIN_SLUG", "layoutboxx")
MODE = os.environ.get("MOCK_MODE", "")
HASH = "887e32d704883a21893ce512896f2b44"
TITLES = {
    "layoutboxx": ("=== LayoutBoxx ===", "", "0.4.0"),
    "so-called-air-quotes": ("# So-Called Air Quotes", "", "0.2"),
    "order-post": ("=== ORDER POST ===", "2.0.2", "2.0.3"),
    "azurecurve-shortcodes-in-comments": ("=== azurecurve Shortcodes in Comments ===", "2.0.2", "2.0.3"),
}
COMMENTS = {}


def readme():
    title, tag, fixed = TITLES[SLUG]
    if not VULN:
        tag = fixed
    return title + "\r\nContributors: someone\r\n" + ("Stable tag: %s\r\n" % tag if tag else "") + "\r\nText.\r\n"


def render(text):
    """What the theme prints for the comment text."""
    if not VULN:
        return html.escape(text, quote=False)
    if SLUG == "layoutboxx":
        return re.sub(r'\[layoutboxx username="(\w+)"\]',
                      r'<div><iframe src="https://designer.layoutboxx.com/\1/" style="border: none"></iframe></div>', text)
    if SLUG == "so-called-air-quotes":
        return re.sub(r"\[aq\](\w+)\[/aq\]", r'<span class="airquote filled">\1</span>', text)
    if SLUG == "order-post":
        return re.sub(r'\[vs-posts-order vs_cat="0"\]', "", text)
    return re.sub(r'\[caption width="99" caption="(\w+)"\]x\[/caption\]',
                  r'<figure class="wp-caption alignnone">x<figcaption class="wp-caption-text">\1</figcaption></figure>', text)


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
        if url.path == "/wp-content/plugins/%s/readme.txt" % SLUG and MODE != "other":
            return self._send(200, readme(), "text/plain")
        if query.get("rest_route") == ["/wp/v2/posts"]:
            return self._send(200, '[{"id":7,"comment_status":"open"}]', "application/json")
        if url.path == "/" and "unapproved" in query:
            number = query["unapproved"][0]
            if number not in COMMENTS or query.get("moderation-hash") != ["hash" + number]:
                return self._send(200, "<html><body>Hello</body></html>")
            author, email, text = COMMENTS[number]
            cookie = self.headers.get("Cookie", "")
            out = html.escape(text, quote=False) if MODE in ("other", "inert") else render(text)
            if "comment_author_%s=%s" % (HASH, author) not in cookie or "comment_author_email_" + HASH not in cookie:
                out = re.sub(r"<[^>]*>", "", out)
            prefix = '<ul class="ui-sortable"></ul>' if VULN and SLUG == "order-post" and MODE in ("", "redirect") else ""
            return self._send(200, "<html><body>%s<div class=\"comment-content\"><p>%s</p></div></body></html>" % (prefix, out))
        if url.path == "/" and query.get("p") == ["7"]:
            widget = '<ul class="ui-sortable"></ul>' if MODE == "widget" else ""
            return self._send(200, "<html><body>%s<p>Hello</p></body></html>" % widget)
        return self._send(404, "<html><body>Not found</body></html>")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        form = {k: v[0] for k, v in parse_qs(self.rfile.read(length).decode()).items()}
        if urlsplit(self.path).path != "/wp-comments-post.php" or form.get("comment_post_ID") != "7":
            return self._send(404, "Not found")
        if MODE == "widget":
            return self._send(403, '<html><body><ul class="ui-sortable"></ul>Comments are refused</body></html>')
        number = str(len(COMMENTS) + 1)
        COMMENTS[number] = (form.get("author", ""), form.get("email", ""), form.get("comment", ""))
        # ORDER POST prints while the notification e-mail is built, so the redirect is lost.
        if VULN and SLUG == "order-post" and MODE == "" and "[vs-posts-order" in form.get("comment", ""):
            return self._send(200, '<ul class="ui-sortable"></ul>')
        host = self.headers.get("Host", "localhost")
        self._send(302, "", headers=[
            ("Set-Cookie", "comment_author_url_%s=deleted; path=/" % HASH),
            ("Location", "http://%s/?p=7&unapproved=%s&moderation-hash=hash%s#comment-%s" % (host, number, number, number)),
        ])


if __name__ == "__main__":
    serve(Handler, HTTPServer)
