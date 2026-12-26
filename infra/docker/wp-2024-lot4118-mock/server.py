#!/usr/bin/env python3
"""WordPress with one plugin (CVE-2024-9837, -9839, -9846, -3555, -6828).

PRODUCT picks the plugin. WP_MODE=vuln behaves like the affected release, patched like the fixed one.
MOCK_MODE=other: the plugin is not installed. MOCK_MODE=inert: the readme is there but comments are printed
verbatim. MOCK_MODE=block: the page title never runs shortcodes (block theme). MOCK_MODE=blocked: direct PHP
access is refused. MOCK_MODE=subdir: WordPress is installed under /wordpress. MOCK_MODE=catchall: every admin-post.php request redirects to the plugin's admin page."""
import hashlib
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("WP_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("PRODUCT", "aadmy")
MODE = os.environ.get("MOCK_MODE", "")
HASH = "887e32d704883a21893ce512896f2b44"
READMES = {
    "aadmy": ("auto-date-year-month/README.txt", "=== AADMY - Add Auto Date Month Year Into Posts ===", "2.0.5", "2.0.6"),
    "uix": ("uix-slideshow/readme.txt", "=== Uix Slideshow ===", "1.6.5", "1.6.6"),
    "enable": ("enable-shortcodes-inside-widgetscomments-and-experts/readme.txt",
               "===Enable Shortcodes inside Widgets,Comments and Experts ===", "1.0", "1.1"),
    "redux": ("redux-framework/readme.txt", "=== Redux Framework ===", "4.4.17", "4.4.18"),
}
REDUX_PHP = ("/wp-content/plugins/redux-framework/redux-core/inc/extensions/color_scheme/color_scheme/"
             "class-redux-color-scheme-import.php")
COMMENTS = {}
CAPTION = re.compile(r'\[caption width="?99"? caption="?(\w+)"?\]x\[/caption\]')


def render(text):
    return CAPTION.sub(r'<div class="wp-caption alignnone">x<p class="wp-caption-text">\1</p></div>', text)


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

    def _subdir(self):
        """False when the path is outside the WordPress directory."""
        if MODE != "subdir":
            return True
        if not self.path.startswith("/wordpress/"):
            return False
        self.path = self.path[len("/wordpress"):]
        return True

    def _missing(self):
        return self._send(404, "<html><body>Not found</body></html>")

    def do_GET(self):
        if not self._subdir():
            return self._missing()
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if MODE == "other":
            return self._missing()
        if PRODUCT in READMES:
            path, title, old, new = READMES[PRODUCT]
            if url.path == "/wp-content/plugins/" + path:
                tag = old if VULN else new
                return self._send(200, "%s\r\nContributors: someone\r\nStable tag: %s\r\n\r\nText.\r\n" % (title, tag),
                                  "text/plain")
        if PRODUCT == "aadmy" and url.path == "/" and "s" in query:
            term = query["s"][0]
            shown = render(term) if VULN and MODE != "block" else html.escape(term)
            return self._send(200, "<html><head><title> %s | Search Results </title></head><body></body></html>" % shown)
        if PRODUCT in ("uix", "enable"):
            if query.get("rest_route") == ["/wp/v2/posts"]:
                return self._send(200, '[{"id":7,"comment_status":"open"}]', "application/json")
            if url.path == "/" and "unapproved" in query:
                number = query["unapproved"][0]
                if number not in COMMENTS or query.get("moderation-hash") != ["hash" + number]:
                    return self._send(200, "<html><body>Hello</body></html>")
                author, text = COMMENTS[number]
                out = render(text) if VULN and MODE != "inert" else html.escape(text, quote=False)
                if "comment_author_%s=%s" % (HASH, author) not in self.headers.get("Cookie", ""):
                    out = re.sub(r"<[^>]*>", "", out)
                return self._send(200, '<html><body><div class="comment-content"><p>%s</p></div></body></html>' % out)
        return self._missing()

    def do_POST(self):
        inside = self._subdir()
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        body = self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode("latin-1")
        form = {k: v[0] for k, v in parse_qs(body).items()}
        if MODE == "other" or not inside:
            return self._missing()
        if PRODUCT == "slp" and url.path == "/wp-admin/admin-post.php":
            importing = query.get("slp-action") == ["import-pages"]
            if MODE == "catchall" or (VULN and importing and query.get("page") == ["social_link_pages"]):
                host = self.headers.get("Host", "localhost")
                return self._send(302, "", headers=[("Location", "http://%s/wp-admin/admin.php?page=social_link_pages" % host)])
            return self._send(200, "")
        if PRODUCT == "redux" and url.path == REDUX_PHP:
            if MODE == "blocked":
                return self._send(403, "Forbidden")
            if not VULN:
                return self._missing()
            if form.get("nonce") != hashlib.md5(b"color_scheme_import").hexdigest():
                reason = "Security check failed."
            elif "redux_color_scheme_upload_dir=" not in self.headers.get("Cookie", ""):
                reason = "Unable to read required cookie."
            else:
                reason = "Invalid upload parameters."
            return self._send(200, '{"result":false,"data":"%s  Aborting import."}' % reason)
        if PRODUCT in ("uix", "enable") and url.path == "/wp-comments-post.php" and form.get("comment_post_ID") == "7":
            number = str(len(COMMENTS) + 1)
            COMMENTS[number] = (form.get("author", ""), form.get("comment", ""))
            host = self.headers.get("Host", "localhost")
            return self._send(302, "", headers=[
                ("Set-Cookie", "comment_author_url_%s=deleted; path=/" % HASH),
                ("Location", "http://%s/?p=7&unapproved=%s&moderation-hash=hash%s#comment-%s" % (host, number, number, number)),
            ])
        return self._missing()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
