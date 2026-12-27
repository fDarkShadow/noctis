#!/usr/bin/env python3
"""WordPress mock for CVE-2024-2950 (Easy SEO) and CVE-2024-2966 (Element Pack).

L5359_PRODUCT  "seo" or "ep"
L5359_MODE     "vuln" or "patched"
L5359_VARIANT  seo: "otherseo" (another plugin writes the description tags)
               ep:  "anysearch" (every search returns a post)
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("L5359_PRODUCT", "seo")
VULN = os.environ.get("L5359_MODE", "patched") == "vuln"
VARIANT = os.environ.get("L5359_VARIANT", "")

LIST = ('[{"link":"http:\\/\\/localhost\\/?p=1","content":{"rendered":"<p>Hello \\ud83c\\udf89<\\/p>","protected":false}},'
        '{"link":"http:\\/\\/localhost\\/?p=5","content":{"rendered":"","protected":true}}]')
FORM = '<form class="post-password-form" method="post"><input type="password" name="post_password"></form>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        q = parse_qs(url.query)
        if PRODUCT == "seo" and url.path == "/":
            if q.get("rest_route") == ["/wp/v2/posts"]:
                return self._send(200, LIST, "application/json")
            if q.get("p") == ["5"]:
                head = '<meta property="og:title" content="Protected: Entry" />\n'
                if VULN or VARIANT == "otherseo":
                    head += ('<meta name="description" content="Lorem ipsum." />\n'
                             '<meta property="og:description" content="Lorem ipsum." />\n')
                if VARIANT != "otherseo":
                    head += '<meta property="og:url" content="http://localhost/?p=5" />\n'
                    head += '<meta property="og:site_name" name="copyright" content="Lab" />\n'
                return self._send(200, "<html><head>" + head + "</head><body>" + FORM + "</body></html>")
        self._send(404, "Not found", "text/plain")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
        if PRODUCT == "ep" and self.path == "/wp-admin/admin-ajax.php" and form.get("action") == ["element_pack_search"]:
            raw = form.get("s", [""])[0]
            term = re.sub(r"<[^>]*>", "", raw).strip()
            results = '{"results":[{"title":"Entry","text":"Lorem ipsum.","url":"http:\\/\\/localhost\\/?p=5"}]}'
            # vulnerable: the length is checked on the raw word, the query uses the stripped one
            if VARIANT == "anysearch" or (VULN and len(raw) >= 3 and term == ""):
                return self._send(200, results)
            return self._send(200, '{"results":[]}')
        self._send(400, "0", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
