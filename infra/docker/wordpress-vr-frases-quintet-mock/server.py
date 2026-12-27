#!/usr/bin/env python3
"""WordPress stand-in for five plugins (CVE-2024-13626, -13631, -13632, -13633, -13668)."""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("LOT_PRODUCT", "vr-frases")
# "other": another plugin answers at the same places; "noform": no page shows the quotes.
VARIANT = os.environ.get("LOT_VARIANT", "")

# product: (readme path under /wp-content/plugins, title block, affected tag, later tag)
README = {
    "vr-frases": ("/vr-frases/readme.txt", "=== VR-Frases (collect & share quotes) ===", "3.0.1", "4.1.0"),
    "om-stripe": ("/om-stripe/Readme.txt", "=== Plugin Name ===\nOm Stripe", "02.00.00", "02.00.01"),
    "simple-catalogue": ("/simple-catalogue/readme.txt", "=== Simple catalogue ===", "1.0.2", "1.0.3"),
    "activity-o-meter": ("/wordpress-activity-o-meter/readme.txt",
                         "=== Wordpress Activity-o-meter ===", "1", "1.1"),
}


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
        if PRODUCT in README:
            path, title, old, new = README[PRODUCT]
            if VARIANT == "other":
                title = "=== Some Other Plugin ==="
            if url.path == "/wp-content/plugins" + path:
                stable = old if VULN else new
                return self._send(200, "%s\nContributors: x\nStable tag: %s\n" % (title, stable),
                                  "text/plain")
        if PRODUCT == "wp-extra-fields" and url.path == "/":
            return self.extra_fields(query)
        if PRODUCT == "vr-frases" and VARIANT != "noform":
            return self.quotes(url, query)
        if url.path == "/":
            return self._send(200, "<html><body>Blog</body></html>")
        return self._send(404, "Not found")

    def extra_fields(self, query):
        page = "<!DOCTYPE html><html><body>Blog</body></html>"
        if "remove_field" not in query:
            return self._send(200, page)
        value = query.get("pmf___post_type", [""])[0]
        if VARIANT == "other":
            # a page that echoes the value outside the plugin's message
            return self._send(200, "<p>You asked for %s</p>" % value + page)
        if not VULN:
            value = html.escape(value)
        message = ("<div id='message' class='updated'><p>Updated: Field removed Successfully: "
                   "%s %s</p></div>" % (value, value))
        return self._send(200, message + page)

    def quotes(self, url, query):
        if "rest_route" in query:
            host = self.headers.get("Host", "localhost")
            return self._send(200, '[{"link":"http:\\/\\/%s\\/citas\\/"}]' % host, "application/json")
        if url.path == "/":
            return self._send(200, '<html><body><a href="/citas/">Citas</a></body></html>')
        if url.path != "/citas/":
            return self._send(404, "Not found")
        author = query.get("aut", [""])[0]
        if not VULN or VARIANT == "other":
            author = html.escape(author)
        form = "frases-searchform" if VARIANT != "other" else "quote-search"
        return self._send(200, '<div class="message-data">You are viewing all Quotes from: '
                               '<span class="search-item">%s</span></div>'
                               '<form id="%s" method="get"></form>' % (author, form))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
