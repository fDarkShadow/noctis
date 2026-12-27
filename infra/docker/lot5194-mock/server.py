#!/usr/bin/env python3
"""Lot 5194 mocks. PRODUCT: amp0587 | amp11254 | wpdt | wpca | cog. LOT5194_MODE: vuln | patched.
MOCK_MODE: other (not the product, echoes the request) | readme (version only: the probed file does not answer) | matched (AMP 1.0.95: the frame keeps only
the matched part of the parameter)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote_plus, urlsplit
from mocklib import serve

VULN = os.environ.get("LOT5194_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("PRODUCT", "wpca")
MODE = os.environ.get("MOCK_MODE", "")

SAMPLE = ("/wp-content/plugins/wpdatatables/lib/phpoffice/phpspreadsheet/samples/Basic/"
          "45_Quadratic_equation_solver.php")

# PRODUCT: (slug, readme title, vulnerable version, fixed version)
README = {
    "amp0587": ("accelerated-mobile-pages", "AMP for WP - Accelerated Mobile Pages", "1.0.92.1", "1.0.93"),
    "amp11254": ("accelerated-mobile-pages", "AMP for WP - Accelerated Mobile Pages", "1.1.1", "1.1.2"),
    "wpdt": ("wpdatatables", "wpDataTables - WordPress Data Table, Dynamic Tables & Table Charts Plugin",
             "3.4.2.2", "3.4.2.6"),
    "wpca": ("customer-area", "WP Customer Area", "8.2.1", "8.2.2"),
    "cog": ("cost-of-goods-for-woocommerce",
            "Cost of Goods Sold (COGS): Cost & Profit Calculator for WooCommerce", "3.2.8", "3.2.9"),
}

# The script lines of includes/disqus.html, per release.
SINK = {
    "amp0587": ("s.src = disqus_name;", "s.src = matches;"),
    "amp11254": ("s.src = matches.input;", "s.src = matches[0];"),
}


def get(path):
    slug, title, old, new = README[PRODUCT]
    base = "/wp-content/plugins/%s/" % slug
    if path == base + "readme.txt":
        return 200, "text/plain", "\ufeff=== %s ===\nContributors: x\nStable tag: %s\n" % (title, old if VULN else new)
    if MODE == "matched" and path == base + "readme.txt":
        return 200, "text/plain", "=== %s ===\nStable tag: 1.0.95\n" % title
    if PRODUCT in SINK and MODE != "readme" and path == base + "includes/disqus.html":
        line = "s.src = matches;" if MODE == "matched" else SINK[PRODUCT][0 if VULN else 1]
        return 200, "text/html", ('<div id="disqus_thread"></div>\n<script>\n'
                                  'var disqus_name = QueryString.disqus_name;\n'
                                  's = d.createElement(\'script\');\n            %s\n</script>\n' % line)
    return 404, "text/html", "Not found"


def post(path, body):
    if PRODUCT != "wpdt" or path != SAMPLE or not VULN or MODE == "readme":
        return 404, "text/html", "Not found"
    a = parse_qs(body).get("A", [""])[0]
    # the sample evaluates A inside its formulas: the payload yields "-0.5" + the quoted string + "1"
    parts = a.split('"')
    out = "-0.5%s1<br />-1.5%s1<br />" % (parts[1], parts[1]) if len(parts) == 3 else "-1<br />Only one root<br />"
    return 200, "text/html", "<hr /><b>Roots:</b><br /><br />" + out


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, ct, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _echo(self, text):
        self._send(200, "text/html", "<html><body>%s</body></html>" % unquote_plus(text))

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "other":
            self._echo(self.path)
        else:
            self._send(*get(url.path))

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        if MODE == "other":
            self._echo(body)
        else:
            self._send(*post(urlsplit(self.path).path, body))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
