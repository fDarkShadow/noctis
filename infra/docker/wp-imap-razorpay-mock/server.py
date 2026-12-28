#!/usr/bin/env python3
"""WP IMAP Auth and Sale with Razorpay reflected XSS mock (lot 6056).

LOT_APP   "imap" or "razorpay"
MODE      vuln: the input is echoed as the plugin does; patched: fixed release above the range, escaped
LOT_MODE  "noreflect" (imap: moved login page), "plain" (razorpay: query-string sitemap only),
          "nocategory" (razorpay: no sitemap), "other" (another plugin under the slug, input echoed anyway)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("MODE", "patched") == "vuln"
APP = os.environ.get("LOT_APP", "imap")
VARIANT = os.environ.get("LOT_MODE", "")


def slashes(s):
    # WordPress adds slashes to request data.
    return s.replace("\\", "\\\\").replace('"', '\\"').replace("'", "\\'")


def readme():
    if VARIANT == "other":
        return "=== Another Plugin ===\nStable tag: 0.1\n\nPlugin.\n"
    if APP == "imap":
        v = "4.0.1" if VULN else "4.0.2"
        return f"\ufeff=== WP IMAP Auth ===\r\nStable tag: trunk\r\n\r\n== Changelog ==\r\n\r\n= {v} =\r\n* Release.\r\n"
    v = "5.3" if VULN else "5.4"
    return f"=== Sale with Razorpay ===\nStable tag: {v}\n\nPlugin.\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        q = parse_qs(url.query)
        slug = "wp-imap-authentication" if APP == "imap" else "sell-with-razorpay"
        if url.path == f"/wp-content/plugins/{slug}/readme.txt":
            return self._send(200, readme(), "text/plain")
        if APP == "imap" and url.path == "/wp-login.php" and VARIANT != "noreflect":
            u = slashes(q.get("u", [""])[0])
            if not VULN:
                u = html.escape(u)
            return self._send(200, '<script type="text/javascript">\n\tvar el = document.getElementById("user_login");\n\tel.value = "%s";\n</script>' % u)
        if APP == "razorpay" and VARIANT != "nocategory":
            loc = None
            if url.path == "/wp-sitemap-taxonomies-swr_productcat-1.xml" and VARIANT != "plain":
                loc = "/swr_productcat/widgets/"
            elif url.path == "/" and q.get("sitemap-subtype") == ["swr_productcat"]:
                loc = "/?swr_productcat=widgets"
            if loc:
                xml = f'<?xml version="1.0"?><urlset><url><loc>http://shop.example{loc}</loc></url></urlset>'
                return self._send(200, xml, "application/xml")
        self._send(404, "Not found", "text/plain")

    def do_POST(self):
        url = urlsplit(self.path)
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        category = url.path == "/swr_productcat/widgets/" or parse_qs(url.query).get("swr_productcat") == ["widgets"]
        if APP != "razorpay" or not category:
            return self._send(404, "Not found", "text/plain")
        term = slashes(parse_qs(body).get("search_product", [""])[0])
        if not VULN:
            term = html.escape(term)
        self._send(200, '<form name="search_product_form" method="post">\n<input type="text" name="search_product" id="search_product" value="%s" placeholder="Search Product">\n</form>' % term)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
