#!/usr/bin/env python3
"""Mock for CVE-2025-30524 (displayproduct), 30622 (PostMash), 30633 (woozone-contextual),
30807 (Next-Cart) and 30876 (Ads by WPQuads).

LOT2239_PRODUCT picks the plugin (catalog|postmash|woozone|nextcart|quads), LOT2239_MODE vuln|patched.
LOT2239_VARIANT: other (another plugin's readme, no plugin behaviour), inactive (vulnerable readme,
no injectable code), trunk (readme without a version), slow (every plugin reply is late), hiccup (one isolated late reply), noreadme.
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("LOT2239_PRODUCT", "")
VULN = os.environ.get("LOT2239_MODE", "patched") == "vuln"
VARIANT = os.environ.get("LOT2239_VARIANT", "")
HICCUP = False
# slug, readme head, vulnerable version, fixed version
READMES = {
    "catalog": ("displayproduct", "=== Product Catalog - Catalog for WordPress ===\nContributors: origincode\n", "1.0.4", "1.0.5"),
    "postmash": ("postmash-custom", "=== PostMash Custom - custom post order ===\nContributors: opperud.com\n", "1.0.3", "1.0.4"),
    "woozone": ("woozone-contextual", "=== Amazon Native Shopping Recommendations ===\nContributors: AA-Team\n", "1.3", "1.4"),
    "nextcart": ("nextcart-woocommerce-migration", "=== Next-Cart Store to WooCommerce Migration ===\n", "3.9.4", "3.9.5"),
    "quads": ("quick-adsense-reloaded", "=== Ads by WPQuads ===\nContributors: wpquads\n", "2.0.87.1", "2.0.88"),
}
SUB = r"\(SELECT count\(\*\)-1 FROM \(SELECT SLEEP\((\d)\)\)a\)"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _sleep(self, found):
        """Delays like the database would when the injected sleep reaches the query."""
        global HICCUP
        if VARIANT == "slow":
            time.sleep(7)
        elif VARIANT == "hiccup":
            if found and found.group(1) != "0" and not HICCUP:
                HICCUP = True
                time.sleep(7)
        elif VULN and found and VARIANT not in ("inactive", "other"):
            time.sleep(int(found.group(1)))

    def do_GET(self):
        url = urlsplit(self.path)
        slug, head, old, new = READMES[PRODUCT]
        version = old if VULN else new
        if url.path == "/wp-content/plugins/%s/%s" % (slug, "README.txt" if PRODUCT == "postmash" else "readme.txt") and VARIANT != "noreadme":
            if VARIANT == "other":
                head = "=== Another Plugin ===\nContributors: someone\n"
            if VARIANT == "trunk":
                body = head + "Stable tag: trunk\n"
            elif PRODUCT == "nextcart":
                body = head + "Stable tag: trunk\n\n== Changelog ==\n\n= 1.0.0 =\n* First\n\n= %s =\n* Fixes\n" % version
            else:
                body = head + "Stable tag: %s\n" % version
            return self._send(200, body, "text/plain")
        if url.path == "/":
            if PRODUCT == "quads":
                ref = parse_qs(url.query).get("refId", [""])[0]
                self._sleep(re.match(SUB + "$", ref))
            asset = ""
            if PRODUCT == "woozone" and VARIANT != "other" and VULN:
                asset = '<link href="/wp-content/plugins/woozone-contextual/assets/front.css">'
            return self._send(200, "<html><head>%s</head><body>Home</body></html>" % asset)
        if PRODUCT == "nextcart" and url.path.startswith("/noctis-"):
            self._sleep(re.search(r"'\) OR " + SUB + r"=9-- -$", unquote(url.path)))
            return self._send(404, "Page not found")
        self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        url = urlsplit(self.path)
        script = "/wp-content/plugins/postmash-custom/saveList.php"
        if PRODUCT != "postmash" or url.path != script or VARIANT in ("other", "inactive"):
            return self._send(404, "Not found")
        sent = parse_qs(body).get("m", [""])[0]
        if not sent:
            return self._send(200, "no data")
        renamed = re.search(r'"renamed":"([^"]*)"', sent)
        title = renamed.group(1) if renamed else ""
        if not VULN:
            title = title.replace("'", "\\'")
        self._sleep(re.search(r"^n' WHERE ID=" + SUB + "-- -$", title))
        extra = ", post_title='%s'" % title if renamed else ""
        self._send(200, "Update Pages: \nUPDATE wp_posts SET menu_order='1'%s, post_status='publish' WHERE ID='0'\n" % extra)


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
