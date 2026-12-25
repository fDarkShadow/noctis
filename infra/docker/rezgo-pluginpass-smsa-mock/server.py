#!/usr/bin/env python3
"""WordPress stand-in for CVE-2024-56290, 53800, 54291, 49249 and 51919.

LOT2461_MODE: vuln (flaws answer), vulnver (old releases, only the version shows), patched (fixed releases),
other (another site), assets (Fancy Product Designer version only in its asset URLs), libs (only library and
core versions), catchall (every request returns a password file and an OPML document).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("LOT2461_MODE", "patched")
NONCE = "a1b2c3d4e5"
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
OPML = '<?xml version="1.0"?>\n<opml version="1.0">\n<head><title>Links</title>\n<!-- generator="WordPress/6.7.2" -->\n</head><body></body></opml>\n'
SRV = "/wp-content/plugins/pluginpass-pro-plugintheme-licensing/vendor/php-curl-class/php-curl-class/tests/PHPCurlClass/server.php"

# path -> (first lines, version in vuln modes, fixed version)
READMES = {
    "different-shipping-and-billing-address-for-woocommerce/readme.txt":
        ("=== Multiple Shipping And Billing Address For Woocommerce ===", "1.2", "1.3"),
    "rezgo/readme.txt": ("=== Rezgo Online Booking ===", "4.17", "4.17.1"),
    "pluginpass-pro-plugintheme-licensing/README.txt":
        ("=== PluginPass - WordPress PRO Plugin/Theme Licensing (Public Alpha) ===", "0.9.10", "0.10.2"),
    "smsa-shipping-official/readme.txt": ("SMSA Shipping (official)", "2.3", "2.4"),
    "fancy-product-designer/readme.txt": ("=== Fancy Product Designer ===", "6.4.3", "6.4.4"),
}
OLD = ("vuln", "vulnver")


def home():
    # In "libs" mode WordPress 6.4.3 itself stamps a plugin file registered without a version.
    core = "6.4.3" if MODE == "libs" else "6.7.2"
    html = ['<html><head><meta name="generator" content="WordPress %s" />' % core,
            '<script src="/wp-includes/js/jquery/jquery.min.js?ver=3.7.1"></script>',
            '<link href="/wp-includes/css/dist/block-library/style.min.css?ver=%s" rel="stylesheet">' % core]
    if MODE in ("vuln", "patched"):
        html.append('<script>var DSABAFWscript = {"ajax_url":"\\/wp-admin\\/admin-ajax.php","ajax_nonce":"%s"};</script>' % NONCE)
    fpd = "/wp-content/plugins/fancy-product-designer/"
    if MODE == "assets":
        html.append('<script src="%sassets/js/FancyProductDesigner-all.min.js?ver=6.4.3"></script>' % fpd)
    if MODE == "libs":
        html.append('<script src="%sassets/js/vendors/select2.min.js?ver=4.0.3"></script>' % fpd)
        html.append('<link href="%sassets/css/fancy-product-designer.css?ver=6.4.3" rel="stylesheet">' % fpd)
    return "".join(html) + "</head><body>Welcome</body></html>"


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
        query = parse_qs(url.query)
        if MODE == "catchall":
            return self._send(200, PASSWD + OPML)
        if MODE == "other":
            return self._send(200 if url.path == "/" else 404, "<html><body>Another site</body></html>")
        if url.path.startswith("/wp-content/plugins/"):
            if url.path == SRV:
                if MODE != "vuln" or query.get("test") != ["download_response"]:
                    return self._send(404, "Not found")
                found = query.get("file_path") == ["/etc/passwd"]
                return self._send(200, PASSWD if found else "", "image/png")
            entry = READMES.get(url.path[len("/wp-content/plugins/"):])
            if entry and MODE not in ("assets", "libs"):
                title, old, new = entry
                return self._send(200, "%s\nStable tag: %s\n" % (title, old if MODE in OLD else new), "text/plain")
            return self._send(404, "Not found")
        if url.path != "/":
            return self._send(404, "Not found")
        if MODE == "vuln" and "rezgo" in query:
            mode = query.get("mode", [""])[0]
            return self._send(200, OPML if mode == "../../../wp-links-opml" else "")
        return self._send(200, home())

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
        if (urlsplit(self.path).path != "/wp-admin/admin-ajax.php" or MODE not in ("vuln", "patched")
                or form.get("action") != ["productscommentsbilling"]):
            return self._send(400, "0")
        if form.get("nonce") != [NONCE]:
            return self._send(200, "Busted!")
        value = ""
        sql = form.get("eid_bil", [""])[0]
        product = re.search(r"UNION SELECT .*?(\d+)\*(\d+)", sql)
        if MODE == "vuln" and product:
            value = str(int(product.group(1)) * int(product.group(2)))
        body = ('[{"html":"<form id=\\"dsabafw_edit_billing_form\\">'
                '<input name=\\"reference_field\\" value=\\"%s\\"><\\/form>"}]' % value)
        return self._send(200, body, "application/json")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
