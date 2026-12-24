#!/usr/bin/env python3
"""Mock of four WordPress plugins with SQL injections (CVE-2025 lot 2146).

LOT2146_PRODUCT: asgaros, ddp, ppom or husky. LOT2146_MODE: vuln or patched.
LOT2146_VARIANT: empty, "noproof" (the injectable feature is not reachable, only the
readme), "other" (another site that echoes unrelated pages) "deep" (husky: the
query needs three closing parentheses) or "paid" (husky: paid edition numbering).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("LOT2146_PRODUCT", "asgaros")
VULN = os.environ.get("LOT2146_MODE", "patched") == "vuln"
VARIANT = os.environ.get("LOT2146_VARIANT", "")

READMES = {
    "asgaros": ("asgaros-forum", "Asgaros Forum", "3.1.0", "3.2.0"),
    "ddp": ("dynamically-display-posts", "Dynamically Display Posts", "1.1", "1.2"),
    "ppom": ("woocommerce-product-addon", "PPOM - Product Addons & Custom Fields for WooCommerce", "33.0.15", "33.0.16"),
    "husky": ("woocommerce-products-filter", "HUSKY - Products Filter Professional for WooCommerce", "1.3.7.1", "1.3.7.2"),
}
NONCE = "0123456789"


def page(body):
    return '<html><head><link href="/wp-content/themes/x/style.css"></head><body class="woocommerce">%s</body></html>' % body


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

    def do_GET(self):
        url = urlsplit(self.path)
        slug, title, vuln, fixed = READMES[PRODUCT]
        if VARIANT == "other":
            self._send(200, page('<div id="af-wrapper"><div class="forum-status unread"></div></div>Welcome'))
            return
        if url.path == "/wp-content/plugins/%s/readme.txt" % slug:
            version = "3.3.7" if VARIANT == "paid" else vuln if VULN else fixed
            self._send(200, "=== %s ===\nStable tag: %s\n" % (title, version), "text/plain")
            return
        live = VARIANT != "noproof"
        if PRODUCT == "asgaros" and url.path == "/forum/" and live:
            cookie = unquote(self.headers.get("Cookie", ""))
            status = "read" if VULN and "7331=7332" in cookie else "unread"
            self._send(200, page('<div id="af-wrapper"><div class="content-element forum" id="forum-1">'
                                 '<div class="forum-status %s"></div></div></div>' % status))
        elif url.path == "/":
            body = "Home"
            if PRODUCT == "ddp" and live:
                body = ('<script>var mx_ddpdata_obj_front = {"nonce":"%s","ajax_url":'
                        '"http:\\/\\/site.example\\/wp-admin\\/admin-ajax.php"};</script>' % NONCE)
            if PRODUCT == "husky" and live:
                body = '<input type="hidden" class="woof_text_search_nonce" value="%s">' % NONCE
            self._send(200, page(body))
        elif PRODUCT == "ppom" and url.path == "/wp-json/wc/store/v1/products":
            self._send(200, '[{"id":13,"name":"Widget","permalink":"http:\\/\\/site.example\\/product\\/widget\\/"}]',
                       "application/json")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        form = parse_qs(self.rfile.read(length).decode(), keep_blank_values=True)
        get = lambda name: form.get(name, [""])[0]
        path = urlsplit(self.path).path
        if VARIANT == "other":
            self._send(200, page("Thank you"))
        elif PRODUCT == "ddp" and path == "/wp-admin/admin-ajax.php" and get("action") == "mx_get_count_ddp_items" \
                and get("nonce") == NONCE:
            hit = VULN and get("tax_query[]") == "0) OR (7331=7331"
            self._send(200, "3" if hit else "0")
        elif PRODUCT == "ppom" and path == "/product/widget/" and get("add-to-cart") == "13":
            injected = get("ppom[fields][id]")
            refused = (VULN and VARIANT != "noproof" and injected.startswith("-1 UNION SELECT 0x")
                       and injected.endswith("WHERE 7331=7331") and get("ppom[fields][noctis_probe]") == "a")
            if refused:
                self._send(200, page('<div class="wc-block-components-notice-banner is-error">Sorry</div>'))
            else:
                self._send(200, page('<div class="wc-block-components-notice-banner is-success">Added</div>'))
        elif PRODUCT == "husky" and path == "/wp-admin/admin-ajax.php" and get("action") == "woof_text_autocomplete":
            if VARIANT == "noproof" or get("woof_text_search_nonce") != NONCE:
                self._send(200, "0")
                return
            tail = ")))#" if VARIANT == "deep" else ")#"
            hit = VULN and get("phrase") == "noctisnomatch&#039;/**/OR/**/7331=7331" + tail
            self._send(200, '[{"name":"Widget","type":"product"}]' if hit
                       else '[{"name":"Products not found!","type":"","link":"#"}]')
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
