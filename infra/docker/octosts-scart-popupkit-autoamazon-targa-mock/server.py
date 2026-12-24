#!/usr/bin/env python3
"""Mock for CVE-2025-52477 (Octo-STS), 3529 (Simple Shopping Cart), 34021 (Selea Targa),
10861 (PopupKit) and 11451 (Auto Amazon Links).

MOCK_PRODUCT picks the product, MOCK_MODE the behaviour:
  vuln        affected release
  patched     fixed release
  other       an unrelated site
  catchall    every request gets the same 200 page
  nonce       PopupKit 2.1.4: the route needs the anonymous REST nonce
  version     affected release showing only its version
  noreadme    affected release whose readme is not served
"""
import base64
import json
import os
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "octosts")
MODE = os.environ.get("MOCK_MODE", "patched")
NONCE = "0123456789"

PLUGINS = {
    "cart": ("wordpress-simple-paypal-shopping-cart", "WordPress Simple Shopping Cart", "5.1.2", "5.1.3"),
    "popupkit": ("popup-builder-block",
                 "Popup builder with Gamification, Multi-Step Popups, Page-Level Targeting, and WooCommerce Triggers",
                 "2.1.3", "2.1.5"),
    "aal": ("amazon-auto-links", "Auto Amazon Links - Amazon Associates Affiliate Plugin", "5.4.3", "5.4.4"),
}


def fetch(url):
    """Call the URL a vulnerable target is given (only the OOB server answers in tests)."""
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(url, timeout=3) as reply:
            return reply.read(65536)
    except Exception:
        return None


def version():
    _, _, old, fixed = PLUGINS[PRODUCT]
    if MODE == "patched":
        return fixed
    if PRODUCT == "popupkit" and MODE == "nonce":
        return "2.1.4"
    return old


class Handler(BaseHTTPRequestHandler):
    server_version = "Apache"
    sys_version = ""

    def log_message(self, *args):
        pass

    def version_string(self):
        if PRODUCT == "targa" and MODE not in ("other", "catchall"):
            return "selea_httpd"
        return "Apache"

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code, data):
        self._send(code, json.dumps(data, separators=(",", ":")), "application/json")

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")

    def do_GET(self):
        self._route("GET", "")

    def do_POST(self):
        self._route("POST", self._body())

    def _route(self, method, body):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if MODE == "catchall":
            return self._send(200, "<html><title>Welcome</title><body>OK</body></html>")
        if MODE == "other":
            if url.path == "/":
                return self._send(200, "<html><title>Just another site</title></html>")
            return self._send(404, "Not found")
        if PRODUCT == "octosts":
            return self._octosts(url.path)
        if PRODUCT == "targa":
            return self._targa(method, url.path, body)
        return self._wordpress(method, url.path, query, body)

    def _octosts(self, path):
        if path == "/":
            return self._send(200, '{"msg": "please check documentation for usage: https://github.com/octo-sts/app"}',
                              "application/json")
        if path != "/sts/exchange":
            return self._json(404, {"code": 5, "message": "Not Found", "details": []})
        auth = self.headers.get("Authorization")
        if not auth:
            return self._json(401, {"code": 16, "message": "expected exactly one authorization header", "details": []})
        parts = auth.replace("Bearer ", "", 1).split(".")
        if len(parts) != 3:
            detail = ": oidc: malformed jwt, expected 3 parts got %d" % len(parts) if MODE == "vuln" else ""
            return self._json(400, {"code": 3, "message": "invalid bearer token" + detail, "details": []})
        if MODE != "vuln":
            return self._json(400, {"code": 3, "message": "invalid issuer format", "details": []})
        claims = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
        fetch(claims["iss"].rstrip("/") + "/.well-known/openid-configuration")
        return self._json(400, {"code": 3, "message": "unable to fetch or create the provider", "details": []})

    def _targa(self, method, path, body):
        if path == "/" and method == "GET":
            return self._send(200, "<html><head><title>Selea ANPR camera</title></head></html>")
        if path != "/cps/test_url" or method != "POST":
            return self._send(404, "Not found")
        if MODE != "vuln":
            return self._send(401, "Unauthorized")
        target = json.loads(body).get("url", "")
        if target == "http://127.0.0.1:80":
            page = b"<html><head><title>Selea ANPR camera</title></head></html>"
        elif target == "http://127.0.0.1:1":
            page = None
        else:
            page = fetch(target)
        if page is None:
            return self._json(200, {"elapsed_ms": 1, "error": "Connection refused"})
        return self._json(200, {"elapsed_ms": 2, "jpeg": base64.b64encode(page).decode(), "result": "OK"})

    def _wordpress(self, method, path, query, body):
        slug, title, _, _ = PLUGINS[PRODUCT]
        if path == "/wp-content/plugins/%s/readme.txt" % slug:
            if MODE == "noreadme":
                return self._send(404, "Not found")
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (title, version()), "text/plain")
        route = query.get("rest_route", [""])[0] or path.replace("/wp-json", "", 1)
        if PRODUCT == "popupkit" and route.startswith("/pbb/v1/"):
            return self._popupkit(method, route, query, body)
        if PRODUCT == "aal" and route == "/wp/v2/aal_ajax_unit_loading":
            text = "Failed to load product links." if MODE != "noreadme" else "Produktlinks konnten nicht geladen werden."
            return self._json(200, {"success": False, "result": "<p>%s</p>" % text})
        if path != "/":
            return self._send(404, "Not found")
        head = ""
        page = "<p>Hello</p>"
        if PRODUCT == "popupkit" and MODE in ("nonce", "patched"):
            head = '<script>wp.apiFetch.use( wp.apiFetch.createNonceMiddleware( "%s" ) );</script>' % NONCE
        if PRODUCT == "cart" and MODE != "version":
            link = ""
            if MODE in ("vuln", "noreadme"):
                link = '<input type="hidden" name="file_url" value="%s" />' % base64.b64encode(
                    b"http://shop.example.invalid/ebook.zip").decode()
            page = ('<form method="post" action="" class="wp-cart-button-form">'
                    '<input type="hidden" name="wspsc_product" value="E-book" />'
                    '<input type="hidden" name="addcart" value="1" />' + link +
                    '<input type="submit" name="wspsc_add_cart_submit" value="Add to Cart" /></form>')
            if link:
                page = ('<form method="post" action=""><input type="hidden" name="wspsc_product" value="Shirt" />'
                        '<input type="hidden" name="addcart" value="1" /><input type="hidden" name="file_url" value="" />'
                        '<input type="submit" name="wspsc_add_cart_submit" value="Add to Cart" /></form>') + page
        return self._send(200, "<html><head>%s</head><body>%s</body></html>" % (head, page))

    def _popupkit(self, method, route, query, body):
        if route == "/pbb/v1/live-preview" and method == "POST" and MODE in ("vuln", "noreadme"):
            target = parse_qs(body).get("url", [""])[0]
            return self._preview(target, safe=False)
        if route == "/pbb/v1/live-preview-template" and method == "GET" and MODE in ("nonce", "patched"):
            if self.headers.get("X-WP-Nonce") != NONCE:
                return self._json(401, {"code": "rest_forbidden", "data": {"status": 401}})
            return self._preview(query.get("url", [""])[0], safe=MODE == "patched")
        return self._json(404, {"code": "rest_no_route", "data": {"status": 404}})

    def _preview(self, target, safe):
        if not target.startswith("http"):
            return self._json(400, {"error": "Invalid URL"})
        content = None if safe else fetch(target)
        if content is None:
            return self._json(500, {"error": "Error fetching content"})
        return self._json(200, {"content": content.decode("utf-8", "replace")})


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
