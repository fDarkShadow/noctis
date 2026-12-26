#!/usr/bin/env python3
"""WordPress with four plugins that run shortcodes through admin-ajax.php (CVE-2024-10952/10958/10959/11034).

LOT4113_MODE: vuln | patched | blind (affected releases, AJAX filtered) | other (catch-all echoing requests).
"""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote_plus, urlsplit

from mocklib import serve

MODE = os.environ.get("LOT4113_MODE", "patched")
OLD = MODE in ("vuln", "blind")
NONCES = {"al": "1a2b3c4d5e", "wppa": "2b3c4d5e6f", "rq": "3c4d5e6f7a"}
PLUGINS = {
    "authors-list": ("Authors List", "2.0.4", "2.0.6.2"),
    "wp-photo-album-plus": ("WP Photo Album Plus", "8.8.07.004", "8.9.01.001"),
    "profit-products-tables-for-woocommerce": ("Active Products Tables for WooCommerce. Use constructor to create tables", "1.0.6.4", "1.1.1"),
    "get-a-quote-button-for-woocommerce": ("Request a Quote for WooCommerce and Elementor - Get a Quote Button", "1.4", "1.5"),
}
HOME = """<html><head><title>Shop</title></head><body>
<script>var authorsListAjaxSearch = {"ajaxurl":"\\/wp-admin\\/admin-ajax.php","nonce":"%(al)s"};
var WPB_GQB_Vars = {"nonce":"%(rq)s"};
jQuery("body").append('<input type="hidden" id="wppa-nonce" name="wppa-nonce" value="%(wppa)s" >');</script>
</body></html>""" % NONCES
CAPTION = re.compile(r"\[caption width=99 caption=([A-Za-z0-9]+)\]x\[/caption\]")


def rendered(token):
    return ('<figure style="width: 99px" class="wp-caption alignnone">x'
            '<figcaption class="wp-caption-text">%s</figcaption></figure>' % token)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ctype="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _json(self, value):
        self._send(200, json.dumps(value).replace("/", "\\/"), "application/json")

    def _ajax(self, q):
        if MODE == "blind":
            return self._send(403, "Forbidden")
        get = lambda k: q.get(k, [""])[0]
        action = get("action")
        if action == "update_authors_list_ajax":
            if get("authorsListNonce") != NONCES["al"]:
                return self._send(200, "0")
            if get("shortcode") != "[authors_list id=2]":
                return self._send(200, "0")
            m = CAPTION.search(get("searchParam"))
            if m and OLD and get("searchParam").startswith("']"):
                return self._json({"success": True, "data": rendered(m.group(1)) + "[b '"})
            return self._json({"success": True, "data": '<div class="authors-list-item"></div>'})
        if action == "fire_contact_form":
            if get("_wpnonce") != NONCES["rq"]:
                return self._send(403, "-1")
            value = get("contact_form_id")
            m = CAPTION.search(value)
            if OLD and m and value.startswith("1]"):
                return self._json({"success": True, "data": '[contact-form-7 id="1]' + rendered(m.group(1)) + '"]'})
            return self._json({"success": False, "data": "Invalid CF7 Form ID"})
        if action == "wppa" and get("wppa-action") == "getshortcodedrenderedfenodelay":
            if get("wppa-nonce") != NONCES["wppa"]:
                return self._json({"html": "Security check failure", "js": ""})
            code = get("wppa-shortcode")
            if not code.startswith("[wppa "):
                return self._json({"html": "Shortcode check failure", "js": ""})
            if not OLD:
                code = code[:code.find("]") + 1]
            m = CAPTION.search(code)
            return self._json({"html": " " + rendered(m.group(1)) if m else "", "js": ""})
        if action == "woot_get_smth" and get("what") == "shortcodes_set":
            m = CAPTION.search(get("shortcodes_set"))
            inner = rendered(m.group(1)) if m and OLD else ""
            return self._send(200, '<div class="woot-content-in-popup"><p>%s</div>' % inner)
        return self._send(400, "0")

    def _handle(self, body):
        url = urlsplit(self.path)
        if MODE == "other":
            return self._send(200, "<html><body><pre>%s %s</pre></body></html>" % (unquote_plus(self.path), unquote_plus(body)))
        if url.path == "/wp-admin/admin-ajax.php":
            q = parse_qs(url.query)
            q.update(parse_qs(body))
            return self._ajax(q)
        if url.path == "/":
            return self._send(200, HOME)
        m = re.fullmatch(r"/wp-content/plugins/([a-z0-9-]+)/readme\.txt", url.path)
        if m and m.group(1) in PLUGINS:
            title, old, new = PLUGINS[m.group(1)]
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (title, old if OLD else new), "text/plain")
        return self._send(404, "Not found")

    def do_GET(self):
        self._handle("")

    def do_POST(self):
        self._handle(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("utf-8", "replace"))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
