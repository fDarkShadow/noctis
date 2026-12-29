#!/usr/bin/env python3
# WordPress mock for four reflected XSS flaws. LOT6274_PRODUCT picks the plugin: ahachat, wppa, wowpth or lv.
# LOT6274_MODE: vuln | patched | readme (vulnerable release, probe unanswered) | inactive (ahachat) |
# php8 (wowpth) | echo (no WordPress: every request is echoed back).
import html
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("LOT6274_PRODUCT", "ahachat")
MODE = os.environ.get("LOT6274_MODE", "patched")

README = {
    "ahachat": ("ahachat-messenger-marketing", "AhaChat Messenger Marketing", "1.1", "1.2"),
    "wppa": ("wp-photo-album-plus", "WP Photo Album Plus", "9.1.05.004", "9.1.06.009"),
    "wowpth": ("wowpth", "WoWPth", "2.0", "2.1"),
    "lv": ("library-viewer", "Library Viewer", "3.1.0", "3.2.0"),
}


def strip_tags(s):
    return re.sub(r"<[^>]*>", "", s)


def unescape_attr(s):
    # stripcslashes of \xHH, as do_shortcode applies to attribute values
    return re.sub(r"\\x([0-9a-fA-F]{2})", lambda m: chr(int(m.group(1), 16)), s)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _form(self):
        n = int(self.headers.get("Content-Length") or 0)
        return parse_qs(self.rfile.read(n).decode("utf-8", "replace"), keep_blank_values=True)

    def do_GET(self):
        self.route({})

    def do_POST(self):
        self.route(self._form())

    def route(self, form):
        url = urlsplit(self.path)
        path = url.path
        q = {k: v[0] for k, v in parse_qs(url.query, keep_blank_values=True).items()}
        q.update({k: v[0] for k, v in form.items()})
        if MODE == "echo":
            return self._send(200, "<html><body>" + self.path + " " + " ".join(q.values()) + "</body></html>")
        slug, title, vuln_v, fixed_v = README[PRODUCT]
        if path == "/wp-content/plugins/%s/readme.txt" % slug:
            v = fixed_v if MODE == "patched" else vuln_v
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (title, v), "text/plain")
        getattr(self, "do_" + PRODUCT)(path, q)

    def do_ahachat(self, path, q):
        if path == "/wp-admin/admin-ajax.php" and q.get("action") == "ahachat_parse_edit_list_product":
            if MODE == "inactive":
                return self._send(400, "0")
            if MODE == "readme":
                return self._send(403, "Forbidden")
            value = q.get("list_product", "")
            if MODE == "patched":
                value = html.escape(value)
            return self._send(200, '<span data-post_id="%s">[product] - </span>' % value)
        self._send(404, "Not found")

    def do_wppa(self, path, q):
        if path == "/":
            if MODE == "readme":
                return self._send(200, "<html><link href='/wp-content/themes/x/style.css'></html>")
            return self._send(200, '<html><input type="hidden" name="wppa-nonce" value="80e7c8fd0a" ></html>')
        if path == "/wp-admin/admin-ajax.php" and q.get("wppa-action") == "getshortcodedrenderedfenodelay":
            if q.get("wppa-nonce") != "80e7c8fd0a":
                return self._send(200, json.dumps({"html": "Security check failure (a3)", "js": ""}))
            sc = unescape_attr(strip_tags(q.get("wppa-shortcode", "")))
            if MODE == "patched":
                sc = strip_tags(sc)
            return self._send(200, json.dumps({"html": "<div></div>\n<!-- End %s 3 queries -->" % sc, "js": ""}))
        self._send(404, "Not found")

    def do_wowpth(self, path, q):
        if path in ("/wp-content/plugins/wowpth/createTheme.php", "/wp-content/plugins/wowpth/createAdvancedTheme.php"):
            if MODE == "readme" or MODE == "php8":
                return self._send(200, "<b>Fatal error</b>:  Uncaught TypeError")
            name = q.get("themeName", "")
            if not name:
                return self._send(200, "You forgot to insert the theme's name")
            if MODE == "patched":
                name = html.escape(name)
            return self._send(200, '<b>Warning</b>:  No such file or directory<br />\nTheme "%s" successfully created!<br />' % name)
        self._send(404, "Not found")

    def do_lv(self, path, q):
        link = "http://%s/docs/" % self.headers.get("Host", "localhost")
        if q.get("rest_route") == "/wp/v2/pages":
            found = [] if MODE == "readme" else [{"link": link, "content": {"rendered": '<div class="library-viewer--container"></div>'}}]
            return self._send(200, json.dumps(found).replace("/", "\\/"), "application/json")
        if path == "/":
            return self._send(200, "<html><link href='/wp-content/themes/x/style.css'></html>")
        if path == "/docs/" and MODE != "readme":
            box = ""
            msg = q.get("library-viewer-error-message")
            if msg is not None:
                msg = msg.replace("<script>", "").replace("</script>", "")
                if MODE == "patched":
                    msg = re.sub(r"</?noctis[0-9a-f]*>", "", msg)
                box = '<div class="library-viewer--error-message">%s<svg></svg></div>' % msg
            return self._send(200, '<div class="library-viewer--container" library-viewer-name="library">%s</div>' % box)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
