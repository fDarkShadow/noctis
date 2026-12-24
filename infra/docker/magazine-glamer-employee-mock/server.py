#!/usr/bin/env python3
"""Four WordPress themes and the Employee Directory plugin (CVE-2025-53216/53227/53243/53244/53247).

PRODUCT picks one of them. MGE_MODE=vuln announces the last vulnerable version and includes the file named by the
load-posts action; patched announces a later version and keeps a fixed template list.
MGE_VARIANT: noajax (no token on the front page), blocked (WordPress keeps templates inside the theme),
catchall (the action prints a link list whatever it is asked), other (another theme or plugin under the same path).
"""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, urlsplit
from mocklib import serve

VULN = os.environ.get("MGE_MODE", "patched") == "vuln"
NONCE = "0a1b2c3d4e"
THEMES = {
    "magazine-saga": ("Magazine Saga", "1.2.7", "1.2.8", "magazine_saga", "MagazineSagaVars"),
    "magazine-elite": ("Magazine Elite", "1.2.4", "1.2.5", "magazine_elite", "MagazineEliteVars"),
    "blogmarks": ("BlogMarks", "1.0.8", "1.1.2", "blogmarks", "BlogmarksVars"),
    "glamer": ("Glamer", "1.0.2", "1.0.3", "", ""),
}
OPML = ('<?xml version="1.0"?>\n<opml version="1.0">\n<head>\n<title>Links for mock</title>\n'
        '<dateCreated>Thu, 01 Jan 2026 00:00:00 GMT</dateCreated>\n</head>\n<body>\n</body>\n</opml>\n')


def ajax_reply(content):
    # wp_send_json_success(): PHP escapes quotes, slashes and newlines.
    esc = content.replace("\\", "\\\\").replace('"', '\\"').replace("/", "\\/").replace("\n", "\\n")
    return '{"success":true,"data":{"content":["' + esc + '"]}}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        product = os.environ.get("PRODUCT", "")
        variant = os.environ.get("MGE_VARIANT", "")
        path = urlsplit(self.path).path
        if product == "employee-directory":
            if path == "/wp-content/plugins/employee-directory/readme.txt":
                title = "Another Directory" if variant == "other" else "Employee Directory – Staff & Team Directory"
                ver = "4.5.5" if VULN else "4.5.6"
                return self._send(200, f"=== {title} ===\nStable tag: {ver}\n", "text/plain")
            return self._send(404, "Not found")
        theme = THEMES.get(product)
        if theme is None:
            return self._send(404, "Not found")
        name, old, new, _, jsvar = theme
        if path == f"/wp-content/themes/{product}/style.css":
            if variant == "other":
                name = "Another Theme"
            return self._send(200, f"/*\nTheme Name: {name}\nVersion: {old if VULN else new}\n*/\n", "text/css")
        if path == "/":
            script = ""
            if jsvar and variant != "noajax":
                script = ('<script>\nvar ' + jsvar + ' = {"load_post_nonce":"' + NONCE
                          + '","ajaxurl":"\\/wp-admin\\/admin-ajax.php","query_vars":"{}"};\n</script>')
            return self._send(200, f"<html><body>{script}</body></html>")
        self._send(404, "Not found")

    def do_POST(self):
        product = os.environ.get("PRODUCT", "")
        variant = os.environ.get("MGE_VARIANT", "")
        form = dict(parse_qsl(self.rfile.read(int(self.headers.get("Content-Length", 0) or 0)).decode(errors="replace")))
        theme = THEMES.get(product)
        if theme is None or urlsplit(self.path).path != "/wp-admin/admin-ajax.php" or form.get("action") != theme[3] + "_load_posts":
            return self._send(400, "0")
        if form.get("load_post_nonce") != NONCE:
            return self._send(403, "-1")
        if variant == "catchall":
            return self._send(200, ajax_reply(OPML), "application/json")
        included = VULN and variant != "blocked" and form.get("template") == "../../../../../../wp-links-opml"
        self._send(200, ajax_reply(OPML if included else ""), "application/json")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
