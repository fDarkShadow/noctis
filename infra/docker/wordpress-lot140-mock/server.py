#!/usr/bin/env python3
"""WordPress with one of four plugins, chosen by PRODUCT.

PRODUCT: restaurant (MotoPress Restaurant Menu), dinatur, readabler, sfl (Simple File List).
LOT140_MODE: vuln or patched. VARIANT: "" or
  other    another WordPress site without the plugin
  blocked  vulnerable release where the proof does not answer (version fallback)
  catchall restaurant: every request returns the OPML list
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("PRODUCT", "restaurant")
VULN = os.environ.get("LOT140_MODE", "patched") == "vuln"
VARIANT = os.environ.get("VARIANT", "")
NONCE = "0a1b2c3d4e"

README = {
    "restaurant": ("mp-restaurant-menu", "Restaurant Menu and Food Ordering", "2.4.11", "2.4.12"),
    "dinatur": ("dinatur", "Dinatur", "4.4", "4.4"),
    "sfl": ("simple-file-list", "Simple File List", "6.3.11", "6.3.12"),
}
OPML = ('<?xml version="1.0"?>\n<opml version="1.0">\n<head><title>Links</title>\n'
        '<dateCreated>Wed, 23 Dec 2026 01:00:00 GMT</dateCreated>\n</head>\n<body></body>\n</opml>\n')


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

    def _front(self):
        if PRODUCT == "readabler" and VARIANT != "other":
            ver = "2.0.17" if VULN else "2.0.18"
            return self._send(200, "<html><head><link rel='stylesheet' href='/wp-content/plugins/readabler/css/"
                                   "readabler.min.css?ver=%s' media='all'></head><body>"
                                   "<script src='/wp-content/plugins/readabler/js/readabler.min.js?ver=%s'></script>"
                                   "</body></html>" % (ver, ver))
        return self._send(200, "<html><head><link href='/wp-includes/css/dist/style.min.css?ver=7.2'></head>"
                               "<body>Welcome</body></html>")

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if VARIANT == "catchall" and query.get("mprm_action"):
            return self._send(200, OPML, "text/xml")
        if PRODUCT in README and VARIANT != "other":
            slug, title, vuln_ver, fixed_ver = README[PRODUCT]
            if url.path == "/wp-content/plugins/%s/readme.txt" % slug:
                return self._send(200, "\ufeff=== %s ===\nStable tag: %s\n" % (title, vuln_ver if VULN else fixed_ver),
                                  "text/plain")
        if url.path == "/" and query.get("controller") == ["customer"] and PRODUCT == "restaurant":
            view = unquote(query.get("view", [""])[0])
            if VULN and VARIANT == "" and view == "../../../../../wp-links-opml":
                return self._send(200, OPML, "text/xml")
            return self._send(200, "" if VULN else "<html><body>Welcome</body></html>")
        if PRODUCT == "sfl" and VARIANT == "" and "wp/v2/pages" in unquote(url.query):
            return self._send(200, '[{"content":{"rendered":"<span id=\\"eeSFL_ActionNonce\\">%s</span>"}}]' % NONCE,
                              "application/json")
        if url.path == "/":
            return self._front()
        return self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("utf-8", "replace")
        form = {k: v[0] for k, v in parse_qs(body).items()}
        if urlsplit(self.path).path != "/wp-admin/admin-ajax.php" or VARIANT == "other":
            return self._send(400, "0")
        action = form.get("action")
        if PRODUCT == "dinatur" and action == "GuardarCampos" and form.get("id") == "0" and VARIANT == "":
            return self._send(200, '{"ok":"Ocurrio un error de seguridad"}', "application/json")
        if PRODUCT == "sfl" and action == "simplefilelist_edit_job" and form.get("eeSecurity") == NONCE:
            name = form.get("eeFileName", "")
            if VULN:
                return self._send(200, "File Not Found: %s" % name.rsplit("/", 1)[-1])
            return self._send(200, "")
        return self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
