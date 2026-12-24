#!/usr/bin/env python3
"""Mock of the Nitan, Zenny and CraftXtore themes (style.css) and of the WP Vehicle Manager and WizShop
plugins (readme.txt and their file inclusion). LOT2278_MODE: vuln, patched, version (only the static
files), other (unrelated products under the same slugs) or catchall (every request returns OPML)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("LOT2278_MODE", "patched")
NONCE = "83d6e7e3aa"
THEMES = {"snsnitan": ("SNS Nitan", "2.9", "3.0"), "bw-zenny": ("Zenny", "1.7.5", "1.8"),
          "bw-craftxtore": ("CraftXtore", "1.7", "1.8")}
PLUGINS = {"js-vehicle-manager": ("WP Vehicle Manager", "1.1.8", "3.2"), "wizshop": ("WizShop", "3.0.2", "3.0.3")}
OPML = ('<?xml version="1.0"?>\n<opml version="1.0">\n\t<head>\n\t\t<title>Links</title>\n\t</head>\n'
        '\t<body>\n</body>\n</opml>\n')
VM_PAGE = '<html><link href="/wp-content/plugins/js-vehicle-manager/includes/css/site.css"><body>%s</body></html>'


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

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        parts = url.path.strip("/").split("/")
        if MODE == "catchall":
            return self._send(200, VM_PAGE % OPML + '<script>_wiz_main = {"wp_nonce":"%s"}</script>' % NONCE
                              if self.command == "GET" else OPML)
        newer = MODE == "patched"
        if len(parts) == 4 and parts[:2] == ["wp-content", "themes"] and parts[3] == "style.css" and parts[2] in THEMES:
            name, old, new = THEMES[parts[2]]
            if MODE == "other":
                name = "Twenty Twenty-Four"
            return self._send(200, "/*\nTheme Name: %s\nVersion: %s\n*/\n" % (name, new if newer else old), "text/css")
        if len(parts) == 4 and parts[:2] == ["wp-content", "plugins"] and parts[3] == "readme.txt" and parts[2] in PLUGINS:
            name, old, new = PLUGINS[parts[2]]
            if MODE == "other":
                name = "Another Plugin"
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (name, new if newer else old), "text/plain")
        if MODE in ("version", "other"):
            return self._send(404, "Not found")
        if url.path == "/wp-admin/admin-ajax.php" and self.command == "POST":
            form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode())
            if form.get("action") != ["wiz_template_load"] or form.get("wp_nonce") != [NONCE]:
                return self._send(400, "0")
            part = form.get("part", [""])[0]
            if MODE == "vuln" and part == "../../../../wp-links-opml":
                return self._send(200, OPML, "text/xml; charset=UTF-8")
            return self._send(200, "")
        if url.path == "/" and query.get("pagename") == ["js-vehicle-manager-controlpanel"]:
            found = (MODE == "vuln" and query.get("jsvmme") == ["vehicle"]
                     and query.get("jsvmlt") == ["../../../../../../wp-links-opml"])
            return self._send(200, VM_PAGE % (OPML if found else "Control Panel"))
        if url.path == "/":
            return self._send(200, '<html><script>var _wiz_main = {"wp_nonce":"%s","ajaxurl":"/wp-admin/admin-ajax.php"};'
                                   '</script></html>' % NONCE)
        return self._send(404, "Not found")

    do_POST = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
