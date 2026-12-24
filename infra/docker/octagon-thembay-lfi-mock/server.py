#!/usr/bin/env python3
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

# vuln | patched | other | readme (module disabled, readme only) | echo (portfolio prints OPML for any include)
MODE = os.environ.get("LOT2294_MODE", "patched")

THEMES = {"fana": ("Fana", "1.1.28", "1.1.29"), "besa": ("Besa", "2.3.8", "2.3.9"), "lasa": ("Lasa", "1.1", "1.2")}
PLUGINS = {"tourmaster": ("Tourmaster", "5.3.8", "5.3.9"),
           "premium-addons-for-kingcomposer": ("Premium Addons for KingComposer", "1.1.1", "1.1.2")}
OPML = '<?xml version="1.0"?>\n<opml version="1.0">\n<head><title>Links</title></head><body></body></opml>\n'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        m = re.fullmatch(r"/wp-content/(themes|plugins)/([a-z-]+)/(style\.css|readme\.txt)", self.path)
        table = None
        if m:
            table = THEMES if (m[1], m[3]) == ("themes", "style.css") else PLUGINS if (m[1], m[3]) == ("plugins", "readme.txt") else None
        if not table or m[2] not in table:
            return self._send(404, "Not found")
        name, vuln, fixed = table[m[2]]
        version = fixed if MODE in ("patched", "echo") else vuln
        if MODE == "other":
            name = "Some Other Product"
        if table is THEMES:
            author = "Someone" if MODE == "other" else "Thembay"
            domain = "other" if MODE == "other" else m[2]
            self._send(200, f"/*\nTheme Name: {name}\nAuthor: {author}\nVersion: {version}\nText Domain: {domain}\n*/\n", "text/css")
        else:
            self._send(200, f"=== {name} ===\nStable tag: {version}\n")

    def do_POST(self):
        path, _, query = self.path.partition("?")
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("latin-1"))
        # echo also answers the next endpoint with an empty block: the control must not be sent there
        actions = ["portfolio", "products"] if MODE == "echo" else ["portfolio"]
        if path != "/wp-admin/admin-ajax.php" or MODE in ("other", "readme") \
                or query not in ["action=octagon_kc_elements_%s_loadmore" % a for a in actions]:
            return self._send(400, "0")
        name = form.get("options[name]", [""])[0]
        html = ""
        if (MODE == "echo" and "_portfolio_" in query) or (MODE == "vuln" and name == "../../../../wp-links-opml"):
            html = OPML
        self._send(200, f'<div class="ajax-content"><div class="html-content">{html}</div></div>', "text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
