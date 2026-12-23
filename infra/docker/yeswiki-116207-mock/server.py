#!/usr/bin/env python3
"""YesWiki public entry search, as observed on the real 4.6.5 and 4.7.0 releases."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote_plus
from mocklib import serve

VULN_MODE = os.environ.get("YESWIKI116207_MODE", "patched") == "vuln"
# entries | empty (no entry, version only) | other (answers {} to everything)
VARIANT = os.environ.get("YESWIKI116207_VARIANT", "entries")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        query = unquote_plus(self.path)
        if VARIANT == "other":
            return self._send(200, "{}")
        if query.startswith("/?api/entries/json"):
            if VARIANT == "empty":
                return self._send(200, "{}")
            field = query.partition("searchfields=")[2].split("&")[0]
            if VULN_MODE and field.count("`") % 2:
                return self._send(200, "{}")
            return self._send(200, '[{"bf_titre":"Framasoft","id_typeannonce":"4","id_fiche":"FramasofT"}]')
        if query.startswith("/?PagePrincipale"):
            release = "4.6.5" if VULN_MODE else "4.7.0"
            return self._send(200, '<html><head><link rel="stylesheet" href="styles/yeswiki-base.css?v=%s"></head></html>' % release, "text/html")
        self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
