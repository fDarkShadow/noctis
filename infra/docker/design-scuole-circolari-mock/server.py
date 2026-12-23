#!/usr/bin/env python3
"""Design Scuole Italia theme mock (CVE-2026-87792). DSI_MODE: vuln (2.17.3, CSV export open), patched (2.18.0, 403),
backport (2.17.3 announced, export refused), nofeed (2.17.3, no circular published), current (2.18.3, no circular published), other (another theme)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("DSI_MODE", "patched")
SLUG = "design-scuole-wordpress-theme"
VERSIONS = {"vuln": "2.17.3", "patched": "2.18.0", "nofeed": "2.17.3", "backport": "2.17.3", "current": "2.18.3"}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json", extra=None):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        theme = "twentytwentyfour" if MODE == "other" else SLUG
        if self.path == "/":
            return self._send(200, '<html><link href="/wp-content/themes/%s/style.css"></html>' % theme, "text/html")
        if self.path == "/circolare/feed/":
            item = ""
            if MODE in ("vuln", "patched", "backport", "other"):
                item = ("<item><title>Sciopero</title><link>http://%s/circolare/sciopero/</link></item>"
                        % self.headers.get("Host", "school"))
            return self._send(200, '<?xml version="1.0"?><rss version="2.0"><channel><title>Circolari</title>'
                              '<link>http://school/</link>%s</channel></rss>' % item, "application/rss+xml")
        if self.path == "/circolare/sciopero/?csv=true":
            if MODE == "vuln":
                return self._send(200, '"Comunicazione n. 12/2026",Docente,Notifica,Feedback\n7,mario.rossi,'
                                  '"Notificata - Ancora da Firmare","Non Firmato"\n', "text/csv")
            if MODE == "other":
                return self._send(200, "<html>Sciopero</html>", "text/html")
            return self._send(403, "<p>Accesso negato: permessi insufficienti per scaricare l'elenco firmatari.</p>",
                              "text/html")
        if self.path == "/wp-content/themes/%s/style.css" % SLUG and MODE in VERSIONS:
            return self._send(200, "/*\nTheme Name: Design Scuole Italia\nVersion: %s\n*/\n" % VERSIONS[MODE], "text/css")
        self._send(404, "Not found", "text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
