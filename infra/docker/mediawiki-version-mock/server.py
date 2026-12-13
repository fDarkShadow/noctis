#!/usr/bin/env python3
"""MediaWiki mock — Special:Version page for version-based feeds.

Env:
  MW_VERSION   MediaWiki version printed (default 1.23.7)
  MW_EXTS      comma list of extension names listed (default none)
  MW_LANG      html lang attribute (default en)
  MW_BASE      install dir (default /w)
  MW_MODE      normal | reflector (not MediaWiki: echoes the request line)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VERSION = os.environ.get("MW_VERSION", "1.23.7")
EXTS = [e for e in os.environ.get("MW_EXTS", "").split(",") if e]
LANG = os.environ.get("MW_LANG", "en")
BASE = os.environ.get("MW_BASE", "/w")
MODE = os.environ.get("MW_MODE", "normal")


def page():
    ext_rows = "".join(
        '<tr><td><a class="external" href="https://www.mediawiki.org/wiki/Extension:%s">%s</a></td>'
        "<td>1.0</td></tr>" % (e, e) for e in EXTS)
    return (
        '<!DOCTYPE html>\n<html lang="%s" dir="ltr" class="client-nojs"><head><meta charset="UTF-8"/>'
        '<title>Version - Wiki</title><meta name="generator" content="MediaWiki %s" /></head><body>'
        '<h2 id="mw-version-software">Installed software</h2>'
        '<table class="wikitable" id="sv-software"><tr><th>Product</th><th>Version</th></tr>'
        '<tr><td><a href="https://www.mediawiki.org/">MediaWiki</a></td><td>%s</td></tr>'
        '<tr><td><a href="https://php.net/">PHP</a></td><td>5.5.9</td></tr></table>'
        '<h2 id="mw-version-ext">Installed extensions</h2>'
        '<table class="wikitable plainlinks" id="sv-ext"><tr><th>Extension</th><th>Version</th></tr>%s</table>'
        "</body></html>" % (LANG, VERSION, VERSION, ext_rows))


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
        if MODE == "reflector":
            return self._send(200, "<html><body>MediaWiki %s %s</body></html>" % (VERSION, self.path))
        if self.path.split("?")[0] == BASE + "/index.php/Special:Version":
            return self._send(200, page())
        self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
