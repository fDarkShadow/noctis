#!/usr/bin/env python3
"""YesWiki 4.6.6 / 4.6.7 behaviour for CVE-2026-104457, CVE-2026-104462 and CVE-2026-104472.

YESWIKI_MODE=vuln behaves as 4.6.6, patched as 4.6.7. Behaviour copied from the real releases:
- POST /?Page/edit with submit=preview renders {{filtertags}} / {{nuagetag}} without saving. In 4.6.6 a tag
  ending in a backslash lets the next one reach SQL; the injected AND 1=1 / 1=2 then decides the result.
- GET /?Page/download&file=x on a page with a read restriction: 4.6.6 reaches the download (500 with
  Content-Disposition: inline for a missing file), 4.6.7 answers "DownloadHandler : ...".
MODE=nopreview refuses anonymous editing, MODE=open has no restricted page, MODE=hidden drops the version,
MODE=other is another wiki.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

VULN = os.environ.get("YESWIKI_MODE", "patched") == "vuln"
MODE = os.environ.get("MODE", "")
RESTRICTED = set() if MODE == "open" else {"GererSite"}
VERSION = "4.6.6" if VULN else "4.6.7"


def layout(body):
    css = "" if MODE == "hidden" else f'<link rel="stylesheet" href="styles/yeswiki-base.css?v={VERSION}">'
    return f"<!doctype html><html><head>{css}<title>Wiki</title></head><body>{body}</body></html>"


def denial(page):
    return layout('<div class="alert alert-danger alert-error">Vous n\'êtes pas autorisé à lire cette page, '
                  f'veuillez vous identifier.</div><form class="login-form" action="/?{page}"></form>')


def render(markup):
    """The two actions, as far as the injected condition goes."""
    action = re.match(r'\{\{(filtertags|nuagetag) (\w+)="(.*)"\}\}$', markup)
    if not action:
        return ""
    name, _, value = action.groups()
    injected = VULN and re.search(r"x\\[, ]", value)
    cond = re.search(r"AND(?:\s|/\*\*/)+(\d+)=(\d+)", value)
    hit = bool(injected and cond and cond.group(1) == cond.group(2))
    if name == "filtertags":
        return f'<div class="controls"><span class="nbfilteredelements">{int(hit)}</span> résultats</div>'
    if not hit:
        return ""
    return '<div class="no-dblclick boite_nuage"><ul class="nuage"><li><a class="tag-link size6">migration</a></li></ul></div>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        for key, value in headers:
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _route(self):
        query = urlsplit(self.path).query
        head, _, rest = query.partition("&")
        page, _, handler = unquote(head).partition("/")
        return urlsplit(self.path).path, page or "PagePrincipale", handler, parse_qs(rest)

    def do_GET(self):
        path, page, handler, args = self._route()
        if path != "/" or MODE == "other":
            self._send(404, "Not found") if path != "/" else self._send(200, "<html><body>DokuWiki</body></html>")
            return
        if handler == "download":
            if page in RESTRICTED and not VULN:
                self._send(200, layout('<div class="alert alert-danger">DownloadHandler : Accès interdit</div>'))
                return
            self._send(500, layout('<div class="alert alert-danger">Une erreur inattendue s\'est produite.</div>'),
                       [("Content-Disposition", "inline;")])
            return
        if handler == "raw":
            self._send(200, "" if page in RESTRICTED else f"Content of {page}")
            return
        if page in RESTRICTED:
            self._send(200, denial(page))
            return
        self._send(200, layout(f"<div class=\"page\">{page}</div>"))

    def do_POST(self):
        path, page, handler, _ = self._route()
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode())
        if path != "/" or handler != "edit" or MODE == "other":
            self._send(404, "Not found")
            return
        if MODE == "nopreview":
            self._send(200, layout("<i>Vous n'avez pas accès en écriture à cette page !</i>"))
            return
        if form.get("submit") != ["preview"]:
            self._send(400, "only previews are served")
            return
        markup = form.get("body", [""])[0]
        self._send(200, layout(f'<div class="page-preview">{render(markup)}</div>'))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
