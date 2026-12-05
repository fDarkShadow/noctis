#!/usr/bin/env python3
"""Etiko CMS mock — CVE-2014-8505 (reflected XSS in page_id / article_id).

Etiko CMS (etikweb.com) prints the page_id value of loja/index.php and the
article_id value of index.php back into the page unescaped (2.14 and
earlier), inside a double-quoted attribute:

    <a class="voltar" href="index.php?page_id=<page_id>">Voltar</a>

ETIKO_MODE:
  vuln       Etiko CMS in the web root: index.php?page_id=, index.php?article_id=
             and loja/index.php?page_id= reflect the value raw.
  loja       only loja/index.php?page_id= reflects (index.php prints no
             parameter) — the path the source check never probes.
  subdir     same as vuln, installed under /etiko/ (web root answers 404).
  magicquotes  vuln under PHP magic_quotes_gpc: the quote comes back as \\".
  patched    the values are HTML-escaped (&quot;&gt;&lt;script&gt;...).
  static     Etiko pages that always print the fixed string
             "><script>alert(/noctis000000000000/)</script> and never reflect
             the parameters (page_id / article_id printed as 19).
  reflector  not Etiko CMS: any URL echoed raw into a link (generic site).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("ETIKO_MODE", "patched")
PREFIX = "/etiko" if MODE == "subdir" else ""

PAGE = """<!DOCTYPE html>
<html lang="pt">
<head><meta charset="utf-8"><title>Etiko - {title}</title></head>
<body>
<div id="topo"><h1><a href="index.php">Etiko</a></h1></div>
<div id="conteudo">
{content}
</div>
<div id="rodape"><span>Etiko</span> - Desenvolvido por <a href="http://www.etikweb.com" target="_blank">etikweb.com</a></div>
</body>
</html>
"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _out(self, value):
        if MODE == "patched":
            return html.escape(value)
        if MODE == "static":
            return "19"
        if MODE == "magicquotes":
            return value.replace("\\", "\\\\").replace("'", "\\'").replace('"', '\\"')
        return value

    def do_GET(self):
        parts = urlsplit(self.path)
        q = parse_qs(parts.query, keep_blank_values=True)

        if MODE == "reflector":
            self._send(200, '<html><body><a href="%s">link</a></body></html>' % self.path)
            return

        path = parts.path
        if not path.startswith(PREFIX + "/"):
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        path = path[len(PREFIX):]

        extra = ""
        if MODE == "static":
            extra = '<!-- "><script>alert(/noctis000000000000/)</script> -->\n'

        if path in ("/", "/index.php"):
            content = "<p>Bem-vindo.</p>"
            if MODE != "loja":
                if "article_id" in q:
                    content = '<div class="artigo"><a class="voltar" href="index.php?article_id=%s">Voltar</a></div>' % \
                        self._out(q["article_id"][0])
                elif "page_id" in q:
                    content = '<div class="pagina"><a class="voltar" href="index.php?page_id=%s">Voltar</a></div>' % \
                        self._out(q["page_id"][0])
            self._send(200, PAGE.format(title="Inicio", content=content + extra))
            return

        if path in ("/loja/", "/loja/index.php"):
            content = "<p>Loja</p>"
            if "page_id" in q:
                content = '<div class="loja"><a class="voltar" href="index.php?page_id=%s">Voltar</a></div>' % \
                    self._out(q["page_id"][0])
            self._send(200, PAGE.format(title="Loja", content=content + extra))
            return

        self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
