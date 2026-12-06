#!/usr/bin/env python3
"""Annuaire Netref 4.2 mock — script/cat_for_gen.php cache-file PHP injection (CVE-2005-1222).

Netref's script/cat_for_gen.php regenerates the category drop-down cache: with
ad=1 it opens $ad_direct."cache/cat_for.php" for writing and writes
"<SELECT NAME='categorie'><OPTION VALUE='0'>$m_for_racine</OPTION>" followed by
the categories, with no check on either variable. The cache file is a .php file
served (and included) from the Netref directory, so PHP code in m_for_racine runs.

  vuln    — m_for_racine is written verbatim; GET /cache/cat_for.php "executes"
            <?php echo <int>+<int>; ?> blocks (the only PHP the mock evaluates) and
            drops any other <?php ... ?> block.
  vuln_include — as vuln, but cat_for_gen.php includes the file it wrote and
            cache/ answers 403 (the generator's reply carries the proof).
  patched — m_for_racine is HTML-escaped before it is written (no PHP can reach
            the cache file), the rest is identical.
"""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("NETREF_MODE", "patched")
VULN_MODE = MODE in ("vuln", "vuln_include")
# vuln_include: the generator includes the cache file it wrote (its reply shows the
# result) while cache/ itself is not web-readable (403).
INCLUDE = MODE == "vuln_include"

CATEGORIES = "<OPTION VALUE='1'>Informatique</OPTION><OPTION VALUE='2'>Loisirs</OPTION></SELECT>\n"
# ISO-8859-1 root label, as a French Netref install writes it.
DEFAULT_CACHE = "<SELECT NAME='categorie'><OPTION VALUE='0'>Toutes les cat\xe9gories</OPTION>" + CATEGORIES

# Written files, keyed by their path under the Netref root.
FILES = {"cache/cat_for.php": DEFAULT_CACHE}

PHP_SUM = re.compile(r"<\?php\s+echo\s*\(?\s*(\d+)\s*\+\s*(\d+)\s*\)?\s*;?\s*\?>", re.I)
PHP_ANY = re.compile(r"<\?php.*?\?>", re.S | re.I)


def run_php(src):
    out = PHP_SUM.sub(lambda m: str(int(m.group(1)) + int(m.group(2))), src)
    return PHP_ANY.sub("", out)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=iso-8859-1"):
        if isinstance(body, str):
            body = body.encode("latin-1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        path = url.path
        qs = parse_qs(url.query, keep_blank_values=True, encoding="latin-1")

        if path == "/script/cat_for_gen.php":
            if qs.get("ad", [""])[0] == "1":
                ad_direct = qs.get("ad_direct", [""])[0]
                racine = qs.get("m_for_racine", [""])[0]
                if not VULN_MODE:
                    racine = html.escape(racine, quote=True)
                target = os.path.normpath(os.path.join("script", ad_direct, "cache/cat_for.php"))
                FILES[target] = "<SELECT NAME='categorie'><OPTION VALUE='0'>" + racine + "</OPTION>" + CATEGORIES
                if INCLUDE:
                    self._send(200, run_php(FILES[target]))
                    return
            # The generator prints nothing.
            self._send(200, "")
        elif path == "/cache/cat_for.php" and INCLUDE:
            self._send(403, "<html><body><h1>Forbidden</h1></body></html>")
        elif path == "/cache/cat_for.php":
            self._send(200, run_php(FILES.get("cache/cat_for.php", DEFAULT_CACHE)))
        elif path in ("/", "/index.php"):
            self._send(200, "<html><head><title>Annuaire Netref</title></head><body>"
                            "<form action='recherche.php'>" + run_php(FILES["cache/cat_for.php"]) +
                            "</form><p>Propuls&eacute; par Netref 4.2</p></body></html>")
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
