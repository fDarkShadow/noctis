#!/usr/bin/env python3
# Web Ofisi shop, company and real estate sites. Modes: vuln, patched, other (another vendor with the same flaw),
# catchall (one page for everything), noisy (search results ignore the input but vary), slow (every page is slow).
import os
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote_plus, urlsplit
from mocklib import serve

MODE = os.environ.get("WEBOFISI_MODE", "patched")
VULN = MODE in ("vuln", "other")
CARD = '<div class="urun"><a href="/urun/urun-%d.html">Product %d</a><p>' + "x" * 200 + "</p></div>"


def delay(value):
    """The wait a MySQL server would apply to this injected value."""
    if VULN and "XOR(SELECT*FROM(SELECT(SLEEP(" in value:
        time.sleep(int(value.split("SLEEP(")[1].split(")")[0]))


def page(body):
    owner = "Another Studio" if MODE == "other" else '<a href="https://www.web-ofisi.com">Web Ofisi</a>'
    return "<html><body>%s<footer>%s</footer></body></html>" % (body, owner)


class Handler(BaseHTTPRequestHandler):
    searches = 0

    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if MODE == "slow":
            time.sleep(6.5)
        if MODE == "catchall" or url.path == "/":
            return self._send(200, page('<a href="/kategori/ikinci-el-klima.html">Category</a>'))
        if url.path == "/ara.html":
            term = query.get("a", [""])[0]
            delay(query.get("ara", [""])[0])
            count = 4
            if "'" in term:
                count = 4 if VULN and "=4011 AND" in term else 0
            if MODE == "noisy":
                Handler.searches += 1
                count = Handler.searches % 5
            return self._send(200, page("".join(CARD % (i, i) for i in range(count))))
        if url.path.startswith("/kategori/"):
            delay(query.get("oz[]", [""])[0])
            return self._send(200, page(CARD % (1, 1)))
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
