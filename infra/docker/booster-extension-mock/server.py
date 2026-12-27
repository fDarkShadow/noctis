#!/usr/bin/env python3
"""WordPress post with the Booster Extension author box.

BOOSTER_MODE: "email" (box shows addresses and obeys the userid field), "noemail" (obeys userid, address display off),
"fixed" (ignores userid), "none" (no box). BOOSTER_VERSION: stable tag of the readme. BOOSTER_SUB: install prefix.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("BOOSTER_MODE", "noemail")
VERSION = os.environ.get("BOOSTER_VERSION", "")
SUB = os.environ.get("BOOSTER_SUB", "")


def box(known):
    name = "Mock Author" if known else ""
    email = ""
    if known and MODE != "noemail":
        email = '<div class="be-author-meta be-author-email"><a href="mailto: author@example.test">author@example.test</a></div>'
    return ('<div class="booster-block booster-author-block"><h4 class="be-author-meta be-author-name">\n'
            f'  <a href="/?author=1" class="booster-url-link">\n    {name}    </a>\n</h4>{email}</div>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _route(self, form):
        url = urlsplit(self.path)
        if VERSION and url.path == SUB + "/wp-content/plugins/booster-extension/readme.txt":
            return self._send(200, f"=== Booster Extension ===\nStable tag: {VERSION}\n", "text/plain")
        query = parse_qs(url.query)
        if url.path != SUB + "/" or MODE == "none":
            return self._send(404, "Not found")
        if query.get("rest_route") == ["/wp/v2/posts"]:
            return self._send(200, '[{"id":1}]', "application/json")
        if query.get("p") == ["1"]:
            known = MODE == "fixed" or form.get("userid", ["1"]) == ["1"]
            return self._send(200, "<html><body><article>post</article>" + box(known) + "</body></html>")
        return self._send(404, "Not found")

    def do_GET(self):
        self._route({})

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self._route(parse_qs(self.rfile.read(length).decode("utf-8", "replace")))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
