#!/usr/bin/env python3
import html
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

# AEC_MODE: vuln (catalogue page at /?page_id=4, unescaped), patched (escaped), vuln_front (catalogue on the
# home page, no readme), version (affected readme, no catalogue page), echo (query echoed outside the catalogue),
# other (another plugin in the folder), once (only the first catalogue probe is answered, later ones get 403).
MODE = os.environ.get("AEC_MODE", "patched")
PROBES = []


def catalogue(period):
    if MODE == "patched":
        period = html.escape(period, quote=True)
    return ('<div class="arc-en-ciel"><div class="loading" data-module="classes" data-action="courses-catalogue-with-filters" '
            'data-show-loading="true" data-instance="" data-param-etablishment-branch-id="" data-param-period-id="%s" '
            'data-param-level-id=""  data-param-lang="en_US"></div></div>' % period)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        period = query.get("period-id", [""])[0]
        if url.path == "/wp-content/plugins/aec-kiosque/README.txt":
            if MODE == "other":
                return self._send(200, "=== Another Plugin ===\nStable tag: 1.0\n", "text/plain")
            if MODE not in ("vuln_front", "echo"):
                version = "1.9.4" if MODE == "patched" else "1.9.3"
                return self._send(200, "=== AEC Kiosque ===\nStable tag: %s\n" % version, "text/plain")
        if url.path != "/":
            return self._send(404, "Not found")
        if MODE == "echo":
            return self._send(200, "<p>data-action=\"courses-catalogue-with-filters\"</p><p>%s</p>" % period)
        if query.get("rest_route") == ["/wp/v2/search"]:
            if MODE not in ("vuln", "patched", "once"):
                return self._send(200, "[]", "application/json")
            link = "http://%s/?page_id=4" % self.headers.get("Host", "wp.test")
            return self._send(200, json.dumps([{"url": link}], separators=(",", ":")).replace("/", "\\/"), "application/json")
        if MODE == "once" and query.get("page_id") == ["4"]:
            PROBES.append(period)
            return self._send(200, catalogue(period)) if len(PROBES) == 1 else self._send(403, "Forbidden")
        if MODE == "vuln_front" or (MODE in ("vuln", "patched") and query.get("page_id") == ["4"]):
            return self._send(200, catalogue(period))
        self._send(200, "<p>Welcome</p>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
