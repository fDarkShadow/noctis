#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("TEC_MODE", "patched")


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

    # vuln: 6.15.2 returns the details of a protected venue; patched: 6.15.3 blanks them;
    # vuln_empty: protected entry without details; vuln_old / patched_old: no protected entry, only the readme decides
    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        route = query.get("rest_route", [""])[0]
        protected = MODE in ("vuln", "vuln_empty", "patched")
        if route.startswith("/wp/v2/tribe_"):
            kind = route.rsplit("/", 1)[1]
            if kind == "tribe_venue":
                flag = "true" if protected else "false"
                return self._send(200, '[{"id":19,"type":"tribe_venue","content":{"rendered":"","protected":%s}}]' % flag, "application/json")
            return self._send(200, "[]", "application/json")
        if route == "/tribe/events/v1/venues/19" and protected:
            extra = ',"description":"<p>x<\\/p>","address":"1 Hidden Road","city":"Lyon"' if MODE == "vuln" else ""
            return self._send(200, '{"id":19,"status":"publish","venue":"Hall"%s}' % extra, "application/json")
        if url.path == "/wp-content/plugins/the-events-calendar/readme.txt":
            version = {"vuln": "6.15.2", "vuln_old": "6.15.2", "vuln_empty": "6.15.2", "patched": "6.15.3", "patched_old": "6.15.3", "other": "6.15.2"}.get(MODE)
            name = "Another Calendar" if MODE == "other" else "The Events Calendar"
            if version:
                return self._send(200, "=== %s ===\nStable tag: %s\n" % (name, version))
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
