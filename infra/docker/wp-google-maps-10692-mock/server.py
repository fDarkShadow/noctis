#!/usr/bin/env python3
"""Mock for CVE-2019-10692 — WordPress WP Google Maps < 7.11.18 REST API SQLi.

Serves GET /index.php?rest_route=/wpgmza/v1/markers (also under /blog).

Modes (WPGMZA_MODE): vuln, vuln_nosub, patched, echo — see below.

VULN mode (7.11.17): the `fields` parameter is pasted into the SELECT column
list. The mock simulates the two query shapes the feed sends, evaluating the
`<A>*<B> as <alias>` arithmetic itself:
  - `<A>*<B> as <alias> from (select 1)x-- -`  -> one row  [{"<alias>":"<A*B>"}]
  - `<A>*<B> as <alias>`                        -> one row per marker
  - `user() as <alias>` (the NASL probe)        -> "wp@localhost" per marker
Any other `fields` value is answered with a WordPress-style DB error.

PATCHED mode (7.11.18): `fields` is validated against the marker columns; an
unknown column is rejected with 400 rest_invalid_param, and the request
without `fields` returns the plain marker rows. The rejected column list is
echoed in the error message (as a real REST error does), so a scanner that
only looks for its alias in the body would false-positive here.
"""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("WPGMZA_MODE", "patched")
# vuln_nosub: vulnerable, but the derived-table probe errors (exercises the
# NASL-shaped column fallback). echo: not vulnerable, answers 200 with the raw
# `fields` value reflected under the alias (reflection without SQL evaluation).
VULN_MODE = MODE in ("vuln", "vuln_nosub")

MARKERS = [
    {"id": "1", "map_id": "1", "address": "Paris, France", "lat": "48.8566", "lng": "2.3522"},
    {"id": "2", "map_id": "1", "address": "Lyon, France", "lat": "45.7640", "lng": "4.8357"},
]
COLUMNS = set(MARKERS[0])

ARITH = re.compile(r"^\s*(\d+)\s*\*\s*(\d+)\s+as\s+(\w+)\s*$", re.I)
ARITH_SUB = re.compile(r"^\s*(\d+)\s*\*\s*(\d+)\s+as\s+(\w+)\s+from\s+\(\s*select\s+1\s*\)\s*\w+\s*--\s.*$", re.I)
USER = re.compile(r"^\s*user\(\)\s+as\s+(\w+)\s*$", re.I)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code, obj):
        self._send(code, json.dumps(obj), "application/json; charset=UTF-8")

    def _markers(self, fields):
        if fields is None:
            return self._json(200, MARKERS)
        if MODE == "echo":
            m = re.match(r"^.*\bas\s+(\w+)", fields, re.I)
            alias = m.group(1) if m else "field"
            return self._json(200, [{alias: fields}])
        if not VULN_MODE:
            cols = [c.strip() for c in fields.split(",")]
            if all(c in COLUMNS for c in cols):
                return self._json(200, [{c: m[c] for c in cols} for m in MARKERS])
            return self._json(400, {
                "code": "rest_invalid_param",
                "message": "Invalid field(s): " + fields,
                "data": {"status": 400},
            })
        m = ARITH_SUB.match(fields) if MODE == "vuln" else None
        if m:
            return self._json(200, [{m.group(3): str(int(m.group(1)) * int(m.group(2)))}])
        m = ARITH.match(fields)
        if m:
            val = str(int(m.group(1)) * int(m.group(2)))
            return self._json(200, [{m.group(3): val} for _ in MARKERS])
        m = USER.match(fields)
        if m:
            return self._json(200, [{m.group(1): "wp@localhost"} for _ in MARKERS])
        return self._send(500, "<div id=\"error\"><p class=\"wpdberror\"><strong>WordPress database error:</strong> "
                               "[You have an error in your SQL syntax]</p></div>", "text/html")

    def do_GET(self):
        url = urlsplit(self.path)
        qs = parse_qs(url.query, keep_blank_values=True)
        route = qs.get("rest_route", [""])[0].rstrip("/")
        if url.path in ("/index.php", "/blog/index.php") and route == "/wpgmza/v1/markers":
            fields = qs.get("fields", [None])[0]
            return self._markers(fields)
        if url.path in ("/", "/index.php"):
            return self._send(200, "<html><head><meta name=\"generator\" content=\"WordPress 5.1.1\" /></head>"
                                   "<body>WordPress</body></html>", "text/html")
        self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
