#!/usr/bin/env python3
"""Geo Mashup map frame. Modes: vuln, patched, readme (vulnerable readme only), other (echoes the query)."""
import os
import json
import re
from urllib.parse import parse_qs, unquote, urlsplit
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("GEOMASHUP_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/wp-content/plugins/geo-mashup/readme.txt" and MODE != "other":
            tag = "1.13.18" if MODE in ("vuln", "readme") else "1.13.19"
            return self._send(200, "=== Geo Mashup ===\nStable tag: " + tag + "\n", "text/plain")
        if MODE == "other":
            return self._send(200, "<html><body>You asked for " + unquote(url.query) + "</body></html>")
        ids = parse_qs(url.query).get("object_ids", [""])[0]
        if url.path == "/" and "geo_mashup_content=render-map" in url.query:
            objects = []
            # breaks out of IN ( ... ) and selects the 15 columns of the real query, or the database refuses it
            m = re.fullmatch(r"0\) UNION SELECT 1,0x[0-9A-F]+,CONCAT\(0x6e6f63746973,(\d+)\*(\d+)\)((?:,(?:1|NULL)){12})-- -", ids)
            if MODE == "vuln" and m:
                objects = [{"object_id": "1", "title": "noctis%d" % (int(m.group(1)) * int(m.group(2)))}]
            data = json.dumps({"object_ids": ids, "object_data": {"objects": objects}}, separators=(",", ":"))
            return self._send(200, '<script>GeoMashup.createMap(document.getElementById("geo-mashup"), ' + data + ");</script>")
        return self._send(200, "<html><body>Welcome</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
