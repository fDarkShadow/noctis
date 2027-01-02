#!/usr/bin/env python3
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit
from mocklib import serve

# vuln | patched | noextra (vulnerable release, extra parameters discarded) | other (another API, same paths)
MODE = os.environ.get("PYGEOAPI_MODE", "patched")
VERSION = "0.25.0" if MODE == "patched" else "0.24.0"
FEATURE = {"type": "Feature", "id": 1, "geometry": {"type": "Point", "coordinates": [0, 0]}, "properties": {}}
FALSE_CONDITIONS = ("'a'='z' AND 'b'", "7=8 AND 'c'")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, doc):
        body = json.dumps(doc).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        if MODE != "other":
            self.send_header("X-Powered-By", f"pygeoapi {VERSION}")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/":
            return self._send(200, {"links": [{"href": "/conformance"}]})
        if url.path == "/collections":
            return self._send(200, {"collections": [{"id": "places", "itemType": "feature"},
                                                    {"id": "poi", "itemType": "feature"}]})
        if url.path in ("/collections/places/items", "/collections/poi/items"):
            names = [k for k, _ in parse_qsl(url.query)]
            empty = (MODE == "vuln" and url.path == "/collections/poi/items"
                     and any(n in FALSE_CONDITIONS for n in names))
            return self._send(200, {"type": "FeatureCollection", "features": [] if empty else [FEATURE]})
        self._send(404, {"code": "NotFound"})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
