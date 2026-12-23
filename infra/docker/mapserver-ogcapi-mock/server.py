#!/usr/bin/env python3
"""MapServer OGC API Features (CVE-2026-54354). Modes: vuln, patched, quoted (feature id cast to a number), other."""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("MAPSERVER_MODE", "patched")
ITEMS = "/DEMO/ogcapi/collections/pts/items"


def feature(fid):
    return {"type": "Feature", "id": fid, "properties": {"gid": int(fid)}, "geometry": None}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        data = body.encode() if isinstance(body, str) else json.dumps(body, separators=(",", ":")).encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _not_found(self):
        self._send(404, {"code": "NotFound", "description": "Collection items id query failed."})

    def do_GET(self):
        path = unquote(urlsplit(self.path).path)
        if MODE == "other":
            self._send(200, "<html><body>It works</body></html>", "text/html")
        elif path == "/":
            self._send(200, {"linkset": [{"has-error": False, "key": "DEMO", "layer-count": 1}]})
        elif path == "/DEMO/ogcapi/collections":
            self._send(200, {"collections": [{"id": "pts", "itemType": "feature"}]})
        elif path == ITEMS:
            self._send(200, {"type": "FeatureCollection", "features": [feature("1")]})
        elif path.startswith(ITEMS + "/"):
            self._item(path[len(ITEMS) + 1:])
        else:
            self._send(200, "<HTML><HEAD><TITLE>MapServer Message</TITLE></HEAD></HTML>", "text/html")

    def _item(self, value):
        if value == "1":
            return self._send(200, feature("1"))
        if MODE == "quoted":
            number = re.match(r"\d+", value)
            return self._send(200, feature("1")) if number and number.group() == "1" else self._not_found()
        cond = re.fullmatch(r"1 AND (\d)([=>])(\d)", value)
        if MODE == "vuln" and cond:
            a, op, b = int(cond.group(1)), cond.group(2), int(cond.group(3))
            if (a == b) if op == "=" else (a > b):
                return self._send(200, feature("1"))
        self._not_found()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
