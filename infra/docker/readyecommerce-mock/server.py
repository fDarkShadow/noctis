#!/usr/bin/env python3
"""ReadyEcommerce GET /api/products with its rating filter.

READYECOMMERCE_MODE:    vuln (rating evaluated as SQL) | patched (rating cast to a number)
READYECOMMERCE_VARIANT: "" | slow (every filtered request is slow) | other (not ReadyEcommerce)
"""
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

VULN = os.environ.get("READYECOMMERCE_MODE", "patched") == "vuln"
VARIANT = os.environ.get("READYECOMMERCE_VARIANT", "")
INJECT = re.compile(r"^99 OR \(SELECT 1 FROM \(SELECT SLEEP\((\d+)\)\)x\)=0$")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _json(self, code, obj):
        data = json.dumps(obj, separators=(",", ":")).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path != "/api/products" or VARIANT == "other":
            return self._json(404, {"message": "Not Found"})
        rating = parse_qs(url.query).get("rating", [None])[0]
        if rating is not None:
            match = INJECT.match(rating)
            if VARIANT == "slow":
                time.sleep(6)
            elif match and VULN:
                time.sleep(int(match.group(1)))
        products = [] if rating is not None else [{"id": 1, "name": "Demo product", "rating": 4.5}]
        self._json(200, {"message": "products", "data": {"total": len(products), "products": products}})


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
