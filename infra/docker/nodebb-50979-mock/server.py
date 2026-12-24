#!/usr/bin/env python3
"""NodeBB category search (CVE-2025-50979), response shapes of a real 4.3.0. Modes (NODEBB_MODE): vuln
(PostgreSQL, term evaluated), patched (term is a literal), catchall (every search lists a match)."""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("NODEBB_MODE", "patched")
CATEGORY = {"cid": 2, "name": "General Discussion", "selected": False, "match": True}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        url = urlsplit(self.path)
        term = parse_qs(url.query).get("search", [""])[0]
        found = MODE == "catchall" or term.lower() in CATEGORY["name"].lower()
        if MODE == "vuln":
            m = re.fullmatch(r"' and (\d+)=(\d+) and '%'='", term)
            found = m.group(1) == m.group(2) if m else found
        ok = url.path == "/api/v3/search/categories"
        body = json.dumps({"status": {"code": "ok", "message": "OK"},
                           "response": {"categories": [CATEGORY] if found else []}},
                          separators=(",", ":")) if ok else "Not Found"
        body = body.encode()
        self.send_response(200 if ok else 404)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
