#!/usr/bin/env python3
"""spatialreference.org mock (CVE-2025-50690). The base.js excerpts come from the MIT-licensed
repository OSGeo/spatialreference.org, before and after the fix. SPATIALREF_MODE:
  vuln     search text written with innerHTML
  patched  search text written with textContent
  other    another site serving the vulnerable script name (not reported)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("SPATIALREF_MODE", "patched")
VULN_JS = 'function init_ref(home_dir, authority) {\n    fetch(home_dir + \'/crslist.json\', {\n        method: "GET",\n    })\n    .then(response => response.json())\n    .then(data => {\n        let entries_per_page = 50;\n        let params = paramsToDic(window.location);\n        let page = params.page || 1;\n        data = filter_data(data, params.search, authority);\n        document.querySelector(\'#found\').innerText = data.length;\n        if(params.search && params.search.trim()) {\n            document.querySelector(\'#searched_text\').innerHTML =\n            ` from search: <pre style="display: inline;">${params.search}</pre>`;\n\n            }\n    });\n}\n'
PATCHED_JS = 'function init_ref(home_dir, authority) {\n    fetch(home_dir + \'/crslist.json\', {\n        method: "GET",\n    })\n    .then(response => response.json())\n    .then(data => {\n        let entries_per_page = 50;\n        let params = paramsToDic(window.location);\n        let page = params.page || 1;\n        data = filter_data(data, params.search, authority);\n        document.querySelector(\'#found\').innerText = data.length;\n        if(params.search && params.search.trim()) {\n            document.querySelector(\'#searched_text_span\').classList.remove("hidden")\n            document.querySelector(\'#searched_text\').textContent = params.search;\n\n            }\n    });\n}\n'
PAGE = '''<!DOCTYPE html>
<html lang="en"><head><title>%s</title></head><body>
<form>Search References: <input type="text" name="search" value=""></form>
<script src="../base.js"></script>
<script>init_ref("..", "")</script>
</body></html>'''

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html;charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/ref/":
            title = "Other list" if MODE == "other" else "Spatial Reference List -- Spatial Reference"
            return self._send(200, PAGE % title)
        if path == "/base.js":
            return self._send(200, PATCHED_JS if MODE == "patched" else VULN_JS, "application/javascript")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
