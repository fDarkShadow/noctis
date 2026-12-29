#!/usr/bin/env python3
# Mock of the ONLYOFFICE Docs WOPI editor page (CVE-2025-5301). MOCK_MODE: vuln (8.3.1: JSON.stringify inside a script),
# patched (8.3.2: entity-encoded data attribute), nowopi (WOPI disabled: 404), other (catch-all echoing the request).
import html
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        url = urlsplit(self.path)
        query = {k: v[0] for k, v in parse_qs(url.query, keep_blank_values=True).items()}
        params = json.dumps(query, separators=(",", ":"))
        if MODE == "other":
            return self._send(200, "<html><body>" + " ".join(query.values()) + "</body></html>")
        if MODE == "nowopi" or url.path != "/hosting/wopi/word/edit":
            return self._send(404, "Cannot POST " + html.escape(url.path))
        if MODE == "vuln":
            block = "<script>\n\tvar queryParams = " + params + ";\n"
        else:
            block = ('<div id="queryParamsJsonData" style="display:none;" data-json="' + html.escape(params) +
                     '"></div>\n<script>\n\tvar queryParams = JSON.parse(document.getElementById("queryParamsJsonData").dataset.json);\n')
        return self._send(200, '<html><head><title>ONLYOFFICE</title></head><body><div id="iframeEditor"></div>\n' +
                          block + 'new DocsAPI.DocEditor("iframeEditor", {});\n</script></body></html>')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
