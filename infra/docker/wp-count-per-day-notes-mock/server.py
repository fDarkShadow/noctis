#!/usr/bin/env python3
"""WordPress Count per Day notes.php month UNION SQL injection mock (no CVE).

CPDNOTES_MODE
  vuln     month is pasted into a query; `union all select 1,2,0x<hex>` prints the decoded text
  patched  month is cast to an integer, nothing injectable
  echo     catch-all: prints the whole URL in every page, evaluates nothing
CPDNOTES_DIR  install folder, default "" (web root); other paths answer 404 (echo answers everywhere)
"""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("CPDNOTES_MODE", "patched")
DIR = os.environ.get("CPDNOTES_DIR", "").rstrip("/")
UNION = re.compile(r"union\s+all\s+select\s+1,\s*2,\s*0x([0-9a-fA-F]+)", re.I)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if MODE == "echo":
            return self._send(200, "<html>" + html.escape(unquote(self.path)) + "</html>")
        if u.path != DIR + "/wp-content/plugins/count-per-day/notes.php":
            return self._send(404, "Not found")
        q = parse_qs(u.query, keep_blank_values=True)
        ident = q.get("month", [""])[0]
        name = "No notes"
        if MODE == "vuln":
            m = UNION.search(ident)
            if m:
                name = bytes.fromhex(m.group(1)).decode("latin-1")
        self._send(200, "<html><h1>Notes</h1><div class=\"note\">%s</div></html>" % html.escape(name))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
