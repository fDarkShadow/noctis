#!/usr/bin/env python3
"""WordPress with Contact Form by Supsystic (CVE-2026-4257). Modes (CFS_MODE): vuln, patched, noform (readme only, vulnerable version), other (catch-all)."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("CFS_MODE", "patched")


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

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if MODE == "other":
            self._send(200, "<html><body class=cfsForm>Stable tag: 1.0 fields[name]</body></html>", "text/html")
        elif url.path == "/wp-content/plugins/contact-form-by-supsystic/readme.txt":
            version = "1.8.0" if MODE == "patched" else "1.7.36"
            self._send(200, "===  Contact Form by Supsystic ===\nContributors: supsystic.com\nStable tag: %s\n" % version)
        elif url.path == "/" and query.get("rest_route") == ["/wp/v2/pages"] and MODE != "noform":
            value = query.get("cfs_first_name", [""])[0] if query.get("cfsPreFill") else ""
            if MODE == "vuln":
                value = value.replace("{{71*73}}", "5183")
            else:
                value = value.replace("{", "&#123;").replace("}", "&#125;")
            html = ('<div class="cfsFieldShell"><input type="text" name="fields[first_name]" value="%s" />'
                    '<input type="submit" name="fields[send]" /></div>') % value
            self._send(200, json.dumps([{"link": "/?page_id=4", "content": {"rendered": html}}]), "application/json")
        elif url.path == "/" and "rest_route" in query:
            self._send(200, "[]", "application/json")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
