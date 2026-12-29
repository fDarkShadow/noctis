#!/usr/bin/env python3
"""WordPress with Contact Form by Supsystic (CVE-2025-52753). CFS_MODE: vuln (pre-filled values printed raw), patched
(1.8.0, quotes encoded), noform (readme only, 1.7.36), other (catch-all echoing the marker outside a Supsystic form)."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("CFS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _field(self, query):
        value = query.get("cfs_name", [""])[0] if query.get("cfsPreFill") else ""
        value = value.replace("\\", "\\\\").replace('"', '\\"')  # WordPress slashes $_GET
        if MODE != "vuln":
            value = value.replace('"', "&quot;")
        return '<input type="text" name="fields[name]" value="%s" data-name="name" />' % value

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if MODE == "other":
            echo = query.get("cfs_name", [""])[0]
            return self._send(200, '<html><form><input name="fields[name]" value="%s"></form> Stable tag: 1.0</html>' % echo)
        if url.path == "/wp-content/plugins/contact-form-by-supsystic/readme.txt":
            version = "1.8.0" if MODE == "patched" else "1.7.36"
            return self._send(200, "===  Contact Form by Supsystic ===\nContributors: supsystic.com\nStable tag: %s\n" % version, "text/plain")
        if url.path == "/" and query.get("rest_route") == ["/wp/v2/pages"] and MODE != "noform":
            html = '<div class="cfsFieldShell cfsField_text">%s</div>' % self._field(query)
            return self._send(200, json.dumps([{"link": "/?page_id=4", "content": {"rendered": html}}]), "application/json")
        if url.path == "/" and "rest_route" in query:
            return self._send(200, "[]", "application/json")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
