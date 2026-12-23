#!/usr/bin/env python3
"""YouTube Gallery (Joomla) mock. YTG_MODE: vuln, patched, vuln_nogallery (manifest only), catchall."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("YTG_MODE", "patched")
VIDEOS = '[{"id":1,"es_videoid":"abc","es_title":"hello"}]'
MANIFEST = '/administrator/components/com_youtubegallery/youtubegallery.xml'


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

    def do_GET(self):
        url = urlsplit(self.path)
        q = parse_qs(url.query)
        if url.path == MANIFEST:
            version = "5.7.3" if MODE in ("patched", "catchall") else "5.7.2"
            self._send(200, f"<extension><name>COM_YOUTUBEGALLERY</name><version>{version}</version></extension>", "text/xml")
        elif MODE == "catchall":
            self._send(200, VIDEOS, "application/json")
        elif url.path == "/index.php" and q.get("option") == ["com_youtubegallery"] and MODE != "vuln_nogallery":
            search = q.get("ygsearchquery", [""])[0]
            injected = MODE == "vuln" and search.startswith("\\,,))OR(") and "=9801547)#" in search
            self._send(200, VIDEOS if injected else "[]", "application/json")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
