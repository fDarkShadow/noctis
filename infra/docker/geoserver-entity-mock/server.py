#!/usr/bin/env python3
"""GeoServer WFS entity resolution mock. GEOSERVER_MODE: vuln, patched, echo (reflects the request),
unrestricted (resolves every address, .txt included: not proof of this flaw)."""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

from mocklib import serve

MODE = os.environ.get("GEOSERVER_MODE", "patched")
REPORT = ('<ServiceExceptionReport version="1.2.0"><ServiceException code="x" '
          'locator="org.geoserver.ows.XmlRequestReader">\n      %s\n</ServiceException></ServiceExceptionReport>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/xml"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlparse(self.path)
        if url.path != "/geoserver/wfs":
            return self._send(404, "Not found", "text/plain")
        flt = parse_qs(url.query).get("filter", [""])[0]
        m = re.search(r'SYSTEM "([^"]*)"', flt)
        if MODE == "echo":
            return self._send(200, self.path + " " + flt, "text/plain")
        if not m:
            return self._send(200, "<wfs:FeatureCollection/>")
        allowed = m.group(1).endswith(".xsd") or MODE == "unrestricted"
        if MODE == "patched" or not allowed:
            return self._send(200, REPORT % "org.xml.sax.SAXException: Entity resolution disallowed for null")
        self._send(200, REPORT % "java.net.ConnectException: Connection refused (Connection refused)")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
