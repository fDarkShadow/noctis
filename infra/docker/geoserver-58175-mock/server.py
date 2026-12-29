#!/usr/bin/env python3
"""GeoServer WFS mock for CVE-2025-58175 (proxy base URL prefix check of the XML entity resolver).

GEO_MODE    vuln      2.27.2 with proxy base GEO_BASE: a URI starting with it is resolved
            patched   2.27.3: the prefix needs a following "/", so "<base>@host" is refused
            open      entity resolution unrestricted: every URI is resolved
            reflect   not GeoServer: quotes the request line
GEO_BASE    proxy base URL (default http://geo.example.com); "none": capabilities link under /geoserver
GEO_ROOT    "1": the services answer at the web root instead of /geoserver
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve
from urllib.parse import unquote
from xml.sax.saxutils import escape
import re

MODE = os.environ.get("GEO_MODE", "patched")
BASE = os.environ.get("GEO_BASE", "http://geo.example.com")
ROOT = "" if os.environ.get("GEO_ROOT") == "1" else "/geoserver"
LINK = "http://geo.example.com/geoserver" if BASE == "none" else BASE


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/xml"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _error(self, text):
        self._send(200, '<?xml version="1.0"?><ServiceExceptionReport version="1.2.0"><ServiceException '
                        'locator="org.geoserver.ows.XmlRequestReader">\n      %s\n</ServiceException>'
                        '</ServiceExceptionReport>' % escape(text))

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "reflect":
            return self._send(200, "<pre>%s</pre>" % escape(unquote(self.path)), "text/html")
        if url.path != ROOT + "/wfs":
            return self._send(404, "Not found", "text/plain")
        q = parse_qs(url.query)
        if q.get("request") == ["GetCapabilities"]:
            return self._send(200, '<wfs:WFS_Capabilities version="1.1.0"><ows:Get xlink:href="%s/wfs"/>'
                                   '</wfs:WFS_Capabilities>' % LINK)
        m = re.search(r'SYSTEM "([^"]*)"', q.get("filter", [""])[0])
        if not m:
            return self._error("Missing parameter")
        uri = m.group(1)
        base = None if BASE == "none" else BASE
        if base and MODE == "patched":
            base = base.rstrip("/") + "/"
        if MODE == "open" or (base and uri.lower().startswith(base.lower())):
            return self._error("java.net.ConnectException: Connection refused\nConnection refused")
        self._error("org.xml.sax.SAXException: Entity resolution disallowed for " + uri)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
