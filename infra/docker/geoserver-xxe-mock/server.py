#!/usr/bin/env python3
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

# GS_MODE: vuln (file:// entity in FILTER resolved), patched (entities refused), echo (every request returns passwd)
MODE = os.environ.get("GS_MODE", "patched")
DIR = os.environ.get("GS_DIR", "/geoserver").rstrip("/")
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
WININI = "; for 16-bit app support\n[fonts]\n[extensions]\n"
CAPS = ("<?xml version=\"1.0\"?><WFS_Capabilities><FeatureTypeList><FeatureType><Name>topp:states</Name></FeatureType>"
        "</FeatureTypeList></WFS_Capabilities>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/xml")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path != DIR + "/wfs":
            return self._send(404, "Not found")
        q = {k.lower(): v[0] for k, v in parse_qs(u.query).items()}
        if MODE == "echo":
            return self._send(200, PASSWD)
        if q.get("request") == "GetCapabilities":
            return self._send(200, CAPS)
        if q.get("request") == "GetFeature":
            flt = q.get("filter", "")
            m = re.search(r"SYSTEM \"file:///([^\"]+)\"", flt)
            if MODE == "vuln" and m:
                f = m.group(1)
                body = PASSWD if f == "etc/passwd" else WININI if f == "windows/win.ini" else "no such file"
                return self._send(400, "<ServiceExceptionReport><ServiceException>" + body + "</ServiceException></ServiceExceptionReport>")
            return self._send(400, "<ServiceExceptionReport><ServiceException>Filter error</ServiceException></ServiceExceptionReport>")
        self._send(400, "Bad request")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
