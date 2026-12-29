#!/usr/bin/env python3
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

MODE = os.environ.get("ZOO_MODE", "patched")
PASSWD = b"root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
OUTPUTS = {}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/xml"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _publish(self):
        # publish.py of the OGC API stack (CVE-2025-25189): before the fix, a dump of the environment and decoded query.
        query = self.path.partition("?")[2]
        body = ""
        if MODE == "vuln":
            body = ("Environment variables\n<b>        QUERY_STRING</b>: %s<br/>\n\n%s\n" % (query, parse_qs(query)))
        elif MODE == "catchall":
            body = "Environment variables\n" + query + "\n"
        elif MODE == "other":
            body = "<p>Unknown job %s</p>\n" % parse_qs(query)
        self._send(200, body, "text/html")

    def do_GET(self):
        if self.path.startswith("/cgi-bin/publish.py"):
            self._publish()
        elif MODE != "other" and "request=GetCapabilities" in self.path:
            self._send(200, "<wps:Capabilities><ows:Identifier>Gdal_Translate</ows:Identifier></wps:Capabilities>")
        elif self.path.startswith("/temp/") and (MODE == "catchall" or self.path[6:] in OUTPUTS):
            data = PASSWD if MODE == "catchall" else OUTPUTS[self.path[6:]]
            self._send(200, b"II*\x00" + data, "image/tiff")
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        req = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode(errors="replace")
        src = re.search(r"<SourceFilename[^>]*>([^<]*)</SourceFilename>", req)
        out = re.search(r"OutputDSN</ows:Identifier><wps:Data><wps:LiteralData>([A-Za-z0-9]+)<", req)
        if MODE == "other" or self.path != "/cgi-bin/zoo_loader.cgi" or not src or not out:
            self._send(404, "Not found", "text/plain")
            return
        name = out.group(1) + ".tif"
        if MODE == "catchall" or (MODE == "vuln" and src.group(1) == "/etc/passwd"):
            OUTPUTS[name] = PASSWD
            self._send(200, "/tmp/zTmp//" + name, "text/plain")
        else:
            self._send(500, "<ows:ExceptionReport><ows:ExceptionText>Unable to run the Service.</ows:ExceptionText></ows:ExceptionReport>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
