#!/usr/bin/env python3
"""Apache Solr mock — CVE-2015-8796 / CVE-2015-8797 (version from Admin API system info).

SOLR_VERSION  solr-spec-version printed (default 5.2.1)
SOLR_MODE     normal | reflector (not Solr: 200 page echoing the request line) | nolucene (JSON without the lucene block)
Solr is served under /solr.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

VERSION = os.environ.get("SOLR_VERSION", "5.2.1")
MODE = os.environ.get("SOLR_MODE", "normal")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "reflector":
            return self._send(200, "<html>solr-spec-version %s %s</html>" % (VERSION, self.path), "text/html")
        if urlsplit(self.path).path != "/solr/admin/info/system":
            return self._send(404, "Not Found", "text/html")
        lucene = ('"lucene":{"solr-spec-version":"%s","solr-impl-version":"%s 1684708 - shalin - 2015-06-10 10:30:11",'
                  '"lucene-spec-version":"%s","lucene-impl-version":"%s 1684708 - shalin - 2015-06-10 10:25:04"},'
                  % (VERSION, VERSION, VERSION, VERSION))
        if MODE == "nolucene":
            lucene = '"solr-spec-version":"%s",' % VERSION
        self._send(200, '{"responseHeader":{"status":0,"QTime":12},"mode":"std",%s"jvm":{"version":"1.7.0_79"}}' % lucene)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
