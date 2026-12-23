#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# STAC index plus one collection. vuln lists the filesystem root on "../"; patched answers "data query error".
# MOCK_VARIANT=catchall answers every path below the collection with the listing; "other" is a static STAC API.
VULN = os.environ.get("PYGEOAPI_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")
BASE = "http://localhost:5000/stac"
INDEX = ('{"id": "pygeoapi-stac", "type": "Catalog", "stac_version": "1.0.0-rc.2", "links": ['
         '{"rel": "child", "href": "' + BASE + '/demo-stac?f=json"}, {"rel": "child", "href": "' + BASE + '/demo-stac"}]}')


def listing(path, names):
    links = ", ".join('{"rel": "child", "href": "%s/%s%s", "entry:type": "Catalog"}' % (BASE, path, n) for n in names)
    return '{"id": "demo-stac-stac", "type": "Catalog", "stac_version": "1.0.0-rc.2", "links": [%s]}' % links


class Handler(BaseHTTPRequestHandler):

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        js = "application/json"
        if path == "/stac":
            self._send(200, INDEX, js)
        elif VARIANT == "other" or not path.startswith("/stac/demo-stac"):
            self._send(404, '{"code": "NotFound"}', js)
        elif VARIANT == "catchall":
            self._send(200, listing("demo-stac/../../", ["bin", "etc", "proc", "usr", "var"]), js)
        elif ".." not in path:
            self._send(200, listing("demo-stac/", ["sample"]), js)
        elif not VULN:
            self._send(500, '{"code": "NoApplicableCode", "description": "data query error"}', js)
        elif "noctis" in path:
            self._send(404, '{"code": "NotFound", "description": "resource not found"}', js)
        else:
            rel = path[len("/stac/"):].rstrip("/") + "/"
            self._send(200, listing(rel, ["bin", "etc", "proc", "usr", "var"]), js)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
