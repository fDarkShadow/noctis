#!/usr/bin/env python3
"""devpi server with the web plugin (CVE-2026-134167).

DEVPI_BUILD:   vuln (devpi-web 5.1.1) | patched (5.2.0)
MOCK_VARIANT:  "nodocs"   no project has documentation
               "catchall" answers the password file to every documentation request
               "other"    a web server that is not devpi
"""
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote
from mocklib import serve

VULN = os.environ.get("DEVPI_BUILD", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")
VERSION = "5.1.1" if VULN else "5.2.0"
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
INDEXES = {
    "root/pypi": {"type": "mirror", "projects": []},
    "root/dev": {"type": "stage", "projects": ["empty-project", "noctisdemo"]},
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def home(self):
        base = "http://%s/" % self.headers.get("Host", "localhost")
        links = "".join('<li>\n<a href="%s%s">\n%s</a>\n</li>\n' % (base, i, i) for i in INDEXES)
        return ('<!doctype html>\n<html><head><title>devpi</title>\n'
                '<link rel="icon" href="%s+static-%s/favicon.ico" /></head><body>\n'
                '<h1><a href="%s">devpi</a></h1>\n<a href="%s+searchhelp">How to search?</a>\n'
                '<a href="%sroot">root</a>\n<ul>\n%s</ul>\n'
                '<footer>\n<ul class="footer-versions">\n<li>devpi-server-6.22.0</li>\n'
                '<li>devpi-web-%s</li>\n</ul>\n</footer></body></html>\n'
                % (base, VERSION, base, base, base, links, VERSION))

    def do_GET(self):
        if VARIANT == "other":
            return self.reply(200, "<html><h1>Welcome</h1></html>") if self.path == "/" else self.reply(404, "Not found")
        if self.path == "/":
            return self.reply(200, self.home())
        name = self.path.lstrip("/")
        if name in INDEXES:
            result = dict(INDEXES[name], bases=[])
            return self.reply(200, json.dumps({"result": result, "type": "indexconfig"}, indent=2), "application/json")
        index, sep, relpath = self.path.partition("/latest/+doc/")
        if sep and VARIANT == "catchall":
            return self.reply(200, PASSWD, "text/plain")
        if sep and index == "/root/dev/noctisdemo" and VARIANT != "nodocs":
            relpath = unquote(relpath)
            if relpath == "index.html":
                return self.reply(200, "<html>doc</html>")
            if VULN and relpath == "/etc/passwd":
                return self.reply(200, PASSWD, "application/octet-stream")
        return self.reply(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
