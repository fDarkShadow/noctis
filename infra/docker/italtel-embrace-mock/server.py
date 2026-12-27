#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("EMBRACE_MODE", "patched")

TRACE = ("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<title>Error</title>\n</head>\n<body>\n"
         "<pre>SyntaxError: Unexpected end of JSON input<br> &nbsp; &nbsp;at JSON.parse (&lt;anonymous&gt;)<br> &nbsp; &nbsp;at parse "
         "(/opt/embrace/node_modules/body-parser/lib/types/json.js:89:19)<br> &nbsp; &nbsp;at endReadableNT (internal/streams/readable.js:1333:12)</pre>\n"
         "</body>\n</html>\n")

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items(): self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    # vuln: traversal in filename. patched: path is confined to the log directory.
    # abs: no node prefix, the landing page redirects to an absolute URL (vulnerable).
    # catchall: every POST returns passwd, whatever filename says (must not be reported).
    def do_GET(self):
        if self.path == "/":
            loc = "/node1/supervoip/login.html"
            if MODE == "abs":
                loc = "http://%s/supervoip/login.html" % self.headers.get("Host")
            elif MODE == "other":
                loc = "/app/login.html"
            self._send(302, "", extra={"Location": loc})
        else:
            self._send(404, "Not found")

    def do_POST(self):
        req = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        passwd = '{"status":200,"message":["root:x:0:0:root:/root:/bin/bash","daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin"]}'
        node = "" if MODE == "abs" else "/node1"
        # CVE-2024-31844: an unparsable login body. vuln/abs show the parser stack trace, patched a plain error.
        # other: another application showing the same trace, landing page without /supervoip/ (must not be reported).
        if self.path.endswith("/api/v1/auth/login") and (MODE == "other" or self.path.startswith(node + "/supervoip/")):
            if MODE in ("vuln", "abs", "other"):
                self._send(400, TRACE)
            else:
                self._send(400, '{"status":400,"message":"bad request"}', "application/json; charset=utf-8")
            return
        if not self.path.startswith(node + "/supervoip/api/v1/logTrace/buttonViewLogTrace/"):
            self._send(404, "Not found")
        elif MODE == "catchall" or (MODE in ("vuln", "abs") and "../etc/passwd" in req):
            self._send(200, passwd, "application/json; charset=utf-8")
        else:
            self._send(200, '{"status":404,"message":"file not found"}', "application/json; charset=utf-8")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
