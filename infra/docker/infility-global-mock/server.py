#!/usr/bin/env python3
"""WordPress with the Infility Global plugin (CVE-2025-15268).

vuln: 2.14.46; the infility_oa action with the shipped key evaluates field; the lowercase action name
also needs the allowed address, another case does not.
patched: 2.14.54 without the action. IG_SQLI=0 refuses the query, IG_PREFIX sets the directory,
IG_CATCHALL=1 echoes the request body on every path.
"""
import base64
import hashlib
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("IG_MODE", "patched") == "vuln"
SQLI = VULN and os.environ.get("IG_SQLI", "1") == "1"
PREFIX = os.environ.get("IG_PREFIX", "")
CATCHALL = os.environ.get("IG_CATCHALL", "") == "1"
VERSION = "2.14.46" if VULN else "2.14.54"
KEY = base64.b64encode(hashlib.md5(b"infility1api_key").hexdigest().encode()).decode()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if CATCHALL or self.path == PREFIX + "/":
            self._send(200, f'<html><script src="{PREFIX}/wp-content/plugins/infility-global/js/global.js?ver={VERSION}">'
                            "</script></html>" if not CATCHALL else "<html>hello</html>")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        if CATCHALL:
            return self._send(200, body)
        url = urlsplit(self.path)
        if url.path != PREFIX + "/":
            return self._send(404, "Not found")
        query, form = parse_qs(url.query), parse_qs(body)
        if query.get("ACTION_TYPE") != ["infility_oa"] or not VULN:
            return self.do_GET()
        data = json.loads(base64.b64decode(query["i"][0]))
        action = form.get("do_action", [""])[0]
        filtered = action == "infility_get_data" and self.headers.get("X-Real-IP") != "43.154.205.169"
        if data.get("INFILITY_APIKEY") != KEY or action.lower() != "infility_get_data" or filtered or not SQLI:
            return self._send(200, '{"ret":-1,"error":"Access Denied"}')
        if form.get("field") == ["1337*7 AS noctis"]:
            return self._send(200, '{"msg":{"data":[[{"noctis":"9359"}],1,1,1,0]},"ret":1}')
        self._send(200, '{"msg":"","ret":1}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
