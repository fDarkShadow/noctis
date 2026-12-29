#!/usr/bin/env python3
"""LocalStack CloudFormation deployment page. LOCALSTACK_MODE: vuln | patched | other."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("LOCALSTACK_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        value = parse_qs(url.query).get("templateURL", [""])[0]
        if MODE == "other":
            return self._send(200, "<title>Echo</title><pre>%s</pre>" % value)
        if url.path == "/_localstack/cloudformation/deploy" and MODE == "vuln":
            return self._send(200, "<title>LocalStack - CloudFormation Deployment</title>\n<script>\n"
                              "const initErrorMessage = \"Invalid URL '%s': No scheme supplied\";\n</script>\n" % value)
        self._send(404, "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
