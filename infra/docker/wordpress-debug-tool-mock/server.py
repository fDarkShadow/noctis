#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

# vuln: Debug Tool 2.2 handler; noplugin: no such action; echo: a server that reflects the request body
MODE = os.environ.get("DEBUG_TOOL_MODE", "patched")


def dump(s):
    return 'string(%d) "%s"' % (len(s.encode()), s)

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _form(self):
        n = int(self.headers.get("Content-Length") or 0)
        return {k: v[0] for k, v in parse_qs(self.rfile.read(n).decode("utf-8", "replace")).items()}

    def do_GET(self):
        if MODE == "vuln" and self.path == "/wp-content/plugins/debug-tool/readme.txt":
            self._send(200, "=== Debug Tool ===\nStable tag: 2.2\n", "text/plain")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        form = self._form()
        if self.path != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        if MODE == "echo":
            return self._send(200, "".join("%s=%s\n" % kv for kv in form.items()))
        if MODE != "vuln" or form.get("action") != "dbt_pull_image":
            return self._send(400, "0")
        rows = "".join('  ["%s"]=>\n  %s\n' % (k, dump(v)) for k, v in form.items())
        out = "array(%d) {\n%s}\n%s\n" % (len(form), rows, dump(form.get("missed", "").split("?")[0]))
        self._send(200, out)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
