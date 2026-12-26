#!/usr/bin/env python3
"""calibre content server /cdb/cmd/list mock (CVE-2024-6782), replies as real 7.14.0 / 7.16.0.

CALIBRE_CDBCMD_MODE:
  vuln     7.14.0: an anonymous Python template is evaluated
  empty    7.14.0 with an empty library (no book, nothing to evaluate)
  empty715 7.15.0 with an empty library
  patched  7.16.0: "Template not allowed"
  auth     7.14.0 requiring authentication for /cdb/cmd (401)
  echo     catch-all that repeats the request body in a 200 reply
"""
import json, os, re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

MODE = os.environ.get("CALIBRE_CDBCMD_MODE", "patched")
VERSION = {"patched": "7.16.0", "empty715": "7.15.0"}.get(MODE, "7.14.0")
# The only template shape the mock "runs": return 'noctis' + str(a * c)
PRODUCT_RE = re.compile(r"^python:\ndef evaluate\(book, context\):\n    return 'noctis' \+ str\((\d+) \* (\d+)\)\n$")


class Handler(BaseHTTPRequestHandler):
    def version_string(self):
        return "calibre " + VERSION

    def log_message(self, *args): pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.startswith("/ajax/library-info"):
            self._send(200, json.dumps({"library_map": {"lib": "lib"}, "default_library": "lib"}))
        else:
            self._send(404, "Not Found")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if MODE == "echo":
            self._send(200, raw.decode("utf-8", "replace"))
            return
        if not self.path.startswith("/cdb/cmd/list"):
            self._send(404, "Not Found")
            return
        if MODE == "auth":
            self._send(401, "")
            return
        try:
            args = json.loads(raw)
            fields, template = args[0], args[5]
        except Exception:
            self._send(400, "bad request")
            return
        ids, data = ([], {}) if MODE.startswith("empty") else ([1], {})
        if MODE == "patched":
            data = {"template": "Template not allowed"}
        else:
            m = PRODUCT_RE.match(template)
            values = {"1": "noctis%d" % (int(m.group(1)) * int(m.group(2)))} if m and ids else {}
            data = {"template": values}
        self._send(200, json.dumps({"result": {"book_ids": ids, "data": data, "metadata": {}, "fields": fields}}))


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
