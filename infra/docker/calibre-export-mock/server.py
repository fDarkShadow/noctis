#!/usr/bin/env python3
"""calibre /cdb/cmd/export mock (CVE-2024-6781), replies as the real 7.14.0 / 7.16.0 servers.

CALIBRE_EXPORT_MODE:
  vuln        7.14.0: any path is read for an anonymous client
  windows     7.15.0 on Windows: only Windows/win.ini exists
  drive       7.15.0 on Windows, library on another drive: only C:/Windows/win.ini exists
  empty       7.14.0 with an empty library
  patched     7.16.0: paths outside the book are not found
  everywhere  answers /etc/passwd whatever the path
  echo        catch-all that repeats the request body
"""
import json, os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
WININI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n"
MODE = os.environ.get("CALIBRE_EXPORT_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def version_string(self):
        return "calibre " + {"patched": "7.16.0", "windows": "7.15.0", "drive": "7.15.0"}.get(MODE, "7.14.0")

    def do_GET(self):
        if self.path.startswith("/ajax/library-info"):
            return self._send(200, json.dumps({"library_map": {"lib": "lib"}, "default_library": "lib"}))
        if self.path.startswith("/ajax/search"):
            ids = [] if MODE == "empty" else [1]
            return self._send(200, json.dumps({"total_num": len(ids), "library_id": "lib", "book_ids": ids}))
        self._send(404, "Not Found")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if MODE == "echo":
            return self._send(200, raw.decode("utf-8", "replace"))
        if not self.path.startswith("/cdb/cmd/export"):
            return self._send(404, "Not Found")
        try:
            _, book, path, _ = json.loads(raw)
        except Exception:
            return self._send(400, "bad request")
        if MODE == "everywhere":
            return self._send(200, json.dumps({"result": PASSWD}))
        if book != 1 or MODE == "empty":
            return self._send(200, json.dumps({"err": "'NoneType' object has no attribute 'replace'"}))
        if MODE == "vuln" and path.endswith("/etc/passwd"):
            return self._send(200, json.dumps({"result": PASSWD}))
        if MODE == "windows" and path.endswith("/Windows/win.ini"):
            return self._send(200, json.dumps({"result": WININI}))
        if MODE == "drive" and path == "C:/Windows/win.ini":
            return self._send(200, json.dumps({"result": WININI}))
        self._send(200, json.dumps({"err": "[Errno 2] No such file or directory: '%s'" % path}))


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
