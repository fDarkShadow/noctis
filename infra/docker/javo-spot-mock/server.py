#!/usr/bin/env python3
"""WordPress Javo Spot theme jvfrm_spot_get_json file read mock (no file I/O).

JAVO_MODE
  vuln      <callback>(<content>) for /etc/passwd and wp-config.php; style.css announces 2.0.0
  confonly  only wp-config.php is readable (open_basedir)
  version   the action answers nothing; style.css announces 2.0.0 (version branch)
  patched   the action answers nothing; style.css announces 3.0.0
  catchall  every address returns a passwd line, not wrapped in the callback (rejected by the wrapper check)
  echoall   every admin-ajax call returns callback(passwd) whatever fn is (the control must suppress)
  other     another theme: 404
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("JAVO_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/bash\n"
CONFIG = "<?php\ndefine('DB_NAME', 'mock');\ndefine('DB_PASSWORD', 'mock');\n"

class Handler(BaseHTTPRequestHandler):
    server_version = "Apache"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        q = parse_qs(parts.query)
        if MODE == "catchall":
            return self._send(200, PASSWD, "text/plain")
        if MODE == "other":
            return self._send(404, "Not found")
        if parts.path == "/wp-content/themes/javo-spot/style.css":
            ver = "3.0.0" if MODE in ("patched", "echoall") else "2.0.0"
            return self._send(200, f"/*\nTheme Name: Javo Spot\nAuthor: Javo\nVersion: {ver}\n*/\n", "text/css")
        if parts.path == "/wp-admin/admin-ajax.php" and q.get("action", [""])[0] == "jvfrm_spot_get_json":
            fn = q.get("fn", [""])[0]
            cb = q.get("callback", [""])[0]
            body = ""
            if cb and fn:
                if MODE == "echoall":
                    body = f"{cb}({PASSWD})"
                elif MODE == "vuln" and fn.endswith("/etc/passwd"):
                    body = f"{cb}({PASSWD})"
                elif MODE in ("vuln", "confonly") and fn == "../../wp-config.php":
                    body = f"{cb}({CONFIG})"
            return self._send(200, body)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
