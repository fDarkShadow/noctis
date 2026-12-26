#!/usr/bin/env python3
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit
from mocklib import serve

# XTTS server: /get_folders and /sample/<name>. vuln serves absolute paths, patched keeps to the speaker folder.
VULN = os.environ.get("XTTS_MODE", "patched") == "vuln"
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = unquote(urlsplit(self.path).path)
        if os.environ.get("XTTS_OTHER"):
            return self._send(200, PASSWD, "text/plain")
        if path == "/get_folders":
            return self._send(200, json.dumps({"speaker_folder": "speakers", "output_folder": "output", "model_folder": "models"}))
        if path.startswith("/sample/"):
            if os.environ.get("XTTS_ANY_PATH"):
                return self._send(200, PASSWD, "audio/wav")
            files = {"C:/Windows/win.ini": WIN_INI} if os.environ.get("XTTS_WINDOWS") else {"/etc/passwd": PASSWD}
            name = path[len("/sample/"):]
            if VULN and name in files:
                return self._send(200, files[name], "audio/wav")
        return self._send(404, '{"detail":"File not found"}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
