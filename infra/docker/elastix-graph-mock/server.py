#!/usr/bin/env python3
"""Elastix vtigercrm graph.php current_language local file inclusion mock. ELXGRAPH_MODE: vuln (the current_language value is opened as a path), patched (nothing read),
blanket (prints /etc/passwd for every request -> control suppresses), honeypot (fake /etc/passwd for any value ending
in etc/passwd -> control suppresses). ELXGRAPH_DIR: app directory (default "")."""
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit
from mocklib import serve

MODE = os.environ.get("ELXGRAPH_MODE", "patched")
DIR = os.environ.get("ELXGRAPH_DIR", "").rstrip("/")
SCRIPT = DIR + "/vtigercrm/graph.php"
SCRIPT_DIR = "/var/www/html" + posixpath.dirname(SCRIPT).rstrip("/")
PASSWD = ("root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
          "www-data:x:33:33:www-data:/var/www:/bin/sh\nnobody:x:65534:65534:nobody:/nonexistent:/bin/sh\n")
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n"
FILES = {"/etc/passwd": PASSWD} if os.environ.get("ELXGRAPH_OS", "linux") == "linux" else {"/windows/win.ini": WIN_INI}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        if parts.path != SCRIPT:
            return self._send(404, "Not found")
        val = ""
        for k, v in parse_qsl(parts.query, keep_blank_values=True):
            if k == "current_language":
                val = v.split("\x00")[0]
        if MODE == "blanket":
            return self._send(200, PASSWD)
        if MODE == "honeypot":
            return self._send(200, PASSWD if val.endswith("etc/passwd") else "")
        if MODE != "vuln":
            return self._send(200, "")
        p = val if val.startswith("/") else SCRIPT_DIR + "/" + val
        content = FILES.get(posixpath.normpath("/" + p.lstrip("/")))
        if content is None:
            return self._send(200, "Warning: failed to open stream: No such file or directory in " + SCRIPT_DIR)
        self._send(200, content)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
