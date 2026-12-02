#!/usr/bin/env python3
"""Mock of Blueimp jQuery-File-Upload's PHP handler (server/php/index.php).

JFU_MODE:
  vuln         < 9.24.1: any file type accepted (accept_file_types '/.+$/i'), stored
               under <base>/server/php/files/, and a stored .php file "executes" when
               requested (Apache >= 2.3.9 ignores the shipped .htaccess). Execution is
               emulated for the scanner's benign probe only: `echo "NOCTIS".(A*B);`
               prints NOCTIS<A*B>, and `unlink(__FILE__)` deletes the file.
  vuln_noexec  < 9.24.1 behind a server where PHP is disabled in files/: the upload is
               accepted and stored, but the file is served back as plain source.
  patched      9.24.1+: default accept_file_types restricted to gif/jpe?g/png — the
               upload is rejected with "Filetype not allowed".
JFU_BASE: install prefix ("" = web root; e.g. /assets/global/plugins/jquery-file-upload
          for the Metronic-vendored copy).
"""
import json
import os
import re
from urllib.parse import parse_qs, urlparse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("JFU_MODE", "patched")
BASE = os.environ.get("JFU_BASE", "").rstrip("/")
HANDLERS = {BASE + "/server/php/index.php", BASE + "/server/php/"}
FILES_DIR = BASE + "/server/php/files/"
IMAGE_RE = re.compile(r"\.(gif|jpe?g|png)$", re.I)
PROBE_RE = re.compile(r'echo\s*"NOCTIS"\s*\.\s*\(\s*(\d+)\s*\*\s*(\d+)\s*\)\s*;')

STORE = {}  # file name -> bytes


def parse_upload(ctype, body):
    m = re.search(r"boundary=(\S+)", ctype or "")
    if not m:
        return None, None
    boundary = m.group(1).strip('"').encode()
    for part in body.split(b"--" + boundary):
        head, sep, content = part.partition(b"\r\n\r\n")
        if not sep:
            continue
        fm = re.search(rb'name="files\[\]"; filename="([^"]*)"', head)
        if fm:
            if content.endswith(b"\r\n"):
                content = content[:-2]
            return os.path.basename(fm.group(1).decode(errors="replace")), content
    return None, None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, obj):
        # PHP's json_encode escapes slashes — the handler's real output shape.
        self._send(200, json.dumps(obj).replace("/", "\\/"), "application/json")

    def _origin(self):
        scheme = "https" if self.server.server_port == 443 else "http"
        return "%s://%s" % (scheme, self.headers.get("Host", "localhost"))

    def do_GET(self):
        path = urlparse(self.path).path
        if path in HANDLERS:
            # Real handler: GET lists the stored files.
            self._json({"files": [{"name": n, "size": len(d)} for n, d in STORE.items()]})
        elif path.startswith(FILES_DIR) and path[len(FILES_DIR):] in STORE:
            name = path[len(FILES_DIR):]
            data = STORE[name]
            if MODE == "vuln" and name.lower().endswith(".php"):
                m = PROBE_RE.search(data.decode(errors="replace"))
                out = "NOCTIS%d" % (int(m.group(1)) * int(m.group(2))) if m else ""
                if b"unlink(__FILE__)" in data:
                    del STORE[name]
                self._send(200, out, "text/html; charset=UTF-8")
            else:
                self._send(200, data, "text/plain")
        else:
            self._send(404, "Not Found")

    def do_POST(self):
        path = urlparse(self.path).path
        length = int(self.headers.get("Content-Length", 0) or 0)
        body = self.rfile.read(length) if length else b""
        if path not in HANDLERS:
            self._send(404, "Not Found")
            return
        if parse_qs(urlparse(self.path).query).get("_method") == ["DELETE"]:
            self.do_DELETE()
            return
        name, content = parse_upload(self.headers.get("Content-Type"), body)
        if name is None:
            self._json({"files": []})
            return
        entry = {"name": name, "size": len(content), "type": "application/octet-stream"}
        if MODE == "patched" and not IMAGE_RE.search(name):
            entry["error"] = "Filetype not allowed"
        else:
            STORE[name] = content
            entry["url"] = self._origin() + FILES_DIR + name
            entry["deleteUrl"] = self._origin() + BASE + "/server/php/index.php?file=" + name
            entry["deleteType"] = "DELETE"
        self._json({"files": [entry]})

    def do_DELETE(self):
        u = urlparse(self.path)
        if u.path not in HANDLERS:
            self._send(404, "Not Found")
            return
        name = os.path.basename(parse_qs(u.query).get("file", [""])[0])
        ok = STORE.pop(name, None) is not None
        self._json({name: ok})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
