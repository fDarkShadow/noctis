#!/usr/bin/env python3
"""WordPress Front-end Editor demo upload.php (CVE-2012-10019). Modes: vuln (PHP 5), php7 (writes empty files), php8 (same, errors on an empty request), patched (2.3, script removed), catchall."""
import base64, os, re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("FEE_MODE", "patched")
FILES = {}
DEMO = "/wp-content/plugins/front-end-editor/lib/aloha-editor/plugins/extra/draganddropfiles/demo/"

def php(data):
    """What the server prints for the self-deleting marker page, or None."""
    m = re.search(r"'NOCTIS'\.\((\d+)\*(\d+)\)\.'END'", data)
    return f"NOCTIS{int(m.group(1)) * int(m.group(2))}END" if m else None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")

    def _run(self, path):
        data = FILES.pop(path, None)
        if data is None:
            return self._send(404, "Not found")
        out = php(data)
        self._send(200, out if out else data)

    def _keep(self, path, data):
        if len(FILES) < 100:
            FILES[path] = data

    def _upload(self):
        m = re.search(r'name="Filedata"; filename="([^"/]*)"\r\n[^\r]*\r\n\r\n(.*?)\r\n--', self._body(), re.S)
        return m.groups() if m else (None, None)

    def do_GET(self):
        if MODE == "catchall":
            return self._send(200, "")
        if self.path == "/wp-content/plugins/front-end-editor/readme.txt":
            v = "2.3" if MODE == "patched" else "2.2.1"
            return self._send(200, f"=== Front-end Editor ===\nContributors: scribu\nStable tag: {v}\n", "text/plain")
        if self.path == DEMO + "upload.php" and MODE != "patched":
            return self._send(500 if MODE == "php8" else 200, "")
        self._run(self.path)

    def do_POST(self):
        data = self._body()
        name = self.headers.get("X-File-Name", "")
        if self.path != DEMO + "upload.php" or MODE == "patched" or not re.fullmatch(r"[\w.-]+", name):
            return self._send(404, "Not found")
        self._keep(DEMO + name, "" if MODE in ("php7", "php8") else data)
        self._send(200, name)


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
