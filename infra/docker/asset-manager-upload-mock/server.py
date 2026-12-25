#!/usr/bin/env python3
"""WordPress Asset Manager upload.php (CVE-2012-10026). Modes: vuln (0.2), patched (0.3), catchall (empty 200 for any path)."""
import base64, os, re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("ASSET_MANAGER_MODE", "patched")
FILES = {}
BASE = "/wp-content/plugins/asset-manager/"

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
        if self.path == BASE + "readme.txt":
            v = "0.3" if MODE == "patched" else "0.2"
            return self._send(200, f"=== Asset Manager ===\nContributors: jkriddle\nStable tag: {v}\n", "text/plain")
        if self.path == BASE + "upload.php":
            return self._send(200, "No permission." if MODE == "patched" else "")
        self._run(self.path)

    def do_POST(self):
        name, data = self._upload()
        if self.path != BASE + "upload.php" or not name:
            return self._send(404, "Not found")
        if MODE == "patched":
            return self._send(200, "No permission.")
        self._keep("/wp-content/uploads/assets/temp/" + name, data)
        self._send(200, f'{{result: 1, name: "{name}", path: "http://x/wp-content/uploads/assets/temp/{name}"}}')


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
