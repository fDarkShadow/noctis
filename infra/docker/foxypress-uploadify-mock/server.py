#!/usr/bin/env python3
"""WordPress FoxyPress uploadify.php (CVE-2012-10020). Modes: vuln (0.4.2.1), patched (0.4.2.2), catchall (answers 1 for any path)."""
import base64, os, re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("FOXYPRESS_MODE", "patched")
FILES = {}
BASE = "/wp-content/plugins/foxypress/"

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
            return self._send(200, "1")
        if self.path == BASE + "readme.txt":
            return self._send(200, "=== FoxyPress ===\r\nContributors: webmovementllc\r\n", "text/plain")
        if self.path == BASE + "uploadify/uploadify.php":
            return self._send(200, "Direct access not permitted." if MODE == "patched" else "1")
        self._run(self.path)

    def do_POST(self):
        name, data = self._upload()
        if self.path != BASE + "uploadify/uploadify.php" or not name:
            return self._send(404, "Not found")
        if MODE == "patched":
            return self._send(200, "Direct access not permitted.")
        new = "0123456789abcdef0123456789abcdef." + name.rsplit(".", 1)[-1]
        self._keep("/wp-content/affiliate_images/" + new, data)
        self._send(200, f'{{"raw_file_name":"{new.split(".")[0]}","file_name":"{new}","real_name":"{name}"}}')


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
