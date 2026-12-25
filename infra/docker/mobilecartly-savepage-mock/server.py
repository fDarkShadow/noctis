#!/usr/bin/env python3
"""MobileCartly savepage.php (CVE-2012-10044). Modes: vuln, patched (login required), root (installed at /), catchall, source (short tags off: savepage.php served as source)."""
import base64, os, re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("MOBILECARTLY_MODE", "patched")
FILES = {}
BASE = "" if MODE == "root" else "/mobilecartly"
HOME = "<html><head><title>MobileCartly | Mobile Shopping Cart for iOS</title></head><body></body></html>"

def php(data):
    """What the server prints for the self-deleting marker page, or None."""
    m = re.search(r"chr\(83\)\.\((\d+)\*(\d+)\)\.chr\(69\)", data)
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
        u = urlsplit(self.path)
        if MODE == "catchall":
            return self._send(200, HOME)
        if u.path == BASE + "/index.php":
            return self._send(200, HOME)
        if u.path == BASE + "/includes/savepage.php":
            if MODE == "source":
                return self._send(200, '<?\nfile_put_contents("../pages/".$_REQUEST["savepage"], $_REQUEST["pagecontent"]);\n?>')
            if MODE == "patched":
                return self._send(403, "Login required")
            q = parse_qs(u.query)
            if "savepage" in q:
                self._keep(BASE + "/pages/" + q["savepage"][0], q.get("pagecontent", [""])[0])
            return self._send(200, "")
        self._run(u.path)


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
