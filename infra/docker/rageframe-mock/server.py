#!/usr/bin/env python3
"""RageFrame2 image cropper (CVE-2024-30879). RAGEFRAME_MODE: vuln, patched (boxId escaped), merchant (only the
merchant application, through index.php), echo (another page that echoes boxId), other."""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("RAGEFRAME_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        prefix = "/merchant/index.php" if MODE == "merchant" else "/backend"
        if MODE == "other" or url.path != prefix + "/cropper/crop":
            return self._send(404, "Not found")
        box = query.get("boxId", [""])[0]
        if MODE == "patched":
            box = "".join("\\u%04x" % ord(c) if c in "<>\"'&" else c for c in box)
        if MODE == "echo":
            return self._send(200, f'<script>var boxId = "{box}";</script>')
        self._send(200, f"""<div class="modal-body"><img id="tailoringImg"></div>
        <script>
            var boxId = "{box}";
            var multiple = "";
            $('#tailoringImg').cropper({{}});
            $(document).trigger('cropper-upload-' + boxId, []);
        </script>
        """)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
