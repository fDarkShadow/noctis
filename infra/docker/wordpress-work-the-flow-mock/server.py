#!/usr/bin/env python3
"""Work The Flow File Upload mock (CVE-2015-10138). Nothing is executed: the product is read from the probe text.

WTF_MODE    vuln (2.5.2, upload handler open) | stored (PHP served as source) | unreadable (stored file answers 403)
            | blocked (handler forbidden, 2.5.2)
            | patched (2.5.3, handler removed) | other (another plugin's readme) | catchall (every GET is a file list)
WTF_VERSION stable tag, default 2.5.2 (patched: 2.5.3)
WTF_DIR     install folder, default "/wordpress" ("" = web root)
"""
import os
import re
from email.parser import BytesParser
from email.policy import default
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("WTF_MODE", "patched")
PLUGIN = os.environ.get("WTF_DIR", "/wordpress") + "/wp-content/plugins/work-the-flow-file-upload/"
VERSION = os.environ.get("WTF_VERSION", "2.5.3" if MODE == "patched" else "2.5.2")
HANDLER = PLUGIN + "public/assets/jQuery-File-Upload-9.5.0/server/php/index.php"
FILES_DIR = PLUGIN + "public/assets/jQuery-File-Upload-9.5.0/server/php/files/"
FILES = {}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = self.path.split("?")[0]
        if MODE == "catchall":
            return self._send(200, '{"files":[]}')
        if path == PLUGIN + "README.txt":
            title = "Another Plugin" if MODE == "other" else "Work The Flow File Upload"
            return self._send(200, "=== %s ===\nContributors: someone\nStable tag: %s\n" % (title, VERSION))
        if MODE == "unreadable" and path.startswith(FILES_DIR):
            return self._send(403, "Forbidden")
        if MODE in ("vuln", "stored", "unreadable"):
            if path == HANDLER:
                return self._send(200, '{"files":[]}')
            name = path[len(FILES_DIR):] if path.startswith(FILES_DIR) else None
            if name in FILES:
                data = FILES[name]
                found = re.match(rb"<\?php echo 'NOCTIS'\.\((\d+)\*(\d+)\)\.'END'; @unlink\(__FILE__\);", data)
                if MODE == "vuln" and found:
                    del FILES[name]
                    return self._send(200, "NOCTIS%dEND" % (int(found[1]) * int(found[2])))
                return self._send(200, data)
        if MODE == "blocked" and path == HANDLER:
            return self._send(403, "Forbidden")
        self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        if self.path != HANDLER or MODE not in ("vuln", "stored", "unreadable"):
            return self._send(404, "Not found")
        head = b"Content-Type: " + self.headers.get("Content-Type", "").encode() + b"\r\n\r\n"
        for part in BytesParser(policy=default).parsebytes(head + body).iter_parts():
            if part.get_param("name", header="content-disposition") == "files[]":
                if len(FILES) > 100:
                    FILES.clear()
                FILES[part.get_filename()] = part.get_payload(decode=True)
                return self._send(200, '{"files":[{"name":"%s"}]}' % part.get_filename())
        self._send(400, "no file")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
