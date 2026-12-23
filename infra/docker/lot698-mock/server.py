#!/usr/bin/env python3
"""Mock of Peugeot Music upload (CVE-2018-25335), WP with Spritz (CVE-2018-25329) and Zechat (CVE-2018-25338/25339).

LOT698_MODE: vuln, patched, echo (the upload is served back as text, not executed), catchall (every page returns
/etc/passwd)."""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("LOT698_MODE", "patched")
UP = "/wp-content/plugins/peugeot-music-plugin/js/plupload/examples"
SPRITZ = "/wp-content/plugins/wp-with-spritz"
PASSWD = "root:x:0:0:root:/root:/bin/bash\n"
FILES = {}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        path, query = url.path, parse_qs(url.query)
        if MODE == "catchall":
            return self._send(200, "=== WP with Spritz ===\njsonrpc\n" + PASSWD)
        if path == UP + "/upload.php" and MODE != "patched":
            return self._send(200, '{"jsonrpc" : "2.0", "result" : null, "id" : "id"}')
        if path.startswith(UP + "/uploads/"):
            src = FILES.pop(path.rsplit("/", 1)[1], None)
            if src is None:
                return self._send(404, "Not found")
            m = re.search(r"\((\d+)\*(\d+)\)", src)
            if MODE == "vuln" and m:
                return self._send(200, "NOCTIS%dEND" % (int(m.group(1)) * int(m.group(2))))
            return self._send(200, src, "text/plain")
        if path == SPRITZ + "/readme.txt":
            return self._send(200, "=== WP with Spritz ===\nStable tag: 4.2.4\n", "text/plain")
        if path == SPRITZ + "/wp.spritz.content.filter.php":
            wanted = query.get("url", [""])[0]
            return self._send(200, PASSWD if MODE == "vuln" and wanted == "/etc/passwd" else "")
        if path == "/chat/hashtag":
            m = re.search(r"CONCAT\(0x4e4f43,(\d+)\*(\d+),0x544953\)", unquote(url.query))
            shown = "NOC%dTIS" % (int(m.group(1)) * int(m.group(2))) if m and MODE == "vuln" else "no post"
            return self._send(200, "<html><body>%s</body></html>" % shown)
        if path == "/chat/me":
            m = re.search(r"SLEEP\((\d+)\)", unquote(url.query))
            if m and MODE == "vuln":
                time.sleep(int(m.group(1)))
            return self._send(200, "<html><body>profile</body></html>")
        return self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        if urlsplit(self.path).path == UP + "/upload.php" and MODE != "patched":
            name = re.search(r'name="name"\r\n\r\n([^\r]+)', body)
            src = re.search(r"(<\?php.*\?>)", body)
            if name and src:
                FILES[name.group(1)] = src.group(1)
            return self._send(200, '{"jsonrpc" : "2.0", "result" : null, "id" : "id"}')
        return self.do_GET()


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
