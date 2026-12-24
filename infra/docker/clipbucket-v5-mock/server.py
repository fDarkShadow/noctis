#!/usr/bin/env python3
"""ClipBucket v5 for CVE-2025-67418, -21623 and -55912. CLIPBUCKET_MODE: vuln, patched, or other (another product)."""
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("CLIPBUCKET_MODE", "patched")
ROOT = os.environ.get("CLIPBUCKET_ROOT", "")  # subdirectory install: "/" redirects to it

HOME = '<html><head><meta name="copyright" content="ClipBucketV5, edited by Oxygenz"></head><body>ClipBucket</body></html>'
FORM = '<form method="post"><input name="username"><input type="password" name="password"><input type="submit" name="login"></form>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        if MODE == "other":
            return self._send(200, "<html><head><title>Another site</title></head></html>")
        if ROOT and parts.path == "/":
            return self._send(302, "", headers={"Location": ROOT + "/"})
        if parts.path != ROOT + "/":
            return self._send(404, "not found")
        template = parse_qs(parts.query).get("template", [""])[0]
        if MODE == "vuln" and template == "..":
            return self._send(500, "")
        return self._send(200, HOME)

    def do_POST(self):
        parts = urlsplit(self.path)
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        if MODE == "other":
            return self._send(200, "<html>Another site</html>")
        if parts.path == ROOT + "/admin_area/login.php":
            form = parse_qs(body)
            good = form.get("username") == ["admin"] and form.get("password") == ["admin"]
            if MODE == "vuln" and good:
                if os.environ.get("CLIPBUCKET_LOGIN") == "script":  # 5.4.x redirects from the page
                    return self._send(200, '<script>window.location = "index.php"</script>')
                return self._send(302, "", headers={"Location": "./index.php"})
            return self._send(200, FORM)
        if parts.path == ROOT + "/actions/photo_uploader.php" and "plupload" in parts.query:
            if MODE != "vuln":
                return self._send(200, '{"error":"You are not logged in"}')
            name = re.search(r'filename="([^"]*)"', body)
            if name and name.group(1).endswith(".txt"):
                return self._send(200, '{"status":"400","err":"Invalid Content"}')
            return self._send(200, '{"success":"yes"}')
        return self._send(404, "not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
