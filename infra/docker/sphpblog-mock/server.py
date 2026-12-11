#!/usr/bin/env python3
import os
from urllib.parse import urlsplit, parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# comments.php entry traversal (CVE-2005-0214): vuln | patched | blanket
MODE = os.environ.get("SPHPBLOG_MODE", "patched")
FILES = {
    "etc/passwd": "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n",
    "windows/win.ini": "; for 16-bit app support\n[fonts]\n[extensions]\n",
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path in ("/", "/index.php"):
            self._send(200, "<html><head><title>My Blog</title></head><body>"
                            "<p>Powered by Simple PHP Blog 0.4.0</p></body></html>")
        elif u.path == "/comments.php":
            entry = parse_qs(u.query).get("entry", [""])[0]
            if MODE == "blanket":
                self._send(200, FILES["etc/passwd"], "text/plain")
                return
            if MODE == "vuln":
                parts = []
                for seg in entry.split("/"):
                    if seg == "..":
                        if parts:
                            parts.pop()
                    elif seg not in ("", "."):
                        parts.append(seg)
                body = FILES.get("/".join(parts))
                if body is not None:
                    self._send(200, "<html><body><pre>%s</pre></body></html>" % body)
                    return
            self._send(200, "<html><body>Entry not found</body></html>")
        else:
            self._send(404, "<html><body>404 Not Found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
