#!/usr/bin/env python3
import os
from html import escape
from urllib.parse import urlsplit, parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("CUTENEWS_MODE", "patched") == "vuln"
# show_archives.php template traversal (CVE-2005-3507): vuln | patched | blanket
TRAV_MODE = os.environ.get("CUTENEWS_TRAV_MODE", "patched")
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
            self._send(200, "<html><head><title>CuteNews</title></head>"
                            "<body><h1>CuteNews 1.3.6</h1></body></html>")
        elif u.path == "/show_news.php":
            q = parse_qs(u.query)
            if q.get("subaction", [""])[0] == "showcomments":
                v = q.get("id", [""])[0]
                shown = v if VULN_MODE else escape(v)
                self._send(200, "<html><body><h2>Comments</h2>"
                                "<p>No comments for news id %s</p></body></html>" % shown)
            else:
                self._send(200, "<html><body>News list</body></html>")
        elif u.path == "/show_archives.php":
            tpl = parse_qs(u.query).get("template", [""])[0]
            if TRAV_MODE == "blanket":
                self._send(200, FILES["etc/passwd"], "text/plain")
                return
            if TRAV_MODE == "vuln":
                tpl = tpl.split("\0")[0]  # PHP < 5.3.4 NUL truncation of the .tpl suffix
                parts = []
                for seg in tpl.split("/"):
                    if seg == "..":
                        if parts:
                            parts.pop()
                    elif seg not in ("", "."):
                        parts.append(seg)
                body = FILES.get("/".join(parts))
                if body is not None:
                    self._send(200, "<html><body><pre>%s</pre></body></html>" % body)
                    return
            self._send(200, "<html><body>No archives found</body></html>")
        else:
            self._send(404, "<html><body>404 Not Found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
