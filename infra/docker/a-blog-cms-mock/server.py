#!/usr/bin/env python3
# vuln: the protocol field rewrites the download address (3.1.43)
# patched: the field is ignored, the module downloads the site's own front page (3.1.44)
# members: fixed release of a members-only site, whose front page is the login form
# other: unrelated site that answers 200 everywhere
import os
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs
from mocklib import serve

MODE = os.environ.get("A_BLOG_CMS_MODE", "patched")
TOKEN = "c2f6c2f34ce790f17fee6bc6cd762dcb53cf989ff0efaca6221b02421f2c1eb3"
SID = "btj4mv52cdsdpqv730jjuoa8gp"
META = '<meta name="generator" content="a-blog cms" /><meta name="csrf-token" content="%s">' % TOKEN
HOME = "<html><head>%s<title>lab</title></head><body>front page</body></html>" % META
LOGIN = ('<html><head>%s</head><body><form method="post">'
         '<button type="submit" name="ACMS_POST_Member_Admin_Login">Login</button></form></body></html>') % META


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, body, headers=()):
        body = body.encode()
        self.send_response(200)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "other":
            self._send("<html><title>Intranet</title>Welcome</html>")
        elif self.path.split("?")[0] == "/login/":
            self._send(LOGIN, [("Set-Cookie", "sid=%s; path=/; HttpOnly" % SID)])
        else:
            self._send(HOME)

    def do_POST(self):
        if MODE == "other":
            return self.do_GET()
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode())
        ok = ("ACMS_POST_Download" in form and form.get("formToken") == [TOKEN]
              and "sid=" + SID in (self.headers.get("Cookie") or "")
              and self.headers.get("Referer"))
        if not ok:
            return self._send(HOME)
        body = LOGIN if MODE == "members" else HOME
        protocol = form.get("protocol", [""])[0]
        if MODE == "vuln" and protocol.startswith(("http://", "https://")):
            try:
                url = protocol + "://" + self.headers.get("Host", "") + "/"
                req = urllib.request.Request(url, headers={"User-Agent": "acms"})
                with urllib.request.urlopen(req, timeout=5) as reply:
                    body = reply.read(65536).decode("utf-8", "replace")
            except OSError:
                pass
        self._send(body, [("Content-Disposition", "attachment")])


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
