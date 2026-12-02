#!/usr/bin/env python3
"""IP camera (Boa web server) mock — CVE-2017-9833.

/cgi-bin/wapopen?FILECAMERA=<file> and /cgi-bin/wappwd?FILEFAIL=<file> open the
named file relative to the CGI working directory and echo it in an HTML page.

BOA_MODE:
  vuln         — wapopen opens FILECAMERA as-is (no suffix); wappwd appends
                 ".htm" to FILEFAIL, so only a %00-truncated payload reaches
                 /etc/passwd through it. `../` is not filtered.
  vuln_wappwd  — wapopen is absent (404); only wappwd (suffix + %00 cut) is
                 vulnerable. Exercises the CGI / NUL-byte variant the OpenVAS
                 NASL never probes.
  patched      — both CGIs reject any `..` and never read outside the web root.

The CGI working directory sits four levels deep, so the NASL's three `../`
would not reach `/` here; the feed's deeper chain does.
"""
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("BOA_MODE", "patched")
CGI_CWD = "/mnt/mtd/www/cgi-bin"

FILES = {
    "/etc/passwd": "root:x:0:0:root:/root:/bin/sh\n"
                   "daemon:x:1:1:daemon:/usr/sbin:/bin/false\n"
                   "nobody:x:65534:65534:nobody:/home:/bin/false\n",
    "/mnt/mtd/www/auto.htm": "<p>auto refresh</p>\n",
}

# cgi name -> (parameter, appended suffix)
CGIS = {
    "/cgi-bin/wapopen": ("FILECAMERA", ""),
    "/cgi-bin/wappwd": ("FILEFAIL", ".htm"),
}


class Handler(BaseHTTPRequestHandler):
    server_version = "Boa/0.94.14rc21"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _page(self, content):
        return "<html><head><title>Camera</title></head><body><pre>\n" + content + "</pre></body></html>\n"

    def do_GET(self):
        path, _, query = self.path.partition("?")
        if path not in CGIS or (MODE == "vuln_wappwd" and path == "/cgi-bin/wapopen"):
            self._send(404, "<html><body>404 Not Found</body></html>\n")
            return
        param, suffix = CGIS[path]
        value = parse_qs(query, keep_blank_values=True).get(param, [""])[0]

        if MODE == "patched":
            if ".." in value or value.startswith("/") or "\x00" in value:
                self._send(200, self._page("Invalid file name\n"))
                return
        elif MODE not in ("vuln", "vuln_wappwd"):
            self._send(404, "<html><body>404 Not Found</body></html>\n")
            return

        # C fopen() semantics: the string ends at the first NUL byte.
        name = (value + suffix).split("\x00", 1)[0]
        resolved = posixpath.normpath(posixpath.join(CGI_CWD, name))
        content = FILES.get(resolved)
        if content is None:
            self._send(200, self._page("Cannot open file\n"))
        else:
            self._send(200, self._page(content))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
