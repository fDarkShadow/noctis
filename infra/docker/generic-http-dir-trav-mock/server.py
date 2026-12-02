#!/usr/bin/env python3
"""Mock for the generic URL-parameter directory traversal feed
(tests/vulnerabilities/generic-http/generic-http-param-dir-traversal.yaml).

A small "page viewer" web app whose landing page links to parameterised URLs.

GENERIC_TRAV_MODE:
  vuln        /view.php?page= resolves the value under /var/www/pages without
              sanitising it (percent-decoded, %c0%ae overlong dots, backslashes,
              absolute paths, file://, %00 truncation) -> /etc/passwd / win.ini.
  vuln_static landing page has no parameterised link; only the known
              puppeteer-renderer endpoint /html?url=file:///etc/passwd reads files.
  patched     /view.php keeps the basename only; /html refuses file://.

All modes serve /docs/show?doc=, a tutorial page that ALWAYS contains a passwd
line, whatever is asked: a false-positive trap the feed's negative control must
drop. No real file is ever read — the file contents below are canned.
"""
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("GENERIC_TRAV_MODE", "patched")

PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
)
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n"
PAGES = {
    "about.html": "<h1>About</h1><p>Page viewer demo.</p>",
    "news.html": "<h1>News</h1><p>Nothing new.</p>",
}
TUTORIAL = (
    "<h1>Unix accounts</h1><p>A typical first line of /etc/passwd is:</p>"
    "<pre>root:x:0:0:root:/root:/bin/bash</pre>"
)


def landing():
    if MODE == "vuln_static":
        return "<html><body><h1>Renderer</h1><p>No links here.</p></body></html>"
    return (
        "<html><head><link href=\"/static/site.css\" rel=\"stylesheet\"></head><body>"
        "<a href=\"docs/show?doc=accounts\">Accounts tutorial</a> "
        "<a href=\"/view.php?lang=en&amp;page=about.html\">About</a> "
        "<a href='http://example.com/?ref=demo'>Partner</a> "
        "<form action=\"/search\" method=\"get\"><input name=\"q\"></form>"
        "</body></html>"
    )


def decode(value):
    v = value
    for _ in range(3):  # double / triple encoding
        v = unquote(v, encoding="latin-1")
    v = v.replace("\xc0\xae", ".").replace("%c0%ae", ".")
    v = v.split("\x00", 1)[0]  # %00 truncation
    v = v.split("#", 1)[0]
    return v.replace("\\", "/")


def resolve_vuln(value):
    """Return canned file content for the resolved path, or None."""
    v = decode(value)
    if v.lower().startswith("file://"):
        v = v[7:]
    if len(v) > 1 and v[1] == ":":  # c:/windows/win.ini
        v = v[2:]
    v = v.replace("..../", "../").replace("....//", "../")
    full = v if v.startswith("/") else "/var/www/pages/" + v
    full = posixpath.normpath("/" + full.lstrip("/")).lower()
    if full == "/etc/passwd":
        return PASSWD
    if full == "/windows/win.ini":
        return WIN_INI
    if full.startswith("/var/www/pages/"):
        return PAGES.get(full[len("/var/www/pages/"):])
    return None


def query(path):
    q = path.split("?", 1)[1] if "?" in path else ""
    out = {}
    for part in q.split("&"):
        if "=" in part:
            k, v = part.split("=", 1)
            out.setdefault(k, v)  # raw (still percent-encoded) value
    return out


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode("latin-1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        route = self.path.split("?", 1)[0]
        args = query(self.path)

        if route in ("/", "/index.html"):
            self._send(200, landing())
        elif route == "/docs/show":
            self._send(200, TUTORIAL)
        elif route == "/view.php" and MODE == "vuln":
            content = resolve_vuln(args.get("page", "about.html"))
            if content is None:
                self._send(404, "<p>Page not found</p>")
            else:
                self._send(200, "<html><body>" + content + "</body></html>")
        elif route == "/view.php":
            name = posixpath.basename(decode(args.get("page", "about.html")))
            content = PAGES.get(name)
            self._send(200 if content else 404, content or "<p>Page not found</p>")
        elif route == "/html":
            url = decode(args.get("url", ""))
            if url.lower().startswith("file://"):
                if MODE == "vuln_static" and url[7:] == "/etc/passwd":
                    self._send(200, "<pre>" + PASSWD + "</pre>")
                elif MODE == "vuln_static":
                    self._send(500, "Error: net::ERR_FILE_NOT_FOUND")
                else:
                    self._send(400, "Error: URL scheme not allowed")
            else:
                self._send(400, "Error: invalid URL")
        else:
            self._send(404, "<p>Not found</p>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
