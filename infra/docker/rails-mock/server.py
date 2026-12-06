#!/usr/bin/env python3
"""Ruby on Rails mock for CVE-2019-5418 (Action View Accept-header file disclosure).

Models a Rails app whose controllers on `/`, `/robots` and `/opensearch` call
`render file:` without an explicit format.

Vuln mode (Rails < 5.2.2.1 / 5.1.6.2 / 5.0.7.2 / 4.2.11.1): Action View builds
the template lookup from the raw `Accept` header. The mock reproduces that: the
header (minus the `{`/`{{` glob terminator) is joined onto the views directory
and normalised, like the vulnerable resolver; when it lands on /etc/passwd the
mock renders a canned passwd file with HTTP 200. Any other traversal target is
a 500 (MissingTemplate), and a normal Accept header renders the HTML page.

Patched mode: Rails ignores the invalid MIME type and renders the normal HTML
page — 200, no file content, whatever the Accept header.

No real file is read: the passwd content is a constant string.
"""
import os
import posixpath
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("RAILS_MODE", "patched")
VULN_MODE = MODE == "vuln"
# CVE-2013-0156 (XML param parser YAML deserialization), POST only:
#   yaml_vuln        Rails < 3.2.11, production error pages (500 without text)
#   yaml_vuln_debug  same, development mode (exception text in the reply)
#   yaml_patched     Rails >= 3.2.11 (type="yaml"/"symbol" rejected, 400)
YAML_MODE = MODE if MODE.startswith("yaml_") else ""

VIEWS_DIR = "/app/app/views/pages"
ROUTES = {"/", "/robots", "/opensearch"}

FAKE_PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    "rails:x:1000:1000::/home/rails:/bin/sh\n"
)

PAGE = (
    "<!DOCTYPE html><html><head><title>Rails App</title>"
    '<meta name="csrf-param" content="authenticity_token"></head>'
    "<body><h1>Welcome aboard</h1><p>You're riding Ruby on Rails!</p></body></html>"
)


def resolve_accept(accept):
    """Vulnerable lookup: the Accept value becomes part of the file path."""
    target = accept.rstrip("{").strip()
    if "../" not in target:
        return None
    return posixpath.normpath(posixpath.join(VIEWS_DIR, target))


class Handler(BaseHTTPRequestHandler):
    server_version = "WEBrick/1.4.2 (Ruby/2.5.3/2018-10-18)"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Request-Id", "5f6c1a2e-0b1d-4c8e-9a51-2c7d1e3b9f40")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path not in ROUTES:
            self._send(404, "<html><body><h1>Routing Error</h1></body></html>")
            return
        accept = self.headers.get("Accept", "")
        if VULN_MODE:
            resolved = resolve_accept(accept)
            if resolved == "/etc/passwd":
                self._send(200, FAKE_PASSWD, "text/html; charset=utf-8")
                return
            if resolved is not None:
                self._send(500, "<html><body><h1>ActionView::MissingTemplate</h1></body></html>")
                return
        self._send(200, PAGE)

    def do_POST(self):
        """CVE-2013-0156: the XML params middleware runs before routing, so every
        path parses the body; the route itself has no POST action (404)."""
        n = int(self.headers.get("Content-Length", "0") or 0)
        body = self.rfile.read(n).decode("utf-8", "replace")
        ctype = self.headers.get("Content-Type", "")
        miss = "<html><body><h1>Routing Error</h1></body></html>"
        if not YAML_MODE or "xml" not in ctype:
            self._send(404, miss)
            return
        m = re.search(r'<\w+ type="(yaml|symbol)"', body)
        if not m:
            self._send(404, miss)
            return
        if YAML_MODE == "yaml_patched":
            self._send(400, "<html><body><h1>Bad Request</h1>Disallowed type attribute</body></html>")
            return
        cls = re.search(r"!ruby/object:(\w+)", body)
        if cls and cls.group(1) not in ("Time", "Object", "Hash"):
            if YAML_MODE == "yaml_vuln_debug":
                self._send(500, "<html><body><h1>ArgumentError</h1><pre>undefined class/module %s</pre></body></html>" % cls.group(1))
            else:
                self._send(500, "<html><body><h1>We're sorry, but something went wrong.</h1></body></html>")
            return
        self._send(404, miss)

    def do_HEAD(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)   # HTTP:80 + HTTPS:443 (cert from the base image)
