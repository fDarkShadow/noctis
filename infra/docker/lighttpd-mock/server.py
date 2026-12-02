#!/usr/bin/env python3
"""lighttpd mock — CVE-2014-2323 / CVE-2014-2324 (Host header docroot control).

Emulates lighttpd's Host validation and virtual-host docroot selection:

  LIGHTTPD_MODE=vuln     lighttpd/1.4.34 — request_check_hostname() stops
                         checking an IPv6 literal at `]`, so `[::1]<anything>`
                         is accepted (only an optional `:port` is checked).
  LIGHTTPD_MODE=patched  lighttpd/1.4.35 — anything after `]` other than
                         `:port` is rejected with 400 Bad Request.

  LIGHTTPD_VHOST=mysql   (default) mod_mysql_vhost: docroot = result of
                         SELECT docroot FROM domains WHERE domain='<host>'
                         (hostname pasted unescaped, as in 1.4.34).
  LIGHTTPD_VHOST=simple  mod_simple_vhost as upstream 1.4.34 build_doc_root():
                         server-root + hostname cut at the first ':' +
                         document-root, stat()ed as is (no path
                         simplification), default host when not a directory.
                         `[::1]/../..` is cut to `[` there, so the malformed
                         host is accepted but does not traverse — not
                         exploitable by the feed's request.
  LIGHTTPD_VHOST=none    no vhost module — the hostname is never used, so the
                         malformed host is accepted (vuln) but not exploitable.

Files are read from the container's own filesystem (the vuln path really
serves /etc/passwd of the mock container).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("LIGHTTPD_MODE", "patched") == "vuln"
VHOST = os.environ.get("LIGHTTPD_VHOST", "mysql")
SIMPLE_DOCUMENT_ROOT = "htdocs"
VERSION = "1.4.34" if VULN_MODE else "1.4.35"

SERVER_ROOT = "/srv/www/vhosts/"
DEFAULT_DOCROOT = "/srv/www/htdocs"
MYSQL_DOMAINS = {"localhost": DEFAULT_DOCROOT, "127.0.0.1": DEFAULT_DOCROOT}
INDEX = b"<html><head><title>Welcome</title></head><body><h1>It works!</h1></body></html>\n"
HEX = set("0123456789abcdefABCDEF")


def check_hostname(host):
    """lighttpd request_check_hostname(): True when the host is accepted."""
    if not host:
        return True  # HTTP/1.0 without Host is allowed
    if host[0] == "[":
        i = 1
        colons = 0
        while i < len(host) and host[i] != "]":
            c = host[i]
            if c == ":":
                colons += 1
                if colons > 7:
                    return False
            elif c not in HEX and c != ".":
                return False
            i += 1
        if i >= len(host):
            return False  # missing ]
        rest = host[i + 1:]
        if rest.startswith(":"):
            return rest[1:].isdigit()
        # 1.4.34 bug: everything after `]` is accepted unchecked.
        # 1.4.35 fix: nothing but `:port` may follow `]`.
        return VULN_MODE or rest == ""
    # Regular hostname: labels of alnum / '-' separated by '.', optional :port
    name, _, port = host.partition(":")
    if port and not port.isdigit():
        return False
    return bool(re.fullmatch(r"[A-Za-z0-9.-]+", name))


def strip_port(host):
    if host.startswith("["):
        end = host.find("]")
        rest = host[end + 1:]
        if re.fullmatch(r":\d+", rest):
            return host[: end + 1]
        return host
    return host.split(":", 1)[0]


def docroot_for(host):
    host = strip_port(host)
    if VHOST == "simple" and host:
        # upstream: strchr(host, ':') cut, then document-root appended;
        # the kernel resolves `..` component by component (no normpath).
        candidate = SERVER_ROOT + host.split(":", 1)[0] + "/" + SIMPLE_DOCUMENT_ROOT + "/"
        if os.path.isdir(candidate):
            return candidate
        return DEFAULT_DOCROOT
    if VHOST == "mysql" and host:
        # SELECT docroot FROM domains WHERE domain='<host>';
        m = re.fullmatch(r"(.*?)' UNION SELECT '(.*)", host, re.S)
        if m:
            return m.group(2) or DEFAULT_DOCROOT
        return MYSQL_DOMAINS.get(host, DEFAULT_DOCROOT)
    return DEFAULT_DOCROOT


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "lighttpd/" + VERSION

    def version_string(self):
        return self.server_version

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)
        self.close_connection = True

    def do_GET(self):
        host = self.headers.get("Host", "")
        if not check_hostname(host):
            self._send(400, "<h1>400 - Bad Request</h1>\n")
            return

        path = self.path.split("?", 1)[0]
        # lighttpd normalises the URI path itself: no traversal via the URL.
        rel = os.path.normpath("/" + path).lstrip("/")
        if rel in ("", "."):
            self._send(200, INDEX)
            return
        physical = os.path.join(docroot_for(host), rel)
        if os.path.isfile(physical):
            with open(physical, "rb") as fh:
                self._send(200, fh.read(65536), "application/octet-stream")
        else:
            self._send(404, "<h1>404 - Not Found</h1>\n")

    def do_HEAD(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)  # HTTP:80 + HTTPS:443 (cert from the base image)
