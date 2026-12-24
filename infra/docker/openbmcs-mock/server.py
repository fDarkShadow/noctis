#!/usr/bin/env python3
"""OpenBMCS 2.4 /php/query.php SSRF (CVE-2021-47703) and folder listings (CVE-2021-47718).

OPENBMCS_MODE: vuln | patched | php_only (only /php/ is listed) | catchall (every folder, existing or not, shows the same listing)
"""
import urllib.request
import os
import re
from email.parser import BytesParser
from email.policy import HTTP
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve


class Base(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", "0")))

    def _multipart(self, body):
        msg = BytesParser(policy=HTTP).parsebytes(
            b"Content-Type: " + self.headers.get("Content-Type", "").encode() + b"\r\n\r\n" + body)
        fields, upload = {}, None
        for part in msg.iter_parts():
            if part.get_filename():
                upload = (part.get_filename(), part.get_payload(decode=True).decode())
            else:
                fields[part.get_param("name", header="content-disposition")] = part.get_content().strip()
        return fields, upload


def run(src):
    """What the test's PHP prints when the server runs it."""
    m = re.search(r"'NOCTIS'\.\((\d+)\*(\d+)\)\.'END'", src)
    return "NOCTIS%dEND" % (int(m[1]) * int(m[2])) if m else ""

MODE = os.environ.get("OPENBMCS_MODE", "patched")
NAMES = ["change_password_sqls/", "clear_all_watches.php", "jace_info.php", "obix_test.php", "rerunSQLUpdates.php"]


PHP_NAMES = ["audit/", "phpinfo.php", "temp/", "templates/", "test/", "weather/"]


def listing(folder, names=NAMES):
    return "<html><head><title>Index of %s</title></head><body><ul>%s</ul></body></html>" % (
        folder, "".join('<li><a href="%s">%s</a></li>' % (n, n) for n in names))


class Handler(Base):
    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "php_only" and path == "/php/":
            return self._send(200, listing("/php", PHP_NAMES))
        if MODE == "catchall":
            return self._send(200, listing(path.rstrip("/"), NAMES + PHP_NAMES))
        if (MODE == "vuln" and path in ("/debug/", "/php/")):
            return self._send(200, listing(path.rstrip("/"), PHP_NAMES if path == "/php/" else NAMES))
        self._send(404, "<title>404 Not Found</title>")

    def do_POST(self):
        form = parse_qs(self._body().decode())
        if self.path != "/php/query.php":
            return self._send(404, "<title>404 Not Found</title>")
        login = [("Location", "../login.php")]
        if MODE != "vuln":
            return self._send(302, "", headers=login)
        ip, argu = form.get("ip", [""])[0], form.get("argu", ["/"])[0]
        if ip.startswith("127.0.0.2:"):
            host, port = ip.rsplit(":", 1)
            return self._send(302, "<title>404 Not Found</title><h1>Not Found</h1><address>Apache/2.4.41 (Ubuntu) "
                                   "Server at %s Port %s</address>" % (host, port), headers=login)
        try:
            with urllib.request.urlopen("http://%s%s" % (ip, argu), timeout=5) as r:
                reply = r.read()
        except Exception as e:  # the real code relays whatever came back
            reply = str(e).encode()
        self._send(302, reply, headers=login)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
