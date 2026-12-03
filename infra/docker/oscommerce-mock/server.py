#!/usr/bin/env python3
"""osCommerce Online Merchant mock — CVE-2009-20006 (file_manager.php upload).

vuln    (2.2 RC2a): application_top.php skips the login redirect when
        basename($PHP_SELF) == 'login.php', and $PHP_SELF carries PATH_INFO, so
        /admin/file_manager.php/login.php renders the file manager without a
        session. action=save writes basename(filename) into the shop root and
        answers 302 to file_manager.php?info=<file>. A written .php file is
        "executed" when fetched: the mock only evaluates the benign probe shape
        <?php echo '<WORD>'.(A*B); @unlink(__FILE__); ?> (prints WORD + A*B and
        deletes the file); any other content is served as raw source.
patched: every /admin/ URL redirects to login.php; nothing is ever written.
"""
import os
import re
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN_MODE = os.environ.get("OSCOMMERCE_MODE", "patched") == "vuln"
BASES = ("", "/catalog")
FM = "/admin/file_manager.php"
FILES = {}
LOCK = threading.Lock()
PROBE = re.compile(r"^<\?php echo '(\w+)'\.\((\d+)\*(\d+)\); @unlink\(__FILE__\); \?>$")

FM_PAGE = (
    "<html><head><title>osCommerce Online Merchant Administration Tool</title></head><body>"
    "<td class=\"pageHeading\">File Manager<br><span class=\"smallText\">/var/www/catalog</span></td>"
    "<a href=\"http://localhost/catalog/admin/file_manager.php?action=new_file\">new file</a>"
    "<a href=\"http://localhost/catalog/admin/file_manager.php?action=new_folder\">new folder</a>"
    "</body></html>"
)


class ThreadingHTTPServer(ThreadingMixIn, HTTPServer):
    daemon_threads = True


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _split(self):
        url = urlsplit(self.path)
        for base in sorted(BASES, key=len, reverse=True):
            if base == "" or url.path == base or url.path.startswith(base + "/"):
                return base, url.path[len(base):], parse_qs(url.query)
        return None, url.path, parse_qs(url.query)

    def _login_redirect(self, base):
        self._send(302, "", headers={"Location": f"{base}/admin/login.php"})

    def _handle(self, method):
        base, path, query = self._split()
        if base is None:
            return self._send(404, "Not found")
        if path.startswith("/admin/"):
            # PATH_INFO login bypass: basename($PHP_SELF) == 'login.php'
            bypass = VULN_MODE and path.startswith(FM + "/") and path.rsplit("/", 1)[-1] == "login.php"
            if path == "/admin/login.php":
                return self._send(200, "<html><title>osCommerce</title><form name=\"login\">Administrator Login</form></html>")
            if not bypass:
                return self._login_redirect(base)
            if method == "POST" and query.get("action") == ["save"]:
                length = int(self.headers.get("Content-Length", 0) or 0)
                form = parse_qs(self.rfile.read(length).decode("latin-1"), keep_blank_values=True)
                name = os.path.basename(form.get("filename", [""])[0])
                if name:
                    contents = form.get("file_contents", [""])[0].replace("\\", "")  # stripslashes
                    with LOCK:
                        FILES[(base, name)] = contents
                    loc = f"http://localhost{base}/admin/file_manager.php?info={name}"
                    return self._send(302, "", headers={"Location": loc})
            return self._send(200, FM_PAGE)
        name = path.lstrip("/")
        with LOCK:
            contents = FILES.get((base, name))
        if contents is None:
            return self._send(404, "Not found")
        if name.endswith(".php"):
            m = PROBE.match(contents)
            if m:
                with LOCK:
                    FILES.pop((base, name), None)  # unlink(__FILE__)
                return self._send(200, m.group(1) + str(int(m.group(2)) * int(m.group(3))))
        return self._send(200, contents, ct="text/plain")

    def do_GET(self):
        self._handle("GET")

    def do_POST(self):
        self._handle("POST")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)  # HTTP:80 + HTTPS:443 (cert from the base image)
