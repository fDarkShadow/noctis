#!/usr/bin/env python3
"""Direct News 4.10.2 mock — rootpath/adminroot file inclusion (CVE-2010-1342).

Real code (register_globals), per the public advisory:
  library/lib.menu.php            require_once $rootpath . '/library/class.menuPere.php';
  admin/menu.php                  include_once $rootpath . '/library/lib.menu.php';
  admin/media/update_content.php  require_once $adminroot . '/inc.php';
  library/class.backup.php        require_once $adminroot . '/inc.php';

DN_MODE: vuln / nourl / php52 / php4silent / patched / reflect / honeypot
(same meaning as the ClearSite mock: PHP version, allow_url_include,
magic_quotes, display_errors, register_globals Off, a reflector, a passwd
honeypot). DN_DIR: install folder (default /dn).
"""
import hashlib
import html
import os
import re
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("DN_MODE", "patched")
CS_DIR = os.environ.get("DN_DIR", "/dn").rstrip("/")
FILES = {
    "/library/lib.menu.php": ("rootpath", "/library/class.menuPere.php"),
    "/admin/menu.php": ("rootpath", "/library/lib.menu.php"),
    "/admin/media/update_content.php": ("adminroot", "/inc.php"),
    "/library/class.backup.php": ("adminroot", "/inc.php"),
}
SCRIPT = "/var/www/html/dn/library/lib.menu.php"
SUFFIX = ""

PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
    "bin:x:2:2:bin:/bin:/bin/sh\n"
    "www-data:x:33:33:www-data:/var/www:/bin/sh\n"
)

SNIPPET = re.compile(r"<\?php echo md5\((\d+)\*(\d+)\);exit;\?>")


def warn(target, reason, php4=False):
    esc = html.escape(target, quote=False)
    if php4:
        return (
            "<br />\n<b>Warning</b>:  main(%s): failed to open stream: %s in <b>%s</b> on line <b>3</b><br />\n"
            "<br />\n<b>Warning</b>:  main(): Failed opening '%s' for inclusion "
            "(include_path='.:/usr/share/pear') in <b>%s</b> on line <b>3</b><br />\n"
            % (esc, reason, SCRIPT, esc, SCRIPT)
        )
    return (
        "<br />\n<b>Warning</b>:  include_once(%s) [<a href='function.include-once'>function.include-once</a>]: failed to open stream: %s in <b>%s</b> on line <b>3</b><br />\n"
        "<br />\n<b>Warning</b>:  include_once() [<a href='function.include'>function.include</a>]: Failed opening '%s' for inclusion "
        "(include_path='.:/usr/share/php') in <b>%s</b> on line <b>3</b><br />\n"
        % (esc, reason, SCRIPT, esc, SCRIPT)
    )


def fetch(url):
    try:
        with urllib.request.urlopen(url, timeout=5) as r:  # allow_url_fopen / allow_url_include
            return r.read(4096).decode("latin-1", "replace")
    except Exception:
        return None


def run_included(text):
    """What PHP prints when it includes `text` (only our probe snippet is run)."""
    m = SNIPPET.search(text)
    if m:
        return text[: m.start()] + hashlib.md5(str(int(m.group(1)) * int(m.group(2))).encode()).hexdigest(), True
    return text, False


def include(base, suffix):
    """Body produced by include_once("$cs_base_path/include/user/auth.php"); (text, exited)."""
    target = base + suffix
    low = target.lower()
    display = MODE in ("vuln", "nourl", "patched")
    if low.startswith("data:"):
        if MODE == "vuln":
            return run_included(target.split(",", 1)[1] if "," in target else "")
        if MODE == "nourl":
            return (
                "<br />\n<b>Warning</b>:  include_once() [<a href='function.include-once'>function.include-once</a>]: "
                "data:// wrapper is disabled in the server configuration by allow_url_include=0 in <b>%s</b> on line <b>3</b><br />\n"
                % SCRIPT + warn(target, "no suitable wrapper could be found"), False)
        return (warn(target, "No such file or directory") if display else ""), False
    if low.startswith(("http://", "https://", "ftp://")):
        if MODE in ("vuln", "php4silent"):
            body = fetch(target)
            if body is None:
                return (warn(target, "HTTP request failed!") if display else ""), False
            return run_included(body)
        if MODE == "nourl":
            return (
                "<br />\n<b>Warning</b>:  include_once() [<a href='function.include-once'>function.include-once</a>]: "
                "URL file-access is disabled in the server configuration in <b>%s</b> on line <b>3</b><br />\n"
                % SCRIPT + warn(target, "no suitable wrapper could be found"), False)
        return "", False
    if "\x00" in target:
        path = target.split("\x00", 1)[0]
        if MODE == "php52" and path == "/etc/passwd":
            return PASSWD, False
        if MODE == "php52":
            return "", False
        # PHP >= 5.3.4: a path holding a NUL byte is refused.
        if display:
            return ("<br />\n<b>Warning</b>:  include_once(): Filename cannot be empty in <b>%s</b> on line <b>3</b><br />\n"
                    % SCRIPT), False
        return "", False
    return (warn(target, "No such file or directory") if display else ""), False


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
        parsed = urllib.parse.urlsplit(self.path)
        q = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
        rel = parsed.path[len(CS_DIR):] if parsed.path.startswith(CS_DIR + "/") else ""
        param, suffix = FILES.get(rel, ("rootpath", ""))
        base = q.get(param, [""])[0]

        if MODE == "reflect":
            self._send(200, "<html><body>Unknown page %s<br>include_once(%s) skipped</body></html>"
                       % (html.escape(self.path), html.escape(base)))
            return

        if rel not in FILES:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return

        if MODE == "honeypot":
            self._send(200, PASSWD)
            return

        if MODE == "patched":
            base = ""  # register_globals Off: the global is unset
        text, exited = include(base, suffix)
        if exited:
            self._send(200, text)
            return
        self._send(200, text + "<html><body>Direct News</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
