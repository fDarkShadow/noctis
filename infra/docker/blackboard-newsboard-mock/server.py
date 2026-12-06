#!/usr/bin/env python3
"""BlackBoard Internet Newsboard System mock — bb_lib/checkdb.inc.php libpath
remote file inclusion (CVE-2004-1582).

BlackBoard <= 1.5.1-g (register_globals On): bb_lib/checkdb.inc.php can be
requested directly and includes "$libpath" + "..._more.php" (NVD: a remote
server "that contains _more.php"). The mock appends "lang/_more.php" to the
libpath value; the feed does not depend on the exact suffix. Fixed in 1.5.1-h
(the library file stops when requested directly: empty reply).

BB_MODE:
  vuln        PHP >= 5.2, allow_url_include = On, display_errors = On: a data:
              URL runs its PHP code, an http:// URL is fetched and included,
              other values give the include() warnings. Footer 1.5.1-f.
  nourl       PHP >= 5.3.4 defaults (allow_url_include = Off): URL wrappers
              refused with a warning quoting the value, NUL byte refused.
  php52       PHP 5.2, allow_url_include Off, magic_quotes_gpc Off,
              display_errors Off: "/etc/passwd%00" reads /etc/passwd.
  php4silent  PHP 4.3, display_errors Off: no data: wrapper, http:// fetched
              (allow_url_fopen); no in-band sign. Footer 1.5.1-f, so only the
              version fallback (or the OOB fetch) reports it.
  patched     BlackBoard 1.5.1-h: checkdb.inc.php answers empty; footer 1.5.1-h.
  newer       BlackBoard 2.0.1 (fixed) with display_errors On: checkdb.inc.php
              empty; the footer holds "0." (the source check's regex hits it).
  reflect     another application echoing the raw request (and a fake
              include( text) on every page.
  honeypot    returns a passwd file for any request.
  honeypot_passwd  LFI-emulating honeypot: a passwd file for any request whose
              query names etc/passwd, an empty 200 for everything else.
BB_DIR: install folder (default /blackboard).
"""
import hashlib
import html
import os
import re
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("BB_MODE", "patched")
BB_DIR = os.environ.get("BB_DIR", "/blackboard").rstrip("/")
SCRIPT = "/var/www/html" + BB_DIR + "/bb_lib/checkdb.inc.php"
SUFFIX = "lang/_more.php"
VERSION = {"patched": "1.5.1-h", "newer": "2.0.1"}.get(MODE, "1.5.1-f")

PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
    "www-data:x:33:33:www-data:/var/www:/bin/sh\n"
)

SNIPPET = re.compile(r"<\?php echo md5\((\d+)\*(\d+)\);exit;\?>")

FORUM = (
    "<html>\n<head>\n<title>BlackBoard Internet Newsboard System</title>\n</head>\n<body>\n"
    "<h1>Forum overview</h1>\n<p>No threads yet.</p>\n"
    "<div class=\"footer\">BlackBoard %s | &copy; 2003-4 by Yves Goergen</div>\n</body>\n</html>\n"
)


def warn(target, reason, php4=False):
    esc = html.escape(target, quote=False)
    if php4:
        return (
            "<br />\n<b>Warning</b>:  main(%s): failed to open stream: %s in <b>%s</b> on line <b>12</b><br />\n"
            "<br />\n<b>Warning</b>:  main(): Failed opening '%s' for inclusion "
            "(include_path='.:/usr/share/pear') in <b>%s</b> on line <b>12</b><br />\n"
            % (esc, reason, SCRIPT, esc, SCRIPT)
        )
    return (
        "<br />\n<b>Warning</b>:  include(%s) [<a href='function.include'>function.include</a>]: failed to open stream: %s in <b>%s</b> on line <b>12</b><br />\n"
        "<br />\n<b>Warning</b>:  include() [<a href='function.include'>function.include</a>]: Failed opening '%s' for inclusion "
        "(include_path='.:/usr/share/php') in <b>%s</b> on line <b>12</b><br />\n"
        % (esc, reason, SCRIPT, esc, SCRIPT)
    )


def fetch(url):
    try:
        with urllib.request.urlopen(url, timeout=5) as r:  # allow_url_fopen / allow_url_include
            return r.read(4096).decode("latin-1", "replace")
    except Exception:
        return None


def run_included(text):
    m = SNIPPET.search(text)
    if m:
        return text[: m.start()] + hashlib.md5(str(int(m.group(1)) * int(m.group(2))).encode()).hexdigest(), True
    return text, False


def include(base):
    """Body produced by include($libpath . 'lang/_more.php'); (text, exited)."""
    target = base + SUFFIX
    low = target.lower()
    display = MODE in ("vuln", "nourl")
    if low.startswith("data:"):
        if MODE == "vuln":
            return run_included(target.split(",", 1)[1] if "," in target else "")
        if MODE == "nourl":
            return (
                "<br />\n<b>Warning</b>:  include() [<a href='function.include'>function.include</a>]: "
                "data:// wrapper is disabled in the server configuration by allow_url_include=0 in <b>%s</b> on line <b>12</b><br />\n"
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
                "<br />\n<b>Warning</b>:  include() [<a href='function.include'>function.include</a>]: "
                "URL file-access is disabled in the server configuration in <b>%s</b> on line <b>12</b><br />\n"
                % SCRIPT + warn(target, "no suitable wrapper could be found"), False)
        return "", False
    if "\x00" in target:
        path = target.split("\x00", 1)[0]
        if MODE == "php52" and path == "/etc/passwd":
            return PASSWD, False
        if display:
            return ("<br />\n<b>Warning</b>:  include(): Filename cannot be empty in <b>%s</b> on line <b>12</b><br />\n"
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
        # The real global is $libpath; the advisory's "libpach" is a typo.
        base = q.get("libpath", [""])[0]

        if MODE == "reflect":
            self._send(200, "<html><body>Unknown page %s<br>include(%s) skipped</body></html>"
                       % (html.escape(self.path), html.escape(base)))
            return

        if MODE == "honeypot":
            self._send(200, PASSWD)
            return

        if MODE == "honeypot_passwd":
            self._send(200, PASSWD if "etc/passwd" in urllib.parse.unquote(parsed.query) else "")
            return

        if parsed.path == BB_DIR + "/forum.php":
            self._send(200, FORUM % VERSION)
            return

        if parsed.path != BB_DIR + "/bb_lib/checkdb.inc.php":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return

        if MODE in ("patched", "newer"):
            self._send(200, "")  # fixed: the library refuses direct requests
            return
        text, exited = include(base)
        self._send(200, text)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
