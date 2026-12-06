#!/usr/bin/env python3
"""IceWarp Web Mail 5.5.1 (Merak / VisNetic Mail Server 8.3.0) mock —
accounts/inc/include.php and admin/inc/include.php lang_settings remote file
inclusion (CVE-2005-4556).

With register_globals on, include.php trusts the request's $language and
$lang_settings and includes $lang_settings[$language][1] followed by a fixed
language file name ("alang.html" for accounts/inc/include.php, the name the
public exploit request ends with; the mock uses "lang.html" for
admin/inc/include.php so a feed cannot rely on one fixed suffix).

ICEWARP_MODE:
  vuln        PHP >= 5.2, allow_url_include = On, display_errors = On: a data:
              URL runs its PHP code, an http:// URL is fetched and included,
              other values give the include() warnings.
  nourl       PHP >= 5.2 defaults (allow_url_include = Off): URL wrappers are
              refused with a warning quoting the value; nothing runs or is fetched.
  php4        PHP 4.3: no data: wrapper, http:// fetched (allow_url_fopen),
              warnings name the function "main(".
  php4silent  php4 with display_errors = Off: only the OOB fetch shows it.
  patched     fixed release: the language table is built by the script, the
              request's lang_settings is ignored, the built-in file is included.
  reflect     another application echoing the raw parameters (and a fake
              include( text) on every page, never with a file name appended.
ICEWARP_DIR: webmail folder (default /mail; "" = web root).
ICEWARP_ONLY: "admin" serves only admin/inc/include.php (accounts/ removed),
              to prove the admin sink and its other file name on their own.
"""
import hashlib
import html
import os
import re
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("ICEWARP_MODE", "patched")
BASE = os.environ.get("ICEWARP_DIR", "/mail").rstrip("/")
ROOT = "C:\\Program Files\\Merak\\html" + BASE.replace("/", "\\")
SCRIPTS = {
    BASE + "/accounts/inc/include.php": ("alang.html", ROOT + "\\accounts\\inc\\include.php"),
    BASE + "/admin/inc/include.php": ("lang.html", ROOT + "\\admin\\inc\\include.php"),
}

if os.environ.get("ICEWARP_ONLY") == "admin":
    del SCRIPTS[BASE + "/accounts/inc/include.php"]

SNIPPET = re.compile(r"<\?php echo md5\((\d+)\*(\d+)\);exit;\?>")


def warn(target, script, reason, display=True, php4=False):
    if not display:
        return ""
    esc = html.escape(target, quote=False)
    fn = "main" if php4 else "include"
    if php4:
        return (
            "<br />\n<b>Warning</b>:  main(%s): failed to open stream: %s in <b>%s</b> on line <b>9</b><br />\n"
            "<br />\n<b>Warning</b>:  main(): Failed opening '%s' for inclusion "
            "(include_path='.;C:\\php\\pear') in <b>%s</b> on line <b>9</b><br />\n"
            % (esc, reason, script, esc, script)
        )
    return (
        "<br />\n<b>Warning</b>:  %s(%s) [<a href='function.%s'>function.%s</a>]: failed to open stream: %s in <b>%s</b> on line <b>9</b><br />\n"
        "<br />\n<b>Warning</b>:  %s() [<a href='function.%s'>function.%s</a>]: Failed opening '%s' for inclusion "
        "(include_path='.;C:\\php\\pear') in <b>%s</b> on line <b>9</b><br />\n"
        % (fn, esc, fn, fn, reason, script, fn, fn, fn, esc, script)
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
        return text[: m.start()] + hashlib.md5(str(int(m.group(1)) * int(m.group(2))).encode()).hexdigest()
    return text


def include(target, script):
    low = target.lower()
    php4 = MODE.startswith("php4")
    display = MODE != "php4silent"
    if low.startswith("data:"):
        if MODE == "vuln":
            return run_included(target.split(",", 1)[1] if "," in target else "")
        if MODE == "nourl":
            return ("<br />\n<b>Warning</b>:  include() [<a href='function.include'>function.include</a>]: "
                    "data:// wrapper is disabled in the server configuration by allow_url_include=0 in <b>%s</b> on line <b>9</b><br />\n"
                    % script + warn(target, script, "no suitable wrapper could be found"))
        return warn(target, script, "No such file or directory", display, php4)
    if low.startswith(("http://", "https://", "ftp://")):
        if MODE in ("vuln", "php4", "php4silent"):
            body = fetch(target)
            if body is None:
                return warn(target, script, "HTTP request failed!", display, php4)
            return run_included(body)
        return ("<br />\n<b>Warning</b>:  include() [<a href='function.include'>function.include</a>]: "
                "URL file-access is disabled in the server configuration in <b>%s</b> on line <b>9</b><br />\n"
                % script + warn(target, script, "no suitable wrapper could be found"))
    return warn(target, script, "No such file or directory", display, php4)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode("latin-1", "replace")
        self.send_response(code)
        self.send_header("Server", "IceWarp WebMail 5.5.1")
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parsed = urllib.parse.urlsplit(self.path)
        q = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)

        if MODE == "reflect":
            vals = " ".join(html.escape(v[0]) for v in q.values())
            self._send(200, "<html><body>Unknown page %s<br>include(%s) skipped</body></html>"
                       % (html.escape(self.path), vals))
            return

        if parsed.path not in SCRIPTS:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        suffix, script = SCRIPTS[parsed.path]

        if MODE == "patched":
            # Fixed: $lang_settings is filled from the shipped language list.
            self._send(200, "")
            return

        language = q.get("language", ["0"])[0]
        value = q.get("lang_settings[%s][1]" % language, [""])[0]
        self._send(200, include(value + suffix, script))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
