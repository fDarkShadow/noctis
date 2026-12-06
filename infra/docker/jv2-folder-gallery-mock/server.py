#!/usr/bin/env python3
"""JV2 Folder Gallery 3.1 mock — gallery/gallery.php lang_file file inclusion (CVE-2010-2127).

Code as quoted by the advisory (exploit-db 12688, gallery/gallery.php, line 113,
register_globals):

    include ($lang_file);

JV2_MODE:
  vuln        PHP >= 5.2, allow_url_include = On, display_errors = On: a data:
              URL runs its PHP code, an http:// URL is fetched and included,
              other values give the include() warnings.
  nourl       PHP >= 5.2 defaults (allow_url_include = Off): URL wrappers are
              refused with warnings quoting the value; nothing runs or is fetched.
  php4        PHP 4.3: no data: wrapper, http:// fetched (allow_url_fopen),
              warnings name the function "main(".
  php4silent  php4 with display_errors = Off: only the OOB fetch shows it.
  php8        PHP 8 (register_globals emulated): "include(x): Failed to open
              stream" warnings, URL wrappers off.
  patched     register_globals Off: lang_file is ignored, the gallery's own
              language file is included and the page renders normally.
  reflect     another application echoing the raw parameter (with a fake
              include( text) on every page, never with a stream error.
JV2_DIR: install folder (default /gallery).
"""
import hashlib
import html
import os
import re
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("JV2_MODE", "patched")
JV2_DIR = os.environ.get("JV2_DIR", "/gallery").rstrip("/")
SCRIPT = "/var/www" + (JV2_DIR or "") + "/gallery/gallery.php"

HEAD = (
    "<html>\n<head>\n<title>Folder Gallery</title>\n"
    "<link rel=\"stylesheet\" type=\"text/css\" href=\"theme/default/style.css\">\n"
    "</head>\n<body>\n<div class=\"gallery\">\n"
)
TAIL = "<div class=\"footer\">JV2 Folder Gallery 3.1</div>\n</div>\n</body>\n</html>\n"

SNIPPET = re.compile(r"<\?php echo md5\((\d+)\*(\d+)\);exit;\?>")


def warnings(target, reason, display=True, php=5):
    if not display:
        return ""
    esc = html.escape(target, quote=False)
    if php == 4:
        return (
            "<br />\n<b>Warning</b>:  main(%s): failed to open stream: %s in <b>%s</b> on line <b>113</b><br />\n"
            "<br />\n<b>Warning</b>:  main(): Failed opening '%s' for inclusion "
            "(include_path='.:/usr/share/pear') in <b>%s</b> on line <b>113</b><br />\n"
            % (esc, reason, SCRIPT, esc, SCRIPT)
        )
    if php == 8:
        return (
            "<br />\n<b>Warning</b>:  include(%s): Failed to open stream: %s in <b>%s</b> on line <b>113</b><br />\n"
            "<br />\n<b>Warning</b>:  include(): Failed opening '%s' for inclusion "
            "(include_path='.:/usr/share/php') in <b>%s</b> on line <b>113</b><br />\n"
            % (esc, reason, SCRIPT, esc, SCRIPT)
        )
    return (
        "<br />\n<b>Warning</b>:  include(%s) [<a href='function.include'>function.include</a>]: "
        "failed to open stream: %s in <b>%s</b> on line <b>113</b><br />\n"
        "<br />\n<b>Warning</b>:  include() [<a href='function.include'>function.include</a>]: "
        "Failed opening '%s' for inclusion (include_path='.:/usr/share/php') in <b>%s</b> on line <b>113</b><br />\n"
        % (esc, reason, SCRIPT, esc, SCRIPT)
    )


def fetch(url):
    try:
        with urllib.request.urlopen(url, timeout=5) as r:  # allow_url_fopen / allow_url_include
            return r.read(4096).decode("latin-1", "replace")
    except Exception:
        return None


def run_included(text):
    """(output, stop): what PHP prints when it includes `text`."""
    m = SNIPPET.search(text)
    if m:
        return text[: m.start()] + hashlib.md5(str(int(m.group(1)) * int(m.group(2))).encode()).hexdigest(), True
    return text, False


def include(target):
    """(output of the include, whether the script exited)."""
    low = target.lower()
    php = 4 if MODE.startswith("php4") else 8 if MODE == "php8" else 5
    display = MODE != "php4silent"
    if low.startswith("data:"):
        if MODE == "vuln":
            return run_included(urllib.parse.unquote(target.split(",", 1)[1]) if "," in target else "")
        if MODE in ("nourl", "php8"):
            return (
                "<br />\n<b>Warning</b>:  include(): data:// wrapper is disabled in the server "
                "configuration by allow_url_include=0 in <b>%s</b> on line <b>113</b><br />\n" % SCRIPT
                + warnings(target, "no suitable wrapper could be found", php=php)), False
        return warnings(target, "No such file or directory", display, php), False
    if low.startswith(("http://", "https://", "ftp://")):
        if MODE in ("vuln", "php4", "php4silent"):
            body = fetch(target)
            if body is None:
                return warnings(target, "HTTP request failed!", display, php), False
            out, stop = run_included(body)
            return (out if display else ""), stop
        return (
            "<br />\n<b>Warning</b>:  include(): URL file-access is disabled in the server "
            "configuration in <b>%s</b> on line <b>113</b><br />\n" % SCRIPT
            + warnings(target, "no suitable wrapper could be found", php=php)), False
    return warnings(target, "No such file or directory", display, php), False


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
        lang_file = q.get("lang_file", [""])[0]

        if MODE == "reflect":
            self._send(200, "<html><body>Unknown page %s<br>include(%s) skipped</body></html>"
                       % (html.escape(self.path), html.escape(lang_file)))
            return

        if parsed.path != JV2_DIR + "/gallery/gallery.php":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return

        if MODE == "patched":
            self._send(200, HEAD + TAIL)
            return
        out, stop = include(lang_file)
        self._send(200, HEAD + out + ("" if stop else TAIL))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
