#!/usr/bin/env python3
"""phpDocumentor 1.3.0 RC4 mock — register_globals file inclusion (CVE-2005-4593).

Real code, 1.3.0 RC4 / RC5 (pear/PhpDocumentor git, commit 7071abc):

  docbuilder/file_dialog.php, non-PEAR install — the includes run before
  $root_dir is set, so with register_globals On ?root_dir=<x> includes
  "<x>/phpDocumentor/common.inc.php":

      } else {
          include_once("$root_dir/phpDocumentor/common.inc.php");
          include_once("$root_dir/HTML_TreeMenu-1.1.2/TreeMenu.php");
          include_once("$root_dir/docbuilder/includes/utilities.php" );
          $root_dir = dirname(dirname(__FILE__));

  Documentation/tests/bug-559668.php (a parser test file shipped in the
  tarball):

      require_once $FORUM['LIB'] . '/classes/db/PearDb.php';
      require PEAR . 'test' . 'me';

  Fixed: file_dialog.php sets $root_dir first (commit ce81fcd, Feb 2006,
  1.3.0 final), the bug-559668.php line is commented out (commit 19c0539,
  1.4.0). docbuilder/top.php prints
  "<strong>docBuilder</strong> :: phpDocumentor v1.3.0RC4 Web Interface".

PD_MODE:
  vuln        register_globals On, PHP 5.2, allow_url_include On,
              magic_quotes_gpc Off, display_errors On: a data: URL runs its PHP
              code, an http:// URL is fetched and included, "../…%00" reads a
              file, other values give the include warnings.
  nourl       PHP 5.2 defaults: allow_url_include Off (URL wrappers refused
              with a warning quoting the value), magic_quotes_gpc On (a NUL
              byte becomes "\\0", no file read); warnings shown.
  lfi         PHP 5.2, allow_url_include Off, magic_quotes_gpc Off,
              display_errors Off: only the "../…%00" file read shows anything.
  php4silent  PHP 4.4, allow_url_fopen On, magic_quotes_gpc On,
              display_errors Off: only the fetch of an http:// URL shows it.
  patched     fixed code (1.4.0): the parameters are never read.
  blanket     a tarpit printing a passwd file on every request to both pages.
  honeypot    prints a passwd file when the parameter (cut at a NUL) ends in
              etc/passwd, whatever folders come before it.
  reflect     another application echoing the raw parameter (and a fake
              include_once( text) on every page.
PD_SINK:    both (default), file_dialog or bugtest — which page is vulnerable
            (the other one behaves as fixed).
PD_OB:      on (default) or off — output_buffering for the display_errors Off
            modes: off flushes the included file before the fatal error, so
            the page keeps a 200; on (or no output) gives the 500.
PD_OS:      linux (default, /etc/passwd) or windows (c:/windows/win.ini).
PD_DIR:     install folder (default /phpdocumentor).
"""
import hashlib
import html
import os
import posixpath
import re
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("PD_MODE", "patched")
SINK = os.environ.get("PD_SINK", "both")
OS = os.environ.get("PD_OS", "linux")
OB = os.environ.get("PD_OB", "on")
PD_DIR = os.environ.get("PD_DIR", "/phpdocumentor").rstrip("/")
ROOT = "c:/inetpub/wwwroot" if OS == "windows" else "/var/www"

# page -> (parameter, suffix, include function, line)
PAGES = {
    "/docbuilder/file_dialog.php": ("root_dir", "/phpDocumentor/common.inc.php", "include_once", 51),
    "/Documentation/tests/bug-559668.php": ("FORUM[LIB]", "/classes/db/PearDb.php", "require_once", 4),
}
VULN_PAGES = {
    "both": set(PAGES),
    "file_dialog": {"/docbuilder/file_dialog.php"},
    "bugtest": {"/Documentation/tests/bug-559668.php"},
}[SINK]

PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
    "www-data:x:33:33:www-data:/var/www:/bin/sh\n"
)
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[files]\r\n"
FILES = {"c:/windows/win.ini": WIN_INI} if OS == "windows" else {"/etc/passwd": PASSWD}

SNIPPET = re.compile(r"<\?php echo md5\((\d+)\*(\d+)\);exit;\?>")
TOP = ("<html><head><title>phpDocumentor Web Interface</title></head><body>"
       "<span class=\"title\"><strong>docBuilder</strong> :: phpDocumentor v1.3.0RC4 Web Interface</span>"
       "</body></html>")
DIALOG = ("<!DOCTYPE html PUBLIC \"-//W3C//DTD HTML 4.01 Transitional//EN\">\n"
          "<html><head><title>File Browser</title></head><body>"
          "<form name=\"dialog\"><select name=\"dir\"></select></form></body></html>")


def script(page):
    return ROOT + PD_DIR + page


def fatal_after(page):
    s = script(page)
    if page.endswith("file_dialog.php"):
        return ("<br />\n<b>Fatal error</b>:  Call to undefined function phpDocumentor_parse_ini_file() "
                "in <b>%s</b> on line <b>67</b><br />\n" % s)
    # require PEAR . 'test' . 'me';
    return ("<br />\n<b>Warning</b>:  require(PEARtestme) [<a href='function.require'>function.require</a>]: "
            "failed to open stream: No such file or directory in <b>%s</b> on line <b>5</b><br />\n"
            "<br />\n<b>Fatal error</b>:  require() [<a href='function.require'>function.require</a>]: "
            "Failed opening required 'PEARtestme' (include_path='.:/usr/share/php') in <b>%s</b> on line <b>5</b><br />\n"
            % (s, s))


def warn(page, target, reason, php4=False):
    """Warnings of a failed include; (text, fatal) — require_once failing is fatal."""
    _, _, fn, line = PAGES[page]
    s = script(page)
    esc = html.escape(target, quote=False)
    req = fn.startswith("require")
    if php4:
        first = "<br />\n<b>Warning</b>:  main(%s): failed to open stream: %s in <b>%s</b> on line <b>%d</b><br />\n" % (
            esc, reason, s, line)
        if req:
            return first + ("<br />\n<b>Fatal error</b>:  main(): Failed opening required '%s' "
                            "(include_path='.:/usr/share/pear') in <b>%s</b> on line <b>%d</b><br />\n" % (esc, s, line)), True
        return first + ("<br />\n<b>Warning</b>:  main(): Failed opening '%s' for inclusion "
                        "(include_path='.:/usr/share/pear') in <b>%s</b> on line <b>%d</b><br />\n" % (esc, s, line)), False
    dash = fn.replace("_", "-")
    first = ("<br />\n<b>Warning</b>:  %s(%s) [<a href='function.%s'>function.%s</a>]: "
             "failed to open stream: %s in <b>%s</b> on line <b>%d</b><br />\n" % (fn, esc, dash, dash, reason, s, line))
    if req:
        return first + ("<br />\n<b>Fatal error</b>:  %s() [<a href='function.require'>function.require</a>]: "
                        "Failed opening required '%s' (include_path='.:/usr/share/php') in <b>%s</b> on line <b>%d</b><br />\n"
                        % (fn, esc, s, line)), True
    return first + ("<br />\n<b>Warning</b>:  %s() [<a href='function.include'>function.include</a>]: "
                    "Failed opening '%s' for inclusion (include_path='.:/usr/share/php') in <b>%s</b> on line <b>%d</b><br />\n"
                    % (fn, esc, s, line)), False


def fetch(url):
    try:
        with urllib.request.urlopen(url, timeout=5) as r:
            return r.read(4096).decode("latin-1", "replace")
    except Exception:
        return None


def run_included(text):
    m = SNIPPET.search(text)
    if m:
        return text[: m.start()] + hashlib.md5(str(int(m.group(1)) * int(m.group(2))).encode()).hexdigest(), True
    return text, False


def local_file(page, path):
    p = path.replace("\\", "/")
    cwd = posixpath.dirname(script(page))
    if OS == "windows":
        low = p.lower()
        if low.startswith("c:"):
            low = low[2:]
        elif not low.startswith("/"):
            low = cwd[2:].lower() + "/" + low
        key = "c:" + posixpath.normpath("/" + low.lstrip("/"))
    else:
        if not p.startswith("/"):
            p = cwd + "/" + p
        key = posixpath.normpath("/" + p.lstrip("/"))
    return FILES.get(key)


def include(page, value):
    """Output of the vulnerable include; (text, stop) — stop: exit() or fatal error."""
    _, suffix, _, _ = PAGES[page]
    php4 = MODE == "php4silent"
    display = MODE in ("vuln", "nourl")
    if MODE in ("nourl", "php4silent"):  # magic_quotes_gpc
        value = value.replace("\\", "\\\\").replace("'", "\\'").replace('"', '\\"').replace("\0", "\\0")
    target = value + suffix
    low = target.lower()
    url_include = MODE == "vuln"
    if low.startswith("data:"):
        if url_include:
            return run_included(target.split(",", 1)[1] if "," in target else "")
        w, fatal = warn(page, target, "No such file or directory" if php4 else "no suitable wrapper could be found", php4)
        if php4:
            return (w if display else ""), fatal
        pre = ("<br />\n<b>Warning</b>:  %s() [<a href='function.include'>function.include</a>]: "
               "data:// wrapper is disabled in the server configuration by allow_url_include=0 in <b>%s</b> on line <b>%d</b><br />\n"
               % (PAGES[page][2], script(page), PAGES[page][3]))
        return (pre + w if display else ""), fatal
    if low.startswith(("http://", "https://", "ftp://")):
        if url_include or php4:
            body = fetch(target)
            if body is not None:
                return run_included(body)
            w, fatal = warn(page, target, "HTTP request failed!", php4)
            return (w if display else ""), fatal
        w, fatal = warn(page, target, "no suitable wrapper could be found")
        pre = ("<br />\n<b>Warning</b>:  %s() [<a href='function.include'>function.include</a>]: "
               "URL file-access is disabled in the server configuration in <b>%s</b> on line <b>%d</b><br />\n"
               % (PAGES[page][2], script(page), PAGES[page][3]))
        return (pre + w if display else ""), fatal
    # PHP < 5.3.4: the C string ends at a NUL byte.
    content = local_file(page, target.split("\0")[0])
    if content is not None:
        return content, False
    w, fatal = warn(page, target.replace("\0", ""), "No such file or directory", php4)
    return (w if display else ""), fatal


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

    def _fixed(self, page):
        if page.endswith("file_dialog.php"):
            self._send(200, DIALOG)
        elif MODE in ("lfi", "php4silent"):
            self._send(500, "")
        else:
            self._send(200, fatal_after(page))

    def do_GET(self):
        parsed = urllib.parse.urlsplit(self.path)
        q = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)

        if MODE == "reflect":
            raw = " ".join(v[0] for v in q.values())
            self._send(200, "<html><body>Unknown page %s<br>include_once(%s) skipped</body></html>"
                       % (html.escape(self.path), html.escape(raw)))
            return

        if parsed.path == PD_DIR + "/docbuilder/top.php":
            self._send(200, TOP)
            return
        page = parsed.path[len(PD_DIR):] if parsed.path.startswith(PD_DIR + "/") else None
        if page not in PAGES:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        param = PAGES[page][0]
        value = q.get(param, [""])[0]

        if MODE == "blanket":
            self._send(200, PASSWD + fatal_after(page))
            return
        if MODE == "honeypot":
            body = PASSWD if value.split("\0")[0].endswith("etc/passwd") else ""
            self._send(200, body + fatal_after(page))
            return
        if MODE == "patched" or page not in VULN_PAGES:
            self._fixed(page)
            return

        text, stop = include(page, value)
        display = MODE in ("vuln", "nourl")
        if stop and text and not display:
            # exit() after the included code, or a fatal error after output.
            self._send(200, text)
            return
        if stop and display:
            self._send(200, text)
            return
        if display:
            self._send(200, text + fatal_after(page))
        else:
            # display_errors Off: the page dies on a fatal error later (an empty
            # 500, PHP >= 5.2.4) after any output already flushed.
            self._send(200 if (OB == "off" and text) else 500, text)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
