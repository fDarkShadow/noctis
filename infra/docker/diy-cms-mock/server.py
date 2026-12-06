#!/usr/bin/env python3
"""DiY-CMS 1.0 mock — remote file inclusions (CVE-2010-3206).

The 1.0 release is no longer published, so the three sinks follow the advisory
(exploit-db 14822, register_globals): the request parameter reaches include()
as the start of the included path. The suffix each sink appends is a mock
choice, to exercise the scanner's suffix handling:

    modules/guestbook/blocks/control.block.php   include($lang . ".lang.php");
    index.php                                    include($main_module . "/main_index.php");
    includes/general.functions.php               require_once($getFile);

DIY_MODE:
  vuln        PHP >= 5.2, allow_url_include = On, display_errors = On: a data:
              URL runs its PHP code, an http:// URL is fetched and included,
              other values give the include() warnings.
  nourl       PHP >= 5.2 defaults (allow_url_include = Off): URL wrappers are
              refused with warnings quoting the value; nothing runs or is fetched.
  php4        PHP 4.3: no data: wrapper, http:// fetched (allow_url_fopen),
              warnings name the function "main(".
  php4silent  php4 with display_errors = Off: only the OOB fetch shows it.
  version     DiY-CMS 1.0 with register_globals Off: the parameters are
              ignored, only the home page version is left.
  patched     DiY-CMS 1.1: blocks refuse direct access, index.php reads the
              main module from its settings, the footer says 1.1.
  reflect     another application echoing the raw parameters (with a fake
              include( text) on every page, never with a stream error.
DIY_DIR:   install folder (default /diycms/diy).
DIY_SINKS: comma list of active sinks among lang, main, getfile (default all).
"""
import hashlib
import html
import os
import re
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("DIY_MODE", "patched")
DIY_DIR = os.environ.get("DIY_DIR", "/diycms/diy").rstrip("/")
SINKS = set(s.strip() for s in os.environ.get("DIY_SINKS", "lang,main,getfile").split(","))
ROOT = "/var/www" + DIY_DIR

# path -> (sink name, parameter, suffix, function, file, line)
PAGES = {
    "/modules/guestbook/blocks/control.block.php": ("lang", "lang", ".lang.php", "include", "modules/guestbook/blocks/control.block.php", 3),
    "/index.php": ("main", "main_module", "/main_index.php", "include", "index.php", 41),
    "/includes/general.functions.php": ("getfile", "getFile", "", "require_once", "includes/general.functions.php", 12),
}

VERSION = "1.1" if MODE == "patched" else "1.0"
HOME = (
    "<html dir=\"ltr\">\n<head>\n<title>Welcome - Do It Yourself CMS - Using DiY-CMS</title>\n"
    "<meta http-equiv=\"Content-Type\" content=\"text/html; charset=utf-8\">\n</head>\n<body>\n"
    "<div id=\"main\">Welcome to your new site.</div>\n"
)
FOOT = "<div id=\"footer\">Powered by <a href=\"http://www.diy-cms.com\">DiY-CMS %s</a></div>\n</body>\n</html>\n" % VERSION

SNIPPET = re.compile(r"<\?php echo md5\((\d+)\*(\d+)\);exit;\?>")


def warnings(func, target, reason, script, line, display=True, php=5):
    if not display:
        return ""
    esc = html.escape(target, quote=False)
    script = ROOT + "/" + script
    req = "required " if func.startswith("require") else ""
    if php == 4:
        return (
            "<br />\n<b>Warning</b>:  main(%s): failed to open stream: %s in <b>%s</b> on line <b>%d</b><br />\n"
            "<br />\n<b>%s</b>:  main(): Failed opening %s'%s' for inclusion "
            "(include_path='.:/usr/share/pear') in <b>%s</b> on line <b>%d</b><br />\n"
            % (esc, reason, script, line, "Fatal error" if req else "Warning", req, esc, script, line)
        )
    return (
        "<br />\n<b>Warning</b>:  %s(%s) [<a href='function.%s'>function.%s</a>]: "
        "failed to open stream: %s in <b>%s</b> on line <b>%d</b><br />\n"
        "<br />\n<b>%s</b>:  %s() [<a href='function.%s'>function.%s</a>]: "
        "Failed opening %s'%s' for inclusion (include_path='.:/usr/share/php') in <b>%s</b> on line <b>%d</b><br />\n"
        % (func, esc, func, func, reason, script, line,
           "Fatal error" if req else "Warning", func, func, func, req, esc, script, line)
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


def include(func, target, script, line):
    """(output of the include, whether the script stopped)."""
    low = target.lower()
    php = 4 if MODE.startswith("php4") else 5
    display = MODE != "php4silent"
    fatal = func.startswith("require")
    if low.startswith("data:"):
        if MODE == "vuln":
            return run_included(urllib.parse.unquote(target.split(",", 1)[1]) if "," in target else "")
        if MODE == "nourl":
            return (
                "<br />\n<b>Warning</b>:  %s(): data:// wrapper is disabled in the server "
                "configuration by allow_url_include=0 in <b>%s/%s</b> on line <b>%d</b><br />\n" % (func, ROOT, script, line)
                + warnings(func, target, "no suitable wrapper could be found", script, line)), fatal
        return warnings(func, target, "No such file or directory", script, line, display, php), fatal
    if low.startswith(("http://", "https://", "ftp://")):
        if MODE in ("vuln", "php4", "php4silent"):
            body = fetch(target)
            if body is None:
                return warnings(func, target, "HTTP request failed!", script, line, display, php), fatal
            out, stop = run_included(body)
            return (out if display else ""), stop
        return (
            "<br />\n<b>Warning</b>:  %s(): URL file-access is disabled in the server "
            "configuration in <b>%s/%s</b> on line <b>%d</b><br />\n" % (func, ROOT, script, line)
            + warnings(func, target, "no suitable wrapper could be found", script, line, php=php)), fatal
    return warnings(func, target, "No such file or directory", script, line, display, php), fatal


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

        if MODE == "reflect":
            vals = " ".join(html.escape(v[0]) for v in q.values())
            self._send(200, "<html><body>Unknown page %s<br>include(%s) skipped</body></html>"
                       % (html.escape(self.path), vals))
            return

        path = parsed.path
        if path == DIY_DIR + "/" or (DIY_DIR and path == DIY_DIR):
            path = DIY_DIR + "/index.php"
        if not path.startswith(DIY_DIR + "/") or path[len(DIY_DIR):] not in PAGES:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        sink, param, suffix, func, script, line = PAGES[path[len(DIY_DIR):]]

        injected = sink in SINKS and param in q and MODE not in ("version", "patched")
        if sink == "lang":
            if MODE == "patched":
                self._send(200, "<center><h3>You are not allowed to access this file directly</h3></center>")
                return
            if not injected:
                self._send(200, "")
                return
            out, _ = include(func, q[param][0] + suffix, script, line)
            self._send(200, out)
            return
        if sink == "getfile":
            if not injected:
                self._send(200, "")
                return
            out, _ = include(func, q[param][0] + suffix, script, line)
            self._send(200, out)
            return
        # index.php
        if not injected:
            self._send(200, HOME + FOOT)
            return
        out, stop = include(func, q[param][0] + suffix, script, line)
        self._send(200, HOME + out + ("" if stop else FOOT))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
