#!/usr/bin/env python3
"""V-webmail 1.6.4 mock — CONFIG[pear_dir] / CONFIG[includes] file inclusion
(CVE-2006-2666, CVE-2008-6840).

Real code (V-webmail 1.6.4 tarball), library files under <install>/includes/:

    includes/mailaccess/pop3.php, line 10:
        require_once($CONFIG['pear_dir'] . 'Net/POP3.php');
    includes/prepend.php:
        if (file_exists('local.config.php')) { include('local.config.php'); }
        include_once($CONFIG['includes'] . 'common.php');
        include_once($CONFIG['includes'] . 'auth.php');
        ...

With register_globals on, a direct request sets $CONFIG from the query string.
<install>/htdocs/login.php carries "<title>V-webmail 1.6.4</title>".

VW_MODE:
  vuln         PHP >= 5.2, register_globals = On, allow_url_include = On,
               display_errors = On: a data: URL runs its PHP code, an http://
               URL is fetched and included, other values give include errors.
  nourl        register_globals = On, PHP >= 5.2 defaults (allow_url_include
               = Off): URL wrappers refused, the error quotes the value.
  prependonly  vuln, but includes/mailaccess/pop3.php was removed (404): only
               the prepend.php sink (CVE-2008-6840) is left.
  php4silent   PHP 4.3, register_globals = On, display_errors = Off: nothing in
               the reply, only the fetch of an http:// value shows it.
  patched      register_globals = Off (PHP >= 5.4 or hardened php.ini): the
               query string never reaches $CONFIG, so the files include their
               bare suffix and fail with the usual errors.
  reflect      another application echoing the raw query string (with fake
               "require_once(" text) on every page: nothing is included.
VW_DIR: install folder (default /v-webmail).
"""
import hashlib
import html
import os
import re
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("VW_MODE", "patched")
VW_DIR = os.environ.get("VW_DIR", "/v-webmail").rstrip("/")
ROOT = "/var/www/html" + VW_DIR

LOGIN = (
    "<html><head><title>V-webmail 1.6.4</title></head>\n"
    "<body><form method=\"post\" action=\"login.php\">Username <input name=\"username\">"
    " Password <input type=\"password\" name=\"password\"></form></body></html>\n"
)

SNIPPET = re.compile(r"<\?php echo md5\((\d+)\*(\d+)\);exit;\?>")

# file → (parameter, suffix, function, line)
SINKS = {
    "/includes/mailaccess/pop3.php": ("pear_dir", "Net/POP3.php", "require_once", 10),
    "/includes/prepend.php": ("includes", "common.php", "include_once", 31),
}


def errors(fn, target, reason, script, line, php4=False):
    esc = html.escape(target, quote=False)
    if php4:
        if fn.startswith("require"):
            return (
                "<br />\n<b>Warning</b>:  main(%s): failed to open stream: %s in <b>%s</b> on line <b>%d</b><br />\n"
                "<br />\n<b>Fatal error</b>:  main(): Failed opening required '%s' "
                "(include_path='.:/usr/share/pear') in <b>%s</b> on line <b>%d</b><br />\n"
                % (esc, reason, script, line, esc, script, line))
        return (
            "<br />\n<b>Warning</b>:  main(%s): failed to open stream: %s in <b>%s</b> on line <b>%d</b><br />\n"
            "<br />\n<b>Warning</b>:  main(): Failed opening '%s' for inclusion "
            "(include_path='.:/usr/share/pear') in <b>%s</b> on line <b>%d</b><br />\n"
            % (esc, reason, script, line, esc, script, line))
    first = ("<br />\n<b>Warning</b>:  %s(%s) [<a href='function.%s'>function.%s</a>]: "
             "failed to open stream: %s in <b>%s</b> on line <b>%d</b><br />\n"
             % (fn, esc, fn.replace("_", "-"), fn.replace("_", "-"), reason, script, line))
    if fn.startswith("require"):
        return first + (
            "<br />\n<b>Fatal error</b>:  %s() [<a href='function.require'>function.require</a>]: "
            "Failed opening required '%s' (include_path='.:/usr/share/php') in <b>%s</b> on line <b>%d</b><br />\n"
            % (fn, esc, script, line))
    return first + (
        "<br />\n<b>Warning</b>:  %s() [<a href='function.include'>function.include</a>]: "
        "Failed opening '%s' for inclusion (include_path='.:/usr/share/php') in <b>%s</b> on line <b>%d</b><br />\n"
        % (fn, esc, script, line))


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


def include(value, suffix, fn, script, line):
    """Body produced by fn($CONFIG[x] . suffix); returns (text, stopped)."""
    target = value + suffix
    low = target.lower()
    fatal = fn.startswith("require")
    if MODE == "php4silent":
        if low.startswith(("http://", "https://", "ftp://")):
            body = fetch(target)
            if body is not None:
                return run_included(body)
        return "", fatal
    if low.startswith("data:"):
        if MODE in ("vuln", "prependonly"):
            payload = target.split(",", 1)[1] if "," in target else ""
            return run_included(payload)
        if MODE == "nourl":
            return ("<br />\n<b>Warning</b>:  %s() [<a href='function.%s'>function.%s</a>]: "
                    "data:// wrapper is disabled in the server configuration by allow_url_include=0 in <b>%s</b> on line <b>%d</b><br />\n"
                    % (fn, fn.replace("_", "-"), fn.replace("_", "-"), script, line)
                    + errors(fn, target, "no suitable wrapper could be found", script, line)), fatal
    if low.startswith(("http://", "https://", "ftp://")):
        if MODE in ("vuln", "prependonly"):
            body = fetch(target)
            if body is None:
                return errors(fn, target, "HTTP request failed!", script, line), fatal
            return run_included(body)
        return ("<br />\n<b>Warning</b>:  %s() [<a href='function.%s'>function.%s</a>]: "
                "URL file-access is disabled in the server configuration in <b>%s</b> on line <b>%d</b><br />\n"
                % (fn, fn, fn, script, line)
                + errors(fn, target, "no suitable wrapper could be found", script, line)), fatal
    return errors(fn, target, "No such file or directory", script, line), fatal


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
            raw = urllib.parse.unquote(parsed.query)
            self._send(200, "<html><body>Unknown request %s<br>require_once(%s) skipped</body></html>"
                       % (html.escape(raw), html.escape(raw)))
            return

        path = parsed.path
        if path.startswith("//"):
            path = path[1:]
        if path == VW_DIR + "/htdocs/login.php":
            self._send(200, LOGIN)
            return

        rel = path[len(VW_DIR):] if path.startswith(VW_DIR + "/") else None
        if rel not in SINKS or (MODE == "prependonly" and rel == "/includes/mailaccess/pop3.php"):
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return

        param, suffix, fn, line = SINKS[rel]
        script = ROOT + rel
        # register_globals = Off: $CONFIG stays unset, the bare suffix is included.
        value = "" if MODE == "patched" else q.get("CONFIG[%s]" % param, [""])[0]
        text, stopped = include(value, suffix, fn, script, line)
        if not stopped and rel == "/includes/mailaccess/pop3.php" and MODE != "php4silent":
            text += ("<br />\n<b>Fatal error</b>:  Class 'mailaccess' not found in <b>%s</b> on line <b>12</b><br />\n"
                     % script)
        self._send(200, text)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
