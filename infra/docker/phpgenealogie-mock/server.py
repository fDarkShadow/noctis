#!/usr/bin/env python3
"""PHPGenealogie 2.0 mock — CoupleDB.php DataDirectory file inclusion (CVE-2009-3541).

Real code (genealogie_sql/CoupleDB.php, register_globals):

    include 'Cookies.php';
    CreateCookie('PHPGenFocusPersonId',$FocusPerson, time()+3600, $NoCookie);
    include 'BibliothequeJavascript.php';
    IF ($Parametre!='OK') {
       include $DataDirectory.'/BaseParametres.php';
       }
    if ($UseSQL!='checked') {
       echo 'DO NOT USE Without SQL';
       exit;
       }

PG_MODE:
  vuln        PHP >= 5.2, allow_url_include = On, display_errors = On: a data:
              URL runs its PHP code, an http:// URL is fetched and included,
              other values give the include() warnings.
  nourl       PHP >= 5.2 defaults (allow_url_include = Off): URL wrappers are
              refused with a warning quoting the value; nothing runs or is fetched.
  php4        PHP 4.3: no data: wrapper, http:// fetched (allow_url_fopen),
              warnings name the function "main(".
  php4silent  php4 with display_errors = Off: only the OOB fetch shows it.
  patched     hardened copy: DataDirectory must be an existing data folder,
              anything else gets a plain error page, nothing is included.
  reflect     another application echoing the raw parameter (and a fake
              include( text) on every page: no include of "<value>/BaseParametres.php".
PG_DIR: install folder (default /genealogie_sql).
"""
import hashlib
import html
import os
import re
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("PG_MODE", "patched")
PG_DIR = os.environ.get("PG_DIR", "/genealogie_sql").rstrip("/")
SCRIPT = "/var/www" + (PG_DIR or "") + "/CoupleDB.php"

HEAD = (
    "<html><head><title>PHPGenealogie</title>\n"
    '<script language="JavaScript">function PopUp(u){window.open(u);}</script>\n'
    "</head>\n"
)

SNIPPET = re.compile(r"<\?php echo md5\((\d+)\*(\d+)\);exit;\?>")


def warn(fn, target, reason, display=True, php4=False):
    if not display:
        return ""
    esc = html.escape(target, quote=False)
    if php4:
        return (
            "<br />\n<b>Warning</b>:  main(%s): failed to open stream: %s in <b>%s</b> on line <b>14</b><br />\n"
            "<br />\n<b>Warning</b>:  main(): Failed opening '%s' for inclusion "
            "(include_path='.:/usr/share/pear') in <b>%s</b> on line <b>14</b><br />\n"
            % (esc, reason, SCRIPT, esc, SCRIPT)
        )
    return (
        "<br />\n<b>Warning</b>:  %s(%s) [<a href='function.%s'>function.%s</a>]: failed to open stream: %s in <b>%s</b> on line <b>14</b><br />\n"
        "<br />\n<b>Warning</b>:  %s() [<a href='function.%s'>function.%s</a>]: Failed opening '%s' for inclusion "
        "(include_path='.:/usr/share/php') in <b>%s</b> on line <b>14</b><br />\n"
        % (fn, esc, fn, fn, reason, SCRIPT, fn, fn, fn, esc, SCRIPT)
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
        out = text[: m.start()]
        return out + hashlib.md5(str(int(m.group(1)) * int(m.group(2))).encode()).hexdigest(), True
    return text, False


def include(dd):
    """Body produced by `include $DataDirectory.'/BaseParametres.php'`; (text, exited)."""
    target = dd + "/BaseParametres.php"
    low = target.lower()
    php4 = MODE.startswith("php4")
    display = MODE != "php4silent"
    if low.startswith("data:"):
        if MODE == "vuln":
            payload = target.split(",", 1)[1] if "," in target else ""
            return run_included(payload)
        if MODE == "nourl":
            return (
                "<br />\n<b>Warning</b>:  include() [<a href='function.include'>function.include</a>]: "
                "data:// wrapper is disabled in the server configuration by allow_url_include=0 in <b>%s</b> on line <b>14</b><br />\n"
                % SCRIPT + warn("include", target, "no suitable wrapper could be found"), False)
        return warn("include", target, "No such file or directory", display, php4), False
    if low.startswith(("http://", "https://", "ftp://")):
        if MODE in ("vuln", "php4", "php4silent"):
            body = fetch(target)
            if body is None:
                return warn("include", target, "HTTP request failed!", display, php4), False
            return run_included(body)
        return (
            "<br />\n<b>Warning</b>:  include() [<a href='function.include'>function.include</a>]: "
            "URL file-access is disabled in the server configuration in <b>%s</b> on line <b>14</b><br />\n"
            % SCRIPT + warn("include", target, "no suitable wrapper could be found"), False)
    return warn("include", target, "No such file or directory", display, php4), False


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
        dd = q.get("DataDirectory", [""])[0]
        param = q.get("Parametre", [""])[0]

        if MODE == "reflect":
            # Echoes the raw value, even with a fake include( prefix — never
            # with "/BaseParametres.php" appended, and never runs it.
            self._send(200, "<html><body>Unknown page %s<br>include(%s) skipped</body></html>"
                       % (html.escape(self.path), html.escape(dd)))
            return

        if parsed.path != PG_DIR + "/CoupleDB.php":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return

        if MODE == "patched":
            if not re.fullmatch(r"data/[A-Za-z0-9_]+", dd):
                self._send(200, HEAD + "<body>Repertoire de donnees invalide</body></html>")
                return
            self._send(200, HEAD + "<body>DO NOT USE Without SQL</body></html>")
            return

        out = HEAD
        if param != "OK":
            text, exited = include(dd)
            out += text
            if exited:
                self._send(200, out)
                return
        out += "DO NOT USE Without SQL"
        self._send(200, out)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
