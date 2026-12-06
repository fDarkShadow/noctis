#!/usr/bin/env python3
"""ezContents mock — module.php link remote file inclusion (CVE-2004-0070).

Real code, ezContents 1.4.0 module.php (register_globals On):

    require_once ("include/config.php");
    require_once ("include/session.php");
    ...
    ?><table ...><tr><td ...><?
    include($link);

The fixed 2.0.3 module.php refuses URL schemes before a local include:

    $HTTP_GET_VARS["link"] = str_replace('../', '', $HTTP_GET_VARS["link"]);
    ...
    if (isExternalLink ($HTTP_GET_VARS["link"])) {
        ECHO 'Remote Code Execution Patch Installed on this implementation of ezContents';
    } else {
        include($GLOBALS["rootdp"].$HTTP_GET_VARS["link"]);     // rootdp = './'
    }

isExternalLink() matches http:, https:, file:, ftp:, gopher:, mailto:, news:,
telnet: and wais: — not data:, but "./data:…" is a local path, so nothing runs.

EZC_MODE:
  vuln        1.4.0 on PHP 5.2, allow_url_include On, display_errors On: a
              data: URL runs its PHP code, an http:// URL is fetched and
              included, other values give include() warnings.
  php4        1.4.0 on PHP 4.3 (no data: wrapper), allow_url_fopen On,
              display_errors On: an http:// URL is fetched; the include
              warnings name the value ("main(…)").
  nourl       1.4.0 on PHP 5.2 defaults (allow_url_include Off), warnings
              shown: URL wrappers refused with a warning quoting the value.
  php4silent  1.4.0 on PHP 4.4, allow_url_fopen On, display_errors Off: only
              the fetch of an http:// URL shows it.
  patched     2.0.3: URL schemes refused, anything else included from "./".
  reflect     another application echoing the raw parameter (and a fake
              "Failed opening" text) on every page.
EZC_DIR:      install folder (default: the web root).
"""
import hashlib
import html
import os
import re
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("EZC_MODE", "patched")
EZC_DIR = os.environ.get("EZC_DIR", "").rstrip("/")
SCRIPT = "/var/www/html" + EZC_DIR + "/module.php"

SNIPPET = re.compile(r"<\?php echo md5\((\d+)\*(\d+)\);exit;\?>")
HEAD = ("<html><head><title>ezContents</title></head><body>"
        "<table border=\"0\" cellspacing=\"5\" cellpadding=\"0\" width=\"100%\" height=\"100%\">"
        "<tr><td width=\"100%\" height=\"100%\" align=\"center\" valign=\"top\">")
FOOT = "</td></tr></table></body></html>"
PATCH_MSG = "Remote Code Execution Patch Installed on this implementation of ezContents"
EXTERNAL = ("http:", "https:", "file:", "ftp:", "gopher:", "mailto:", "news:", "telnet:", "wais:")


def warn(target, reason, php4):
    esc = html.escape(target, quote=False)
    if php4:
        return (
            "<br />\n<b>Warning</b>:  main(%s): failed to open stream: %s in <b>%s</b> on line <b>29</b><br />\n"
            "<br />\n<b>Warning</b>:  main(): Failed opening '%s' for inclusion "
            "(include_path='.:/usr/share/pear') in <b>%s</b> on line <b>29</b><br />\n"
            % (esc, reason, SCRIPT, esc, SCRIPT))
    return (
        "<br />\n<b>Warning</b>:  include(%s) [<a href='function.include'>function.include</a>]: "
        "failed to open stream: %s in <b>%s</b> on line <b>29</b><br />\n"
        "<br />\n<b>Warning</b>:  include() [<a href='function.include'>function.include</a>]: "
        "Failed opening '%s' for inclusion (include_path='.:/usr/share/php') in <b>%s</b> on line <b>29</b><br />\n"
        % (esc, reason, SCRIPT, esc, SCRIPT))


def fetch(url):
    try:
        with urllib.request.urlopen(url, timeout=5) as r:
            return r.read(4096).decode("latin-1", "replace")
    except Exception:
        return None


def run_included(text):
    """(output, exited) of included PHP text — only the probe snippet is understood."""
    m = SNIPPET.search(text)
    if m:
        return text[: m.start()] + hashlib.md5(str(int(m.group(1)) * int(m.group(2))).encode()).hexdigest(), True
    return text, False


def include_vuln(link):
    """Output of include($link); in 1.4.0 — (text, exited)."""
    php4 = MODE in ("php4", "php4silent")
    display = MODE != "php4silent"
    low = link.lower()
    if low.startswith("data:"):
        if MODE == "vuln":
            return run_included(link.split(",", 1)[1] if "," in link else "")
        if not display:
            return "", False
        if php4:  # no data: wrapper before PHP 5.2: a local file name
            return warn(link, "No such file or directory", True), False
        return ("<br />\n<b>Warning</b>:  include() [<a href='function.include'>function.include</a>]: "
                "data:// wrapper is disabled in the server configuration by allow_url_include=0 in <b>%s</b> on line <b>29</b><br />\n"
                % SCRIPT + warn(link, "no suitable wrapper could be found", False)), False
    if low.startswith(("http://", "https://", "ftp://")):
        if MODE in ("vuln", "php4", "php4silent"):
            body = fetch(link)
            if body is None:
                return (warn(link, "HTTP request failed!", php4) if display else ""), False
            return run_included(body)
        return ("<br />\n<b>Warning</b>:  include() [<a href='function.include'>function.include</a>]: "
                "URL file-access is disabled in the server configuration in <b>%s</b> on line <b>29</b><br />\n"
                % SCRIPT + warn(link, "no suitable wrapper could be found", False)), False
    return (warn(link, "No such file or directory", php4) if display else ""), False


def include_patched(link):
    link = link.replace("../", "")
    if link.lower().startswith(EXTERNAL):
        return PATCH_MSG
    return warn("./" + link, "No such file or directory", False)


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
        link = q.get("link", [""])[0]

        if MODE == "reflect":
            self._send(200, "<html><body>Unknown page %s<br>Failed opening '%s' skipped</body></html>"
                       % (html.escape(self.path), html.escape(link)))
            return
        if parsed.path in (EZC_DIR + "/", EZC_DIR + "/index.php"):
            self._send(200, HEAD + "<b>Welcome to ezContents</b>" + FOOT)
            return
        if parsed.path != EZC_DIR + "/module.php":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return

        if MODE == "patched":
            self._send(200, HEAD + include_patched(link) + FOOT)
            return
        text, exited = include_vuln(link)
        self._send(200, HEAD + text if exited else HEAD + text + FOOT)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
