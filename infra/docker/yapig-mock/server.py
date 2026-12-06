#!/usr/bin/env python3
"""YaPiG (Yet Another PHP Image Gallery) mock — last_gallery.php YAPIG_PATH
file inclusion (CVE-2005-1882) and the "Powered by" footer version.

Real code (yapig-0.94u/last_gallery.php, register_globals):

    require_once($YAPIG_PATH . 'config.php');
    require_once($YAPIG_PATH . 'global.php');
    ...

0.95 adds before it:

    if (isset($_GET['YAPIG_PATH']) || isset($_POST['YAPIG_PATH'])) {
        die;
    }

Footer (template/default/face_end.php):
    <address>Powered by <a href="http://yapig.sourceforge.net" title="Yet Another
    PHP Image Gallery">YaPig</a> V$VERSION</address>
with $VERSION = '0.92b', '0.93.0u', '0.94.0u', '0.95.0'.

YAPIG_MODE:
  vuln        0.94u, register_globals On, PHP >= 5.2 with allow_url_include
              On and display_errors On: a data: URL runs its PHP code, an
              http:// URL is fetched and included, other values give the
              require_once() warning + fatal error.
  nourl       vuln on PHP >= 5.2 defaults (allow_url_include Off): URL
              wrappers are refused with a warning quoting the value.
  php4silent  PHP 4.3, display_errors Off: http:// fetched (allow_url_fopen),
              nothing shown — only the OOB fetch shows it.
  noglobals   0.94u with register_globals Off: YAPIG_PATH is ignored, only the
              footer version tells.
  old         0.92b: no last_gallery.php (404), footer "V0.92b".
  patched     0.95: last_gallery.php dies (empty reply) when YAPIG_PATH is
              passed, footer "V0.95.0".
  reflect     another application echoing the raw query (and a fake
              require_once( text) on every page, plus a "Powered by YaPig
              V0.95.0" text: nothing to report.
YAPIG_DIR: install folder (default /yapig).
YAPIG_GALLERY: "1" (default) — one gallery (gid 1) holding two images
  (phid 0, 1), linked from the index; "0" — no gallery.
YAPIG_PHP8: "1" — PHP 8 string/int comparison: view.php?phid=<n>"><x> no
  longer matches image <n>, the navigation bar (and its slideshow link) is
  not printed.

view.php (0.94u, no register_globals needed): print_navigation_bar() writes
the raw $phid into <a href="slideshow?gid=$gid&amp;phid=$phid" ...>, and
get_prev_and_next() compares the integer image key with $phid using ==
(PHP < 8: 0 == "0\"><x>" is true). 0.95 first checks is_file() on the
image named by the exact key and stops with "Image not found" (CVE-2005-1886).
"""
import hashlib
import html
import os
import re
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("YAPIG_MODE", "patched")
YDIR = os.environ.get("YAPIG_DIR", "/yapig").rstrip("/")
SCRIPT = "/var/www" + YDIR + "/last_gallery.php"

GALLERY_ON = os.environ.get("YAPIG_GALLERY", "1") == "1"
PHP8 = os.environ.get("YAPIG_PHP8", "0") == "1"
IMAGES = {"0": "img_0001.jpg", "1": "img_0002.jpg"}

VERSION = {"old": "0.92b", "patched": "0.95.0", "reflect": "0.95.0"}.get(MODE, "0.94.0u")

GALLERY = (
    "<!DOCTYPE html PUBLIC \"-//W3C//DTD XHTML 1.0 Transitional//EN\">\n"
    "<html><head><title>Yapig - Yet Another PHP Image Gallery</title>\n"
    "<link rel=\"stylesheet\" href=\"template/default/gallery.css\" type=\"text/css\" /></head>\n"
    "<body><h1>Galleries</h1>\n<table class=\"gallery_index\"><tr><td>%s</td></tr></table>\n"
    "<address>Powered by <a href=\"http://yapig.sourceforge.net\" title=\"Yet Another PHP Image Gallery\">"
    "YaPig</a> V%s</address>\n</body></html>\n"
    % ('<a href="view.php?hit=yes&amp;gid=1" title="Holidays">Holidays</a>' if GALLERY_ON else "No galleries",
       VERSION)
)
FOOTER = GALLERY[GALLERY.index("<address>"):]


def view_page(q):
    """view.php for gid 1 (gallery page, or an image page)."""
    gid = q.get("gid", [""])[0]
    if not GALLERY_ON or gid != "1":
        return "<html><body><div class=\"error\">Gallery not found</div></body></html>"
    if "phid" not in q:
        thumbs = "".join('<a href="view.php?gid=1&amp;phid=%s"><img src="photos/1/thumb_%s" /></a>\n' % (k, v)
                         for k, v in IMAGES.items())
        return "<html><body><h1>Holidays</h1>\n%s%s" % (thumbs, FOOTER)
    phid = q["phid"][0]
    if MODE == "patched":
        if phid not in IMAGES:  # 0.95: is_file() on the exact key fails
            return "<html><body><div class=\"error\">Image not found</div></body></html>"
        shown = phid
    elif phid in IMAGES:
        shown = phid
    else:
        lead = re.match(r"\d+", phid)
        if PHP8 or not lead or lead.group(0) not in IMAGES:
            return ("<html><body><h1>Holidays- <small>0</small></h1>\n"
                    "<div class=\"warning\">could not display gallery navigation bar</div>\n" + FOOTER)
        shown = phid  # raw, unescaped: the CVE-2005-1886 reflection
    return ("<html><body><h1>Holidays- <small>%s</small></h1>\n"
            "<table class=\"main\"><tr><td>&laquo;&laquo; Previous image</td>\n"
            "<td> (1/2) <a href=\"view.php?gid=1&amp;page=0\">Up</a> "
            "<a href=\"slideshow?gid=1&amp;phid=%s\" id=\"popuplnk\" target=\"Slideshow\" "
            "onclick=\"slideshow();\">[Slideshow]</a></td></tr></table>\n%s"
            % (IMAGES.get(phid, "0"), shown, FOOTER))

SNIPPET = re.compile(r"<\?php echo md5\((\d+)\*(\d+)\);exit;\?>")


def fatal(target, reason):
    """PHP 5.2 require_once() failure with display_errors / html_errors On."""
    esc = html.escape(target, quote=False)
    return (
        "<br />\n<b>Warning</b>:  require_once(%s) [<a href='function.require-once'>function.require-once</a>]: "
        "failed to open stream: %s in <b>%s</b> on line <b>21</b><br />\n"
        "<br />\n<b>Fatal error</b>:  require_once() [<a href='function.require'>function.require</a>]: "
        "Failed opening required '%s' (include_path='.:/usr/share/php') in <b>%s</b> on line <b>21</b><br />\n"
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
        return text[: m.start()] + hashlib.md5(str(int(m.group(1)) * int(m.group(2))).encode()).hexdigest()
    return text


def require(value):
    """Body of last_gallery.php when $YAPIG_PATH = value."""
    target = value + "config.php"
    low = target.lower()
    silent = MODE == "php4silent"
    if low.startswith("data:"):
        if MODE == "vuln":
            return run_included(target.split(",", 1)[1] if "," in target else "")
        if MODE == "nourl":
            return (
                "<br />\n<b>Warning</b>:  require_once() [<a href='function.require-once'>function.require-once</a>]: "
                "data:// wrapper is disabled in the server configuration by allow_url_include=0 in <b>%s</b> on line <b>21</b><br />\n"
                % SCRIPT + fatal(target, "no suitable wrapper could be found"))
        return "" if silent else fatal(target, "No such file or directory")
    if low.startswith(("http://", "https://", "ftp://")):
        if MODE in ("vuln", "php4silent"):
            body = fetch(target)
            if body is None:
                return "" if silent else fatal(target, "HTTP request failed!")
            return "" if silent else run_included(body)
        return (
            "<br />\n<b>Warning</b>:  require_once() [<a href='function.require-once'>function.require-once</a>]: "
            "URL file-access is disabled in the server configuration in <b>%s</b> on line <b>21</b><br />\n"
            % SCRIPT + fatal(target, "no suitable wrapper could be found"))
    return "" if silent else fatal(target, "No such file or directory")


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
            self._send(200, "<html><body>Unknown page %s<br>require_once(%s) skipped<br>"
                       "<a href=\"view.php?hit=yes&amp;gid=1\">g</a> <a href=\"view.php?gid=1&amp;phid=0\">i</a> %s<br>"
                       "<address>Powered by YaPig V0.95.0</address></body></html>"
                       % (html.escape(self.path), html.escape(raw), raw))
            return

        path = parsed.path
        if path in (YDIR + "/", YDIR + "/index.php", YDIR + "/gallery.php") or (YDIR == "" and path == "/"):
            self._send(200, GALLERY)
            return
        if path == YDIR:
            self.send_response(301)
            self.send_header("Location", YDIR + "/")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return

        if path == YDIR + "/view.php":
            self._send(200, view_page(q))
            return

        if path == YDIR + "/last_gallery.php" and MODE != "old":
            if "YAPIG_PATH" not in q:
                self._send(200, "")
                return
            if MODE == "patched":
                self._send(200, "")  # die;
                return
            if MODE == "noglobals":
                self._send(200, "")  # $YAPIG_PATH unset: the real config.php is loaded
                return
            self._send(200, require(q["YAPIG_PATH"][0]))
            return

        self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
