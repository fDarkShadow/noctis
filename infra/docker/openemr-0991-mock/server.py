#!/usr/bin/env python3
# Mock for CVE-2012-0991 — OpenEMR 4.1.0 formname local file inclusion.
#
# Real 4.1.0 behaviour reproduced here:
#   contrib/acog/print_form.php
#       include_once("../../../interface/globals.php");   // resolves ABOVE the
#       include_once($incdir . "/forms/" . $_GET["formname"]."/printable.php");
#     served in place, the globals.php include fails (warning only), so there
#     is no session check and $incdir is undefined: "/forms/<formname>/..." is
#     included for anyone. 4.1.1 made it require_once() -> fatal error.
#   interface/patient_file/encounter/view_form.php
#       include_once("../../globals.php");                // session + auth.inc
#       include_once("$incdir/forms/" . $_GET["formname"] . "/view.php");
#     needs a logged-in "OpenEMR" session, else a redirect to the login screen.
#     4.1.1 added check_file_dir_name() (dies on chars outside [A-Za-z0-9_.-]).
#   Login: POST interface/main/main_screen.php?auth=login&site=default with
#     authUser, authPass = sha1(password) hex, authProvider = group name
#     ("Default"); a good login answers the main frameset (200), a bad one
#     redirects. On PHP < 5.3.4 a "%00" cuts the appended suffix off.
#
# OPENEMR_MODE
#   vuln    : 4.1.0 as above.
#   patched : 4.1.1 as above.
#   blanket : a tarpit that prints /etc/passwd on every print_form.php request
#             and every view_form.php request of a logged-in session — the
#             feed's absent-file control must keep it from being reported.
# OPENEMR_CONTRIB
#   served (default) : contrib/acog/print_form.php is reachable.
#   absent           : 404 — the feed must fall back to the authenticated
#                      view_form.php branch.
# OPENEMR_OS
#   linux (default) : /etc/passwd exists, install at /var/www<dir>.
#   windows         : only c:/windows/win.ini exists, install at c:/xampp/htdocs<dir>.
#   windows-bootini : only c:/boot.ini exists — the feed's boot.ini fallback.
# OPENEMR_DIR
#   install path, default "/openemr" (so the feed's dir loop is exercised);
#   every other path answers 404.
# OPENEMR_PASS
#   password of the "admin" account (group "Default"), default
#   "noctis-openemr-pw" — long enough that the engine's credential redaction
#   does not mask unrelated text such as "passwd" in the evidence.
import hashlib
import html
import os
import posixpath
import re
import secrets
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("OPENEMR_MODE", "patched")
OS = os.environ.get("OPENEMR_OS", "linux")
DIR = os.environ.get("OPENEMR_DIR", "/openemr")
CONTRIB = os.environ.get("OPENEMR_CONTRIB", "served")
USER = "admin"
PASS_SHA1 = hashlib.sha1(os.environ.get("OPENEMR_PASS", "noctis-openemr-pw").encode()).hexdigest()
ROOT = ("c:/xampp/htdocs" if OS.startswith("windows") else "/var/www") + DIR
SESSIONS = set()

# Benign canned system files (no real secret; root's field is the shadow "x").
PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
    "www-data:x:33:33:www-data:/var/www:/bin/sh\n"
    "nobody:x:65534:65534:nobody:/nonexistent:/bin/sh\n"
)
WIN_INI = (
    "; for 16-bit app support\r\n"
    "[fonts]\r\n"
    "[extensions]\r\n"
    "[mci extensions]\r\n"
    "[files]\r\n"
)
BOOT_INI = (
    "[boot loader]\r\n"
    "timeout=30\r\n"
    "default=multi(0)disk(0)rdisk(0)partition(1)\\WINDOWS\r\n"
    "[operating systems]\r\n"
)
if OS == "windows":
    FILES = {"c:/windows/win.ini": WIN_INI}
elif OS == "windows-bootini":
    FILES = {"c:/boot.ini": BOOT_INI}
else:
    FILES = {"/etc/passwd": PASSWD}

FRAMESET = (
    "<html>\n<head>\n<title>\nOpenEMR\n</title>\n"
    "<script type=\"text/javascript\" src=\"../../library/topdialog.js\"></script>\n"
    "</head>\n<frameset rows=\"*\" cols=\"130,*\" frameborder=\"1\">\n"
    "<frame src=\"left_nav.php\" name=\"left_nav\" />\n"
    "<frame src=\"main_info.php\" name=\"RTop\" />\n</frameset>\n</html>\n"
)


def lookup(path):
    p = path.replace("\\", "/")
    if OS.startswith("windows") and p.startswith("/"):
        p = "c:" + p  # a rooted path resolves on the current drive
    if p.lower().startswith("c:"):
        return FILES.get("c:" + posixpath.normpath("/" + p.lower()[2:].lstrip("/")))
    return FILES.get(posixpath.normpath("/" + p.lstrip("/")))


def include_warning(path, script, line):
    return (
        "<br />\n<b>Warning</b>:  include_once(%s) [<a href='function.include-once'>"
        "function.include-once</a>]: failed to open stream: No such file or directory in "
        "<b>%s/%s</b> on line <b>%d</b><br />\n" % (path, ROOT, script, line)
    )


# 4.1.0 print_form.php served in place: globals.php is looked up above the root.
GLOBALS_WARNING = (
    "<br />\n<b>Warning</b>:  include_once(../../../interface/globals.php) "
    "[<a href='function.include-once'>function.include-once</a>]: failed to open stream: "
    "No such file or directory in <b>%s/contrib/acog/print_form.php</b> on line <b>4</b><br />\n"
    "<br />\n<b>Notice</b>:  Undefined variable: incdir in "
    "<b>%s/contrib/acog/print_form.php</b> on line <b>6</b><br />\n" % (ROOT, ROOT)
)
# 4.1.1: require_once() of the same path is fatal.
GLOBALS_FATAL = (
    "<br />\n<b>Warning</b>:  require_once(../../../interface/globals.php) "
    "[<a href='function.require-once'>function.require-once</a>]: failed to open stream: "
    "No such file or directory in <b>%s/contrib/acog/print_form.php</b> on line <b>4</b><br />\n"
    "<br />\n<b>Fatal error</b>:  require_once() [<a href='function.require'>function.require</a>]: "
    "Failed opening required '../../../interface/globals.php' (include_path='.:/usr/share/php') in "
    "<b>%s/contrib/acog/print_form.php</b> on line <b>4</b><br />\n" % (ROOT, ROOT)
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        if isinstance(body, str):
            body = body.encode("latin-1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _session(self):
        for part in self.headers.get("Cookie", "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == "OpenEMR" and v in SESSIONS:
                return v
        return None

    def _to_login(self):
        self._send(302, "", headers=[("Location", DIR + "/interface/login_screen.php?error=1&site=")])

    def do_GET(self, form=None):
        parts = urlsplit(self.path)
        if parts.path == DIR + "/interface/main/main_screen.php":
            q = dict(parse_qsl(parts.query, keep_blank_values=True))
            f = form or {}
            if (q.get("auth") == "login" and f.get("authUser") == USER
                    and f.get("authPass") == PASS_SHA1 and f.get("authProvider") == "Default"):
                sid = secrets.token_hex(13)
                SESSIONS.add(sid)
                self._send(200, FRAMESET, headers=[("Set-Cookie", "OpenEMR=%s; path=/" % sid)])
                return
            sid = secrets.token_hex(13)  # session_start() always issues a cookie
            self._send(302, "", headers=[
                ("Set-Cookie", "OpenEMR=%s; path=/" % sid),
                ("Location", DIR + "/interface/login_screen.php?error=1&site=")])
            return
        formname = ""
        for k, v in parse_qsl(parts.query, keep_blank_values=True, encoding="latin-1"):
            if k == "formname":
                formname = v
        if parts.path == DIR + "/contrib/acog/print_form.php" and CONTRIB == "served":
            if MODE == "blanket":
                self._send(200, PASSWD)
            elif MODE == "vuln":
                self._include(GLOBALS_WARNING + "/forms/" + formname + "/printable.php", "contrib/acog/print_form.php", 6)
            else:
                self._send(200, GLOBALS_FATAL)
            return
        if parts.path == DIR + "/interface/patient_file/encounter/view_form.php":
            if self._session() is None:
                self._to_login()
                return
            if MODE == "blanket":
                self._send(200, PASSWD)
                return
            if MODE != "vuln" and (not formname or re.search(r"[^A-Za-z0-9_.-]", formname)):
                self._send(200, "ERROR: The following variable contains invalid characters: "
                           + html.escape(formname))
                return
            self._include(ROOT + "/interface/forms/" + formname + "/view.php",
                          "interface/patient_file/encounter/view_form.php", 14)
            return
        self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")

    def _include(self, target, script, line):
        prefix = ""
        if target.startswith(GLOBALS_WARNING):
            prefix, target = GLOBALS_WARNING, target[len(GLOBALS_WARNING):]
        if "\0" in target:
            target = target.split("\0", 1)[0]  # PHP < 5.3.4 C-string truncation
        content = lookup(target)
        if content is None:
            self._send(200, prefix + include_warning(target, script, line))
        else:
            self._send(200, prefix + content)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length).decode("latin-1")
        self.do_GET(dict(parse_qsl(raw, keep_blank_values=True)))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
