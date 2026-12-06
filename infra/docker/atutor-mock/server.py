#!/usr/bin/env python3
# Mock for ATutor 1.4.1 - 1.5.1-pl1 multiple flaws (CVE-2005-3403/3404/3405).
#
# Reconstructed from the ATutor 1.5.1 source (github.com/atutor/ATutor, tag
# atutor_1_5_1, docs/ = the web root) and its 1.5.2 fix:
#
#   include/html/forum.inc.php (CVE-2005-3405) — meant to be included, but
#   reachable directly. Line 15 runs mysql_query() with no link (warning), then
#       if (isset($_GET['asc'])) { $col = $addslashes($_GET['asc']); }
#   With register_globals on, a direct request defines $addslashes itself, so
#   ?addslashes=printf&asc=X calls printf(X). The page then dies on
#   $msg->printInfos() (no $msg). 1.5.2 adds
#       if (!defined('AT_INCLUDE_PATH')) { exit; }   -> empty page.
#
#   documentation/common/print.php (CVE-2005-3404) — $section is only set when
#   ?admin / ?instructor / ?general is given, then
#       require('../'.$section.'/pages.inc.php');
#   With register_globals on, ?section=../../etc/passwd%00 includes any file on
#   PHP < 5.3.4 (NUL cut, magic_quotes_gpc off); a file with no PHP tags is
#   printed as-is. 1.5.2 falls back to $section = 'general'.
#
#   documentation/add_note.php (CVE-2005-3403, vector 3) —
#       <input type="hidden" name="page" value="<?php echo $_GET['p']; ?>" />
#   1.5.2 wraps it in htmlspecialchars(). Needs no register_globals.
#
# ATUTOR_MODE
#   vuln      : 1.5.1 with register_globals on, PHP < 5.3.4.
#   patched   : 1.5.2 (same PHP settings).
#   blanket   : print.php prints /etc/passwd on every request (tarpit) — the
#               feed's absent-file control must keep it from being reported.
#   honeypot  : print.php serves a fake passwd for any section ENDING in
#               etc/passwd — the control path ends with it too.
#   reflector : every page echoes the decoded query string raw (no printf, no
#               include, no form) — neither the RCE nor the XSS proof may fire.
# ATUTOR_FLAWS (vuln mode) comma list of the flaws served, default
#   "rce,lfi,xss"; "xss" alone is 1.5.1 with register_globals off.
# ATUTOR_OS   linux (default) | windows (only c:/windows/win.ini exists).
# ATUTOR_DIR  install folder, default "/ATutor"; every other path is a 404.
# ATUTOR_MAGIC_QUOTES=1  magic_quotes_gpc on (PHP's default): ' " \ and NUL in
#             GET values become \' \" \\ and \0 — the XSS still works (value="\">),
#             the NUL-byte include does not.
# ATUTOR_DISPLAY_ERRORS=off  errors hidden: warnings are not printed and a failed
#             require() answers 500 with an empty body (PHP >= 5.2.4).
#
# password_reminder.php (CVE-2005-2954, ATutor 1.5.1, fixed in 1.5.2):
#       $sql = "SELECT login, password, email FROM ".TABLE_PREFIX."members
#               WHERE email='$_POST[form_email]'";
#       $result = mysql_query($sql,$db);
#       if ($row = mysql_fetch_assoc($result)) { ...mail the password... }
#   A quote in form_email breaks the SQL: mysql_query() returns false and
#   mysql_fetch_assoc() warns. 1.5.2 runs $addslashes() on the field first.
#   The mock parses the email literal the way MySQL does ('' and \' stay
#   inside it); no account exists, so a well-formed query finds nothing.
#   Served in vuln mode when "sqli" is in ATUTOR_FLAWS (default list).
#   ATUTOR_MAGIC_QUOTES=1 escapes the POST field too (not exploitable).
#   ATUTOR_PHP53=1  PHP >= 5.3 wording of the warning ("expects parameter 1 to
#             be resource, boolean given").
#   blanket mode: the page prints the warning on every POST — the feed's
#             doubled-quote control must keep it from being reported.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("ATUTOR_MODE", "patched")
FLAWS = set(os.environ.get("ATUTOR_FLAWS", "rce,lfi,xss,sqli").split(","))
OS = os.environ.get("ATUTOR_OS", "linux")
DIR = os.environ.get("ATUTOR_DIR", "/ATutor")
MAGIC_QUOTES = os.environ.get("ATUTOR_MAGIC_QUOTES", "0") == "1"
DISPLAY_ERRORS = os.environ.get("ATUTOR_DISPLAY_ERRORS", "on") != "off"
PHP53 = os.environ.get("ATUTOR_PHP53", "0") == "1"
if OS == "windows":
    ROOT = "c:/inetpub/wwwroot" + DIR
else:
    ROOT = "/var/www/html" + DIR

PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
    "www-data:x:33:33:www-data:/var/www:/bin/sh\n"
)
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n"
FILES = {"c:/windows/win.ini": WIN_INI} if OS == "windows" else {"/etc/passwd": PASSWD}
PAGES_INC = "<?php $_pages = array('introduction.php' => 'Introduction'); ?>"


def warn(fn, msg, path, line):
    if not DISPLAY_ERRORS:
        return ""
    return ("<br />\n<b>Warning</b>:  %s(): %s in <b>%s</b> on line <b>%d</b><br />\n"
            % (fn, msg, path, line))


def php_printf(fmt):
    """printf() with no extra argument: %% prints %, any other conversion
    makes PHP 4/5 warn "Too few arguments" and print nothing."""
    out, i = [], 0
    while i < len(fmt):
        c = fmt[i]
        if c == "%":
            if i + 1 < len(fmt) and fmt[i + 1] == "%":
                out.append("%")
                i += 2
                continue
            return None
        out.append(c)
        i += 1
    return "".join(out)


def include(rel, cwd):
    """require() of rel from cwd: printed content, or None when missing."""
    p = rel.replace("\\", "/")
    if OS == "windows":
        low = p.lower()
        full = low[2:] if low.startswith("c:") else (cwd[2:].lower() + "/" + low)
        key = "c:" + posixpath.normpath("/" + full.lstrip("/"))
    else:
        key = posixpath.normpath(p if p.startswith("/") else cwd + "/" + p)
    if key.lower().endswith("/general/pages.inc.php") and key.lower().startswith(ROOT.lower()):
        return ""
    return FILES.get(key)


def sql_literal_ok(v):
    """True when '<v>' is one complete MySQL string literal."""
    i, n = 0, len(v)
    while i < n:
        c = v[i]
        if c == "\\":
            i += 2
            continue
        if c == "'":
            if i + 1 < n and v[i + 1] == "'":
                i += 2
                continue
            return False          # literal closed early: the rest is SQL
        i += 1
    return i == n                 # a trailing lone backslash escapes the closing quote


def esc(s):
    return (s.replace("&", "&amp;").replace('"', "&quot;")
            .replace("<", "&lt;").replace(">", "&gt;"))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode("utf-8", "surrogateescape")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("X-Powered-By", "PHP/4.4.1")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        q = dict(parse_qsl(parts.query, keep_blank_values=True))
        if MAGIC_QUOTES:
            q = {k: v.replace("\\", "\\\\").replace("'", "\\'").replace('"', '\\"')
                 .replace("\0", "\\0") for k, v in q.items()}
        path = parts.path
        if not path.startswith(DIR + "/"):
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        page = path[len(DIR):]
        if MODE == "reflector" and page in (
                "/include/html/forum.inc.php", "/documentation/common/print.php",
                "/documentation/add_note.php"):
            self._send(200, "<html><body>You asked for: %s</body></html>"
                       % " ".join("%s=%s" % kv for kv in q.items()))
            return
        if page == "/include/html/forum.inc.php":
            self.forum(q)
        elif page == "/documentation/common/print.php":
            self.print_php(q)
        elif page == "/documentation/add_note.php":
            self.add_note(q)
        elif page == "/password_reminder.php":
            self.password_reminder({})
        else:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")

    # CVE-2005-3405
    def forum(self, q):
        if MODE != "vuln":
            self._send(200, "")       # 1.5.2: exit before any output
            return
        f = ROOT + "/include/html/forum.inc.php"
        out = warn("mysql_query", "supplied argument is not a valid MySQL-Link resource", f, 15)
        out += warn("mysql_fetch_assoc", "supplied argument is not a valid MySQL result resource", f, 16)
        fn = q.get("addslashes") if "rce" in FLAWS else None
        arg = q.get("asc", q.get("desc"))
        if arg is not None:
            if fn is None:
                self._send(200, out + "<br />\n<b>Fatal error</b>:  Call to undefined function:  () in "
                           "<b>%s</b> on line <b>34</b><br />\n" % f)
                return
            if fn == "printf":
                r = php_printf(arg)
                out += r if r is not None else warn("printf", "Too few arguments", f, 34)
            elif fn not in ("trim", "strtolower", "addslashes", "intval"):
                self._send(200, out + "<br />\n<b>Fatal error</b>:  Call to undefined function:  %s() in "
                           "<b>%s</b> on line <b>34</b><br />\n" % (fn, f))
                return
        out += warn("mysql_query", "supplied argument is not a valid MySQL-Link resource", f, 45)
        out += warn("mysql_fetch_assoc", "supplied argument is not a valid MySQL result resource", f, 47)
        out += ("<br />\n<b>Fatal error</b>:  Call to a member function on a non-object in "
                "<b>%s</b> on line <b>48</b><br />\n" % f)
        self._send(200, out)

    # CVE-2005-3404
    def print_php(self, q):
        head = ('<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Strict //EN" '
                '"http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd">\n<html lang="en">\n<head>\n'
                '\t<title>ATutor Handbook</title>\n</head>\n<body>\n')
        tail = "</body>\n</html>"
        if MODE == "blanket":
            self._send(200, head + PASSWD + tail)
            return
        section = None
        for k in ("admin", "instructor", "general"):
            if k in q:
                section = k
                break
        if section is None:
            if MODE == "honeypot":
                s = q.get("section", "")
                body = PASSWD if s.split("\0")[0].endswith("etc/passwd") else ""
                self._send(200, head + body + tail)
                return
            if MODE == "vuln" and "lfi" in FLAWS:
                section = q.get("section", "")   # register_globals
            elif MODE == "vuln":
                section = ""                      # undefined variable
            else:
                section = "general"               # 1.5.2
        rel = "../" + section + "/pages.inc.php"
        cwd = ROOT + "/documentation/common"
        if "\0" in rel:
            rel = rel.split("\0")[0]              # PHP < 5.3.4
        content = include(rel, cwd)
        if content is None:
            if not DISPLAY_ERRORS:
                self._send(500, "")
                return
            f = cwd + "/print.php"
            self._send(200, head + warn("main", "Failed opening required '%s' (include_path='.:/usr/share/php')"
                                        % rel.replace("\0", ""), f, 34))
            return
        self._send(200, head + content + '<a href="../%s/index.php" target="_top">Back to Chapters</a>'
                   % section.split("\0")[0] + tail)

    # CVE-2005-3403 (add_note.php p)
    def add_note(self, q):
        p = q.get("p", "")
        if not (MODE == "vuln" and "xss" in FLAWS):
            p = esc(p)
        key = next(iter(q), "")
        body = ('<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Strict //EN" '
                '"http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd">\n<html lang="en">\n<head>\n'
                '\t<title>ATutor Handbook Notes</title>\n</head>\n<body>\n'
                '<form method="post" action="%s/documentation/add_note.php">\n'
                '<input type="hidden" name="section" value="%s" />\n'
                '<input type="hidden" name="page" value="%s" />\n'
                '<div class="input-form">\n\t<div class="row">\n\t\t<label for="email">Email</label>'
                '<input type="text" name="email" id="email" />\n\t</div>\n'
                '\t<div class="row"><textarea name="note" rows="10" cols="40"></textarea></div>\n'
                '\t<div class="row buttons"><input type="submit" name="submit" value="Add Note" /></div>\n'
                '</div>\n</form>\n</body>\n</html>' % (DIR, key, p))
        self._send(200, body)

    # CVE-2005-2954
    def password_reminder(self, form):
        head = ('<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Transitional//EN" '
                '"http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd">\n<html lang="en">\n<head>\n'
                '\t<title>ATutor - Password Reminder</title>\n</head>\n<body>\n')
        form_html = ('<form action="%s/password_reminder.php" method="post" name="form">\n'
                     '\t<input type="hidden" name="form_password_reminder" value="true" />\n'
                     '\t<input type="text" name="form_email" id="email"size="50" />\n'
                     '\t<input type="submit" name="submit" value="Submit" />\n</form>\n'
                     '</body>\n</html>' % DIR)
        f = ROOT + "/password_reminder.php"
        out = ""
        if "form_password_reminder" in form:
            email = form.get("form_email", "")
            if MAGIC_QUOTES or MODE != "vuln" or "sqli" not in FLAWS:
                # magic_quotes_gpc, or 1.5.2's $addslashes()
                email = email.replace("\\", "\\\\").replace("'", "\\'").replace('"', '\\"')
            if MODE == "blanket" or not sql_literal_ok(email):
                if PHP53:
                    # PHP 5.3+ parameter warnings have no ":" after "()".
                    if DISPLAY_ERRORS:
                        out += ("<br />\n<b>Warning</b>:  mysql_fetch_assoc() expects parameter 1 to be "
                                "resource, boolean given in <b>%s</b> on line <b>%d</b><br />\n" % (f, 25))
                else:
                    out += warn("mysql_fetch_assoc", "supplied argument is not a valid MySQL result resource", f, 25)
            out += ('<div class="error">\n<h3>Error</h3>\n<ul>\n'
                    '\t<li>No account found with that email address.</li>\n</ul>\n</div>\n')
        self._send(200, head + out + form_html)

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        page = urlsplit(self.path).path
        if page == DIR + "/password_reminder.php" and MODE != "reflector":
            form = dict(parse_qsl(raw.decode("latin-1"), keep_blank_values=True))
            self.password_reminder(form)
            return
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
