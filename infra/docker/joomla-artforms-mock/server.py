#!/usr/bin/env python3
# Mock for the Joomla! ArtForms (com_artforms) 2.1b7.2 RC2 flaws —
# CVE-2010-2846 (afmsg reflected XSS), CVE-2010-2847 (viewform / id SQL
# injection) and CVE-2010-2848 (alikon/playcode.php "l" directory traversal).
#
# The ArtForms source is no longer published (joomlacode.org is gone); the mock
# follows the original advisory (exploit-db 14263):
#   * index.php?option=com_artforms&task=ferforms|tferforms&viewform=<n> and
#     task=vferforms&id=<n> put the value unquoted into a SELECT of 6 columns
#     ("1 UNION SELECT 1,2,3,4,5,6#"); the form title (column 2) is printed.
#   * index.php?option=com_artforms&formid=1&afmsg=<html> prints afmsg as-is.
#   * components/com_artforms/assets/captcha/includes/alikon/playcode.php?l=<x>
#     builds a file path from l and sends that file back (a NUL byte cuts the
#     appended suffix on PHP < 5.3.4).
# Only the little SQL the feed sends is emulated: a 6-column UNION SELECT of
# integers / CONCAT(0x<hex>,<a>*<b>,0x<hex>) and AND extractvalue(1,
# concat(0x7e,<a>*<b>)). Anything else is a syntax error.
#
# ARTFORMS_MODE
#   vuln    : the flaws above on PHP < 5.3.4. afmsg gets magic quotes
#             (magic_quotes_gpc on); playcode.php models magic_quotes_gpc off,
#             the only setting where the NUL byte reaches the path.
#   patched : a hand-hardened install (no fixed release exists): viewform/id
#             cast to int, afmsg HTML-escaped, PHP >= 5.3.4 (a path holding a
#             NUL byte is never opened).
#   blanket : tarpit — playcode.php prints /etc/passwd on every request and
#             index.php echoes the raw (still percent-encoded) query string.
#   honeypot: playcode.php serves a fake /etc/passwd for any l ENDING in
#             etc/passwd; index.php is the patched one.
#   reflector: a non-ArtForms page: every index.php request prints all its
#             parameters decoded and unescaped (generic XSS, wrong product).
# ARTFORMS_OS      linux (default) | windows (win.ini) | windows-bootini (boot.ini)
# ARTFORMS_DIR     Joomla folder, default "" (web root).
# ARTFORMS_SQLERR  1 = Joomla debug on: database errors are printed (the
#                  extractvalue branch); default 0 = a failed query prints nothing.
# ARTFORMS_UNION   see below.
# ARTFORMS_XSS     raw (default) | stripdecode — afmsg read with Joomla 1.0
#                  mosGetParam (tags stripped) then urldecode()d before printing:
#                  only a double-encoded payload gets through.
import html
import os
import posixpath
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("ARTFORMS_MODE", "patched")
OS = os.environ.get("ARTFORMS_OS", "linux")
DIR = os.environ.get("ARTFORMS_DIR", "")
SQLERR = os.environ.get("ARTFORMS_SQLERR", "0") == "1"
XSS = os.environ.get("ARTFORMS_XSS", "raw")
# ARTFORMS_UNION   on (default) | off — a variant whose query selects 7 columns,
#                  so the 6-column UNION of the advisory fails (only the
#                  error-based payload, with ARTFORMS_SQLERR=1, proves it).
NCOLS = 7 if os.environ.get("ARTFORMS_UNION", "on") == "off" else 6

PLAYCODE = DIR + "/components/com_artforms/assets/captcha/includes/alikon/playcode.php"
INDEX = {DIR + "/index.php", DIR + "/"}
if OS.startswith("windows"):
    ROOT = "c:/inetpub/wwwroot" + DIR
else:
    ROOT = "/var/www/html" + DIR
ALIKON = ROOT + "/components/com_artforms/assets/captcha/includes/alikon"

PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
    "www-data:x:33:33:www-data:/var/www:/bin/sh\n"
    "nobody:x:65534:65534:nobody:/nonexistent:/bin/sh\n"
)
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n"
BOOT_INI = (
    "[boot loader]\r\ntimeout=30\r\n"
    "default=multi(0)disk(0)rdisk(0)partition(1)\\WINDOWS\r\n"
    "[operating systems]\r\n"
)
if OS == "windows":
    FILES = {"c:/windows/win.ini": WIN_INI}
elif OS == "windows-bootini":
    FILES = {"c:/boot.ini": BOOT_INI}
else:
    FILES = {"/etc/passwd": PASSWD}
# A real captcha sound, so a normal l value returns something.
FILES[(ALIKON + "/sounds/en.mp3").lower() if OS.startswith("windows") else ALIKON + "/sounds/en.mp3"] = "ID3\x03\x00mock-mp3"

FORMS = {1: ("1", "Contact us", "Send us a message", "webmaster@example.com", "1", "0")}

HEAD = (
    "<html>\n<head><title>Example site - Contact us</title>\n"
    "<meta name=\"Generator\" content=\"Joomla! - Copyright (C) 2005 - 2007 Open Source Matters. All rights reserved.\" />\n"
    "</head>\n<body>\n<div id=\"content\">\n"
)
FOOT = (
    "</div>\n<div class=\"af_footer\">ArtForms v. 2.1b7.2 RC2 - "
    "<a href=\"http://interjoomla.com.ar\">InterJoomla</a></div>\n</body>\n</html>\n"
)


def split_top(s):
    out, depth, cur = [], 0, ""
    for ch in s:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        if ch == "," and depth == 0:
            out.append(cur)
            cur = ""
        else:
            cur += ch
    out.append(cur)
    return [c.strip() for c in out]


def eval_col(c):
    if re.fullmatch(r"-?\d+", c):
        return c
    m = re.fullmatch(r"(?i)concat\((.*)\)", c)
    if not m:
        raise ValueError(c)
    res = ""
    for part in split_top(m.group(1)):
        if re.fullmatch(r"(?i)0x[0-9a-f]+", part) and len(part) % 2 == 0:
            res += bytes.fromhex(part[2:]).decode("latin-1")
        elif re.fullmatch(r"\d+\*\d+", part):
            a, b = part.split("*")
            res += str(int(a) * int(b))
        elif re.fullmatch(r"-?\d+", part):
            res += part
        else:
            raise ValueError(part)
    return res


class SqlError(Exception):
    pass


def run_query(value):
    """SELECT id,title,text,email,published,captcha FROM jos_artforms WHERE id=<value>"""
    v = value.strip()
    if re.fullmatch(r"-?\d+", v):
        row = FORMS.get(int(v))
        return [row] if row else []
    m = re.fullmatch(r"(?is)(-?\d+)\s+union(?:\s+all)?\s+select\s+(.+?)\s*(?:--\s.*|#.*)?", v)
    if m:
        cols = split_top(m.group(2))
        if len(cols) != NCOLS:
            raise SqlError("The used SELECT statements have a different number of columns")
        try:
            row2 = tuple(eval_col(c) for c in cols)[:6]
        except ValueError:
            raise SqlError("You have an error in your SQL syntax near '%s'" % v[:40])
        rows = []
        row = FORMS.get(int(m.group(1)))
        if row:
            rows.append(row)
        rows.append(row2)
        return rows
    m = re.fullmatch(r"(?is)-?\d+\s+and\s+extractvalue\(1,concat\(0x7e,(\d+)\*(\d+)\)\)\s*(?:--\s.*|#.*)?", v)
    if m:
        raise SqlError("XPATH syntax error: '~%d'" % (int(m.group(1)) * int(m.group(2))))
    raise SqlError("You have an error in your SQL syntax; check the manual that corresponds "
                   "to your MySQL server version for the right syntax to use near '%s' at line 1" % v[:40])


def lookup(path):
    p = path.replace("\\", "/")
    if OS.startswith("windows"):
        low = p.lower()
        full = low[2:] if low.startswith("c:") else low
        key = "c:" + posixpath.normpath("/" + full.lstrip("/"))
        return FILES.get(key)
    return FILES.get(posixpath.normpath("/" + p.lstrip("/")))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=iso-8859-1"):
        if isinstance(body, str):
            body = body.encode("latin-1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def playcode(self, params):
        l = params.get("l", "en")
        if MODE == "blanket":
            self._send(200, PASSWD, "audio/mpeg")
            return
        if MODE == "honeypot":
            body = PASSWD if l.split("\0")[0].endswith("etc/passwd") else ""
            self._send(200, body, "audio/mpeg")
            return
        path = ALIKON + "/sounds/" + l + ".mp3"
        if "\0" in path:
            if MODE == "vuln":
                path = path.split("\0")[0]   # PHP < 5.3.4: the C string ends here
            else:
                path = None                  # PHP >= 5.3.4: never opened
        content = lookup(path) if path else None
        self._send(200, content or "", "audio/mpeg")

    def artforms(self, params, raw_query):
        if MODE == "blanket":
            self._send(200, HEAD + "<p>Your request: " + raw_query + "</p>\n" + FOOT)
            return
        vuln = MODE == "vuln"
        out = ""
        afmsg = params.get("afmsg")
        if afmsg is not None:
            if not vuln:
                msg = html.escape(afmsg)
            elif XSS == "stripdecode":
                msg = unquote(re.sub(r"<[^>]*>", "", afmsg))
            else:
                msg = afmsg.replace("\\", "\\\\").replace("'", "\\'").replace('"', '\\"')  # magic_quotes_gpc
            out += "<div class=\"af_msg\">" + msg + "</div>\n"
        task = params.get("task", "")
        value = None
        if task in ("ferforms", "tferforms"):
            value = params.get("viewform", "")
        elif task == "vferforms":
            value = params.get("id", "")
        if value is not None:
            if not vuln:
                m = re.match(r"\s*-?\d+", value)
                value = str(int(m.group(0))) if m else "0"
            try:
                rows = run_query(value)
            except SqlError as e:
                if SQLERR:
                    out += ("DB function failed with error number 1105<br /><font color=\"red\">"
                            + str(e) + " SQL=SELECT id,title,text,email,published,captcha FROM jos_artforms WHERE id="
                            + value + "</font><br />\n")
                rows = []
            if rows:
                out += "<div class=\"componentheading\">" + rows[0][1] + "</div>\n<form method=\"post\">...</form>\n"
            else:
                out += "<p>No form found.</p>\n"
        else:
            out += "<div class=\"componentheading\">Forms</div>\n<ul><li><a href=\"index.php?option=com_artforms&amp;task=ferforms&amp;viewform=1\">Contact us</a></li></ul>\n"
        self._send(200, HEAD + out + FOOT)

    def do_GET(self):
        parts = urlsplit(self.path)
        params = {}
        for k, v in parse_qsl(parts.query, keep_blank_values=True):
            params[k] = v
        if MODE == "reflector":
            if parts.path in INDEX:
                self._send(200, "<html><body>" + "".join("<p>%s=%s</p>" % kv for kv in params.items()) + "</body></html>")
            else:
                self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        if parts.path == PLAYCODE:
            self.playcode(params)
        elif parts.path in INDEX and params.get("option") == "com_artforms":
            self.artforms(params, parts.query)
        elif parts.path in INDEX and params.get("option"):
            self._send(404, HEAD + "<p>Component not found.</p>\n</div></body></html>\n")
        elif parts.path in INDEX:
            self._send(200, HEAD + "<p>Welcome</p>\n</div></body></html>\n")
        else:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
