#!/usr/bin/env python3
"""Mock for EGroupware 1.6.002 — spellchecker.php command injection (CVE-2010-3313)
and login.php lang reflected XSS (CVE-2010-3314).

Follows the real 1.6 branch source (github.com/EGroupware/egroupware, branch 1.6;
fixed by commits 2c81925b20 and a8803dbd9a, released in 1.6.003):

- phpgwapi/js/fckeditor/editor/dialog/fck_spellerpages/spellerpages/server-scripts/
  spellchecker.php (vulnerable): $aspell_prog = $_GET['aspell_path'] (default "aspell"),
  $lang = $_GET['spellchecker_lang'] (default "en_US"), then
  shell_exec("$aspell_prog -a --lang=$lang --encoding=utf-8 -H --rem-sgml-check=alt
  < $tempfile 2>&1"). Output lines starting with "&" / "#" become words[..] entries,
  "*" starts a new text input, "@" is the version line, any other non-empty line is
  collected as aspell error and printed as
  error = 'Error executing `<cmd>`\\n<lines>'; empty output prints
  error = 'System error: Aspell program execution failed (`<cmd>`)'.
  Fixed: the script includes header.inc.php with a session callback that dies with
  "Access denied, no EGroupware session!" and escapeshellarg()s the language.
- login.php (vulnerable): $_GET['lang'] is copied into the "lang" preference unchecked
  and printed by phpgwapi/templates/default/head.tpl in
  <html xml:lang="{lang_code}" ...> and <meta name="language" content="{lang_code}" />.
  Fixed: lang must match ^[a-z]{2}(-[a-z]{2})?$, else the browser language is used.

The shell is emulated, never run: only "echo <words>" with $((a+b)) / $((a*b))
arithmetic is understood, "aspell" is "not installed" (nothing on stdout), a "#" at
the start of a word comments out the rest of the line.

Modes (EGW_MODE):
  vuln     both bugs as above.
  patched  1.6.003 behaviour.
  noshell  vulnerable PHP code, but the emulated shell runs nothing (every command
           "not found"): the error message echoes the injected command verbatim,
           arithmetic unexpanded — must not be reported as execution.
EGW_DIR (e.g. /egroupware) serves the install under a sub-directory.
EGW_MAGIC_QUOTES=1 adds PHP magic_quotes_gpc backslashes to GET values.

admin/remote.php (CVE-2011-4948, EGroupware < 1.8.001.20110805): the unpatched script passes
the request's "type" (an admin_cmd class name) to the class autoloader, which includes
"<type>" with the PHP NUL-byte path cut — so type=../../etc/passwd%00.jpg prints the file.
The fix (1.8.001.20110805) adds preg_match('/^[a-z0-9_]+$/i', type) and answers
"0 Bad format!". Only the benign canned files below are served.
EGW_REMOTE (default: vuln when EGW_MODE=vuln, else patched):
  vuln | patched | blanket (prints /etc/passwd on every remote.php request) |
  honeypot (fake /etc/passwd for any type ENDING in etc/passwd).
EGW_OS=windows serves only windows/win.ini, windows-bootini only boot.ini.

EGW_LANG_ONLY=1 ignores aspell_path (an install whose admin hard-coded $aspell_prog):
only spellchecker_lang is injectable.
"""
import os
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("EGW_MODE", "patched")
BASE = os.environ.get("EGW_DIR", "").rstrip("/")
MAGIC = os.environ.get("EGW_MAGIC_QUOTES", "") == "1"
LANG_ONLY = os.environ.get("EGW_LANG_ONLY", "") == "1"
SPELL = "/phpgwapi/js/fckeditor/editor/dialog/fck_spellerpages/spellerpages/server-scripts/spellchecker.php"
REMOTE = os.environ.get("EGW_REMOTE", "vuln" if MODE == "vuln" else "patched")
OS = os.environ.get("EGW_OS", "linux")
PASSWD = ("root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
          "www-data:x:33:33:www-data:/var/www:/bin/sh\nnobody:x:65534:65534:nobody:/nonexistent:/bin/sh\n")
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n"
BOOT_INI = ("[boot loader]\r\ntimeout=30\r\ndefault=multi(0)disk(0)rdisk(0)partition(1)\\WINDOWS\r\n"
            "[operating systems]\r\n")
if OS == "windows":
    FILES = {"windows/win.ini": WIN_INI}
elif OS == "windows-bootini":
    FILES = {"boot.ini": BOOT_INI}
else:
    FILES = {"etc/passwd": PASSWD}
LANG_RE = re.compile(r"^[a-z]{2}(-[a-z]{2})?$")


def magic(v):
    if not MAGIC:
        return v
    return v.replace("\\", "\\\\").replace("'", "\\'").replace('"', '\\"').replace("\0", "\\0")


def arith(word):
    def rep(m):
        a, op, b = int(m.group(1)), m.group(2), int(m.group(3))
        return str(a + b if op == "+" else a * b)
    return re.sub(r"\$\(\(\s*(\d+)\s*([+*])\s*(\d+)\s*\)\)", rep, word)


def run_shell(cmd):
    """Tiny /bin/sh emulation: ';' separated simple commands, '#' comments."""
    if MODE == "noshell":
        return ""
    words = cmd.split(" ")
    line = []
    for w in words:
        if w.startswith("#"):
            break
        line.append(w)
    out = ""
    for seg in " ".join(line).split(";"):
        argv = [a for a in seg.split(" ") if a]
        if argv and argv[0] == "echo":
            out += " ".join(arith(a) for a in argv[1:]) + "\n"
    return out


def js_err(s):
    return re.sub(r"(['\\])", r"\\\1", s)


def spellchecker(q, form):
    if MODE == "patched":
        return "Access denied, no EGroupware session!"
    aspell_prog = "aspell" if LANG_ONLY else (magic(q.get("aspell_path", [""])[0]) or "aspell")
    lang = magic(q.get("spellchecker_lang", [""])[0]) or "en_US"
    opts = "-a --lang=%s --encoding=utf-8 -H --rem-sgml-check=alt" % lang
    textinputs = form.get("textinputs[]", [])
    js = ""
    for i, v in enumerate(textinputs):
        js += 'textinputs[%d] = decodeURIComponent("%s");\n' % (i, v)
    tempfile = "./aspell_data_Xa1b2C"
    cmd = "%s %s < %s 2>&1" % (aspell_prog, opts, tempfile)
    ret = run_shell(cmd)
    if ret:
        err = ""
        idx = -1
        n = 0
        for val in ret.split("\n"):
            c = val[:1]
            if c in ("&", "#"):
                parts = val.split(" ", 4)
                js += "words[%d][%d] = '%s';\n" % (idx, n, parts[1].replace("'", "\\'") if len(parts) > 1 else "")
                js += "suggs[%d][%d] = [];\n" % (idx, n)
                n += 1
            elif c == "*":
                idx += 1
                js += "words[%d] = [];\nsuggs[%d] = [];\n" % (idx, idx)
                n = 0
            elif c not in ("@", ""):
                err += val
        if err:
            js += "error = '%s';\n" % js_err("Error executing `%s`\\n%s" % (cmd, err))
    else:
        js += "error = '%s';\n" % js_err("System error: Aspell program execution failed (`%s`)" % cmd)
    return (
        '<html>\n<head>\n<meta http-equiv="Content-Type" content="text/html; charset=utf-8">\n'
        '<link rel="stylesheet" type="text/css" href="../spellerStyle.css" />\n'
        '<script language="javascript" src="../wordWindow.js"></script>\n'
        '<script language="javascript">\nvar suggs = new Array();\nvar words = new Array();\n'
        "var textinputs = new Array();\nvar error;\n" + js +
        "\nvar wordWindowObj = new wordWindow();\n</script>\n</head>\n"
        '<body onLoad="init_spell();" bgcolor="#ffffff">\n</body>\n</html>\n'
    )


def remote(q):
    """admin/remote.php type handling (see module docstring)."""
    uid = q.get("uid", [""])[0]
    typ = q.get("type", [""])[0]
    if REMOTE == "blanket":
        return PASSWD
    if not uid or not typ or not q.get("creator_email", [""])[0]:
        return "0 Bad format!"
    if re.match(r"^[a-z0-9_]+$", typ, re.I):
        return "0 Class not found"      # a plain class name: no file involved
    if REMOTE == "patched":
        return "0 Bad format!"
    path = typ.split("\0")[0]          # PHP < 5.3.4 cuts the path at the NUL byte
    parts = [x for x in path.split("/") if x not in ("", ".", "..")]
    name = "/".join(parts)
    if REMOTE == "honeypot" and name.endswith("etc/passwd"):
        return PASSWD
    for f, body in FILES.items():
        if name == f:
            return body
    return "<br />\n<b>Warning</b>: include_once(%s): failed to open stream: No such file or directory\n" % path


def login(q):
    lang = q.get("lang", [""])[0]
    if lang and (MODE != "patched" or LANG_RE.match(lang)):
        lang_code = magic(lang)
    else:
        lang_code = "en"
    return (
        '<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Transitional//EN" '
        '"http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd">\n'
        '<html xml:lang="%s" xmlns="http://www.w3.org/1999/xhtml">\n\t<head>\n'
        "\t\t<title>eGroupWare [login]</title>\n"
        '\t\t<meta http-equiv="content-type" content="text/html; charset=utf-8" />\n'
        '\t\t<meta name="keywords" content="eGroupWare" />\n'
        '\t\t<meta name="description" content="eGroupWare" />\n'
        '\t\t<meta name="copyright" content="eGroupWare http://www.egroupware.org (c) 2006" />\n'
        '\t\t<meta name="language" content="%s" />\n'
        '\t\t<meta name="author" content="eGroupWare http://www.egroupware.org" />\n'
        '\t\t<meta name="robots" content="none" />\n\t</head>\n<body>\n'
        '<form name="login_form" method="post" action="login.php">\n'
        '<input name="login" value="" size="30" />\n<input name="passwd" type="password" size="30" />\n'
        '<input type="submit" value="Login" name="submitit" />\n</form>\n'
        "<div>eGroupWare 1.6.002</div>\n</body>\n</html>\n" % (lang_code, lang_code)
    )


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _handle(self, form):
        url = urllib.parse.urlsplit(self.path)
        q = urllib.parse.parse_qs(url.query, keep_blank_values=True)
        if url.path == BASE + SPELL:
            return self._send(200, spellchecker(q, form))
        if url.path == BASE + "/admin/remote.php":
            return self._send(200, remote(q), "text/plain; charset=utf-8")
        if url.path in (BASE + "/login.php", BASE + "/"):
            return self._send(200, login(q))
        return self._send(404, "<h1>Not Found</h1>")

    def do_GET(self):
        self._handle({})

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n).decode("latin-1") if n else ""
        self._handle(urllib.parse.parse_qs(body, keep_blank_values=True))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
