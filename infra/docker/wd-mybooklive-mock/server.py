#!/usr/bin/env python3
# Mock for Western Digital My Book Live — CVE-2018-18472
# unauthenticated root command injection in PUT /api/1.0/rest/language_configuration.
#
# The firmware runs
#     sudo bash -c '(echo "language <language>">/etc/language.conf)'
# with <language> taken unescaped from the PUT form body. The mock models that:
# the value is expanded as a double-quoted bash string (only backticks and $()
# are substituted), then "language <expanded>" becomes the new language file.
# Files written under /var/www/ are served back by GET /<name>.
#
# Inside a substitution, a tiny command interpreter honours ONLY these inert
# commands (anything else fails with status 127, nothing else ever runs):
#   echo <words> [>/var/www/<name>]   (in-memory file, never on disk)
#   rm -f /var/www/<name>             (in-memory)
#   NAME=<word>                       (shell variable)
#   sed -n s/^language.//p /etc/language.conf   (prints the current language)
#   wget|curl ... <http-url>          (fetches the URL, discards the body: OOB)
# with `;` / `||` lists, $((a*b)) / $((a+b)) arithmetic, $() substitution and
# ${VAR} / ${VAR:-default} expansion. Like bash, the echo argument is expanded
# BEFORE its redirection truncates /etc/language.conf.
#
# Modes (WDMBL_MODE env):
#   vuln    — the language value is evaluated as above; /var/www is served.
#   blind   — evaluated, but written files are not served (a model whose web
#             root is elsewhere): only the OOB callback can prove it.
#   patched — a non-vulnerable device (WD never shipped a My Book Live fix;
#             this stands in for one): the value is validated (xx_YY) and
#             stored as-is; nothing is evaluated.
#
# GET /api/1.0/rest/language_configuration returns the current language, so a
# harness can check that a scan left it unchanged.
#
# No subprocess / os.system / exec / eval / real file I/O.
import os
import re
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("WDMBL_MODE", "patched")
EVAL = MODE in ("vuln", "blind")

LOCK = threading.Lock()
STATE = {"language": os.environ.get("WDMBL_LANGUAGE", "fr_FR"), "www": {}}

LANG_OK = re.compile(r"^[a-z]{2}_[A-Z]{2}$")


class Shell:
    def __init__(self):
        self.vars = {}

    # ── expansion ────────────────────────────────────────────────────────
    def _matching(self, s, i):
        """Index of the ')' closing the '(' at s[i]."""
        depth = 0
        for j in range(i, len(s)):
            if s[j] == "(":
                depth += 1
            elif s[j] == ")":
                depth -= 1
                if depth == 0:
                    return j
        return -1

    def expand(self, s):
        out, i = [], 0
        while i < len(s):
            c = s[i]
            if c == "`":
                j = s.find("`", i + 1)
                if j < 0:
                    out.append(s[i:])
                    break
                out.append(self.run(s[i + 1:j])[0].rstrip("\n"))
                i = j + 1
            elif s.startswith("$((", i):
                j = s.find("))", i)
                if j < 0:
                    out.append(s[i:])
                    break
                out.append(self.arith(self.expand(s[i + 3:j])))
                i = j + 2
            elif s.startswith("$(", i):
                j = self._matching(s, i + 1)
                if j < 0:
                    out.append(s[i:])
                    break
                out.append(self.run(s[i + 2:j])[0].rstrip("\n"))
                i = j + 1
            elif s.startswith("${", i):
                j = s.find("}", i)
                if j < 0:
                    out.append(s[i:])
                    break
                name, _, default = s[i + 2:j].partition(":-")
                val = self.vars.get(name, "")
                out.append(val if val else self.expand(default))
                i = j + 1
            else:
                out.append(c)
                i += 1
        return "".join(out)

    @staticmethod
    def arith(expr):
        m = re.fullmatch(r"\s*(\d+)\s*([*+])\s*(\d+)\s*", expr)
        if not m:
            return ""
        a, op, b = int(m.group(1)), m.group(2), int(m.group(3))
        return str(a * b if op == "*" else a + b)

    # ── lists / commands ─────────────────────────────────────────────────
    def _split_top(self, s, sep):
        """Split on `sep` outside $( ), ` ` and ${ }."""
        parts, depth, tick, start, i = [], 0, False, 0, 0
        while i < len(s):
            c = s[i]
            if c == "`":
                tick = not tick
            elif not tick and c in "({":
                depth += 1
            elif not tick and c in ")}":
                depth -= 1
            elif not tick and depth == 0 and s.startswith(sep, i):
                parts.append(s[start:i])
                i += len(sep)
                start = i
                continue
            i += 1
        parts.append(s[start:])
        return parts

    def run(self, script):
        """Run a `;`-list; returns (stdout, status)."""
        out, status = [], 0
        for cmd in self._split_top(script, ";"):
            if not cmd.strip():
                continue
            for alt in self._split_top(cmd, "||"):
                o, status = self.command(alt.strip())
                out.append(o)
                if status == 0:
                    break
        return "".join(out), status

    def command(self, cmd):
        m = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_]*)=(.*)", cmd, re.S)
        if m:
            self.vars[m.group(1)] = self.expand(m.group(2))
            return "", 0
        redirect = None
        m = re.fullmatch(r"(.*?)\s*>\s*(\S+)", cmd, re.S)
        if m:
            cmd, redirect = m.group(1), m.group(2)
        words = self.expand(cmd).split()
        if not words:
            return "", 0
        name, args = words[0], words[1:]
        if name == "echo":
            text = " ".join(args) + "\n"
            if redirect:
                if redirect.startswith("/var/www/"):
                    with LOCK:
                        STATE["www"][redirect[len("/var/www/"):]] = text
                return "", 0
            return text, 0
        if name == "rm":
            for a in args:
                if a.startswith("/var/www/"):
                    with LOCK:
                        STATE["www"].pop(a[len("/var/www/"):], None)
            return "", 0
        if name == "sed" and args == ["-n", "s/^language.//p", "/etc/language.conf"]:
            return STATE["language"] + "\n", 0
        if name in ("wget", "curl"):
            url = next((a for a in args if a.startswith("http://")), None)
            if url:
                try:
                    urllib.request.urlopen(url, timeout=5).read()
                    return "", 0
                except Exception:
                    return "", 4
            return "", 1
        return "", 127


def set_language(raw):
    """sudo bash -c '(echo "language <raw>">/etc/language.conf)'."""
    value = Shell().expand(raw) if EVAL else raw
    with LOCK:
        STATE["language"] = value.strip()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/xml"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/api/1.0/rest/language_configuration":
            self._send(200, "<language_configuration><language>%s</language></language_configuration>\n" % STATE["language"])
            return
        name = path.lstrip("/")
        if MODE == "vuln" and name in STATE["www"]:
            self._send(200, STATE["www"][name], "text/plain")
            return
        if path in ("/", "/UI/"):
            self._send(200, "<html><head><title>My Book Live</title></head><body>WD My Book Live</body></html>\n", "text/html")
            return
        self._send(404, "Not found", "text/plain")

    def do_PUT(self):
        path = urlsplit(self.path).path
        if path != "/api/1.0/rest/language_configuration":
            self._send(404, "Not found", "text/plain")
            return
        length = int(self.headers.get("Content-Length") or 0)
        # The REST layer parses the raw body with parse_str (URL-decodes, + = space).
        form = parse_qs(self.rfile.read(length).decode("latin-1"), keep_blank_values=True)
        if "language" not in form:
            self._send(400, "<language_configuration><error_code>40</error_code><error_message>BAD_REQUEST</error_message></language_configuration>\n")
            return
        lang = form["language"][0]
        if not EVAL and not LANG_OK.match(lang):
            self._send(400, "<language_configuration><error_code>40</error_code><error_message>BAD_REQUEST</error_message></language_configuration>\n")
            return
        set_language(lang)
        self._send(200, "<language_configuration><status>success</status></language_configuration>\n")

    def do_POST(self):
        self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
