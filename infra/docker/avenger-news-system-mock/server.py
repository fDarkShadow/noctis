#!/usr/bin/env python3
"""Avenger's News System mock — ans.pl plugin command execution (CVE-2002-0307).

The real ans.pl (ANS 2.11 and earlier, Perl CGI) reads $ENV{QUERY_STRING}
undecoded; when it starts with "p=", the text up to the first "&" names a
"plugin", loaded with open(PLUGIN, "$FILE_LOCATION/$plugin") — a two-argument
open — and eval("@plugin")'d (Bugtraq 2002-02-21). A name such as
../../bin/echo …| is run by /bin/sh as a read pipe and its output is eval'd.

ANS_MODE
  vuln        the advisory's code: the command output is eval'd as Perl.
  vuln_print  a build that prints the plugin's lines instead of eval'ing them
              (exercises the feed's shell-computed marker).
  patched     the advisory's fix: metacharacters escaped, ".." stripped,
              open(PLUGIN, "<…") — the plugin is "not found" and the escaped
              name is reflected (a reflector, to prove the feed needs real
              arithmetic, not an echo).

The shell simulator expands ${IFS}, single quotes, $((<a>-<b>)) and `expr <a> - <b>` and only
knows /bin/echo; the Perl simulator only knows
  print(q(<WORD>).(<a>-<b>).q(<WORD>));…
No subprocess / os.system / eval / file I/O.
"""
import os
import posixpath
import re
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("ANS_MODE", "patched")
FILE_LOCATION = "/home/httpd/cgi-bin/ans/plugins"
SCRIPT = re.compile(r"^(?:/ans|/cgi-bin|/cgi-bin/ans)?/ans\.pl$")
ARITH = re.compile(r"\$\(\((\d+)-(\d+)\)\)|`expr (\d+) - (\d+)`")
PERL = re.compile(r"^print\(q\(([A-Za-z]+)\)\.\((\d+)-(\d+)\)\.q\(([A-Za-z]+)\)\);")

PAGE = ("<html><head><title>Avenger's News System</title></head><body>"
        "<h1>Latest news</h1>%s<hr><small>Powered by ANS 2.11</small></body></html>")


def sh_words(cmd):
    """Split a command line into words: ${IFS}/spaces, '…' quotes, $((a-b))."""
    cmd = cmd.replace("${IFS}", " ")
    words, cur, i, have = [], "", 0, False
    while i < len(cmd):
        ch = cmd[i]
        if ch == " ":
            if have:
                words.append(cur)
            cur, have = "", False
            i += 1
        elif ch == "'":
            j = cmd.find("'", i + 1)
            if j < 0:
                return None  # unterminated quote: sh syntax error
            cur += cmd[i + 1:j]
            have = True
            i = j + 1
        else:
            m = ARITH.match(cmd, i)
            if m:
                x, y = (m.group(1), m.group(2)) if m.group(1) else (m.group(3), m.group(4))
                cur += str(int(x) - int(y))
                i = m.end()
            else:
                cur += ch
                i += 1
            have = True
    if have:
        words.append(cur)
    return words


def read_pipe(name):
    """open(PLUGIN, "$FILE_LOCATION/<name>") where <name> ends in "|"."""
    words = sh_words(name[:-1])
    if not words:
        return ""
    prog = posixpath.normpath(posixpath.join(FILE_LOCATION, words[0]))
    if prog != "/bin/echo":
        return ""  # sh: not found
    return " ".join(words[1:]) + "\n"


def perl_eval(code):
    m = PERL.match(code.strip())
    if not m:
        return ""  # syntax error: $@ set, nothing printed
    return "%s%d%s" % (m.group(1), int(m.group(2)) - int(m.group(3)), m.group(4))


def escape(s):
    s = re.sub(r"([&;`'\\|\"*?~<>^()\[\]{}$\n])", r"\\\1", s)
    return s.replace("..", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path, _, query = self.path.partition("?")
        if not SCRIPT.match(path):
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        if not query.startswith("p="):
            self._send(200, PAGE % "<p>Welcome to our site!</p>")
            return
        plugin = query[2:].split("&", 1)[0]
        if MODE == "patched":
            self._send(200, PAGE % ("<p>Plugin %s not found</p>" % escape(plugin)))
            return
        out = read_pipe(plugin) if plugin.endswith("|") else ""
        if MODE == "vuln_print":
            self._send(200, PAGE % ("<pre>%s</pre>" % out))
        else:
            self._send(200, PAGE % perl_eval(out))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)  # HTTP:80 + HTTPS:443 (cert from the base image)
