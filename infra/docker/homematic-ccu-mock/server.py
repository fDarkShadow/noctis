#!/usr/bin/env python3
# Mock for eQ-3 HomeMatic CCU2 — CVE-2018-7297 unauthenticated HomeMatic
# (ReGa) script execution via POST /Text.exe (NASL) or /Test.exe (EDB-44368).
#
# Modes (HOMEMATIC_MODE env):
#   vuln         — a POST to /Text.exe or /Test.exe runs the body through a tiny
#                  HomeMatic-script evaluator: `integer|string <var> [= <expr>];`
#                  declarations, system.Exec(<expr>, &out, &err) and
#                  WriteLine(<expr>). Expressions support string / integer
#                  literals, variables, `+`, `#` (concatenation) and parentheses.
#                  system.Exec honours two inert commands, in memory:
#                    [/bin/]echo <text>  -> stdout "<text>\n"
#                    id                  -> stdout "uid=0(root) gid=0(root)\n"
#                  Like ReGaHss, the reply is the WriteLine output followed by an
#                  <xml> block dumping every declared script variable.
#   vuln_testexe — same, but only /Test.exe executes; /Text.exe answers 404
#                  (exercises the feed's fallback path).
#   patched      — the interpreter requires a session: scripts are not run and
#                  the reply is 200 with an <xml> block that echoes the request
#                  body verbatim (worst-case reflector — the proof value never
#                  appears in the request, so it must stay clean).
#
# No subprocess / os.system / exec / eval / disk I/O.
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from xml.sax.saxutils import escape
from mocklib import serve

MODE = os.environ.get("HOMEMATIC_MODE", "patched")
EXEC_MODE = MODE in ("vuln", "vuln_testexe")
EXEC_PATHS = ("/Test.exe",) if MODE == "vuln_testexe" else ("/Text.exe", "/Test.exe")

INDEX = (
    "<html><head><title>HomeMatic WebUI</title></head><body>\n"
    "<div id=\"webui\">HomeMatic CCU2 WebUI</div>\n</body></html>\n"
)

TOKEN = re.compile(r'\s*(?:("(?:[^"\\]|\\.)*")|(\d+)|([A-Za-z_][\w.]*)|(.))')


def tokenize(expr):
    out = []
    for m in TOKEN.finditer(expr):
        s, n, ident, op = m.groups()
        if s is not None:
            out.append(("str", s[1:-1]))
        elif n is not None:
            out.append(("int", int(n)))
        elif ident is not None:
            out.append(("var", ident))
        elif op and not op.isspace():
            out.append(("op", op))
    return out


def evaluate(expr, env):
    toks = tokenize(expr)
    pos = 0

    def atom():
        nonlocal pos
        kind, val = toks[pos]
        pos += 1
        if kind == "op" and val == "(":
            v = binop()
            pos += 1  # ')'
            return v
        if kind == "var":
            return env.get(val, "")
        return val

    def binop():
        nonlocal pos
        v = atom()
        while pos < len(toks) and toks[pos] in (("op", "+"), ("op", "#")):
            op = toks[pos][1]
            pos += 1
            r = atom()
            if op == "+" and isinstance(v, int) and isinstance(r, int):
                v = v + r
            else:
                v = str(v) + str(r)
        return v

    try:
        return binop()
    except (IndexError, TypeError):
        return ""


def run_command(cmd):
    cmd = cmd.strip()
    m = re.match(r"(?:/bin/)?echo(?:\s+(.*))?$", cmd)
    if m:
        return (m.group(1) or "") + "\n"
    if cmd == "id":
        return "uid=0(root) gid=0(root)\n"
    return ""


def split_args(s):
    """Split a call's argument list on top-level commas."""
    args, depth, cur, in_str = [], 0, "", False
    for ch in s:
        if ch == '"':
            in_str = not in_str
        if not in_str:
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
            elif ch == "," and depth == 0:
                args.append(cur)
                cur = ""
                continue
        cur += ch
    args.append(cur)
    return [a.strip() for a in args]


def run_script(script):
    env, order, output = {}, [], ""
    for stmt in script.split(";"):
        stmt = stmt.strip()
        m = re.match(r"(integer|string|real|boolean|var)\s+(\w+)\s*(?:=\s*(.*))?$", stmt, re.S)
        if m:
            name = m.group(2)
            env[name] = evaluate(m.group(3), env) if m.group(3) else ""
            if name not in order:
                order.append(name)
            continue
        m = re.match(r"system\.Exec\s*\((.*)\)$", stmt, re.S)
        if m:
            args = split_args(m.group(1))
            stdout = run_command(str(evaluate(args[0], env)))
            if len(args) > 1 and args[1].startswith("&"):
                env[args[1][1:].strip()] = stdout
            if len(args) > 2 and args[2].startswith("&"):
                env[args[2][1:].strip()] = ""
            continue
        m = re.match(r"WriteLine\s*\((.*)\)$", stmt, re.S)
        if m:
            output += str(evaluate(m.group(1), env)) + "\n"
    return output, env, order


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path in ("/", "/index.htm"):
            self._send(200, INDEX, "text/html")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        script = self.rfile.read(length).decode("utf-8", "replace")
        path = self.path.split("?", 1)[0]
        head = "<xml><exec>%s</exec><sessionId></sessionId><httpUserAgent>%s</httpUserAgent>" % (
            escape(path), escape(self.headers.get("User-Agent", "")))
        if EXEC_MODE and path in EXEC_PATHS:
            output, env, order = run_script(script)
            dump = "".join("<%s>%s</%s>" % (n, escape(str(env[n])), n) for n in order)
            self._send(200, output + head + dump + "</xml>", "text/xml")
        elif not EXEC_MODE and path in ("/Text.exe", "/Test.exe"):
            self._send(200, head + "<error>no session</error><script>%s</script></xml>" % escape(script), "text/xml")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
