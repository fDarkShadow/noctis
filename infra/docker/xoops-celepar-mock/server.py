#!/usr/bin/env python3
"""XOOPS Celepar mock — Qas (Quas) and Quiz modules.

CVE-2009-4698  SQL injection: `codigo` of modules/qas/aviso.php and imprimir.php
               and `cod_categoria` of modules/qas/categoria.php reach the query
               unquoted. Public PoC (EDB-9249): aviso.php?codigo=-1 UNION SELECT
               1,2,3,4,5,6,7,8-- (8 columns). Here aviso/imprimir select 8
               columns and print columns 3 (title) and 4 (text); categoria
               selects 4 and prints column 2 (category name).
CVE-2009-4713  XSS: cod_categoria / opcao echoed raw, PATH_INFO of categoria.php
               and index.php echoed raw (form action = PHP_SELF).
CVE-2009-4714  XSS: PATH_INFO of modules/quiz/cadastro_usuario.php echoed raw.

SQL is emulated: an integer id shows a row; "<n> UNION SELECT c1,..,ck-- -" with
k == the query's column count shows the UNION row (CONCAT(0x..,a*b,0x..) and
a*b evaluated); a derived-table "(SELECT * FROM (SELECT(SLEEP(n)))x)" sleeps n s
once whatever the row count; anything else is a hidden SQL error (empty list).
Values pass PHP magic_quotes_gpc (quotes backslashed) like a 2009 install.

XOOPS_CELEPAR_MODE:
  vuln     everything above.
  blind    SQL injectable but UNION rows never printed (the page only shows a
           fixed "aviso"); XSS still there. Only SLEEP is observable.
  tarpit   not vulnerable (ids cast to int, output escaped) but a WAF delays
           every request containing SLEEP by the same 8 s.
  patched  ids cast to int, all reflected input HTML-escaped.
  reflector  not XOOPS: a catch-all 200 page echoing the raw URL ("Page … not
           found") — the XSS feeds must not report it.
XOOPS_CELEPAR_XSS: comma list of the reflected vectors left unescaped
(cod_categoria, opcao, categoria_path, index_path, quiz_path; default all).
XOOPS_CELEPAR_QUERIES (default 1): how many queries the id goes through, i.e. how
many times a SLEEP runs per request.
XOOPS_CELEPAR_COLS (default 8): column count of the aviso/imprimir query, to
exercise the column-count walk.
"""
import html
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, unquote_plus, urlsplit

from mocklib import serve

MODE = os.environ.get("XOOPS_CELEPAR_MODE", "patched")
SQLI = MODE in ("vuln", "blind")
XSS = MODE in ("vuln", "blind")
# Reflected vectors left unescaped (all by default); one host keeps only the last
# one the CVE-2009-4713 feed tries, to exercise every branch.
VECTORS = set(os.environ.get("XOOPS_CELEPAR_XSS",
                             "cod_categoria,opcao,categoria_path,index_path,quiz_path").split(","))
BASE = "/modules"
_N = int(os.environ.get("XOOPS_CELEPAR_COLS", "8"))
COLS = {"aviso.php": _N, "imprimir.php": _N, "categoria.php": 4}
SHOW = {"aviso.php": (2, 3), "imprimir.php": (2, 3), "categoria.php": (1,)}

UNION_RE = re.compile(r"^-?\d+ union select (.+?)-- -$", re.I | re.S)
SLEEP_RE = re.compile(r"^-?\d+ or \(select \* from \(select\(sleep\((\d+)\)\)\)\w+\)$", re.I)
CONCAT_RE = re.compile(r"^concat\((.*)\)$", re.I)


def head(title):
    return ("<!DOCTYPE html PUBLIC \"-//W3C//DTD XHTML 1.0 Transitional//EN\">\n"
            "<html><head><meta name=\"generator\" content=\"XOOPS\" />"
            f"<title>XOOPS Site - {title}</title></head><body>\n")


FOOT = "<div id=\"footer\">Powered by XOOPS 2.0.18 &copy; 2001-2009 Celepar</div></body></html>\n"


def magic_quotes(v):
    return v.replace("\\", "\\\\").replace("'", "\\'").replace('"', '\\"')


def split_cols(s):
    out, depth, cur = [], 0, ""
    for ch in s:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        if ch == "," and depth == 0:
            out.append(cur.strip())
            cur = ""
        else:
            cur += ch
    out.append(cur.strip())
    return out


def eval_col(c):
    m = CONCAT_RE.match(c)
    if m:
        return "".join(eval_col(x) for x in split_cols(m.group(1)))
    if re.fullmatch(r"0x[0-9a-f]+", c, re.I):
        return bytes.fromhex(c[2:]).decode("latin-1")
    m = re.fullmatch(r"(\d+)\*(\d+)", c)
    if m:
        return str(int(m.group(1)) * int(m.group(2)))
    if re.fullmatch(r"\d+", c):
        return c
    raise ValueError(c)


def run_query(script, raw):
    """Return the rows (lists of strings) the vulnerable query yields, or None on error."""
    v = magic_quotes(raw).strip()
    if re.fullmatch(r"\d+", v):
        n = COLS[script]
        row = ([v, "1", f"Aviso {v}", "Texto do aviso"] + ["1"] * n)[:max(n, 4)]
        if script == "categoria.php":
            row = [v, "Categoria geral", "1", "1"]
        return [row]
    if not SQLI:
        return None
    m = SLEEP_RE.match(v)
    if m:
        time.sleep(min(int(m.group(1)) * int(os.environ.get("XOOPS_CELEPAR_QUERIES", "1")), 40))
        return []
    m = UNION_RE.match(v)
    if m:
        cols = split_cols(m.group(1))
        if len(cols) != COLS[script]:
            return None  # "The used SELECT statements have a different number of columns"
        try:
            row = [eval_col(c) for c in cols]
        except ValueError:
            return None
        return [row]
    return None


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=ISO-8859-1"):
        if isinstance(body, str):
            body = body.encode("latin-1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    @staticmethod
    def _out(s, vector):
        """Reflected text as the page prints it."""
        return s if XSS and vector in VECTORS else html.escape(s, quote=True)

    def do_GET(self):
        if MODE == "tarpit" and re.search(r"sleep\(\s*[1-9]", unquote(self.path), re.I):
            time.sleep(8)  # the sleep(0) baseline passes, every real SLEEP gets the same 8 s
        if MODE == "reflector":
            return self._send(200, "<html><body><p>Page " + unquote_plus(self.path)
                              + " not found</p></body></html>")
        parts = urlsplit(self.path)
        path = parts.path
        params = {}
        for kv in parts.query.split("&"):
            if "=" in kv:
                k, val = kv.split("=", 1)
                params[unquote_plus(k)] = unquote_plus(val)
        for mod, script in (("qas", "aviso.php"), ("qas", "imprimir.php"), ("qas", "categoria.php"),
                            ("qas", "index.php"), ("quiz", "cadastro_usuario.php"), ("quiz", "login.php")):
            prefix = f"{BASE}/{mod}/{script}"
            if path == prefix or path.startswith(prefix + "/"):
                php_self = unquote(path)  # Apache decodes PATH_INFO into PHP_SELF
                return self._page(mod, script, php_self, params)
        if path in ("/", "/index.php"):
            return self._send(200, head("Inicial") + "<h1>XOOPS Celepar</h1>" + FOOT)
        self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def _page(self, mod, script, php_self, params):
        vec = {"categoria.php": "categoria_path", "index.php": "index_path",
               "cadastro_usuario.php": "quiz_path"}.get(script, "")
        action = self._out(php_self, vec)
        if mod == "quiz":
            if script == "login.php":
                body = head("Quiz") + "<h2>Quiz: acesso</h2><form method='post' action='" + action + "'>" \
                    "<input name='login'/><input type='password' name='senha'/></form>" + FOOT
            else:
                body = head("Quiz") + "<h2>Quiz: cadastro de usuário</h2><form method='post' action='" \
                    + action + "'><input name='nome'/><input name='email'/></form>" + FOOT
            return self._send(200, body)
        if script == "index.php":
            opcao = params.get("opcao", "")
            body = head("Perguntas e Respostas") + "<h2>_MI_QAS_POR Perguntas e Respostas</h2>" \
                "<form method='get' action='" + action + "'><input type='hidden' name='opcao' value='" \
                + self._out(magic_quotes(opcao), "opcao") + "'/></form>" \
                "<a href='categoria.php?cod_categoria=1'>Categoria geral</a>" + FOOT
            return self._send(200, body)
        key = "cod_categoria" if script == "categoria.php" else "codigo"
        raw = params.get(key, "")
        if SQLI:
            rows = run_query(script, raw) if raw else []
        else:  # intval()
            m = re.match(r"\s*(\d+)", raw)
            rows = run_query(script, m.group(1)) if m else []
        if MODE == "blind" and rows:
            rows = [run_query(script, "1")[0]]
        out = head("Perguntas e Respostas") + "<form method='get' action='" + action + "'>"
        if script == "categoria.php":
            out += "<input type='hidden' name='cod_categoria' value='" + self._out(magic_quotes(raw), "cod_categoria") + "'/>"
        out += "</form>\n"
        if rows is None or not rows:
            out += "<p>Nenhum registro encontrado.</p>"
        else:
            for row in rows:
                out += "<div class='aviso'>" + " | ".join(row[i] for i in SHOW[script]) + "</div>\n"
        return self._send(200, out + FOOT)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer,
          int(os.environ.get("PORT_HTTP", "80")), int(os.environ.get("PORT_HTTPS", "443")))
