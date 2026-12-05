#!/usr/bin/env python3
"""Horde mock for CVE-2014-1691 (_formvars unserialize() PHP object injection).

vuln    (HORDE_MODE=vuln): Horde <= 5.1.1. login.php unserializes the
        _formvars POST parameter. The mock parses it with a strict PHP
        unserialize() (string lengths, NUL-prefixed property names), and when
        it is the Horde_Kolab_Server_Decorator_Clean -> Horde_Prefs_Identity ->
        Horde_Prefs(sizecallback = [Horde_Config, readXMLConfig]) chain whose
        Horde_Config::_oldConfig evals base64_decode($_SERVER[HTTP_CMD]), it
        "runs" the Cmd header: exit("X".(a*b)); / print X; / phpinfo(); are
        evaluated, anything else prints nothing.
patched (HORDE_MODE=patched): Horde >= 5.1.2. _formvars goes through
        json_decode(): the same POST just returns the login page.

Horde lives under /horde (the default install path) unless HORDE_BASE is set.
"""
import base64
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

VULN_MODE = os.environ.get("HORDE_MODE", "patched") == "vuln"
BASE = os.environ.get("HORDE_BASE", "/horde").rstrip("/")

LOGIN_PAGE = (
    "<!DOCTYPE html><html><head><title>Horde :: Log in</title>"
    '<link href="%s/themes/default/screen.css" rel="stylesheet" type="text/css" />'
    "</head><body class=\"modal-form\"><form name=\"horde_login\" id=\"horde_login\" "
    'method="post" action="%s/login.php"><input type="hidden" name="app" value="" />'
    '<input type="text" name="horde_user" id="horde_user" />'
    '<input type="password" name="horde_pass" id="horde_pass" />'
    '<input type="submit" name="login_button" value="Log in" /></form>'
    "<p>Powered by Horde 5.1.1</p></body></html>"
) % (BASE, BASE)


class UnserializeError(Exception):
    pass


class PhpObject:
    def __init__(self, cls, props):
        self.cls = cls
        self.props = props  # raw (NUL-mangled) property name -> value


def php_unserialize(data):
    """Strict subset of PHP unserialize(): s, i, b, N, a, O. Raises on any
    length or syntax mismatch, as PHP returns false there."""
    pos = 0

    def expect(ch):
        nonlocal pos
        if data[pos:pos + 1] != ch:
            raise UnserializeError("expected %r at %d" % (ch, pos))
        pos += 1

    def read_until(ch):
        nonlocal pos
        end = data.index(ch, pos)
        val = data[pos:end]
        pos = end + 1
        return val

    def value():
        nonlocal pos
        t = data[pos:pos + 1]
        pos += 1
        if t == b"N":
            expect(b";")
            return None
        expect(b":")
        if t == b"i":
            return int(read_until(b";"))
        if t == b"b":
            return read_until(b";") == b"1"
        if t == b"s":
            n = int(read_until(b":"))
            expect(b'"')
            s = data[pos:pos + n]
            if len(s) != n:
                raise UnserializeError("short string")
            pos += n
            expect(b'"')
            expect(b";")
            return s
        if t == b"a":
            n = int(read_until(b":"))
            expect(b"{")
            arr = {}
            for _ in range(n):
                k = value()
                arr[k] = value()
            expect(b"}")
            return arr
        if t == b"O":
            ln = int(read_until(b":"))
            expect(b'"')
            cls = data[pos:pos + ln]
            pos += ln
            expect(b'"')
            expect(b":")
            n = int(read_until(b":"))
            expect(b"{")
            props = {}
            for _ in range(n):
                k = value()
                props[k] = value()
            expect(b"}")
            return PhpObject(cls.decode("latin-1"), props)
        raise UnserializeError("bad type %r" % t)

    try:
        v = value()
    except (ValueError, IndexError) as e:
        raise UnserializeError(str(e))
    return v


def prot(name):
    return b"\x00*\x00" + name


def priv(cls, name):
    return b"\x00" + cls + b"\x00" + name


def chain_eval_code(obj):
    """Follow the gadget chain the way the PHP classes would and return the
    string Horde_Config::readXMLConfig() evals, or None."""
    clean = b"Horde_Kolab_Server_Decorator_Clean"
    if not isinstance(obj, PhpObject) or obj.cls != clean.decode():
        return None
    added = obj.props.get(priv(clean, b"_added"))
    ident = obj.props.get(priv(clean, b"_server"))
    if not added or not isinstance(ident, PhpObject) or ident.cls != "Horde_Prefs_Identity":
        return None
    prefs = ident.props.get(prot(b"_prefs"))
    names = ident.props.get(prot(b"_prefnames"))
    if not isinstance(prefs, PhpObject) or prefs.cls != "Horde_Prefs" or not isinstance(names, dict):
        return None
    pref = names.get(b"identities")
    scopes = prefs.props.get(prot(b"_scopes")) or {}
    # Horde_Prefs::_getScope(): the pref must exist in a loaded scope.
    if not any(isinstance(s, PhpObject) and s.cls == "Horde_Prefs_Scope"
               and isinstance(s.props.get(prot(b"_prefs")), dict)
               and pref in s.props[prot(b"_prefs")]
               for s in scopes.values()):
        return None
    cb = (prefs.props.get(prot(b"_opts")) or {}).get(b"sizecallback")
    if not isinstance(cb, dict) or cb.get(1) != b"readXMLConfig":
        return None
    cfg = cb.get(0)
    if not isinstance(cfg, PhpObject) or cfg.cls != "Horde_Config":
        return None
    code = cfg.props.get(prot(b"_oldConfig"))
    return code if isinstance(code, bytes) else None


def run_php(code):
    """Tiny evaluator for the few PHP snippets a scanner sends."""
    code = code.strip()
    m = re.fullmatch(rb'(?:exit|die)\(\s*"([A-Za-z0-9_]*)"\s*\.\s*\(\s*(\d+)\s*\*\s*(\d+)\s*\)\s*\)\s*;?', code)
    if m:
        return m.group(1) + str(int(m.group(2)) * int(m.group(3))).encode()
    m = re.fullmatch(rb"print\s+([A-Za-z0-9_]+)\s*;\s*die\s*;?", code)
    if m:
        return m.group(1)
    if re.fullmatch(rb"phpinfo\(\)\s*;\s*die\s*;?", code):
        return b"<!DOCTYPE html><html><head><title>phpinfo()</title></head><body>PHP Version 5.4.4</body></html>"
    return b""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _path(self):
        return self.path.split("?", 1)[0]

    def do_GET(self):
        p = self._path()
        if p in (BASE + "/login.php", BASE + "/", BASE or "/"):
            self._send(200, LOGIN_PAGE)
        else:
            self._send(404, "<h1>Not Found</h1>")

    def do_POST(self):
        p = self._path()
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n) if n else b""
        if p != BASE + "/login.php":
            self._send(404, "<h1>Not Found</h1>")
            return
        if VULN_MODE:
            form = parse_qs(raw, keep_blank_values=True, encoding="latin-1")
            fv = form.get(b"_formvars")
            if fv:
                try:
                    obj = php_unserialize(fv[0])
                except UnserializeError:
                    obj = None
                code = chain_eval_code(obj)
                if code == b"eval(base64_decode($_SERVER[HTTP_CMD]));die();":
                    try:
                        php = base64.b64decode(self.headers.get("Cmd", ""), validate=True)
                    except ValueError:
                        php = b""
                    # Horde_Variables lives until shutdown: the destructor
                    # (and the eval'd code) runs after the page is printed.
                    self._send(200, LOGIN_PAGE.encode() + run_php(php))
                    return
        self._send(200, LOGIN_PAGE)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
