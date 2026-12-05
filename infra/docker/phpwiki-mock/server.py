#!/usr/bin/env python3
"""PhpWiki 1.5.0 mock — Ploticus plugin `device` command injection (CVE-2014-5519).

The wiki lives under PHPWIKI_DIR (default "/wiki"; "" = web root). Pages carry
the `<meta name="generator" content="PhpWiki" />` tag of the default head
template. PHPWIKI_THEME=sidebar (default, 1.5.0's configured theme) has no
"Powered by PhpWiki" footer; PHPWIKI_THEME=monobook adds it. Outside the wiki
directory the web root answers a generic page.

POST <dir>/index.php with action=edit + edit[preview] renders the
`<<Ploticus device="..." ...>>` markup of edit[content]:
  vuln    — PhpWiki 1.5.0: the plugin runs
            `/usr/local/bin/pl -stdin -<device> -o <tmp>.<device>` through
            proc_open() and, stdout being empty, prints the shell's stderr in
            an error span. The mock emulates /bin/sh for the benign
            `echo NOCTIS$((a+b)) 1>&2` / `echo NOCTIS`expr a + b` 1>&2`
            segments and for `id 1>&2`.
  patched — PhpWiki >= 1.5.1: devices outside the allowlist are refused with
            "wrong device" and nothing is run.
"""
import os
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("PHPWIKI_MODE", "patched") == "vuln"

ALLOWED = ("gif", "png", "jpeg", "svg", "svgz", "eps", "ps", "pdf", "html")

PAGE = """<!DOCTYPE html>
<html xmlns="http://www.w3.org/1999/xhtml" xml:lang="en" lang="en">
<head>
<meta http-equiv="Content-Type" content="text/html; charset=UTF-8" />
<meta name="robots" content="index,follow" />
<meta name="generator" content="PhpWiki" />
<title>PhpWiki - {title}</title>
</head>
<body>
<div id="content">{content}</div>
{footer}
</body>
</html>
"""

MONOBOOK_FOOTER = ('<div id="f-poweredbyico"><a href="http://www.phpwiki.fr/">'
                   '<img src="/phpwiki/themes/MonoBook/images/poweredby_phpwiki_51x31.png" '
                   'alt="Powered by PhpWiki" /></a></div>')

WIKI_DIR = os.environ.get("PHPWIKI_DIR", "/wiki").rstrip("/")
FOOTER = MONOBOOK_FOOTER if os.environ.get("PHPWIKI_THEME", "sidebar") == "monobook" else ""

PLUGIN_RE = re.compile(r"<<Ploticus\s+(.*?)>>", re.S)
DEVICE_RE = re.compile(r'device\s*=\s*(?:"((?:[^"\\]|\\.)*)"|\'((?:[^\'\\]|\\.)*)\'|(\S+))')
SUM_RE = re.compile(r"^echo NOCTIS\$\(\((\d+)\+(\d+)\)\)\s+1>&2$")
EXPR_RE = re.compile(r"^echo NOCTIS`expr (\d+) \+ (\d+)`\s+1>&2$")


def esc(s):
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


def fake_sh(cmdline):
    """Very small /bin/sh (dash) stand-in: returns the stderr of cmdline."""
    err = []
    for seg in cmdline.split(";"):
        seg = seg.strip()
        if not seg:
            continue
        m = SUM_RE.match(seg) or EXPR_RE.match(seg)
        if re.search(r">\s*/dev/null\s+2>&1$", seg):
            continue  # command fully silenced
        if m:
            err.append("NOCTIS%d" % (int(m.group(1)) + int(m.group(2))))
        elif seg == "id 1>&2":
            err.append("uid=33(www-data) gid=33(www-data) groups=33(www-data)")
        else:
            err.append("sh: 1: %s: not found" % seg.split()[0])
    return "\n".join(err) + "\n"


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

    def _wiki_dir(self, path):
        d = WIKI_DIR
        if path in (d, d + "/", d + "/index.php"):
            return d
        return None

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        d = self._wiki_dir(path)
        if d is None:
            if path == "/":
                self._send(200, "<html><body><h1>It works!</h1></body></html>")
            else:
                self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        self._send(200, PAGE.format(title="HomePage",
                                    content="<p>Welcome to PhpWiki.</p>",
                                    footer=FOOTER))

    def do_POST(self):
        path = self.path.split("?", 1)[0]
        d = self._wiki_dir(path)
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode("latin-1") if length else ""
        if d is None:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        form = urllib.parse.parse_qs(raw, keep_blank_values=True)
        content = (form.get("edit[content]") or [""])[0]
        pagename = (form.get("pagename") or ["HomePage"])[0]
        if (form.get("action") or [""])[0] != "edit" or "edit[preview]" not in form:
            self._send(200, PAGE.format(title=esc(pagename), content="<p>Edit</p>",
                                        footer=FOOTER))
            return
        out = ["<h2>Preview only! Changes not saved.</h2>"]
        for argstr in PLUGIN_RE.findall(content):
            m = DEVICE_RE.search(argstr)
            device = "png"
            if m:
                device = next(g for g in m.groups() if g is not None)
            if not VULN_MODE:
                if device.lower() not in ALLOWED:
                    out.append('<span class="error"><strong>Plugin Ploticus failed.</strong> '
                               'wrong device</span>')
                    continue
            if VULN_MODE or device.lower() in ALLOWED:
                tmp = "/tmp/cache/PloticusAbCdEf"
                cmd = "/usr/local/bin/pl -stdin -%s -o %s.%s" % (device, tmp, device)
                stderr = fake_sh(cmd)
                out.append('<span class="error"><strong>Plugin Ploticus failed.</strong> '
                           + esc(stderr) + "</span>")
        self._send(200, PAGE.format(title=esc(pagename), content="\n".join(out),
                                    footer=FOOTER))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
