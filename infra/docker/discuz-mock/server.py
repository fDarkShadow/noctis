#!/usr/bin/env python3
"""Discuz! (Comsenz PHP forum) mock — index.php laid out like the real shipped
templates (bunian/discuz-archive sources):

  LAYOUT v4 (4.0.0 templates/default/header.htm + footer.htm)
    <title>... - powered by Discuz!</title>
    <meta name="generator" content="Discuz! $version with Templates 4.0.0">
    <meta name="description" content="$bbname - Discuz! Board">   (no version)
    footer: <b>Discuz!</b></a> \n<b style="color:#FF9900">$version</b>
  LAYOUT v3 (3.1.2): description "Powered by Discuz! Board $version" too
  LAYOUT v2 (2.2F): version wrapped as <b style='color: #FF9900'>2.2</b>F
  LAYOUT bare: Discuz! title only, no version anywhere in the page (custom
    template); the version then comes from include/cache.func.php?kernel_version,
    which 4.0.0 answers without login.
  LAYOUT other: another app whose page quotes "Discuz! 3.1.2" without the title.

Env:
  DISCUZ_MODE     vuln (4.0.0RC4) | patched (4.0.0 final)
  DISCUZ_VERSION  overrides the version string
  DISCUZ_LAYOUT   v4 (default) | v3 | v2 | bare | other
  DISCUZ_DIR      install folder ("" = web root, default "/discuz")
  DISCUZ_KERNEL   "0" = no kernel_version answer ("Access Denied"), as before 4.0.0
  DISCUZ_NOGEN    "1" = drop the generator meta (customised header template)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("DISCUZ_MODE", "patched") == "vuln"
VERSION = os.environ.get("DISCUZ_VERSION") or ("4.0.0RC4" if VULN_MODE else "4.0.0")
LAYOUT = os.environ.get("DISCUZ_LAYOUT", "v4")
DIR = os.environ.get("DISCUZ_DIR", "/discuz").rstrip("/")
KERNEL = os.environ.get("DISCUZ_KERNEL", "1") != "0"
NOGEN = os.environ.get("DISCUZ_NOGEN") == "1"

BB = "Noctis Board"


def page():
    if LAYOUT == "v3":
        head = f"""<meta name="keywords" content="Discuz!,Board,Crossday Studio,PHP,MySQL,FORUM">
<meta name="generator" content="Discuz! {VERSION} with Templates 3.1">
<meta name="description" content="{BB} - Powered by Discuz! Board {VERSION}">
<title>{BB} - powered by Discuz!</title>"""
        foot = f"""Powered by <a href="http://www.Discuz.net" target="_blank"><b>Discuz!</b> <b style="color:#FF9900">{VERSION}</b></a> / <a href="misc.php?action=viewlicense">License</a>"""
    elif LAYOUT == "v2":
        main, _, sfx = VERSION.partition("F")
        vb = f"<b style='color: #FF9900'>{main}</b>{'F' + sfx if _ else ''}"
        head = f"""<meta name="generator" content="Discuz! {vb} with Templates 2.0">
<meta name="description" content="{BB} - Powered by Discuz! Board {vb}">
<title>{BB} - powered by Discuz!</title>"""
        foot = f"""Powered by <a href="http://www.Discuz.net" target="_blank"><b>Discuz!</b> {vb}</a>"""
    elif LAYOUT == "bare":
        head = f"""<title>{BB}  - powered by Discuz!</title>
<meta name="description" content="{BB} - Discuz! Board">"""
        foot = """Powered by <a href="http://www.discuz.net" target="_blank">Discuz!</a>"""
    elif LAYOUT == "other":
        head = """<title>Noctis Links - forum software list</title>"""
        foot = """<meta name="generator" content="Discuz! 3.1.2 with Templates 3.1"> Powered by Discuz! Board 3.1.2"""
    else:
        head = f"""<title>{BB}   - powered by Discuz!</title>
<meta http-equiv="Content-Type" content="text/html; charset=utf-8">
<meta name="keywords" content="Discuz!,Board,Comsenz,forums,bulletin board,">
<meta name="description" content="{BB}  - Discuz! Board">
<meta name="generator" content="Discuz! {VERSION} with Templates 4.0.0">"""
        foot = f"""Powered by <a href="http://www.discuz.net" target="_blank"><b>Discuz!</b></a> 
<b style="color:#FF9900">{VERSION}</b>&nbsp;
&copy; 2001-2005 <a href="http://www.comsenz.com" target="_blank">Comsenz Technology Ltd</a>"""
    if NOGEN:
        head = "\n".join(l for l in head.splitlines() if 'name="generator"' not in l)
    return f"""<html>
<head>
{head}
</head>
<body>
<table><tr><td><a href="forumdisplay.php?fid=2">Default forum</a></td></tr></table>
<br><br><a name="bottom"></a>
<table cellspacing="0" cellpadding="0" align="center" style="font-size: 11px; font-family: Tahoma, Arial"><tr><td>
{foot}
</td></tr></table>
</body>
</html>
"""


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
        if path in (DIR + "/index.php", DIR + "/"):
            self._send(200, page())
        elif path == DIR + "/include/cache.func.php" and LAYOUT != "other":
            if KERNEL and "kernel_version" in query:
                self._send(200, "Crossday Discuz! Board<br>Developed Comsenz Technology Ltd<br><br>"
                                f"Version: {VERSION}<br>Release: 20051216")
            else:
                self._send(200, "Access Denied")
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
