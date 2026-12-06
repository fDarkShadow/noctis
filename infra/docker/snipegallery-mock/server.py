#!/usr/bin/env python3
"""Snipe Gallery 3.x mock — gallery list page (index.php).

The page reproduces the markup that Snipe Gallery 3.1.x layout/header.php and
layout/footer.php render around the gallery list ("Snipe Gallery <version>  - Galleries"
heading, footer link), version string taken from inc/config.php ($cfg_program_version).

Env:
  SNIPE_MODE     vuln (default 3.1.5) | patched (3.1.3) | decoy (a page that only
                 mentions "Snipe Gallery v.3.1.5" in its text, not the product layout)
  SNIPE_VERSION  overrides the version string (e.g. v.3.1.4)
  SNIPE_DIR      install directory ("" = web root, e.g. /snipegallery)
  SNIPE_HEADING  replaces the page heading text (a customised header without the
                 version), so the version is only in the footer link
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("SNIPE_MODE", "patched")
DEFAULT_VER = {"vuln": "v.3.1.5", "decoy": "v.3.1.5"}.get(MODE, "v.3.1.3")
VERSION = os.environ.get("SNIPE_VERSION", DEFAULT_VER)
DIR = os.environ.get("SNIPE_DIR", "").rstrip("/")
HEADING = os.environ.get("SNIPE_HEADING", "")

PAGE = """<!doctype html public "-//W3C//DTD HTML 4.01 Transitional//EN"
   "http://www.w3.org/TR/1999/REC-html401-19991224/loose.dtd"> 
<html>
<head>
<title>Snipe Gallery v.3  - Galleries</title>
<meta http-equiv="Content-Type" content="text/html; charset=iso-8859-1">
<link rel="stylesheet" href="{dir}/layout/style.css" type="text/css">

</head>

<body>

<center>
<table border="0" cellspacing="0" cellpadding="0" class="mainadmin" width="780">
<tr>
\t<td class="adminheader">
\t\t<span class="heading">{heading}</span>
\t</td>
</tr>
<tr>
\t<td>
\t<table border="0" cellspacing="0" cellpadding="0" width="100%" class="subnav">
\t<tr>
\t\t<td>
\t\t&#187; <b><a href="{dir}/search.php" class="subnav">Search</a></b> &nbsp;&nbsp;&nbsp;&nbsp;&#187; <b><a href="{dir}/" class="subnav">Gallery List</a></b>&nbsp;&nbsp;&nbsp;&nbsp;
\t\t</td></tr></table>
\t
\t</td>
</tr>
<tr>
\t<td class="adminbody">
\t<h3>Current Albums</h3>

<p>Below are the image albums you have created in Snipe Gallery. To the images within a gallery, simply click on the gallery name in the list below.</p><ul>
<li><a href="view.php?gallery_id=1">Holidays</a></li>
</ul>
<br>
\t<center>
\t\t<span class="footer">
\t\t<a href="http://www.snipegallery.com" target="_top">Snipe Gallery 
\t\t{ver}</a> by 
\t\t<a href="http://www.snipe.net" target="_top" title="Snipe.Net">Snipe.Net</a>
\t\t</span>
\t</center>
</center>
</td>
</tr>
</table>

</body>
</html>
"""

DECOY = """<html><head><title>Gallery scripts compared</title></head><body>
<h1>Gallery scripts compared</h1>
<p>We used to run Snipe Gallery v.3.1.5 - Galleries were moved to another script in 2011.
Snipe Gallery v.3.1.5 is no longer installed here.</p>
</body></html>
"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode("latin-1")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path in (DIR + "/index.php", DIR + "/"):
            if MODE == "decoy":
                self._send(200, DECOY)
            else:
                heading = HEADING or "Snipe Gallery %s  - Galleries" % VERSION
                self._send(200, PAGE.format(dir=DIR, ver=VERSION, heading=heading))
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
