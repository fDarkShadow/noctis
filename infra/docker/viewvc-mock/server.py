#!/usr/bin/env python3
"""ViewVC mock — page fingerprint for the ViewVC < 1.1.3 per-root
authorization check (CVE-2010-0004 root listing / CVE-2010-0005 query.py).

The markup is copied from the real ViewVC templates (git tags 1.0.x/1.1.x
templates/include/{header,footer}.ezt and 1.2.x
templates/default/include/{header,footer}.ezt): every page carries
`<meta name="generator" content="ViewVC X" />` and the
`Powered by <a href="...">ViewVC X</a>` footer.

Environment:
  VIEWVC_MODE     vuln (default version 1.1.2) | patched (default 1.1.3)
  VIEWVC_VERSION  overrides the version printed in the page
  VIEWVC_DIR      script path, e.g. /viewvc (default), /cgi-bin/viewvc.cgi
  VIEWVC_PAGE     classic | custom | default12 | redirect | decoy
                    classic:   1.0/1.1 "Repository Listing" page
                    default12: 1.2+ "default" template set (viewvc.org link)
                    custom:    1.1 page whose site template dropped the footer
                               link (generator meta tag only)
                    redirect:  DIR/ answers 302 to DIR/project/, which serves
                               the 1.1 directory view (single-root setup)
                    decoy:     not ViewVC — a page that names "ViewVC 1.1.2"
                               in plain text only (no generator, no footer)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("VIEWVC_MODE", "patched")
VERSION = os.environ.get("VIEWVC_VERSION") or ("1.1.2" if MODE == "vuln" else "1.1.3")
DIR = os.environ.get("VIEWVC_DIR", "/viewvc").rstrip("/")
PAGE = os.environ.get("VIEWVC_PAGE", "classic")
DOCROOT = DIR + "/*docroot*"

CLASSIC_HEADER = """<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Strict//EN" 
    "http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd">
<html xmlns="http://www.w3.org/1999/xhtml" xml:lang="en" lang="en">
<!-- ViewVC :: http://www.viewvc.org/ -->
<head>
  <title>%(title)s</title>
  <meta name="generator" content="ViewVC %(vsn)s" />
  <link rel="shortcut icon" href="%(doc)s/images/favicon.ico" type="image/x-icon" />
  <link rel="stylesheet" href="%(doc)s/styles.css" type="text/css" />
</head>
<body>
<div class="vc_navheader">
<table><tr>
<td><strong><span class="pathdiv">/</span></strong></td>
<td style="text-align: right;"></td>
</tr></table>
</div>

<div style="float: right; padding: 5px;"><a href="http://www.viewvc.org/" title="ViewVC Home"><img src="%(doc)s/images/viewvc-logo.png" alt="ViewVC logotype" width="240" height="70" /></a></div>
<h1>%(h1)s</h1>
"""

CLASSIC_FOOTER = """
<hr />

<table>
<tr>
  <td>&nbsp;</td>
  <td style="text-align: right;"><strong><a href="%(doc)s/help_rootview.html">ViewVC Help</a></strong></td>
</tr>
<tr>
  <td>Powered by <a href="http://viewvc.tigris.org/">ViewVC %(vsn)s</a></td>
  <td style="text-align: right;">&nbsp;</td>
</tr>
</table>

</body>
</html>
"""

DEFAULT12 = """<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Strict//EN" "http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd">
<html xmlns="http://www.w3.org/1999/xhtml" xml:lang="en" lang="en">

<!-- ViewVC :: http://www.viewvc.org/ -->

<head>
  <title>[ViewVC] Repository Listing </title>
  <meta name="generator" content="ViewVC %(vsn)s" />
  <link rel="stylesheet" href="%(doc)s/styles.css" type="text/css" />
  <script src="%(doc)s/scripts.js"></script>
</head>
<body>
<div id="vc_header">
<div id="vc_topmatter"></div>
<div id="vc_logo"><a href="http://www.viewvc.org/"><img src="%(doc)s/images/viewvc-logo.png" alt="ViewVC logotype" width="240" height="70" /></a></div>
<div id="vc_view_selection_group">Repository Listing</div>
</div>
<div id="vc_view_main">
<table cellspacing="1" cellpadding="2" class="auto"><tbody>
<tr class="vc_row_even"><td><a href="%(dir)s/project/">project</a></td></tr>
</tbody></table>
</div> <!-- vc_view_main -->

<div id="vc_footer">
Powered by <a href="http://viewvc.org/">ViewVC %(vsn)s</a>
&nbsp;
</div>

</body>
</html>
"""

ROOTS_BODY = """
<table cellspacing="1" cellpadding="2">
<thead>
<tr>
  <th class="vc_header_sort">Name</th>
</tr>
</thead>

<tbody>
  <tr class="vc_row_even">
    <td>
      <a href="%(dir)s/project/">
      <img src="%(doc)s/images/dir.png" alt="" class="vc_icon" />
      project</a>
    </td>
  </tr>
</tbody>

</table>
"""

DIR_BODY = """
<table cellspacing="1" cellpadding="2">
<thead><tr><th class="vc_header_sort">File</th><th class="vc_header">Rev.</th></tr></thead>
<tbody>
<tr class="vc_row_even"><td><a href="%(dir)s/project/trunk/">trunk/</a></td><td>&nbsp;</td></tr>
</tbody>
</table>
"""


def fmt(tpl, **kw):
    d = {"vsn": VERSION, "doc": DOCROOT, "dir": DIR}
    d.update(kw)
    return tpl % d


def roots_page():
    if PAGE == "default12":
        return fmt(DEFAULT12)
    footer = (CUSTOM_FOOTER if PAGE == "custom" else fmt(CLASSIC_FOOTER))
    return (fmt(CLASSIC_HEADER, title="ViewVC Repository Listing", h1="Repository Listing")
            + fmt(ROOTS_BODY) + footer)


def dir_page():
    return (fmt(CLASSIC_HEADER, title="[project] Index of /", h1="Index of /")
            + fmt(DIR_BODY) + fmt(CLASSIC_FOOTER))


CUSTOM_FOOTER = ("\n<hr />\n<p>Example Corp source browser &mdash; "
                 "contact scm-admins</p>\n</body>\n</html>\n")

DECOY = ("<html><head><title>Team wiki</title></head><body><h1>Source browsing</h1>"
         "<p>Our old ViewVC 1.1.2 install was retired; use the GitLab UI now.</p>"
         "</body></html>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if PAGE == "decoy":
            if path == DIR + "/" or path.startswith(DIR + "/"):
                return self._send(200, DECOY)
            return self._send(404, "<html><body>Not Found</body></html>")
        if path == DIR + "/":
            if PAGE == "redirect":
                return self._send(302, "", headers={"Location": DIR + "/project/"})
            return self._send(200, roots_page())
        if path.startswith(DIR + "/project/"):
            return self._send(200, dir_page())
        return self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_HEAD(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
