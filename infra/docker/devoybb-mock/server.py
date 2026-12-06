#!/usr/bin/env python3
"""DevoyBB Web Forum mock — index.php laid out like the real 1.0.2a templates
(styles/default/templates/index.htm + footer.htm): the "- Powered by DevoyBB"
<title> and the "Powered by DevoyBB <version>" footer are on different lines.

Env:
  DEVOYBB_MODE     vuln (1.0.0) | patched (1.0.2a)
  DEVOYBB_VERSION  overrides the footer version string
  DEVOYBB_DIR      install folder ("" = web root, default "/forum")
  DEVOYBB_LINK     footer link host (default: xtreme-boards.com for 1.0.0 as in
                   the real 1.0.0 footer.htm, devoybb.com otherwise, since 1.0.1)
  DEVOYBB_NOTITLE  "1" = drop the DevoyBB <title> (another app quoting the footer)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("DEVOYBB_MODE", "patched") == "vuln"
VERSION = os.environ.get("DEVOYBB_VERSION") or ("1.0.0" if VULN_MODE else "1.0.2a")
DIR = os.environ.get("DEVOYBB_DIR", "/forum").rstrip("/")
LINK = os.environ.get("DEVOYBB_LINK") or (
    "www.xtreme-boards.com" if VERSION == "1.0.0" else "www.devoybb.com")
NOTITLE = os.environ.get("DEVOYBB_NOTITLE") == "1"

TITLE = "Noctis Forum: Main Page - Powered by DevoyBB" if not NOTITLE else "Noctis Links"

PAGE = f"""<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01 Transitional//EN">
<html>
<head>
<title>{TITLE}</title>
<meta http-equiv="Content-Type" content="text/html; charset=iso-8859-1">

</head>
<body>
  <!-- Main content is put here -->
  <BR>
<table width="95%" border=0 align="center" cellpadding=3 cellspacing=1>
  <tr><td><a href="forum.php?fid=1">General Discussion</a></td><td>12</td></tr>
</table>

						<table width="95%" border=0 align="center" cellpadding=3 cellspacing=1 bgcolor="#000000">
							<tr bgcolor="#EEEEEE">
								<td height="42" align="center">
									<font face="Verdana" size="1" color="#000000"> &lt; 
									<a href="index.php">Home</a> - 
									<a href="mailto:admin@example.com">Contact Us</a> &gt; 
									<br>
									Powered by <a href="http://{LINK}" target="_blank"><strong>DevoyBB {VERSION}</strong></a> &copy; 2002 - 2004.
									<br>
									[ 7 queries used ] 
									[ Generated with 21% sql and 79% php ]
								</td>
							</tr>
						</table>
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
        path = self.path.split("?", 1)[0]
        if path in (DIR + "/index.php", DIR + "/"):
            self._send(200, PAGE)
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
