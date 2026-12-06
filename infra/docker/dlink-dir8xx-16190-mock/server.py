#!/usr/bin/env python3
"""D-Link DIR-850L/868L/885L/895L SharePort Web Access mock
(CVE-2018-9032, CVE-2019-16190 — the same flaw on two firmware lines).

SharePort's folder_view.php / category_view.php are static HTML + JavaScript;
the login is decided by the reply of logininfo.xml?request=get_login_info
(a <redirect_page> element sends the browser to the login page).

Modes (DLINK_SHAREPORT_MODE):
  vuln           pages served at / and /webaccess/; logininfo.xml returns the
                 account fields with no <redirect_page>          -> QoD 97
  vuln_webaccess as vuln, but the portal lives under /webaccess/ only
                 (/folder_view.php and /logininfo.xml at the root 404) -> QoD 97
  vuln_pageonly  pages served, logininfo.xml absent (404)        -> QoD 75
  patched        same static pages, but logininfo.xml answers an
                 unauthenticated client with <redirect_page>     -> no finding
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("DLINK_SHAREPORT_MODE", "patched")

FOLDER_VIEW = """<html>
<head>
<meta http-equiv="Content-Type" content="text/html; charset=utf-8">
<title>SharePort Web Access</title>
<link rel="stylesheet" type="text/css" href="webfile_css/layout.css">
<script type="text/javascript" src="js/public.js"></script>
<script type="text/javascript">
function check_user_info(redirect_page)
{
	if (redirect_page != null) {
		location.href = html_obj.get_value(redirect_page);
		return 0;
	}
	return 1;
}
function get_login_info()
{
	var para = "request=get_login_info";
	exec_webfile_cgi(para);
}
function load_webfile_settings()
{
	if (volid == "") {
		alert("No HardDrive Connected");
		return;
	}
	location.href='doc.php?volid=' + volid;
}
</script>
</head>
<body onLoad="load_value();get_login_info()">
<div id="file_list"></div>
</body>
</html>
"""

CATEGORY_VIEW = FOLDER_VIEW.replace("file_list", "category_list")

LOGININFO_OPEN = ("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                  "<root><user_name>admin</user_name><user_pwd></user_pwd>"
                  "<volid>1</volid></root>\n")
LOGININFO_LOGIN = ("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                   "<root><redirect_page>login.php</redirect_page></root>\n")

PAGES = {
    "/folder_view.php": FOLDER_VIEW,
    "/category_view.php": CATEGORY_VIEW,
    "/webaccess/folder_view.php": FOLDER_VIEW,
    "/webaccess/category_view.php": CATEGORY_VIEW,
}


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
        url = urlsplit(self.path)
        path = url.path
        if MODE == "vuln_webaccess" and not path.startswith("/webaccess/"):
            self._send(404, "Not found", "text/plain")
        elif path in PAGES:
            self._send(200, PAGES[path])
        elif path in ("/logininfo.xml", "/webaccess/logininfo.xml") \
                and url.query == "request=get_login_info":
            if MODE in ("vuln", "vuln_webaccess"):
                self._send(200, LOGININFO_OPEN, "text/xml")
            elif MODE == "patched":
                self._send(200, LOGININFO_LOGIN, "text/xml")
            else:
                self._send(404, "Not found", "text/plain")
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
