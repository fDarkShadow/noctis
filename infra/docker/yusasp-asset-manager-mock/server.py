#!/usr/bin/env python3
"""YusASP Web Asset Manager mock — CVE-2005-1668 unprotected assetmanager.asp.

The asset manager (InnovaStudio editor, <dir>/assetmanager.asp) has no access
control: a direct GET opens the file manager of the web folder, printing the
physical base folder in hidden inpAssetBaseFolder fields next to the folder
selector, the delete form and the upload form.

YUSASP_MODE:
  vuln      assetmanager.asp served without authentication
  patched   the directory is protected: 302 to the site login page
  source    ASP not executed: the .asp file is served as raw source text
  catchall  not the product: every path returns the same file-manager page
            (the random-sibling control must keep the feed clean)
  login     200 login form that only mentions inpAssetBaseFolder in a script
  nocontrol 200 page with a filled inpAssetBaseFolder field but no file-manager
            control (folder selector, delete or upload form)
YUSASP_DIR:   install dir (default /editor/assetmanager)
YUSASP_STYLE: "innova" (default, inpAssetBaseFolder0..3) or "legacy" (a single
              inpAssetBaseFolder field, value before name)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("YUSASP_MODE", "patched")
DIR = os.environ.get("YUSASP_DIR", "/editor/assetmanager").rstrip("/")
STYLE = os.environ.get("YUSASP_STYLE", "innova")
PAGE_PATH = (DIR + "/assetmanager.asp").lower()
BASE = r"C:\Inetpub\wwwroot\assets"

FIELDS_INNOVA = (
    '<input type="hidden" name="inpAssetBaseFolder0" id="inpAssetBaseFolder0" value="%s">\n'
    '<input type="hidden" name="inpAssetBaseFolder1" id="inpAssetBaseFolder1" value="">\n'
    '<input type="hidden" name="inpAssetBaseFolder2" id="inpAssetBaseFolder2" value="">\n'
    '<input type="hidden" name="inpAssetBaseFolder3" id="inpAssetBaseFolder3" value="">\n'
)
FIELDS_LEGACY = '<input value="%s" type="hidden" name="inpAssetBaseFolder">\n'

PAGE = """<html><head><title>Asset Manager</title>
<meta http-equiv="Content-Type" content="text/html; charset=utf-8">
<link href="style.css" rel="stylesheet" type="text/css">
<script>
function changeFolder(){Form1.elements.inpCurrFolder.value=document.getElementById("selCurrFolder").value;Form1.submit();}
function deleteFile(i){Form1.elements.inpFileToDelete.value=document.getElementById("inpFile"+i).value;Form1.submit();}
</script>
</head>
<body onload="loadText();this.focus();" style="overflow:hidden;margin:0px;">
%s
<table width="100%%" height="100%%" align=center cellpadding=0 cellspacing=0 border=0>
<tr><td valign=top>
<form method=post name="Form1" id="Form1">
<input type="hidden" name="inpFileToDelete" ID="Hidden1">
<input type="hidden" name="inpCurrFolder" ID="Hidden2">
<select name='selCurrFolder' id='selCurrFolder' onchange='changeFolder()' class='inpSel'><option value="%s" selected>Assets</option></select>
</form>
<div id="divFiles"><table width=100%%>
<tr style='background:#f7f7f7'>
<td><img src='images/ico_gif.gif'></td>
<td valign=top style='cursor:pointer;' onclick="selectFile(1)" width=100%% ><u id="idFile1">logo.gif</u></td>
<input type=hidden name=inpFile1 id=inpFile1 value="/assets/logo.gif">
<td valign=top align=right nowrap>2.4 kb&nbsp;</td>
<td valign=top nowrap onclick="deleteFile(1)"><u style='font-size:10px;cursor:pointer;color:crimson'>del</u></td>
</tr></table></div>
<input type=hidden name=inpUploadedFile id=inpUploadedFile value=''>
<input type=hidden name=inpNumOfFiles id=inpNumOfFiles value='1'>
<form enctype="multipart/form-data" method="post" name="Form2" id="Form2">
<input type="hidden" name="inpCurrFolder2" ID="inpCurrFolder2">
<span name="txtLang" id="txtLang">Upload File</span>: <input type="file" id="File1" name="File1" class="inpTxt">&nbsp;
<input name="btnUpload" id="btnUpload" type="button" value="upload" onclick="upload()" class="inpBtn">
</form>
</td></tr></table>
</body></html>
"""

SOURCE = """<%%
response.Expires=0
%%>
<!-- #INCLUDE FILE='settings.asp' -->
<%%
set oFSO = server.CreateObject ("Scripting.FileSystemObject")
set oFolder_base0 = oFSO.GetFolder(server.MapPath(arrBaseFolder(0)))
%%>
<html><head><title>Asset Manager</title></head><body>
<input type="hidden" name="inpAssetBaseFolder0" id="inpAssetBaseFolder0" value="<%%=oFolder_base0.path%%>">
<form method=post name="Form1" id="Form1">
<input type="hidden" name="inpFileToDelete" ID="Hidden1">
<input type="hidden" name="inpCurrFolder" ID="Hidden2">
</form>
</body></html>
"""

LOGIN = """<html><head><title>Site administration</title>
<script>/* assetmanager.asp reads inpAssetBaseFolder once logged in */</script></head>
<body><form method="post" action="/login.asp">
User <input type="text" name="user"> Password <input type="password" name="pass">
<input type="submit" value="Login"></form></body></html>
"""


def asset_page():
    fields = (FIELDS_LEGACY if STYLE == "legacy" else FIELDS_INNOVA) % BASE
    return PAGE % (fields, BASE)


class Handler(BaseHTTPRequestHandler):
    server_version = "Microsoft-IIS/5.0"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path.lower()
        if MODE == "catchall":
            self._send(200, asset_page())
            return
        if path == PAGE_PATH:
            if MODE == "vuln":
                self._send(200, asset_page())
            elif MODE == "source":
                self._send(200, SOURCE % (), ct="text/plain")
            elif MODE == "nocontrol":
                self._send(200, "<html><body>\n" + FIELDS_INNOVA % BASE + "</body></html>\n")
            elif MODE == "login":
                self._send(200, LOGIN)
            else:
                self._send(302, "", extra={"Location": "/login.asp?ReturnUrl=" + PAGE_PATH})
            return
        self._send(404, "<html><body><h1>The page cannot be found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
