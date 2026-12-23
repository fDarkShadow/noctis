#!/usr/bin/env python3
"""XWiki REST mock for CVE-2026-151563: the guest-readable code property of the Confluence float macro.

PROMACROS_MODE  vuln: width inserted as is; patched: width escaped first (both from xwiki-pro-macros)
MODE            private: guests get 401; root: XWiki deployed at the web root instead of /xwiki
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("PROMACROS_MODE", "patched") == "vuln"
MODE = os.environ.get("MODE", "")
PREFIX = "" if MODE == "root" else "/xwiki"
PATH = PREFIX + "/rest/wikis/xwiki/spaces/Confluence/spaces/Macros/pages/ConfluenceFloat/objects/XWiki.WikiMacroClass/0/properties/code"

if VULN:
    BOX = '  {{box cssClass="$cssClass" width="$wikimacro.parameters.width"}}\n  {{wikimacrocontent/}}\n  {{/box}}'
else:
    BOX = ("  #set ($width = $wikimacro.parameters.width)\n"
           "  #set ($escapedWidth = $services.rendering.escape(\"$!width\", 'xwiki/2.1'))\n"
           '  {{box cssClass="$cssClass" width="$escapedWidth"}}\n    {{wikimacrocontent/}}\n  {{/box}}')
XML = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?><property xmlns="http://www.xwiki.org" name="code" type="TextArea">'
       '<link href="http://localhost' + PATH + '" rel="self"/><attribute name="name" value="code"/>'
       '<value>{{velocity}}\n#macro(executeMacro)\n' + BOX + '\n#end\n#executeMacro\n{{/velocity}}</value></property>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path != PATH:
            self._send(404, "Not found", "text/plain")
        elif MODE == "private":
            self._send(401, "Unauthorized", "text/plain")
        else:
            self._send(200, XML, "application/xml;charset=UTF-8")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
