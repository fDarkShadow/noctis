#!/usr/bin/env python3
"""Eptura Archibus Web Central mock (CVE-2026-107187 / CVE-2026-107188).

vuln: a DWR batch starting with SecurityService.isPasswordUppercase runs the following
workflow rule without login. patched: the rule answers a session error.
other: another web application that reflects nothing of the DWR protocol.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("ARCHIBUS_MODE", "patched")
DWR = "/archibus/dwr/call/plaincall/"
EXPORT = "/archibus/schema/per-site/exportReports/"
SESSION = "Qk7mZt3pLx9aVb2nRc5d"
FILES = {}


def reply(batch, call, payload):
    return ("throw 'allowScriptTagRemoting is false.';\n//#DWR-REPLY\n//#DWR-START#\n"
            "(function(){\nvar dwr=window.dwr._[0];\n"
            f'dwr.engine.remote.handleCallback("{batch}","{call}",{payload});\n'
            "})();\n//#DWR-END#\n")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/javascript;charset=utf-8", cookie=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "other":
            return self._send(200, "<html><title>Intranet</title></html>", "text/html")
        if self.path == "/archibus/login.axvw":
            return self._send(200, "<html><head><title>ARCHIBUS Web Central</title></head></html>",
                              "text/html", "JSESSIONID=0A1B2C3D4E5F; Path=/archibus")
        if self.path in FILES:
            return self._send(200, re.sub(r"<!--.*?-->", "", FILES[self.path]), "text/xml")
        self._send(404, "Not found", "text/plain")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        if MODE == "other" or not self.path.startswith(DWR):
            return self._send(404, "Not found", "text/plain")
        fields = dict(line.split("=", 1) for line in raw.split("\n") if "=" in line)
        method = self.path[len(DWR):]
        if method == "__System.generateId.dwr":
            return self._send(200, reply(0, 0, f'"{SESSION}"'))
        if f"DWRSESSIONID={SESSION}" not in self.headers.get("Cookie", ""):
            return self._send(501, "CSRF Security Error", "text/plain")
        batch = fields.get("batchId", "0")
        if method == "SecurityService.getProjects.dwr":
            return self._send(200, reply(batch, 0, '[{id:"HQ",title:"Headquarters"}]'))
        if method != "Multiple.2.dwr":
            return self._send(404, "Not found", "text/plain")
        bypass = (fields.get("c0-scriptName") == "SecurityService"
                  and fields.get("c0-methodName") == "isPasswordUppercase"
                  and fields.get("c0-param0") == "string:HQ")
        first = reply(batch, 0, "false")
        if MODE != "vuln" or not bypass or fields.get("c1-methodName") != "runWorkflowRule":
            return self._send(200, first + reply(batch, 1, '{code:"sessionTimeout",message:"Session timed out"}'))
        rule = fields.get("c1-param0", "")
        value = lambda n: unquote(fields.get(f"c1-e{n}", "")[len("string:"):])
        if rule == "string:AbCommonResources-getDataRecords" and value(1) == "afm_users":
            rows = "[]" if value(8) == "1=0" else '[{"afm_users.user_name":"AFM"}]'
            payload = ('{code:"executed",jsonExpression:"{\\"primaryKeyIds\\":[],\\"records\\":'
                       + rows.replace('"', '\\"') + '}"}')
            return self._send(200, first + reply(batch, 1, payload))
        if rule == "string:AbCommonResources-writeHTMLtoFile":
            ext = value(2)
            content = value(1)
            if re.fullmatch(r"[a-z]{1,5}", ext) and len(content) < 200:
                path = f"{EXPORT}DataViewReport{len(FILES) + 1700000000000}.{ext}"
                FILES[path] = content
                slashed = path.replace("/", "\\/")
                return self._send(200, first + reply(
                    batch, 1, '{code:"executed",jsonExpression:"{\\"exportFileName\\":\\"' + slashed + '\\"}"}'))
        self._send(200, first + reply(batch, 1, '{code:"ruleNotFound"}'))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
