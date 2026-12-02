#!/usr/bin/env python3
# Mock for Sitecore Experience Platform — CVE-2021-42237
# pre-auth NetDataContractSerializer deserialization in
# /sitecore/shell/ClientBin/Reporting/Report.ashx.
#
# Modes (SITECORE_MODE env):
#   vuln    — Report.ashx parses the posted query like ReportDataSerializer:
#             every <parameter> carrying a name attribute has its root element
#             "deserialized" by a tiny NetDataContractSerializer simulator that
#             honours z:Assembly / z:Type:
#               * an assembly other than mscorlib / System / "0" cannot be
#                 loaded -> the handler renders a SerializationException
#                 ("Assembly '<name>' is not found.") with stack trace, HTTP 200
#                 (the same error rendering the Metasploit check keys on);
#               * the public SortedSet / ComparisonComparer / Process.Start
#                 (TypeConfuseDelegate) gadget is "invoked": the only command
#                 understood is a PowerShell DownloadString('..'+'..') whose
#                 quoted pieces are concatenated (like PowerShell would) and the
#                 URL is fetched and discarded — the OOB callback.
#             Empty / unparsable bodies give the ArgumentNullException trace a
#             real Report.ashx returns.
#   patched — Report.ashx removed (vendor fix KB1000776): IIS 404.
#   reflect — a WAF / error page that echoes the raw request body inside a 500
#             page without deserializing it. Proves the feed keys on a real
#             serializer exception, not on reflection of its token.
#
# No subprocess / os.system / exec / eval / file I/O.
import os
import re
import urllib.request
import xml.etree.ElementTree as ET
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

MODE = os.environ.get("SITECORE_MODE", "patched")
REPORT_PATH = "/sitecore/shell/clientbin/reporting/report.ashx"
Z_NS = "{http://schemas.microsoft.com/2003/10/Serialization/}"

HOME = (
    "<html><head><title>Sitecore</title></head><body>"
    "<h1>Welcome to Sitecore</h1></body></html>\n"
)

TRACE_TAIL = (
    "   at Sitecore.Analytics.Reporting.ReportDataSerializer.DeserializeParameters(XElement parametersElement)\r\n"
    "   at Sitecore.Analytics.Reporting.ReportDataSerializer.DeserializeQuery(Stream stream)\r\n"
    "   at Sitecore.sitecore.shell.ClientBin.Reporting.Report.ProcessReport(HttpContext context)\r\n"
    "   at Sitecore.sitecore.shell.ClientBin.Reporting.Report.ProcessRequest(HttpContext context)\r\n"
)

ARG_NULL = (
    "System.ArgumentNullException: Value cannot be null.\r\n"
    "Parameter name: element\r\n"
    "   at System.Xml.Linq.XContainer.Element(XName name)\r\n"
    "   at Sitecore.Analytics.Reporting.ReportDataSerializer.DeserializeQuery(Stream stream)\r\n"
    "   at Sitecore.sitecore.shell.ClientBin.Reporting.Report.ProcessReport(HttpContext context)\r\n"
    "   at Sitecore.sitecore.shell.ClientBin.Reporting.Report.ProcessRequest(HttpContext context)\r\n"
)

GADGET_MARKERS = (
    "System.Collections.Generic.SortedSet`1",
    "System.Collections.Generic.ComparisonComparer`1",
    "System.Diagnostics.Process Start(System.String, System.String)",
)


def _known_assembly(asm):
    return asm == "0" or asm.startswith("mscorlib") or asm.startswith("System")


def _run_gadget(raw, root):
    """Simulate Process.Start(cmd.exe, "/c <cmd>") for the TypeConfuseDelegate
    gadget. Only `powershell ... DownloadString('<p1>'+'<p2>'...)` is honoured:
    the quoted pieces are concatenated and the URL is fetched and discarded."""
    if not all(m in raw for m in GADGET_MARKERS):
        return
    items = [e.text or "" for e in root.iter() if e.tag.endswith("}string")]
    if "cmd.exe" not in items:
        return
    for arg in items:
        if not arg.startswith("/c ") or "powershell" not in arg.lower():
            continue
        m = re.search(r"DownloadString\(((?:'[^']*'\s*\+\s*)*'[^']*')\)", arg)
        if not m:
            continue
        url = "".join(re.findall(r"'([^']*)'", m.group(1)))
        if url.startswith("http://"):
            try:
                urllib.request.urlopen(url, timeout=5).read()
            except Exception:
                pass


def report_ashx(raw):
    """Return the text a vulnerable Report.ashx renders for a posted body."""
    try:
        doc = ET.fromstring(raw)
    except ET.ParseError:
        return ARG_NULL
    params = doc.find("parameters")
    if params is None:
        return ARG_NULL
    for p in params.findall("parameter"):
        if p.get("name") is None:
            continue
        children = list(p)
        if not children:
            continue
        root = children[0]
        asm = root.get(Z_NS + "Assembly", "")
        typ = root.get(Z_NS + "Type", "")
        if asm and not _known_assembly(asm):
            return (
                "System.Runtime.Serialization.SerializationException: "
                "Assembly '%s' is not found.\r\n"
                "   at System.Runtime.Serialization.XmlObjectSerializerReadContextComplex"
                ".ResolveDataContractTypeInSharedTypeMode(String assemblyName, String typeName, Assembly& assembly)\r\n"
                "   at System.Runtime.Serialization.NetDataContractSerializer.InternalReadObject"
                "(XmlReaderDelegator xmlReader, Boolean verifyObjectName)\r\n"
                "   at System.Runtime.Serialization.NetDataContractSerializer.ReadObject(XmlReader reader)\r\n"
                % asm
            ) + TRACE_TAIL
        if typ.startswith("System.Collections.Generic.SortedSet`1"):
            _run_gadget(raw, root)
    return ARG_NULL


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n).decode("utf-8", "replace") if n > 0 else ""

    def _handle(self):
        path = urlsplit(self.path).path
        raw = self._body() if self.command == "POST" else ""
        if path in ("/", "/sitecore/login"):
            self._send(200, HOME)
            return
        if path.lower() != REPORT_PATH or MODE == "patched":
            self._send(404, "<h2>404 - File or directory not found.</h2>")
            return
        if MODE == "vuln":
            self._send(200, report_ashx(raw), "text/plain; charset=utf-8")
        elif MODE == "reflect":
            self._send(500, "<h1>Request rejected</h1><pre>%s</pre>" % raw)
        else:
            self._send(404, "<h2>404 - File or directory not found.</h2>")

    def do_GET(self):
        self._handle()

    def do_POST(self):
        self._handle()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
