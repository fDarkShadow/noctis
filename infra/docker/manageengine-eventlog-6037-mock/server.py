#!/usr/bin/env python3
"""Mock Zoho ManageEngine EventLog Analyzer — agentUpload servlet zip
traversal (CVE-2014-6037).

The real servlet (com.adventnet.sa.agent.UploadHandlerServlet, /agentUpload)
takes an agent's multipart zip upload without authentication and extracts it
under <ELA>/data/<...>/, joining each entry name to that directory without
rejecting "..". An entry "../../webapps/event/x.jsp" therefore lands in the
"event" web application, which is served at "/", and Tomcat/JBoss compiles and
runs it. The upload answers 200 with an empty body.

Modes (EVENTLOG_MODE):
  vuln     — extracts entries with the unsafe join; a .jsp in the web root is
             "executed" on GET: the mock evaluates the
             out.print("NOCTIS" + (parseLong(a) + parseLong(b)) + "END") line
             with the request's a/b query values, as Tomcat would, and honours
             the self-delete (".delete()").
  static   — same unsafe extraction, but serves the file as plain text (no JSP
             engine): the GET returns the uploaded source, never the sum.
  patched  — fixed build: entry names are reduced to their base name, so the
             file stays in the data directory and the GET answers 404.
"""
import io
import os
import posixpath
import zipfile
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("EVENTLOG_MODE", "patched")

ELA_HOME = "/ela"
UPLOAD_DIR = ELA_HOME + "/data/AgentFiles"
WEBROOT = ELA_HOME + "/webapps/event"

# path -> bytes; a tiny in-memory filesystem
FILES = {}

JSP_SUM = (
    'out.print("NOCTIS" + (Long.parseLong(request.getParameter("a")) + '
    'Long.parseLong(request.getParameter("b"))) + "END");'
)


def _zip_part(body, ctype):
    """Return the bytes of the first multipart part that carries a filename."""
    if "boundary=" not in ctype:
        return None
    boundary = ctype.split("boundary=", 1)[1].split(";")[0].strip().strip('"')
    for part in body.split(b"--" + boundary.encode()):
        head, sep, content = part.partition(b"\r\n\r\n")
        if sep and b"filename=" in head:
            return content[:-2] if content.endswith(b"\r\n") else content
    return None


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

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n) if n else b""

    def do_POST(self):
        path = urlsplit(self.path).path
        data = self._body()
        if path != "/agentUpload":
            self._send(404, "Not found")
            return
        raw = _zip_part(data, self.headers.get("Content-Type", ""))
        try:
            # testzip() checks every entry's CRC, as java.util.zip does.
            zf = zipfile.ZipFile(io.BytesIO(raw or b""))
            if zf.testzip() is not None:
                raise zipfile.BadZipFile("crc")
            for info in zf.infolist():
                name = info.filename
                if MODE == "patched":
                    name = posixpath.basename(name.replace("\\", "/"))
                dest = posixpath.normpath(posixpath.join(UPLOAD_DIR, name))
                FILES[dest] = zf.read(info)
        except (zipfile.BadZipFile, ValueError):
            self._send(500, "<html><body>Error while uploading</body></html>")
            return
        self._send(200, "")

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path in ("/", "/event/index3.do"):
            self._send(200, "<title>ManageEngine EventLog Analyzer 9</title>")
            return
        dest = posixpath.normpath(WEBROOT + u.path)
        if not dest.startswith(WEBROOT + "/") or dest not in FILES:
            self._send(404, "<html><body>404 Not Found</body></html>")
            return
        src = FILES[dest].decode("utf-8", "replace")
        if MODE == "vuln" and dest.endswith(".jsp"):
            out = ""
            if JSP_SUM in src:
                q = parse_qs(u.query)
                try:
                    out = "NOCTIS%dEND" % (int(q["a"][0]) + int(q["b"][0]))
                except (KeyError, ValueError):
                    out = ""
            if ".delete()" in src:
                FILES.pop(dest, None)
            self._send(200, out)
        else:
            self._send(200, src, ct="text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
