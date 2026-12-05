#!/usr/bin/env python3
"""XHP CMS mock — CVE-2006-1371 (HTMLArea FileManager unauthenticated upload).

Paths mirror the xhp_0_5 / xhp_0_5_1 tarballs, installed at "/" and "/xhp":
  inc/htmlarea/plugins/FileManager/standalonemanager.php  "XHP File Manager" page (public in every mode)
  inc/htmlarea/plugins/FileManager/images.php            processUploads(): multipart `dir` + `upload`
                                                          into <base>/filemanager/<dir>; deleteFiles(): ?delf=
  filemanager/<file>                                      the upload directory, web-served
  index.php                                               footer "Powered by XHP CMS v<version></a>"

Modes (XHP_MODE):
  vuln     0.5   — any upload is stored (file name escaped like Files::escape) and a
                   stored .php is "executed" when fetched: the mock only evaluates the
                   benign probe shape <?php echo '<WORD>'.(A*B); @unlink(__FILE__); ?>
                   (prints WORD + A*B and deletes the file); anything else is raw source.
  noexec   0.5   — uploads are stored but filemanager/ serves .php as raw source
                   (PHP disabled there): exercises the feed's cleanup + version fallback.
  patched  0.5.1 — _processFiles() finds no session and drops the upload; footer v0.5.1.
"""
import os
import re
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("XHP_MODE", "patched")
VERSION = "0.5.1" if MODE == "patched" else "0.5"
BASES = ("", "/xhp")
FM = "/inc/htmlarea/plugins/FileManager"
FILES = {}
LOCK = threading.Lock()
PROBE = re.compile(r"^<\?php echo '(\w+)'\.\((\d+)\*(\d+)\); @unlink\(__FILE__\); \?>$")

FM_PAGE = (
    "<!DOCTYPE html PUBLIC \"-//W3C//DTD XHTML 1.0 Transitional//EN\" "
    "\"http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd\">\n<html>\n<head>\n"
    "\t<title>XHP File Manager</title>\n"
    "<script type=\"text/javascript\">\n\tvar thumbdir = \".thumbs\";\n"
    "\tvar base_url = \"http://localhost{base}/filemanager/\";\n</script>\n</head>\n<body>\n"
    "<div class=\"title\">XHP File Manager</div>\n"
    "<form action=\"images.php\" id=\"uploadForm\" name=\"uploadForm\" method=\"post\" "
    "enctype=\"multipart/form-data\">\n<input type=\"file\" name=\"upload\" id=\"upload\"/>\n"
    "<button type=\"submit\">Upload</button>\n</form>\n</body>\n</html>\n"
)
IMAGES_PAGE = "<html><head><title>Image List</title></head><body><table>{rows}</table></body></html>"
HOME_PAGE = (
    "<html><head><title>XHP CMS</title></head><body><h1>Welcome</h1>"
    "<a href=\"http://xhp.targetit.ro/\">Powered by XHP CMS v{version}</a><br/>"
    "<a href=\"http://lars.targetit.ro/\">Site engine is copyright &copy; 2003-2006 Laurentiu Matei</a>"
    "</body></html>"
)


class ThreadingHTTPServer(ThreadingMixIn, HTTPServer):
    daemon_threads = True


def parse_multipart(ctype, body):
    """Minimal multipart/form-data parser: {name: (filename|None, bytes)}."""
    m = re.search(r'boundary="?([^";]+)"?', ctype or "")
    if not m:
        return {}
    delim = b"--" + m.group(1).encode()
    fields = {}
    for part in body.split(delim)[1:]:
        if part.startswith(b"--"):
            break
        part = part[2:] if part.startswith(b"\r\n") else part
        head, sep, value = part.partition(b"\r\n\r\n")
        if not sep:
            continue
        if value.endswith(b"\r\n"):
            value = value[:-2]
        disp = head.decode("latin-1")
        name = re.search(r'name="([^"]*)"', disp)
        fname = re.search(r'filename="([^"]*)"', disp)
        if name:
            fields[name.group(1)] = (fname.group(1) if fname else None, value)
    return fields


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

    def _split(self):
        url = urlsplit(self.path)
        for base in sorted(BASES, key=len, reverse=True):
            if base == "" or url.path == base or url.path.startswith(base + "/"):
                return base, url.path[len(base):], parse_qs(url.query)
        return None, url.path, parse_qs(url.query)

    def _images(self, method, base, query):
        # FileManager::processUploads(): needs $_POST['dir'] and $_FILES['upload'].
        if method == "POST":
            length = int(self.headers.get("Content-Length", 0) or 0)
            form = parse_multipart(self.headers.get("Content-Type"), self.rfile.read(length))
            rel = unquote(form.get("dir", (None, b""))[1].decode("latin-1"))
            fname, data = form.get("upload", (None, b""))
            if MODE != "patched" and rel == "/" and fname:
                name = re.sub(r"[^\w._]", "_", fname)  # Files::escape
                with LOCK:
                    FILES[(base, name)] = data.decode("latin-1")
        # FileManager::deleteFiles(): ?delf=<relative> (unauthenticated in 0.5 and 0.5.1).
        delf = query.get("delf", [""])[0].lstrip("/")
        if delf:
            with LOCK:
                FILES.pop((base, delf), None)
        with LOCK:
            rows = "".join(f"<tr class=\"block\"><td>{n}</td></tr>" for (b, n) in FILES if b == base)
        return self._send(200, IMAGES_PAGE.format(rows=rows))

    def _handle(self, method):
        base, path, query = self._split()
        if base is None:
            return self._send(404, "Not found")
        if path == FM + "/standalonemanager.php":
            return self._send(200, FM_PAGE.format(base=base))
        if path == FM + "/images.php":
            return self._images(method, base, query)
        if path in ("/", "/index.php"):
            return self._send(200, HOME_PAGE.format(version=VERSION))
        if path.startswith("/filemanager/"):
            name = path[len("/filemanager/"):]
            with LOCK:
                contents = FILES.get((base, name))
            if contents is None:
                return self._send(404, "Not found")
            if MODE == "vuln" and name.endswith(".php"):
                m = PROBE.match(contents)
                if m:
                    with LOCK:
                        FILES.pop((base, name), None)  # unlink(__FILE__)
                    return self._send(200, m.group(1) + str(int(m.group(2)) * int(m.group(3))))
            return self._send(200, contents, ct="text/plain")
        return self._send(404, "Not found")

    def do_GET(self):
        self._handle("GET")

    def do_POST(self):
        self._handle("POST")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)  # HTTP:80 + HTTPS:443 (cert from the base image)
