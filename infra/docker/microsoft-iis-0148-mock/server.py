#!/usr/bin/env python3
"""Microsoft IIS 5.0 mock — default "404 Not Found" error page (MS02-018,
CVE-2002-0148).

IIS 4.0/5.0/5.1 answer a missing file with the custom error page
%WINDIR%\\help\\iisHelp\\common\\404b.htm, whose inline script builds a link
to the site's home page from document.URL and writes it with document.write
without encoding it. The three variants below are the exact script lines the
IIS servicing tool (spiisupd) looks for and replaces:

IIS_MODE:
  vuln     original page: document.write('<A HREF="' + urlresult + '">' +
           displayresult + "</a>") — URL text written unencoded.
  escape   first fix: urlresult wrapped in escape(), displayresult still
           written unencoded (still vulnerable, replaced later).
  patched  final fix: InsertElementAnchor(urlresult, displayresult), which
           HTML-encodes both through HtmlEncode()/TagAttrib()/URI().
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("IIS_MODE", "patched")

SINKS = {
    "vuln": "\tdocument.write('<A HREF=\"' + urlresult + '\">' + displayresult + \"</a>\");\r\n",
    "escape": "\tdocument.write( '<A HREF=\"' + escape(urlresult) + '\">' + displayresult + \"</a>\");\r\n",
    "patched": "\tInsertElementAnchor(urlresult, displayresult);\r\n",
}

HELPERS = (
    "\r\n"
    "function HtmlEncode(text)\r\n"
    "{\r\n"
    "    return text.replace(/&/g, '&amp').replace(/'/g, '&quot;').replace(/</g, '&lt;').replace(/>/g, '&gt;');\r\n"
    "}\r\n"
    "\r\n"
    "function TagAttrib(name, value)\r\n"
    "{\r\n"
    "    return ' '+name+'=\"'+HtmlEncode(value)+'\"';\r\n"
    "}\r\n"
    "\r\n"
    "function PrintTag(tagName, needCloseTag, attrib, inner){\r\n"
    "    document.write( '<' + tagName + attrib + '>' + HtmlEncode(inner) );\r\n"
    "    if (needCloseTag) document.write( '</' + tagName +'>' );\r\n"
    "}\r\n"
    "\r\n"
    "function URI(href)\r\n"
    "{\r\n"
    "    IEVer = window.navigator.appVersion;\r\n"
    "    IEVer = IEVer.substr( IEVer.indexOf('MSIE') + 5, 3 );\r\n"
    "\r\n"
    "    return (IEVer.charAt(1)=='.' && IEVer >= '5.5') ?\r\n"
    "        encodeURI(href) :\r\n"
    "        escape(href).replace(/%3A/g, ':').replace(/%3B/g, ';');\r\n"
    "}\r\n"
    "\r\n"
    "function InsertElementAnchor(href, text)\r\n"
    "{\r\n"
    "    PrintTag('A', true, TagAttrib('HREF', URI(href)), text);\r\n"
    "}\r\n"
    "\r\n"
)


def page_404(mode):
    return (
        "<!DOCTYPE HTML PUBLIC \"-//W3C//DTD HTML 3.2 Final//EN\">\r\n"
        "<html dir=ltr>\r\n\r\n<head>\r\n"
        "<style>\r\na:link\t\t\t{font:8pt/11pt verdana; color:FF0000}\r\n"
        "a:visited\t\t{font:8pt/11pt verdana; color:4e4e4e}\r\n</style>\r\n\r\n"
        "<META NAME=\"ROBOTS\" CONTENT=\"NOINDEX\">\r\n\r\n"
        "<title>The page cannot be found</title>\r\n\r\n"
        "<META HTTP-EQUIV=\"Content-Type\" Content=\"text-html; charset=Windows-1252\">\r\n"
        "</head>\r\n\r\n"
        "<script> \r\nfunction Homepage(){\r\n<!--\r\n"
        "// in real bits, urls get returned to our script like this:\r\n"
        "// res://shdocvw.dll/http_404.htm#http://www.DocURL.com/bar.htm \r\n\r\n"
        "\tDocURL=document.URL;\r\n\t\r\n"
        "\tprotocolIndex=DocURL.indexOf(\"://\",4);\r\n\t\r\n"
        "\tserverIndex=DocURL.indexOf(\"/\",protocolIndex + 3);\r\n\r\n"
        "\tBeginURL=DocURL.indexOf(\"#\",1) + 1;\r\n"
        "\turlresult=DocURL.substring(BeginURL,serverIndex);\r\n\t\t\r\n"
        "\tdisplayresult=DocURL.substring(protocolIndex + 3 ,serverIndex);\r\n"
        + SINKS[mode]
        + "}\r\n"
        + (HELPERS if mode == "patched" else "")
        + "//-->\r\n</script>\r\n\r\n"
        "<body bgcolor=\"FFFFFF\">\r\n\r\n"
        "<table width=\"410\" cellpadding=\"3\" cellspacing=\"5\">\r\n"
        "  <tr><td align=\"left\" valign=\"middle\" width=\"360\">\r\n"
        "\t<h1 style=\"COLOR:000000; FONT: 13pt/15pt verdana\">The page cannot be found</h1>\r\n"
        "  </td></tr>\r\n"
        "  <tr><td width=\"400\" colspan=\"2\">\r\n"
        "\t<font style=\"COLOR:000000; FONT: 8pt/11pt verdana\">The page you are looking for might have been removed, "
        "had its name changed, or is temporarily unavailable.</font></td></tr>\r\n"
        "  <tr><td width=\"400\" colspan=\"2\">\r\n"
        "\t<font style=\"COLOR:000000; FONT: 8pt/11pt verdana\">\r\n"
        "\t<hr color=\"#C0C0C0\" noshade>\r\n"
        "\t<p>Please try the following:</p>\r\n"
        "\t<ul>\r\n"
        "\t  <li>If you typed the page address in the Address bar, make sure that it is spelled correctly.<br></li>\r\n"
        "\t  <li>Open the \r\n\t  <script>\r\n\t  <!--\r\n\t  if (!((window.navigator.userAgent.indexOf(\"MSIE\") > 0) "
        "&& (window.navigator.appVersion.charAt(0) == \"2\")))\r\n\t  {\r\n\t  \tHomepage();\r\n\t  }\r\n\t  //-->\r\n\t  </script>\r\n"
        "\t  home page, and then look for links to the information you want.</li>\r\n"
        "\t</ul>\r\n"
        "\t<h2 style=\"font:8pt/11pt verdana; color:000000\">HTTP 404 - File not found<br>\r\n"
        "\tInternet Information Services<BR></h2>\r\n"
        "\t</font></td></tr>\r\n</table>\r\n</body>\r\n</html>\r\n"
    )


class Handler(BaseHTTPRequestHandler):
    server_version = "Microsoft-IIS/5.0"
    sys_version = ""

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
        path = self.path.partition("?")[0]
        if path in ("/", "/iisstart.asp", "/default.htm"):
            self._send(200, "<html><head><title>Under Construction</title></head>"
                            "<body><p>Under Construction</p></body></html>")
        else:
            self._send(404, page_404(MODE if MODE in SINKS else "patched"))

    def do_HEAD(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)  # HTTP:80 + HTTPS:443 (cert from the base image)
