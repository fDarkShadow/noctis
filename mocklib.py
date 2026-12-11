
from http.server import HTTPServer
import os
def serve(h,c=HTTPServer):
    c(("127.0.0.1",int(os.environ["P"])),h).serve_forever()
