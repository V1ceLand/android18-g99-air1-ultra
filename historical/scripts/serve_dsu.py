"""Serve exactly the verified test image over an ADB reverse loopback tunnel."""
import http.server
import json
import os
import pathlib
import shutil
import time

BASE = pathlib.Path(__file__).resolve().parent
IMAGE = BASE / "system-air1-bpf37-debug.img.gz"
URL_PATH = "/air1-android18-bpf37-debug.gz"


class Handler(http.server.BaseHTTPRequestHandler):
    def serve(self, body):
        if self.path != URL_PATH:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/gzip")
        self.send_header("Content-Length", str(IMAGE.stat().st_size))
        self.end_headers()
        if body:
            try:
                with IMAGE.open("rb") as source:
                    shutil.copyfileobj(source, self.wfile, 1024 * 1024)
            except (BrokenPipeError, ConnectionResetError):
                self.log_message("client disconnected")

    def do_GET(self):
        self.serve(True)

    def do_HEAD(self):
        self.serve(False)

    def log_message(self, message, *args):
        with (BASE / "dsu-http.log").open("a", encoding="utf-8") as log:
            log.write(time.strftime("%Y-%m-%d %H:%M:%S ") + message % args + "\n")


server = http.server.ThreadingHTTPServer(("127.0.0.1", 8765), Handler)
(BASE / "dsu-http-server.json").write_text(json.dumps({
    "pid": os.getpid(), "host": "127.0.0.1", "port": 8765,
    "url": "http://127.0.0.1:8765" + URL_PATH, "image": str(IMAGE)
}, indent=2))
server.serve_forever()
