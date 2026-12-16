#!/usr/bin/env python3

from http.server import BaseHTTPRequestHandler, HTTPServer

MAX_UPLOAD = 16 * 1024 * 1024


class UploadHandler(BaseHTTPRequestHandler):

    def do_POST(self):
        if self.path != "/upload":
            self.send_error(404)
            return

        try:
            size = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self.send_error(400)
            return

        if size <= 0 or size > MAX_UPLOAD:
            self.send_error(413)
            return

        remaining = size

        while remaining > 0:
            chunk = self.rfile.read(min(65536, remaining))

            if not chunk:
                self.send_error(400)
                return

            remaining -= len(chunk)

        print(f"Received {size} dummy bytes", flush=True)

        response = f"Upload received: {size} bytes\n".encode()

        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(response)))
        self.end_headers()
        self.wfile.write(response)


server = HTTPServer(("10.10.0.77", 80), UploadHandler)

print("NFW Lab Upload Server Ready", flush=True)

server.serve_forever()
