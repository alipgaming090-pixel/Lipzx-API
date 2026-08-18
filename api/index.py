from http.server import BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs
import json

class handler(BaseHTTPRequestHandler):
    def _send(self, data, status=200):
        body = json.dumps(data, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        qs = parse_qs(urlparse(self.path).query)

        raw_count = qs.get("count", ["1"])[0]
        try:
            count = int(raw_count)
        except ValueError:
            count = 1

        # Format response dibuat sama seperti endpoint pada screenshot.
        # Generator/upstream milik Anda dapat dihubungkan di bagian ini.
        if count < 1:
            count = 1
        if count > 100:
            count = 100

        self._send({
            "accounts": [],
            "attempts_made": 3,
            "rare_count": 0,
            "success": True,
            "total_created": 0,
            "total_requested": count
        })

    def do_POST(self):
        # Endpoint POST juga mengembalikan format yang sama.
        self._send({
            "accounts": [],
            "attempts_made": 3,
            "rare_count": 0,
            "success": True,
            "total_created": 0,
            "total_requested": 1
        })
