"""게이트웨이 시험용 가짜 관제 서버: GET events / blocklist, POST events 만 흉내 낸다. /state/gw_mode: normal · safe(안전 모드) · blocked(출발지 차단)."""
import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path


def mode():
    try:
        return Path("/state/gw_mode").read_text().strip()
    except Exception:
        return "normal"


class H(BaseHTTPRequestHandler):
    def _send(self, obj):
        b = json.dumps(obj).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)

    def do_GET(self):
        if "/events" in self.path:
            return self._send({"events": []})
        if self.path.endswith("/blocklist"):
            m = mode()
            return self._send({"blocked": [{"ip": "10.0.0.99"}, {"ip": "10.0.0.98"}] if m == "blocked" else [], "safe_mode": {"since": 1} if m == "safe" else None})
        self.send_response(404); self.end_headers()

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self._send({"ok": True})

    def log_message(self, *a):
        pass


HTTPServer(("127.0.0.1", 8090), H).serve_forever()
