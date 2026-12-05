"""Valorant Dükkan Kontrolü: yerel web sunucusu.

Çalıştır:  python app.py
Tarayıcıda http://127.0.0.1:8765 açılır. Sunucu yalnızca bu bilgisayardan erişilebilir.
"""

import json
import secrets
import sys
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import riot_client
import secure_store

HOST = "127.0.0.1"
PREFERRED_PORT = 8765
ROOT = Path(__file__).parent
# Her açılışta yeni bir anahtar: başka sitelerin bu yerel API'yi çağırmasını engeller.
APP_TOKEN = secrets.token_urlsafe(32)

riot = riot_client.RiotSession()
_lock = threading.Lock()


class Handler(BaseHTTPRequestHandler):
    server_version = "VMC"
    sys_version = ""

    def log_message(self, fmt, *args):  # çerez/jeton içerebilecek ayrıntıları loglama
        sys.stderr.write(f"{self.command} {self.path.split('?')[0]} {args[1] if len(args) > 1 else ''}\n")

    # ---- yardımcılar -------------------------------------------------------
    def _host_ok(self):
        port = self.server.server_address[1]
        return self.headers.get("Host") in (f"127.0.0.1:{port}", f"localhost:{port}")

    def _send(self, code, body: bytes, ctype):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; img-src 'self' https://media.valorant-api.com; "
                         "style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; "
                         "connect-src 'self'; frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code, obj):
        self._send(code, json.dumps(obj, ensure_ascii=False).encode(), "application/json; charset=utf-8")

    def _guard_api(self):
        if not self._host_ok():
            self._json(403, {"error": "Geçersiz Host."})
            return False
        if not secrets.compare_digest(self.headers.get("X-App-Token", ""), APP_TOKEN):
            self._json(403, {"error": "Geçersiz uygulama anahtarı. Sayfayı yenile."})
            return False
        return True

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n > 20_000:
            return {}
        try:
            return json.loads(self.rfile.read(n) or b"{}")
        except json.JSONDecodeError:
            return {}

    def _riot_call(self, fn):
        try:
            with _lock:
                return self._json(200, fn())
        except riot_client.AuthError as e:
            riot.clear()
            return self._json(401, {"error": str(e), "needLogin": True})
        except riot_client.RiotError as e:
            return self._json(502, {"error": str(e)})
        except Exception as e:  # noqa: BLE001
            return self._json(500, {"error": f"Beklenmeyen hata: {type(e).__name__}: {e}"})

    # ---- yönlendirme -------------------------------------------------------
    def do_GET(self):
        path = self.path.split("?")[0]
        if path in ("/", "/index.html"):
            if not self._host_ok():
                return self._send(403, b"Forbidden", "text/plain")
            html = (ROOT / "index.html").read_text(encoding="utf-8")
            html = html.replace("{{APP_TOKEN}}", APP_TOKEN).replace("{{LOGIN_URL}}", riot_client.LOGIN_URL)
            return self._send(200, html.encode(), "text/html; charset=utf-8")
        if path == "/favicon.ico":
            return self._send(204, b"", "image/x-icon")
        if not path.startswith("/api/") or not self._guard_api():
            if not path.startswith("/api/"):
                self._send(404, b"Not found", "text/plain")
            return
        if path == "/api/status":
            return self._json(200, {"hasSession": secure_store.load_ssid() is not None})
        if path == "/api/store":
            return self._riot_call(riot.store)
        self._json(404, {"error": "Bulunamadı"})

    def do_POST(self):
        path = self.path.split("?")[0]
        if not self._guard_api():
            return
        if path == "/api/login":
            cookies = riot_client.parse_cookies(str(self._body().get("ssid", "")))
            if len(cookies.get("ssid", "")) < 20:
                return self._json(400, {"error": "Yapıştırılan metinde ssid çerezi bulunamadı."})
            secure_store.save_cookies(cookies)

            def verify():
                try:
                    return riot.verify()
                except riot_client.AuthError:
                    secure_store.delete_ssid()
                    raise
            return self._riot_call(verify)
        if path == "/api/logout":
            secure_store.delete_ssid()
            riot.clear()
            return self._json(200, {"ok": True})
        self._json(404, {"error": "Bulunamadı"})


def _make_server():
    try:
        return ThreadingHTTPServer((HOST, PREFERRED_PORT), Handler)
    except OSError:
        return ThreadingHTTPServer((HOST, 0), Handler)


def main():
    srv = _make_server()
    url = f"http://{HOST}:{srv.server_address[1]}/"
    print(f"Valorant Dükkan Kontrolü çalışıyor: {url}")
    print("Kapatmak için bu pencerede Ctrl+C.")
    if "--no-browser" not in sys.argv:
        threading.Timer(0.5, webbrowser.open, args=(url,)).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()


if __name__ == "__main__":
    main()
