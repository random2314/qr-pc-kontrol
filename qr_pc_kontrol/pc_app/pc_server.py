#!/usr/bin/env python3
"""
QR PC Kontrol - PC Sürümü (Masaüstü Uygulaması + Güvenli Sunucu)
----------------------------------------------------------------
Özellikler:
- Her başlatmada, bağlantı kesildiğinde veya süre dolduğunda rastgele tek kullanımlık QR kod üretir.
- Telefon uygulaması QR kodu okuttuğunda tek kullanımlık token'ı güvenli oturum anahtarına dönüştürür.
- Canlı ekran görüntüsü (WebSocket üzerinden hızlı binary JPEG akışı).
- Açık pencere / aktif uygulama listesi ve anlık CPU / RAM / Pil bilgisi.
- Uzaktan ekran kilitleme (OS kilidi), anlık açıp-kapatılabilen Uygulama Kilidi perdesi,
  ekran uyandırma ve uyku modu kontrolleri.
- Otomatik kendinden imzalı HTTPS sertifikası (mobil kameranın QR okuyabilmesi için).
"""

from __future__ import annotations

import asyncio
import ctypes
import datetime
import io
import ipaddress
import json
import os
import platform
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

import mss
import psutil
import qrcode
from aiohttp import WSMsgType, web
from PIL import Image, ImageTk

try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    HAS_CRYPTO = True
except ImportError:
    HAS_CRYPTO = False

try:
    import tkinter as tk
    from tkinter import ttk

    HAS_TK = True
except ImportError:
    HAS_TK = False


if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
    APP_DIR = Path(sys.executable).resolve().parent
    PHONE_DIR = Path(sys._MEIPASS) / "phone_app"
else:
    APP_DIR = Path(__file__).resolve().parent
    PHONE_DIR = APP_DIR.parent / "phone_app"
CERT_DIR = APP_DIR / ".certs"
DEFAULT_PORT = int(os.environ.get("QR_PC_PORT", "8765"))
QR_TTL_SECONDS = int(os.environ.get("QR_TTL_SECONDS", "120"))


def get_local_ip() -> str:
    """Yerel ağdaki (LAN) aktif IPv4 adresini bulur."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("8.8.8.8", 80))
        ip = sock.getsockname()[0]
    except Exception:
        try:
            ip = socket.gethostbyname(socket.gethostname())
        except Exception:
            ip = "127.0.0.1"
    finally:
        sock.close()
    return ip


def ensure_self_signed_cert(lan_ip: str) -> Optional[Tuple[Path, Path]]:
    """Mobil kamera erişimi için LAN IP içeren self-signed HTTPS sertifikası oluşturur."""
    if not HAS_CRYPTO:
        return None
    CERT_DIR.mkdir(parents=True, exist_ok=True)
    cert_path = CERT_DIR / "cert.pem"
    key_path = CERT_DIR / "key.pem"
    ip_marker = CERT_DIR / "ip.txt"

    if cert_path.exists() and key_path.exists() and ip_marker.exists():
        if ip_marker.read_text(encoding="utf-8").strip() == lan_ip:
            return cert_path, key_path

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, "QR PC Kontrol"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "QR PC Kontrol Local"),
        ]
    )
    san_entries: List[x509.GeneralName] = [
        x509.DNSName("localhost"),
        x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
    ]
    try:
        san_entries.append(x509.IPAddress(ipaddress.ip_address(lan_ip)))
    except ValueError:
        pass

    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=365))
        .add_extension(x509.SubjectAlternativeName(san_entries), critical=False)
        .sign(private_key, hashes.SHA256())
    )

    key_path.write_bytes(
        private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    ip_marker.write_text(lan_ip, encoding="utf-8")
    return cert_path, key_path


def get_open_windows() -> List[Dict[str, str]]:
    """İşletim sistemine göre açık pencereleri / aktif uygulamaları döndürür."""
    system = platform.system()
    results: List[Dict[str, str]] = []
    seen: Set[str] = set()

    if system == "Windows":
        try:
            user32 = ctypes.windll.user32
            enum_proc = ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p)

            def callback(hwnd: int, _lparam: int) -> bool:
                if not user32.IsWindowVisible(hwnd):
                    return True
                length = user32.GetWindowTextLengthW(hwnd)
                if length <= 0:
                    return True
                buf = ctypes.create_unicode_buffer(length + 1)
                user32.GetWindowTextW(hwnd, buf, length + 1)
                title = buf.value.strip()
                if title and title not in seen and title not in ("Program Manager", "Settings"):
                    seen.add(title)
                    results.append({"title": title, "type": "window"})
                return True

            user32.EnumWindows(enum_proc(callback), 0)
        except Exception:
            pass

    elif system == "Darwin":
        try:
            script = (
                'tell application "System Events" to get name of '
                '(processes where background only is false)'
            )
            out = subprocess.check_output(
                ["osascript", "-e", script], text=True, timeout=2.5, stderr=subprocess.DEVNULL
            )
            for name in [n.strip() for n in out.split(",") if n.strip()]:
                if name not in seen:
                    seen.add(name)
                    results.append({"title": name, "type": "app"})
        except Exception:
            pass

    else:
        if shutil.which("wmctrl"):
            try:
                out = subprocess.check_output(
                    ["wmctrl", "-l"], text=True, timeout=2.5, stderr=subprocess.DEVNULL
                )
                for line in out.splitlines():
                    parts = line.split(None, 3)
                    if len(parts) == 4:
                        title = parts[3].strip()
                        if title and title not in seen:
                            seen.add(title)
                            results.append({"title": title, "type": "window"})
            except Exception:
                pass

    if not results:
        # Yedek: en yüksek bellek kullanan kullanıcı uygulamaları
        procs = []
        for proc in psutil.process_iter(["name", "memory_percent"]):
            try:
                name = proc.info.get("name") or ""
                mem = float(proc.info.get("memory_percent") or 0.0)
                if name and mem >= 0.2:
                    procs.append((mem, name))
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        procs.sort(reverse=True)
        for mem, name in procs[:20]:
            if name not in seen:
                seen.add(name)
                results.append({"title": f"{name} ({mem:.1f}% RAM)", "type": "process"})

    return results[:30]


def get_system_stats() -> Dict[str, object]:
    """CPU, RAM, pil ve temel sistem bilgisini döndürür."""
    mem = psutil.virtual_memory()
    battery_info = None
    try:
        batt = psutil.sensors_battery()
        if batt is not None:
            battery_info = {
                "percent": round(batt.percent),
                "plugged": bool(batt.power_plugged),
            }
    except Exception:
        battery_info = None

    return {
        "hostname": socket.gethostname(),
        "os": f"{platform.system()} {platform.release()}",
        "cpu_percent": round(psutil.cpu_percent(interval=None), 1),
        "ram_percent": round(mem.percent, 1),
        "ram_used_gb": round(mem.used / (1024 ** 3), 1),
        "ram_total_gb": round(mem.total / (1024 ** 3), 1),
        "battery": battery_info,
        "time": datetime.datetime.now().strftime("%H:%M:%S"),
    }


def perform_os_lock() -> Tuple[bool, str]:
    """İşletim sisteminin gerçek ekran kilidini tetikler."""
    system = platform.system()
    try:
        if system == "Windows":
            ctypes.windll.user32.LockWorkStation()
            return True, "Windows oturumu kilitlendi."
        elif system == "Darwin":
            subprocess.Popen(["pmset", "displaysleepnow"])
            return True, "macOS ekranı kilitlendi / kapatıldı."
        else:
            if shutil.which("loginctl"):
                subprocess.Popen(["loginctl", "lock-session"])
                return True, "Linux oturumu kilitlendi."
            if shutil.which("xdg-screensaver"):
                subprocess.Popen(["xdg-screensaver", "lock"])
                return True, "Ekran koruyucu kilitlendi."
            return False, "Sistem kilidi komutu bulunamadı (Uygulama Kilidi kullanın)."
    except Exception as exc:
        return False, f"Kilit hatası: {exc}"


def perform_wake_screen() -> Tuple[bool, str]:
    """Uyuyan monitörü uyandırmaya çalışır."""
    system = platform.system()
    try:
        if system == "Windows":
            # Harmless 1px relative mouse move + reverse to wake monitor
            user32 = ctypes.windll.user32
            user32.mouse_event(0x0001, 1, 0, 0, 0)
            user32.mouse_event(0x0001, -1, 0, 0, 0)
            return True, "Ekran uyandırma sinyali gönderildi."
        elif system == "Darwin":
            subprocess.Popen(["caffeinate", "-u", "-t", "2"])
            return True, "macOS ekranı uyandırıldı."
        else:
            if shutil.which("xset"):
                subprocess.Popen(["xset", "dpms", "force", "on"])
            return True, "Ekran uyandırma sinyali gönderildi."
    except Exception as exc:
        return False, f"Uyandırma hatası: {exc}"


def perform_sleep() -> Tuple[bool, str]:
    """Bilgisayarı uyku moduna alır."""
    system = platform.system()
    try:
        if system == "Windows":
            subprocess.Popen(["rundll32.exe", "powrprof.dll,SetSuspendState", "0,1,0"])
            return True, "Windows uyku moduna geçiyor."
        elif system == "Darwin":
            subprocess.Popen(["pmset", "sleepnow"])
            return True, "macOS uyku moduna geçiyor."
        else:
            if shutil.which("systemctl"):
                subprocess.Popen(["systemctl", "suspend"])
                return True, "Linux uyku moduna geçiyor."
            return False, "Uyku komutu bulunamadı."
    except Exception as exc:
        return False, f"Uyku hatası: {exc}"


class AppState:
    """Sunucu ve masaüstü arayüzü arasındaki paylaşılan durum."""

    def __init__(self, lan_ip: str, port: int, use_https: bool) -> None:
        self.lan_ip = lan_ip
        self.port = port
        self.use_https = use_https
        self.protocol = "https" if use_https else "http"
        self.lock = threading.Lock()

        self.pair_token: str = ""
        self.pair_pin: str = ""
        self.pair_expires_at: float = 0.0
        self.session_token: Optional[str] = None
        self.device_name: Optional[str] = None
        self.connected_at: Optional[float] = None
        self.overlay_locked: bool = False
        self.stream_enabled: bool = True
        self.stream_width: int = 960
        self.stream_quality: int = 60
        self.stream_fps: float = 3.0

        self.active_ws: Set[web.WebSocketResponse] = set()
        self.logs: List[str] = []
        self.ui_callbacks: Dict[str, object] = {}

        self.regenerate_qr(reason="İlk başlatma")

    def log(self, msg: str) -> None:
        stamp = datetime.datetime.now().strftime("%H:%M:%S")
        line = f"[{stamp}] {msg}"
        with self.lock:
            self.logs.append(line)
            if len(self.logs) > 80:
                self.logs = self.logs[-80:]
        print(line, flush=True)
        cb = self.ui_callbacks.get("on_log")
        if callable(cb):
            cb(line)

    def regenerate_qr(self, reason: str = "Manuel yenileme") -> str:
        with self.lock:
            self.pair_token = secrets.token_urlsafe(24)
            self.pair_pin = f"{secrets.randbelow(900000) + 100000}"
            self.pair_expires_at = time.time() + QR_TTL_SECONDS
        self.log(f"Yeni rastgele QR oluşturuldu ({reason}).")
        cb = self.ui_callbacks.get("on_qr_update")
        if callable(cb):
            cb()
        return self.pair_url

    @property
    def pair_url(self) -> str:
        return f"{self.protocol}://{self.lan_ip}:{self.port}/mobile?pair={self.pair_token}"

    @property
    def base_url(self) -> str:
        return f"{self.protocol}://{self.lan_ip}:{self.port}"

    def consume_pair_token(self, token: str, device_name: str) -> Optional[str]:
        with self.lock:
            if not token or token != self.pair_token:
                return None
            if time.time() > self.pair_expires_at:
                return None
            self.session_token = secrets.token_urlsafe(32)
            self.device_name = (device_name or "Telefon").strip()[:40]
            self.connected_at = time.time()
            # Tek kullanımlık QR: eşleşince hemen geçersiz kıl
            self.pair_token = secrets.token_urlsafe(24)
            self.pair_pin = f"{secrets.randbelow(900000) + 100000}"
            self.pair_expires_at = time.time() + QR_TTL_SECONDS
            sess = self.session_token
        self.log(f"Telefon bağlandı: {self.device_name}")
        cb = self.ui_callbacks.get("on_status_change")
        if callable(cb):
            cb()
        return sess

    def consume_pair_pin(self, pin: str, device_name: str) -> Optional[str]:
        with self.lock:
            if not pin or pin.strip() != self.pair_pin:
                return None
            if time.time() > self.pair_expires_at:
                return None
            token = self.pair_token
        return self.consume_pair_token(token, device_name)

    def is_valid_session(self, token: Optional[str]) -> bool:
        with self.lock:
            return bool(token and self.session_token and secrets.compare_digest(token, self.session_token))

    def set_overlay_lock(self, locked: bool) -> None:
        with self.lock:
            self.overlay_locked = locked
        self.log("Uygulama kilidi AKTİF edildi." if locked else "Uygulama kilidi KALDIRILDI.")
        cb = self.ui_callbacks.get("on_overlay_change")
        if callable(cb):
            cb(locked)

    def disconnect_phone(self, reason: str = "Bağlantı kesildi") -> None:
        with self.lock:
            old_device = self.device_name
            self.session_token = None
            self.device_name = None
            self.connected_at = None
        if old_device:
            self.log(f"{old_device} ayrıldı ({reason}).")
        self.set_overlay_lock(False)
        self.regenerate_qr(reason="Bağlantı kesildiği için güvenlik yenilemesi")
        cb = self.ui_callbacks.get("on_status_change")
        if callable(cb):
            cb()


def build_app(state: AppState) -> web.Application:
    app = web.Application()

    def _auth_token(request: web.Request) -> Optional[str]:
        header = request.headers.get("Authorization", "")
        if header.startswith("Bearer "):
            return header[7:].strip()
        return request.query.get("token")

    async def handle_root(_request: web.Request) -> web.Response:
        raise web.HTTPFound("/mobile")

    async def handle_mobile(_request: web.Request) -> web.FileResponse:
        return web.FileResponse(PHONE_DIR / "index.html")

    async def handle_manifest(_request: web.Request) -> web.FileResponse:
        return web.FileResponse(PHONE_DIR / "manifest.json", headers={"Content-Type": "application/manifest+json"})

    async def handle_sw(_request: web.Request) -> web.FileResponse:
        return web.FileResponse(PHONE_DIR / "sw.js", headers={"Content-Type": "application/javascript"})

    async def handle_health(_request: web.Request) -> web.Response:
        return web.json_response(
            {
                "ok": True,
                "protocol": state.protocol,
                "hostname": socket.gethostname(),
                "os": platform.system(),
                "paired": bool(state.session_token),
            }
        )

    async def handle_pair(request: web.Request) -> web.Response:
        try:
            body = await request.json()
        except Exception:
            return web.json_response({"ok": False, "error": "Geçersiz istek."}, status=400)

        device_name = str(body.get("device_name") or "Telefon")
        token = str(body.get("token") or "").strip()
        pin = str(body.get("pin") or "").strip()

        session_token = None
        if token:
            session_token = state.consume_pair_token(token, device_name)
        elif pin:
            session_token = state.consume_pair_pin(pin, device_name)

        if not session_token:
            return web.json_response(
                {"ok": False, "error": "QR kod geçersiz veya süresi dolmuş. PC'den yeni QR okutun."},
                status=401,
            )

        return web.json_response(
            {
                "ok": True,
                "session_token": session_token,
                "hostname": socket.gethostname(),
                "os": f"{platform.system()} {platform.release()}",
                "overlay_locked": state.overlay_locked,
            }
        )

    async def handle_action(request: web.Request) -> web.Response:
        if not state.is_valid_session(_auth_token(request)):
            return web.json_response({"ok": False, "error": "Yetkisiz oturum."}, status=401)
        try:
            body = await request.json()
        except Exception:
            return web.json_response({"ok": False, "error": "Geçersiz JSON."}, status=400)

        action = str(body.get("action") or "").strip()
        ok, message = True, ""

        if action == "lock_os":
            ok, message = perform_os_lock()
            state.log(f"Telefon komutu -> OS Kilitle: {message}")
        elif action == "lock_overlay":
            state.set_overlay_lock(True)
            message = "PC ekranı uygulama kilidi ile kapatıldı."
        elif action == "unlock_overlay":
            state.set_overlay_lock(False)
            ok2, wake_msg = perform_wake_screen()
            message = "Uygulama kilidi açıldı." if ok2 else f"Uygulama kilidi açıldı ({wake_msg})."
        elif action == "wake_screen":
            ok, message = perform_wake_screen()
            state.log(f"Telefon komutu -> Ekran Uyandır: {message}")
        elif action == "sleep":
            ok, message = perform_sleep()
            state.log(f"Telefon komutu -> Uyku: {message}")
        elif action == "disconnect":
            for ws in list(state.active_ws):
                await ws.close()
            state.disconnect_phone(reason="Telefondan çıkış yapıldı")
            message = "Bağlantı güvenli şekilde kapatıldı."
        elif action == "stream_settings":
            with state.lock:
                if "enabled" in body:
                    state.stream_enabled = bool(body["enabled"])
                if "width" in body:
                    state.stream_width = max(480, min(1600, int(body["width"])))
                if "quality" in body:
                    state.stream_quality = max(25, min(90, int(body["quality"])))
                if "fps" in body:
                    state.stream_fps = max(0.5, min(8.0, float(body["fps"])))
            message = "Yayın ayarları güncellendi."
        else:
            return web.json_response({"ok": False, "error": "Bilinmeyen komut."}, status=400)

        return web.json_response(
            {
                "ok": ok,
                "message": message,
                "overlay_locked": state.overlay_locked,
            }
        )

    async def handle_ws(request: web.Request) -> web.WebSocketResponse:
        token = _auth_token(request)
        if not state.is_valid_session(token):
            ws = web.WebSocketResponse()
            await ws.prepare(request)
            await ws.send_json({"type": "error", "message": "Yetkisiz oturum."})
            await ws.close()
            return ws

        ws = web.WebSocketResponse(heartbeat=20.0)
        await ws.prepare(request)
        state.active_ws.add(ws)
        state.log("Canlı ekran ve veri akışı başladı.")

        async def send_status_loop() -> None:
            while not ws.closed:
                try:
                    windows = await asyncio.to_thread(get_open_windows)
                    stats = await asyncio.to_thread(get_system_stats)
                    await ws.send_json(
                        {
                            "type": "status",
                            "stats": stats,
                            "windows": windows,
                            "overlay_locked": state.overlay_locked,
                            "stream_enabled": state.stream_enabled,
                        }
                    )
                except Exception:
                    break
                await asyncio.sleep(2.0)

        async def send_screen_loop() -> None:
            sct = None
            try:
                sct = mss.mss()
                monitor = sct.monitors[1] if len(sct.monitors) > 1 else sct.monitors[0]
            except Exception as exc:
                await ws.send_json({"type": "warn", "message": f"Ekran yakalama başlatılamadı: {exc}"})
                return

            try:
                while not ws.closed:
                    if not state.stream_enabled:
                        await asyncio.sleep(0.4)
                        continue
                    t0 = time.monotonic()
                    try:
                        width = state.stream_width
                        quality = state.stream_quality
                        fps = state.stream_fps

                        def capture_jpeg() -> bytes:
                            shot = sct.grab(monitor)
                            img = Image.frombytes("RGB", shot.size, shot.bgra, "raw", "BGRX")
                            if img.width > width:
                                ratio = width / float(img.width)
                                new_h = int(img.height * ratio)
                                img = img.resize((width, new_h), Image.Resampling.BILINEAR)
                            buf = io.BytesIO()
                            img.save(buf, format="JPEG", quality=quality, optimize=True)
                            return buf.getvalue()

                        frame_bytes = await asyncio.to_thread(capture_jpeg)
                        if not ws.closed:
                            await ws.send_bytes(frame_bytes)
                    except Exception:
                        await asyncio.sleep(0.5)
                        continue

                    elapsed = time.monotonic() - t0
                    sleep_for = max(0.05, (1.0 / max(0.5, state.stream_fps)) - elapsed)
                    await asyncio.sleep(sleep_for)
            finally:
                if sct is not None:
                    try:
                        sct.close()
                    except Exception:
                        pass

        status_task = asyncio.create_task(send_status_loop())
        screen_task = asyncio.create_task(send_screen_loop())

        try:
            async for msg in ws:
                if msg.type == WSMsgType.TEXT:
                    try:
                        data = json.loads(msg.data)
                    except Exception:
                        continue
                    if data.get("type") == "ping":
                        await ws.send_json({"type": "pong"})
                elif msg.type == WSMsgType.ERROR:
                    break
        finally:
            status_task.cancel()
            screen_task.cancel()
            state.active_ws.discard(ws)

        return ws

    app.router.add_get("/", handle_root)
    app.router.add_get("/mobile", handle_mobile)
    app.router.add_get("/manifest.json", handle_manifest)
    app.router.add_get("/sw.js", handle_sw)
    app.router.add_get("/api/health", handle_health)
    app.router.add_post("/api/pair", handle_pair)
    app.router.add_post("/api/action", handle_action)
    app.router.add_get("/ws", handle_ws)
    return app


def run_server_thread(state: AppState, ssl_context: Optional[ssl.SSLContext]) -> None:
    async def _runner() -> None:
        app = build_app(state)
        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, host="0.0.0.0", port=state.port, ssl_context=ssl_context)
        await site.start()
        state.log(f"Sunucu aktif: {state.base_url}/mobile")
        while True:
            await asyncio.sleep(3600)

    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    try:
        loop.run_until_complete(_runner())
    except Exception as exc:
        state.log(f"Sunucu hatası: {exc}")


class DesktopGUI:
    """Rastgele QR gösteren ve uygulama kilidi perdesini yöneten masaüstü penceresi."""

    def __init__(self, state: AppState) -> None:
        self.state = state
        self.root = tk.Tk()
        self.root.title("QR PC Kontrol — Bilgisayar Sürümü")
        self.root.geometry("500x700")
        self.root.minsize(460, 640)
        self.root.configure(bg="#090d16")

        self.qr_photo: Optional[ImageTk.PhotoImage] = None
        self.overlay_win: Optional[tk.Toplevel] = None

        self._build_ui()

        self.state.ui_callbacks["on_qr_update"] = lambda: self.root.after(0, self.refresh_qr_image)
        self.state.ui_callbacks["on_status_change"] = lambda: self.root.after(0, self.refresh_status)
        self.state.ui_callbacks["on_log"] = lambda line: self.root.after(0, self.append_log, line)
        self.state.ui_callbacks["on_overlay_change"] = lambda locked: self.root.after(0, self.toggle_overlay, locked)

        self.refresh_qr_image()
        self.refresh_status()
        self.root.after(1000, self._tick_timer)

    def _build_ui(self) -> None:
        # Header
        header = tk.Frame(self.root, bg="#090d16")
        header.pack(fill="x", padx=22, pady=(18, 6))

        tk.Label(
            header,
            text="QR PC Kontrol",
            font=("Segoe UI", 20, "bold"),
            fg="#f8fafc",
            bg="#090d16",
        ).pack(anchor="w")

        self.status_label = tk.Label(
            header,
            text="Bağlantı bekleniyor...",
            font=("Segoe UI", 10),
            fg="#38bdf8",
            bg="#090d16",
        )
        self.status_label.pack(anchor="w", pady=(2, 0))

        # QR Card
        card = tk.Frame(self.root, bg="#111827", highlightbackground="#1f2937", highlightthickness=1)
        card.pack(fill="x", padx=22, pady=12)

        self.qr_label = tk.Label(card, bg="#ffffff", width=260, height=260)
        self.qr_label.pack(pady=(18, 10))

        self.pin_label = tk.Label(
            card,
            text="PIN: ------",
            font=("Consolas", 16, "bold"),
            fg="#22c55e",
            bg="#111827",
        )
        self.pin_label.pack()

        self.ttl_label = tk.Label(
            card,
            text="QR yenilenme: 120 sn",
            font=("Segoe UI", 9),
            fg="#94a3b8",
            bg="#111827",
        )
        self.ttl_label.pack(pady=(2, 8))

        self.url_label = tk.Label(
            card,
            text=f"Telefon adresi: {self.state.base_url}/mobile",
            font=("Consolas", 9),
            fg="#cbd5e1",
            bg="#111827",
            wraplength=420,
        )
        self.url_label.pack(pady=(0, 14))

        # Buttons
        btn_row = tk.Frame(self.root, bg="#090d16")
        btn_row.pack(fill="x", padx=22, pady=4)

        self.refresh_btn = tk.Button(
            btn_row,
            text="Yeni QR Oluştur",
            command=lambda: self.state.regenerate_qr("Kullanıcı yeniledi"),
            bg="#0284c7",
            fg="#ffffff",
            activebackground="#0369a1",
            activeforeground="#ffffff",
            relief="flat",
            font=("Segoe UI", 10, "bold"),
            padx=14,
            pady=8,
            cursor="hand2",
        )
        self.refresh_btn.pack(side="left", expand=True, fill="x", padx=(0, 6))

        self.disc_btn = tk.Button(
            btn_row,
            text="Bağlantıyı Kes",
            command=lambda: self.state.disconnect_phone("PC'den kesildi"),
            bg="#dc2626",
            fg="#ffffff",
            activebackground="#b91c1c",
            activeforeground="#ffffff",
            relief="flat",
            font=("Segoe UI", 10, "bold"),
            padx=14,
            pady=8,
            cursor="hand2",
        )
        self.disc_btn.pack(side="left", expand=True, fill="x", padx=(6, 0))

        # Log area
        tk.Label(
            self.root,
            text="Etkinlik Günlüğü",
            font=("Segoe UI", 9, "bold"),
            fg="#94a3b8",
            bg="#090d16",
        ).pack(anchor="w", padx=22, pady=(12, 4))

        self.log_text = tk.Text(
            self.root,
            height=8,
            bg="#0f172a",
            fg="#e2e8f0",
            font=("Consolas", 9),
            relief="flat",
            state="disabled",
            wrap="word",
        )
        self.log_text.pack(fill="both", expand=True, padx=22, pady=(0, 16))

        for line in self.state.logs:
            self.append_log(line)

    def refresh_qr_image(self) -> None:
        qr = qrcode.QRCode(version=None, error_correction=qrcode.constants.ERROR_CORRECT_M, box_size=8, border=2)
        qr.add_data(self.state.pair_url)
        qr.make(fit=True)
        img = qr.make_image(fill_color="#090d16", back_color="#ffffff").convert("RGB")
        img = img.resize((260, 260), Image.Resampling.NEAREST)
        self.qr_photo = ImageTk.PhotoImage(img)
        self.qr_label.configure(image=self.qr_photo)
        self.pin_label.configure(text=f"PIN: {self.state.pair_pin}")

    def refresh_status(self) -> None:
        if self.state.session_token:
            dev = self.state.device_name or "Telefon"
            self.status_label.configure(text=f"● Bağlı: {dev}", fg="#22c55e")
        else:
            self.status_label.configure(text="○ Bağlantı bekleniyor (QR kodunu telefonla okutun)", fg="#38bdf8")

    def append_log(self, line: str) -> None:
        self.log_text.configure(state="normal")
        self.log_text.insert("end", line + "\n")
        self.log_text.see("end")
        self.log_text.configure(state="disabled")

    def toggle_overlay(self, locked: bool) -> None:
        if locked:
            if self.overlay_win is not None:
                return
            win = tk.Toplevel(self.root)
            win.attributes("-fullscreen", True)
            win.attributes("-topmost", True)
            win.configure(bg="#020617")
            win.protocol("WM_DELETE_WINDOW", lambda: None)

            box = tk.Frame(win, bg="#020617")
            box.place(relx=0.5, rely=0.5, anchor="center")

            tk.Label(box, text="🔒", font=("Segoe UI", 48), fg="#38bdf8", bg="#020617").pack(pady=10)
            tk.Label(
                box,
                text="Bu Bilgisayar Telefonunuzdan Kilitlendi",
                font=("Segoe UI", 22, "bold"),
                fg="#f8fafc",
                bg="#020617",
            ).pack(pady=6)
            tk.Label(
                box,
                text="Kilidi açmak için telefon uygulamasındaki 'Kilidi Aç' düğmesini kullanın.",
                font=("Segoe UI", 12),
                fg="#94a3b8",
                bg="#020617",
            ).pack(pady=4)

            self.overlay_win = win
        else:
            if self.overlay_win is not None:
                try:
                    self.overlay_win.destroy()
                except Exception:
                    pass
                self.overlay_win = None

    def _tick_timer(self) -> None:
        remaining = int(self.state.pair_expires_at - time.time())
        if remaining <= 0 and not self.state.session_token:
            self.state.regenerate_qr("Süre doldu")
            remaining = QR_TTL_SECONDS
        if self.state.session_token:
            self.ttl_label.configure(text="Eşleşme aktif • Eski QR devre dışı")
        else:
            self.ttl_label.configure(text=f"QR otomatik yenilenme: {max(0, remaining)} sn")
        self.root.after(1000, self._tick_timer)

    def run(self) -> None:
        self.root.mainloop()


def main() -> None:
    lan_ip = get_local_ip()
    cert_pair = ensure_self_signed_cert(lan_ip)
    ssl_ctx = None
    use_https = False

    if cert_pair is not None:
        cert_path, key_path = cert_pair
        ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ssl_ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
        use_https = True

    state = AppState(lan_ip=lan_ip, port=DEFAULT_PORT, use_https=use_https)
    server_thread = threading.Thread(target=run_server_thread, args=(state, ssl_ctx), daemon=True)
    server_thread.start()

    if HAS_TK and os.environ.get("HEADLESS", "0") != "1":
        gui = DesktopGUI(state)
        gui.run()
    else:
        print(f"QR URL: {state.pair_url}")
        print(f"PIN: {state.pair_pin}")
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
