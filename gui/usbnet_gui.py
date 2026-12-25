#!/usr/bin/env python3
"""usbnet-gate GUI — USB Network Gate (UsbConfig.exe) görünüm ve işlev eşdeğeri.

UNG 9.0.2236 arayüz modeli (bkz. Projeler/usb-network-gate-derin-analiz.md):
  * Menü: Dosya · Paylaş · Bağlan · Görünüm · Yardım
  * İki sekme: "Yerel USB cihazları" / "Uzak USB cihazları"
  * Araç çubuğu, durum çubuğu ("Durum: …" + In/Out trafik), ayrı Etkinlik günlüğü penceresi
  * Diyaloglar: Paylaşım seçenekleri, Sunucu ekle, Hakkında, Parola

Arka uç: `usbnet.exe daemon` (denetim kanalı 127.0.0.1:5475, tek satır JSON).
Görsel deneme için: `--demo` (örnek satırlarla).
"""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import threading
import time
import tkinter as tk
from tkinter import messagebox, ttk

APP_NAME = "USB Ağ Geçidi"
APP_VER = "0.1.2"
CTL_ADDR = ("127.0.0.1", 5475)

C_BG = "#f0f0f0"
C_SHARED = "#e6f4ea"
C_CONNECTED = "#fff6d5"


def exe_path() -> str:
    if getattr(sys, "frozen", False):
        here = os.path.dirname(os.path.abspath(sys.executable))
    else:
        here = os.path.dirname(os.path.abspath(__file__))
    for c in (
        os.path.join(here, "usbnet.exe"),
        os.path.join(here, "..", "dist", "usbnet.exe"),
        os.path.join(here, "..", "target", "release", "usbnet.exe"),
    ):
        if os.path.isfile(c):
            return os.path.normpath(c)
    return "usbnet.exe"


class Ctl:
    def __init__(self, addr=CTL_ADDR):
        self.addr = addr

    def request(self, obj: dict, timeout: float = 6.0) -> dict:
        with socket.create_connection(self.addr, timeout=timeout) as s:
            s.sendall((json.dumps(obj, ensure_ascii=False) + "\n").encode("utf-8"))
            buf = b""
            s.settimeout(timeout)
            while not buf.endswith(b"\n"):
                chunk = s.recv(65536)
                if not chunk:
                    break
                buf += chunk
        if not buf.strip():
            return {"ok": False, "error": "boş yanıt"}
        return json.loads(buf.decode("utf-8").splitlines()[0])

    def ping(self) -> bool:
        try:
            return bool(self.request({"cmd": "ping"}, 1.5).get("ok"))
        except Exception:
            return False


def ensure_daemon(ctl: Ctl) -> bool:
    if ctl.ping():
        return True
    subprocess.Popen(
        [exe_path(), "daemon"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    for _ in range(40):
        time.sleep(0.15)
        if ctl.ping():
            return True
    return False


# ───────────────────────────── diyaloglar ─────────────────────────────
class BaseDialog(tk.Toplevel):
    def __init__(self, parent, title: str, w: int, h: int):
        super().__init__(parent)
        self.title(title)
        self.resizable(False, False)
        self.transient(parent)
        self.result = None
        self.geometry(f"{w}x{h}+{parent.winfo_rootx() + 90}+{parent.winfo_rooty() + 70}")
        self.body = ttk.Frame(self, padding=12)
        self.body.pack(fill="both", expand=True)
        self.bind("<Escape>", lambda e: self.destroy())

    def buttons(self, ok_text="Tamam", cancel_text="İptal"):
        bar = ttk.Frame(self.body)
        bar.pack(fill="x", pady=(12, 0))
        ttk.Button(bar, text=cancel_text, width=11, command=self.destroy).pack(side="right", padx=(6, 0))
        ttk.Button(bar, text=ok_text, width=11, command=self._ok, default="active").pack(side="right")

    def _ok(self):
        self.result = True
        self.destroy()


class ShareDialog(BaseDialog):
    """Paylaşım seçenekleri: TCP port, açıklama, parola, şifreleme, sıkıştırma, izolasyon."""

    def __init__(self, parent, busid: str):
        super().__init__(parent, f"Paylaşım seçenekleri — {busid}", 420, 330)
        self.busid = busid
        f = self.body
        ttk.Label(f, text=f"Cihaz: {busid}", font=("Segoe UI", 9, "bold")).grid(row=0, column=0, columnspan=2, sticky="w")

        ttk.Label(f, text="Dinlenecek TCP port:").grid(row=1, column=0, sticky="w", pady=(10, 2))
        self.port = ttk.Entry(f, width=10)
        self.port.insert(0, "3777")
        self.port.grid(row=1, column=1, sticky="w", pady=(10, 2))

        ttk.Label(f, text="Açıklama:").grid(row=2, column=0, sticky="w", pady=2)
        self.desc = ttk.Entry(f, width=34)
        self.desc.grid(row=2, column=1, sticky="w", pady=2)

        self.auth = tk.BooleanVar(value=False)
        ttk.Checkbutton(f, text="Bağlantı için parola istensin", variable=self.auth, command=self._toggle).grid(
            row=3, column=0, columnspan=2, sticky="w", pady=(10, 0))
        self.pw = ttk.Entry(f, width=24, show="•")
        self.pw.grid(row=4, column=1, sticky="w", pady=2)
        ttk.Label(f, text="Parola:").grid(row=4, column=0, sticky="w")

        self.crypt = tk.BooleanVar(value=True)
        ttk.Checkbutton(f, text="Trafik şifrelensin (TLS 1.3)", variable=self.crypt).grid(row=5, column=0, columnspan=2, sticky="w", pady=(8, 0))

        self.compress = tk.BooleanVar(value=False)
        ttk.Checkbutton(f, text="Sıkıştırma:", variable=self.compress).grid(row=6, column=0, sticky="w", pady=(6, 0))
        self.ctype = ttk.Combobox(f, width=22, state="readonly",
                                  values=["En iyi boyut (zlib)", "En iyi hız (lz4)"])
        self.ctype.current(0)
        self.ctype.grid(row=6, column=1, sticky="w", pady=(6, 0))

        self.allow_disc = tk.BooleanVar(value=True)
        ttk.Checkbutton(f, text="Uzaktaki kullanıcı bağlantıyı kesebilsin", variable=self.allow_disc).grid(
            row=7, column=0, columnspan=2, sticky="w", pady=(6, 0))

        self.buttons("Paylaş")
        self._toggle()

    def _toggle(self):
        self.pw.configure(state="normal" if self.auth.get() else "disabled")

    def _ok(self):
        try:
            port = int(self.port.get().strip())
            if not (1000 <= port <= 65535):
                raise ValueError
        except ValueError:
            messagebox.showerror("Hata", "Port 1000..65535 aralığında olmalı", parent=self)
            return
        pw = self.pw.get().strip()
        if self.auth.get() and not pw:
            messagebox.showerror("Hata", "Parola boş olamaz", parent=self)
            return
        self.result = {
            "busid": self.busid,
            "port": port,
            "desc": self.desc.get().strip(),
            "password": pw if self.auth.get() else "",
            "crypt": bool(self.crypt.get()),
            "compress": (2 if self.ctype.current() == 1 else 1) if self.compress.get() else 0,
        }
        self.destroy()


class ConnectDialog(BaseDialog):
    def __init__(self, parent, host: str):
        super().__init__(parent, "Cihaza bağlan", 380, 220)
        self.host = host
        ttk.Label(self.body, text=f"Sunucu: {host}", font=("Segoe UI", 9, "bold")).pack(anchor="w")
        ttk.Label(self.body, text="Cihaz, istenirse parola ile doğrulanır.").pack(anchor="w", pady=(6, 8))
        ttk.Label(self.body, text="Parola (gerekmiyorsa boş):").pack(anchor="w")
        self.pw = ttk.Entry(self.body, width=28, show="•")
        self.pw.pack(anchor="w", pady=(2, 8))
        self.crypt = tk.BooleanVar(value=True)
        ttk.Checkbutton(self.body, text="Şifreli bağlan (TLS 1.3)", variable=self.crypt).pack(anchor="w")
        self.buttons("Bağlan")

    def _ok(self):
        self.result = {"host": self.host, "password": self.pw.get().strip(), "crypt": bool(self.crypt.get())}
        self.destroy()


class AddServerDialog(BaseDialog):
    def __init__(self, parent):
        super().__init__(parent, "Sunucu ekle", 400, 190)
        ttk.Label(self.body, text="Uzaktaki bilgisayarın adresi (IP:port):").pack(anchor="w")
        self.host = ttk.Entry(self.body, width=34)
        self.host.insert(0, "192.168.1.50:3777")
        self.host.pack(anchor="w", pady=(4, 8))
        self.crypt = tk.BooleanVar(value=True)
        ttk.Checkbutton(self.body, text="Şifreli bağlan (TLS 1.3)", variable=self.crypt).pack(anchor="w")
        self.buttons("Ekle")

    def _ok(self):
        h = self.host.get().strip()
        if ":" not in h:
            messagebox.showerror("Hata", "Adres ip:port biçiminde olmalı", parent=self)
            return
        self.result = {"host": h, "crypt": bool(self.crypt.get())}
        self.destroy()


class AboutDialog(BaseDialog):
    def __init__(self, parent, ver: str):
        super().__init__(parent, "Hakkında", 440, 250)
        b = self.body
        ttk.Label(b, text=f"{APP_NAME} {ver}", font=("Segoe UI", 13, "bold")).pack(anchor="w")
        ttk.Label(b, text="Açık kaynak USB-over-network ağ geçidi (MIT)").pack(anchor="w", pady=(2, 10))
        txt = (
            "USB Network Gate 9.0.2236'nın REA/Ghidra analizine dayanan\n"
            "temiz oda eşdeğeri.\n\n"
            "• Protokol: UNGATE 1 el sıkışma, UNF1 çerçeve (CRC32)\n"
            "• Güvenlik: HMAC-SHA256 parola, TLS 1.3\n"
            "• Sıkıştırma: zlib / lz4\n"
            "• Alt katman: USB/IP (usbipd-win + usbip-win2)\n"
            "• github.com/sadred/usbnet-gate"
        )
        ttk.Label(b, text=txt, justify="left").pack(anchor="w")
        ttk.Button(b, text="Kapat", width=11, command=self.destroy).pack(side="right", pady=(10, 0))


# ───────────────────────────── ana pencere ─────────────────────────────
class GateApp(tk.Tk):
    def __init__(self, demo: bool = False):
        super().__init__()
        self.demo = demo
        self.ctl = Ctl()
        self.state = {"local": [], "shares": [], "remotes": [], "usbip": "127.0.0.1:3240", "version": APP_VER}
        self.log_lines: list[str] = []
        self.log_win = None

        self.title(f"{APP_NAME} {APP_VER} — USB Network Gate uyumlu")
        self.geometry("920x580+80+60")
        self.configure(bg=C_BG)
        self.protocol("WM_DELETE_WINDOW", self.destroy)

        self._build_menu()
        self._build_toolbar()
        self._build_tabs()
        self._build_status()

        if not demo:
            if ensure_daemon(self.ctl):
                self.log("servis bağlandı (denetim 127.0.0.1:5475)")
                self.refresh()
            else:
                self.log("servis açılamadı — usbnet.exe daemon başlatılamadı")
        else:
            self.load_demo()

    # --- menü
    def _build_menu(self):
        m = tk.Menu(self)
        dosya = tk.Menu(m, tearoff=0)
        dosya.add_command(label="Yenile", accelerator="F5", command=self.refresh)
        dosya.add_separator()
        dosya.add_command(label="Çıkış", command=self.destroy)
        m.add_cascade(label="Dosya", menu=dosya)

        paylas = tk.Menu(m, tearoff=0)
        paylas.add_command(label="Paylaş...", command=self.on_share)
        paylas.add_command(label="Paylaşımı bitir", command=self.on_unshare)
        paylas.add_command(label="Tümünün paylaşımını bitir", command=self.on_unshare_all)
        m.add_cascade(label="Paylaş", menu=paylas)

        baglan = tk.Menu(m, tearoff=0)
        baglan.add_command(label="Sunucu ekle...", command=self.on_add_server)
        baglan.add_command(label="Bağlan (parolayla)", command=self.on_connect)
        baglan.add_command(label="Bağlantıyı kes", command=self.on_disconnect)
        baglan.add_command(label="Tüm bağlantıları kes", command=self.on_disconnect_all)
        m.add_cascade(label="Bağlan", menu=baglan)

        gorunum = tk.Menu(m, tearoff=0)
        gorunum.add_command(label="Etkinlik günlüğü", command=self.show_log)
        gorunum.add_command(label="Yalnız paylaşılan", command=lambda: self.filter_only(True))
        gorunum.add_command(label="Tümü", command=lambda: self.filter_only(False))
        m.add_cascade(label="Görünüm", menu=gorunum)

        yardim = tk.Menu(m, tearoff=0)
        yardim.add_command(label="Hakkında", command=lambda: AboutDialog(self, self.state.get("version", APP_VER)))
        m.add_cascade(label="Yardım", menu=yardim)
        self.config(menu=m)
        self.bind("<F5>", lambda e: self.refresh())

    # --- araç çubuğu
    def _build_toolbar(self):
        tb = ttk.Frame(self, padding=(6, 4))
        tb.pack(fill="x")
        for text, cmd in (
            ("⟳  Yenile", self.refresh),
            ("⇪  Paylaş", self.on_share),
            ("⇩  Paylaşımı bitir", self.on_unshare),
            ("🔌  Bağlan", self.on_connect),
            ("✂  Bağlantıyı kes", self.on_disconnect),
            ("🗒  Günlük", self.show_log),
        ):
            ttk.Button(tb, text=text, command=cmd).pack(side="left", padx=2)
        self.lbl_srv = ttk.Label(tb, text="")
        self.lbl_srv.pack(side="right", padx=6)

    # --- sekmeler
    def _build_tabs(self):
        nb = ttk.Notebook(self)
        nb.pack(fill="both", expand=True, padx=6, pady=(2, 4))

        f1 = ttk.Frame(nb)
        nb.add(f1, text="Yerel USB cihazları")
        cols = ("busid", "device", "vidpid", "status", "port")
        self.t_local = ttk.Treeview(f1, columns=cols, show="headings", height=14)
        for c, t, w in (
            ("busid", "Bus ID", 80), ("device", "Cihaz", 260), ("vidpid", "VID:PID", 110),
            ("status", "Durum", 190), ("port", "TCP port", 90),
        ):
            self.t_local.heading(c, text=t)
            self.t_local.column(c, width=w, anchor="w")
        self.t_local.tag_configure("shared", background=C_SHARED)
        self.t_local.pack(fill="both", expand=True)
        self.t_local.bind("<Double-1>", lambda e: self.on_share())

        f2 = ttk.Frame(nb)
        nb.add(f2, text="Uzak USB cihazları")
        cols2 = ("host", "crypt", "local", "status")
        self.t_remote = ttk.Treeview(f2, columns=cols2, show="headings", height=14)
        for c, t, w in (("host", "Sunucu", 260), ("crypt", "Şifreleme", 110), ("local", "Yerel uç", 190), ("status", "Durum", 200)):
            self.t_remote.heading(c, text=t)
            self.t_remote.column(c, width=w, anchor="w")
        self.t_remote.tag_configure("connected", background=C_CONNECTED)
        self.t_remote.pack(fill="both", expand=True)
        self.nb = nb

    # --- durum çubuğu
    def _build_status(self):
        sb = ttk.Frame(self, padding=(6, 3))
        sb.pack(fill="x")
        self.lbl_status = ttk.Label(sb, text="Durum: Hazır")
        self.lbl_status.pack(side="left")
        ttk.Label(sb, text="In: 0 B, Out: 0 B").pack(side="right")

    # --- yardımcılar
    def log(self, msg: str):
        t = time.strftime("%H:%M:%S")
        self.log_lines.append(f"[{t}] {msg}")
        if self.log_win is not None:
            try:
                self.log_win.insert("end", f"[{t}] {msg}")
                self.log_win.see("end")
            except tk.TclError:
                self.log_win = None

    def show_log(self):
        if self.log_win is not None:
            try:
                self.log_win.winfo_toplevel().lift()
                return
            except tk.TclError:
                self.log_win = None
        win = tk.Toplevel(self)
        win.title("Etkinlik günlüğü — USB Ağ Geçidi")
        win.geometry("640x300+120+140")
        lb = tk.Listbox(win, font=("Consolas", 9))
        lb.pack(fill="both", expand=True, padx=6, pady=6)
        for line in self.log_lines:
            lb.insert("end", line)
        self.log_win = lb

    def set_status(self, text: str):
        self.lbl_status.configure(text=f"Durum: {text}")

    # --- sunucu verisi
    def refresh(self):
        if self.demo:
            return
        try:
            st = self.ctl.request({"cmd": "refresh"})
        except Exception as e:
            self.set_status("Servise ulaşılamıyor")
            self.log(f"servis hatası: {e}")
            return
        if not st.get("ok"):
            self.set_status("Hata")
            self.log(f"hata: {st.get('error')}")
            return
        self.state = st
        self.render()

    def render(self):
        shares = {s["busid"]: s for s in self.state.get("shares", [])}
        self.t_local.delete(*self.t_local.get_children())
        for d in self.state.get("local", []):
            sh = shares.get(d["busid"])
            status = f"Paylaşılıyor · port {sh['port']}" if sh else "Paylaşılmıyor"
            tags = ("shared",) if sh else ()
            self.t_local.insert("", "end", values=(
                d.get("busid", ""), d.get("short", ""), f"{d.get('vid', 0):04x}:{d.get('pid', 0):04x}",
                status, sh["port"] if sh else ""), tags=tags)

        self.t_remote.delete(*self.t_remote.get_children())
        for r in self.state.get("remotes", []):
            self.t_remote.insert("", "end", values=(
                r.get("host", ""), "Açık (TLS)" if r.get("crypt") else "Kapalı",
                f"{r.get('listen', '')} · {r.get('local_busid', '')}",
                "Bağlı" if r.get("alive") else "Bekliyor"), tags=("connected",))

        n_share = len(self.state.get("shares", []))
        n_remote = len(self.state.get("remotes", []))
        self.lbl_srv.configure(text=f"usbip {self.state.get('usbip', '')}  ·  usbnet {self.state.get('version', '')}")
        self.set_status(f"Hazır — {len(self.state.get('local', []))} yerel cihaz, {n_share} paylaşım, {n_remote} uzak bağlantı")
        self.sync_logs()

    def sync_logs(self):
        if self.log_win is None or self.demo:
            return
        try:
            r = self.ctl.request({"cmd": "logs"})
            logs = r.get("logs", [])
            self.log_lines = logs[-500:]
            self.log_win.delete(0, "end")
            for l in self.log_lines:
                self.log_win.insert("end", l)
            self.log_win.see("end")
        except Exception:
            pass

    # --- eylemler
    def _selected_local(self):
        sel = self.t_local.selection()
        if not sel:
            messagebox.showinfo("Seçim", "Önce yerel listeden bir cihaz seçin", parent=self)
            return None
        return self.t_local.item(sel[0])["values"]

    def on_share(self):
        vals = self._selected_local()
        if not vals:
            return
        busid = str(vals[0])
        dlg = ShareDialog(self, busid)
        self.wait_window(dlg)
        if not dlg.result:
            return
        self._send("share", dlg.result, "paylaşım başladı")

    def on_unshare(self):
        vals = self._selected_local()
        if not vals:
            return
        self._send("unshare", {"busid": str(vals[0])}, "paylaşım kapatıldı")

    def on_unshare_all(self):
        self._send("unshare_all", {}, "tüm paylaşımlar kapatıldı")

    def on_add_server(self):
        dlg = AddServerDialog(self)
        self.wait_window(dlg)
        if not dlg.result:
            return
        self._send("add_remote", dlg.result, "uzak cihaz eklendi")

    def on_connect(self):
        sel = self.t_remote.selection()
        if sel:
            host = str(self.t_remote.item(sel[0])["values"][0])
        else:
            dlg = AddServerDialog(self)
            self.wait_window(dlg)
            if not dlg.result:
                return
            host = dlg.result["host"]
        dlg = ConnectDialog(self, host)
        self.wait_window(dlg)
        if not dlg.result:
            return
        self._send("add_remote", dlg.result, "bağlantı isteği gönderildi")

    def on_disconnect(self):
        sel = self.t_remote.selection()
        if not sel:
            messagebox.showinfo("Seçim", "Önce uzak listeden bir bağlantı seçin", parent=self)
            return
        self._send("disconnect", {"key": str(self.t_remote.item(sel[0])["values"][0])}, "bağlantı kesildi")

    def on_disconnect_all(self):
        self._send("disconnect_all", {}, "tüm bağlantılar kesildi")

    def _send(self, cmd: str, args: dict, ok_msg: str):
        if self.demo:
            self.log(f"[demo] {cmd}: {args}")
            messagebox.showinfo("Deneme modu", "Bu bir görsel demo; komut gönderilmedi.", parent=self)
            return
        req = {"cmd": cmd}
        req.update(args)
        try:
            r = self.ctl.request(req)
        except Exception as e:
            messagebox.showerror("Hata", f"servise ulaşılamadı: {e}", parent=self)
            return
        if not r.get("ok"):
            messagebox.showerror("Hata", str(r.get("error", "bilinmeyen hata")), parent=self)
            self.log(f"{cmd}: {r.get('error')}")
            return
        self.log(ok_msg)
        self.state = r
        self.render()

    def filter_only(self, only_shared: bool):
        shares = {s["busid"] for s in self.state.get("shares", [])}
        self.t_local.delete(*self.t_local.get_children())
        for d in self.state.get("local", []):
            if only_shared and d["busid"] not in shares:
                continue
            sh = next((s for s in self.state.get("shares", []) if s["busid"] == d["busid"]), None)
            status = f"Paylaşılıyor · port {sh['port']}" if sh else "Paylaşılmıyor"
            self.t_local.insert("", "end", values=(
                d.get("busid", ""), d.get("short", ""), f"{d.get('vid', 0):04x}:{d.get('pid', 0):04x}",
                status, sh["port"] if sh else ""), tags=("shared",) if sh else ())

    # --- görsel deneme verisi (--demo)
    def load_demo(self):
        self.state = {
            "version": APP_VER,
            "usbip": "127.0.0.1:3240",
            "local": [
                {"busid": "1-1.2", "short": "1-1.2 busid=1-1.2 0403:fa21 sınıf=ff/00/00", "vid": 0x0403, "pid": 0xfa21},
                {"busid": "1-1.4", "short": "1-1.4 busid=1-1.4 0403:6001 sınıf=ff/ff/ff", "vid": 0x0403, "pid": 0x6001},
                {"busid": "1-2", "short": "1-2 busid=1-2 8564:1000 sınıf=00/00/00", "vid": 0x8564, "pid": 0x1000},
            ],
            "shares": [{"busid": "1-1.2", "port": 3777, "desc": "VAS5054A", "auth": True, "crypt": True, "compress": 2}],
            "remotes": [{"key": "192.168.1.50:3777", "host": "192.168.1.50:3777", "crypt": True,
                         "listen": "127.0.0.1:3241", "local_busid": "1-1", "alive": True}],
        }
        self.log_lines = [
            "[10:14:02] servis hazır · 3 yerel cihaz görünüyor",
            "[10:14:05] paylaşılıyor: 1-1.2 · TCP 3777 · şifreleme=True · sıkıştırma=2 · parola=True",
            "[10:14:11] uzak cihaz eklendi: 192.168.1.50:3777 → yerel USB/IP 127.0.0.1:3241 · busid 1-1 · şifreleme=True",
        ]
        self.render()


def main() -> int:
    demo = "--demo" in sys.argv
    app = GateApp(demo=demo)
    if "--screenshot" in sys.argv:
        app.update_idletasks()
        app.update()

        def shot():
            try:
                import ctypes
                from ctypes import wintypes
                from PIL import ImageGrab

                user32 = ctypes.windll.user32
                hwnd = user32.GetParent(app.winfo_id())
                rect = wintypes.RECT()
                user32.GetWindowRect(hwnd, ctypes.byref(rect))
                img = ImageGrab.grab(bbox=(rect.left, rect.top, rect.right, rect.bottom))
                out = os.path.join(os.getcwd(), "ekran.png")
                img.save(out)
                print("ekran:", out, img.size)
            except Exception as e:
                print("ekran hatası:", e)
            app.destroy()

        app.after(900, shot)
    app.mainloop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
