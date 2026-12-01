import os
import re
import subprocess
import threading
import time
import tkinter as tk
from tkinter import messagebox, ttk

from catalogs import (
    APPX_CATALOG,
    CLOUD_SYNC_SERVICES,
    CRITICAL_NET_SERVICES,
    TWEAKS_CATALOG,
    check_tweak_applied,
    get_item_impact,
    get_net_sync_status,
    is_appx_installed,
)
from win_api import (
    folder_size_bytes,
    format_bytes,
    get_process_handles_summary,
    is_admin,
    query_ci_events,
    query_installed_appx,
    run_ps_elevated,
)

# Paleta Windows 11 Mica Dark (Zero AI Slop)
BG = "#0F1115"
SURFACE = "#161920"
ELEVATED = "#1F242D"
BORDER = "#262B36"
TEXT = "#F3F4F6"
MUTED = "#9CA3AF"
DIM = "#6B7280"
ACCENT = "#2563EB"
ACCENT_HOVER = "#1D4ED8"
OK = "#10B981"
WARN = "#F59E0B"
DANGER = "#DC2626"
ZEBRA_ALT = "#12151B"
SELECT_BG = "#1E293B"

BTN_PALETTES = {
    "neutral": (ELEVATED, TEXT, "#2A303C"),
    "primary": (ACCENT, "#FFFFFF", ACCENT_HOVER),
    "danger": ("#2D1619", "#F87171", "#451A1F"),
    "active_ok": ("#132620", OK, "#1B362D"),
}

PROTECTED_PROCS = {
    "system", "idle", "registry", "smss", "csrss", "wininit", "services",
    "lsass", "svchost", "dwm", "fontdrvhost", "winlogon", "sihost", "msmpeng",
}

REBOOT_TWEAKS = {
    "core_isolation", "hags", "group_svchost", "fast_startup",
    "hibernation", "mouse_accel", "menu_delay_zero", "block_searchhost",
}


def make_btn(parent, text, command, tone="neutral", padx=10, pady=5, font_size=9, state="normal"):
    bg, fg, abg = BTN_PALETTES.get(tone, BTN_PALETTES["neutral"])
    return tk.Button(
        parent, text=text, command=command, state=state,
        bg=bg, fg=fg, activebackground=abg, activeforeground="#FFFFFF",
        relief="flat", bd=0, highlightthickness=0,
        padx=padx, pady=pady,
        font=("Segoe UI", font_size, "bold" if tone == "primary" else "normal"),
        cursor="hand2",
    )


def build_window_icon(base_dir=None):
    """Carga el icono PNG oficial de Nesasio o genera un respaldo vectorial 32x32."""
    if base_dir:
        png = os.path.join(base_dir, "assets", "icon_64.png")
        if os.path.isfile(png):
            try:
                return tk.PhotoImage(file=png)
            except tk.TclError:
                pass
    img = tk.PhotoImage(width=32, height=32)
    img.put(BG, to=(0, 0, 32, 32))
    img.put(BORDER, to=(0, 0, 32, 1))
    img.put(BORDER, to=(0, 31, 32, 32))
    img.put(BORDER, to=(0, 0, 1, 32))
    img.put(BORDER, to=(31, 0, 32, 32))
    img.put(ACCENT, to=(7, 6, 12, 26))
    img.put(ACCENT, to=(12, 6, 21, 10))
    img.put(ACCENT, to=(12, 22, 21, 26))
    img.put(ACCENT, to=(21, 9, 25, 23))
    img.put(TEXT, to=(13, 14, 19, 18))
    return img


def apply_window_icon(win, base_dir):
    """Aplica nesasio.ico (barra de tareas) e icon_64.png (diálogos Tkinter)."""
    ico = os.path.join(base_dir, "assets", "nesasio.ico")
    if os.path.isfile(ico):
        try:
            win.iconbitmap(default=ico)
        except tk.TclError:
            pass
    try:
        img = build_window_icon(base_dir)
        win.iconphoto(True, img)
        win._icon_ref = img
    except tk.TclError:
        pass


class GlobalStatusBar(tk.Frame):
    """Barra de estado global unica (28px, borde superior 1px, linea de actividad 2px)."""

    _SPINNER = ("|", "/", "-", "\\")

    def __init__(self, parent, on_open_log):
        super().__init__(parent, bg=SURFACE)
        self._running = False
        self._t0 = 0.0
        self._step = 0
        self._base_msg = "Auditando servicios cada 1s"

        # Divisor superior 1px + linea fina de actividad 2px
        tk.Frame(self, bg=BORDER, height=1).pack(fill="x")
        self._line = tk.Canvas(self, bg=SURFACE, height=2, highlightthickness=0, bd=0)
        self._line.pack(fill="x")
        self._bar_rect = self._line.create_rectangle(0, 0, 0, 2, fill=ACCENT, outline="")

        bar = tk.Frame(self, bg=SURFACE, height=28, padx=12)
        bar.pack(fill="x")
        bar.pack_propagate(False)

        self.lbl_spin = tk.Label(bar, text="·", bg=SURFACE, fg=OK, font=("Consolas", 9, "bold"), width=2)
        self.lbl_spin.pack(side="left")
        self.lbl_msg = tk.Label(bar, text=self._base_msg, bg=SURFACE, fg=MUTED, font=("Segoe UI", 9), anchor="w")
        self.lbl_msg.pack(side="left", fill="x", expand=True)

        make_btn(bar, "Ver log", on_open_log, "neutral", padx=8, pady=2, font_size=8).pack(side="right", padx=(8, 0))
        self.lbl_health = tk.Label(bar, text="", bg=SURFACE, fg=DIM, font=("Consolas", 8))
        self.lbl_health.pack(side="right")

    def set_idle(self, text):
        if not self._running and self.winfo_exists():
            self.lbl_spin.config(text="·", fg=OK)
            self.lbl_msg.config(text=text, fg=MUTED)

    def start(self, msg):
        self._running = True
        self._t0 = time.monotonic()
        self._step = 0
        self._base_msg = msg
        if self.winfo_exists():
            self.lbl_msg.config(text=f"{msg}  00:00", fg=TEXT)
            self._tick()

    def update_detail(self, line):
        if not self._running or not self.winfo_exists():
            return
        elapsed = int(time.monotonic() - self._t0)
        t_str = f"{elapsed // 60:02d}:{elapsed % 60:02d}"
        self.lbl_msg.config(text=f"{self._base_msg} · {line[:70]}  {t_str}", fg=TEXT)

    def finish(self, ok, msg):
        self._running = False
        if not self.winfo_exists():
            return
        self._line.coords(self._bar_rect, 0, 0, 0, 2)
        elapsed = int(time.monotonic() - self._t0) if self._t0 else 0
        t_str = f"{elapsed // 60:02d}:{elapsed % 60:02d}"
        self.lbl_spin.config(text="·", fg=OK if ok else DANGER)
        self.lbl_msg.config(text=f"{msg} ({t_str})" if elapsed else msg, fg=OK if ok else WARN)

    def _tick(self):
        if not self._running or not self.winfo_exists():
            return
        w = max(self._line.winfo_width(), 200)
        seg = max(w // 5, 80)
        pos = (self._step * 36) % (w + seg) - seg
        self._line.coords(self._bar_rect, pos, 0, pos + seg, 2)
        self.lbl_spin.config(text=self._SPINNER[self._step % 4], fg=ACCENT)
        elapsed = int(time.monotonic() - self._t0)
        self.lbl_msg.config(text=f"{self._base_msg}  {elapsed // 60:02d}:{elapsed % 60:02d}")
        self._step += 1
        self.after(120, self._tick)


def _make_scrollable(parent):
    wrap = tk.Frame(parent, bg=BG, highlightbackground=BORDER, highlightthickness=1)
    wrap.pack(fill="both", expand=True, padx=12, pady=(0, 8))
    canvas = tk.Canvas(wrap, bg=BG, highlightthickness=0, bd=0)
    vsb = ttk.Scrollbar(wrap, orient="vertical", command=canvas.yview, style="Dark.Vertical.TScrollbar")
    inner = tk.Frame(canvas, bg=BG)
    inner.bind("<Configure>", lambda _e: canvas.configure(scrollregion=canvas.bbox("all")))
    cw = canvas.create_window((0, 0), window=inner, anchor="nw")
    canvas.bind("<Configure>", lambda e: canvas.itemconfig(cw, width=e.width))
    canvas.configure(yscrollcommand=vsb.set)
    canvas.pack(side="left", fill="both", expand=True)
    vsb.pack(side="right", fill="y")
    canvas.bind("<Enter>", lambda _e: canvas.bind_all("<MouseWheel>", lambda ev: canvas.yview_scroll(int(-ev.delta / 120), "units")))
    canvas.bind("<Leave>", lambda _e: canvas.unbind_all("<MouseWheel>"))
    return inner


def show_terms_gate(root, base_dir):
    """Aviso legal y relevo de responsabilidad obligatorio de una sola vez antes de abrir la app."""
    accepted = [False]
    win = tk.Toplevel(root)
    win.title("Nesasio — Aviso Legal y Relevo de Responsabilidad")
    win.configure(bg=BG)
    apply_window_icon(win, base_dir)

    # Ajustar y centrar dentro de la pantalla real del usuario
    win.update_idletasks()
    w = min(740, max(620, win.winfo_screenwidth() - 80))
    h = min(560, max(460, win.winfo_screenheight() - 100))
    sx = max(0, (win.winfo_screenwidth() - w) // 2)
    sy = max(0, (win.winfo_screenheight() - h) // 2)
    win.geometry(f"{w}x{h}+{sx}+{sy}")
    win.minsize(620, 440)
    win.resizable(True, True)
    win.attributes("-topmost", True)

    hdr = tk.Frame(win, bg=SURFACE, padx=16, pady=12)
    hdr.pack(fill="x")
    logo_path = os.path.join(base_dir, "assets", "logo_32.png")
    if os.path.isfile(logo_path):
        try:
            win._logo_ref = tk.PhotoImage(file=logo_path)
            tk.Label(hdr, image=win._logo_ref, bg=SURFACE).pack(side="left", padx=(0, 12))
        except tk.TclError:
            pass
    hdr_txt = tk.Frame(hdr, bg=SURFACE)
    hdr_txt.pack(side="left")
    tk.Label(hdr_txt, text="Nesasio — Aviso Legal, Relevo de Responsabilidad y Privacidad", bg=SURFACE, fg=TEXT, font=("Segoe UI", 12, "bold")).pack(anchor="w")
    tk.Label(hdr_txt, text="Debes leer y aceptar estas condiciones una única vez para utilizar Nesasio.", bg=SURFACE, fg=MUTED, font=("Segoe UI", 9)).pack(anchor="w", pady=(2, 0))
    tk.Frame(win, bg=BORDER, height=1).pack(fill="x")

    # Cargar LICENSE + PRIVACY.md del proyecto con fallback integrado
    proj_root = os.path.dirname(base_dir)
    blocks = []
    for fname in ("LICENSE", "PRIVACY.md"):
        fpath = os.path.join(proj_root, fname)
        if os.path.isfile(fpath):
            try:
                with open(fpath, encoding="utf-8", errors="ignore") as fh:
                    blocks.append(fh.read().strip())
            except OSError:
                pass
    if not blocks:
        blocks.append(
            "RELEVO EXPRESO DE RESPONSABILIDAD (MIT LICENSE)\n\n"
            "Auditor Deter realiza cambios administrativos avanzados en Windows (servicios, Registro, tareas programadas, "
            "Firewall, drivers y procesos). El uso de este software se realiza bajo tu exclusiva responsabilidad.\n\n"
            "Los autores y colaboradores quedan expresamente exentos de cualquier responsabilidad legal, civil, económica "
            "o técnica por pérdida de datos, inestabilidad o fallos del sistema.\n\n"
            "PRIVACIDAD Y HONESTIDAD:\n"
            "Esta aplicación es 100 % local, no recopila datos personales, no incluye telemetría ni rastreadores y no "
            "extrae ni usa información del usuario para entrenar modelos de IA."
        )
    full_text = "\n\n" + ("\n\n" + ("─" * 68) + "\n\n").join(blocks) + "\n"

    ack_var = tk.BooleanVar(value=False)

    def _on_toggle():
        if ack_var.get():
            btn_accept.config(state="normal", bg=ACCENT, fg="#FFFFFF", cursor="hand2")
        else:
            btn_accept.config(state="disabled", bg=ELEVATED, fg=DIM, cursor="arrow")

    def _on_accept():
        if not ack_var.get():
            return
        accepted[0] = True
        win.destroy()

    def _on_reject(_e=None):
        accepted[0] = False
        if win.winfo_exists():
            win.destroy()

    # Empaquetar primero el footer y la casilla abajo (side="bottom") para que NUNCA queden ocultos
    foot = tk.Frame(win, bg=SURFACE, padx=16, pady=10)
    foot.pack(side="bottom", fill="x")
    tk.Frame(win, bg=BORDER, height=1).pack(side="bottom", fill="x")
    make_btn(foot, "Rechazar y salir", _on_reject, "danger", 14, 6, 9).pack(side="left")
    btn_accept = make_btn(foot, "Aceptar y continuar", _on_accept, "primary", 16, 6, 9, state="disabled")
    btn_accept.config(bg=ELEVATED, fg=DIM, disabledforeground=DIM, cursor="arrow")
    btn_accept.pack(side="right")

    chk_box = tk.Frame(win, bg=BG, padx=16, pady=8)
    chk_box.pack(side="bottom", fill="x")
    tk.Checkbutton(
        chk_box,
        text="He leído y acepto la Licencia, el Relevo de Responsabilidad y el Acuerdo de Privacidad.\nAsumo bajo mi exclusiva responsabilidad los cambios que realice en mi sistema.",
        variable=ack_var, command=_on_toggle,
        bg=BG, fg=TEXT, selectcolor=SURFACE, activebackground=BG, activeforeground=TEXT,
        font=("Segoe UI", 9, "bold"), justify="left", anchor="w", cursor="hand2",
    ).pack(fill="x", anchor="w")

    txt_wrap = tk.Frame(win, bg=BG, highlightbackground=BORDER, highlightthickness=1)
    txt_wrap.pack(side="top", fill="both", expand=True, padx=16, pady=(12, 4))
    txt = tk.Text(txt_wrap, bg=SURFACE, fg=TEXT, font=("Consolas", 9), wrap="word", relief="flat", padx=12, pady=10, highlightthickness=0, height=10)
    vsb = tk.Scrollbar(txt_wrap, orient="vertical", command=txt.yview, bg=BORDER, troughcolor=BG, activebackground="#3A4152", relief="flat", bd=0, width=10)
    txt.configure(yscrollcommand=vsb.set)
    txt.insert("1.0", full_text.strip())
    txt.config(state="disabled")
    txt.pack(side="left", fill="both", expand=True)
    vsb.pack(side="right", fill="y")

    win.protocol("WM_DELETE_WINDOW", _on_reject)
    win.bind("<Escape>", _on_reject)
    win.grab_set()
    win.focus_force()
    win.wait_window()
    return accepted[0]


def show_help_guide(root):
    win = tk.Toplevel(root)
    win.title("Guía rápida — Auditor Deter")
    win.geometry("640x400")
    win.configure(bg=BG)
    tk.Label(win, text="Guía rápida", bg=BG, fg=TEXT, font=("Segoe UI", 13, "bold"), pady=12, padx=16).pack(anchor="w")
    guide = (
        "1. Qué hace esta aplicación\n"
        "   Vigila servicios, procesos, tareas y políticas de Windows en tiempo real.\n"
        "   Si algo desactivado vuelve a iniciarse, suma +1 en Inicios y cuenta su Tiempo activo.\n\n"
        "2. Código de colores\n"
        "   • Gris neutro: detenido o bloqueado correctamente.\n"
        "   • Ámbar: pendiente de reinicio o re-habilitado.\n"
        "   • Rojo: activo ahora o política alterada.\n\n"
        "3. Acciones en lote\n"
        "   Filtra por categoría o 'Activos ahora', usa 'Seleccionar todos' (o Ctrl/Shift+clic) y pulsa 'Deshabilitar'.\n\n"
        "4. Pestañas\n"
        "   • Auditoría: vigilancia y control en vivo de servicios y políticas.\n"
        "   • Identificadores: Top de procesos por Handles y RAM con reinicio de Explorer.\n"
        "   • Tweaks: ajustes de rendimiento/privacidad con Guardián automático."
    )
    txt = tk.Text(win, bg=SURFACE, fg=TEXT, font=("Segoe UI", 9), relief="flat", wrap="word", padx=14, pady=12)
    txt.pack(fill="both", expand=True, padx=16, pady=(0, 16))
    txt.insert("1.0", guide)
    txt.config(state="disabled")


def open_net_sac_panel(root, callbacks):
    win = tk.Toplevel(root)
    win.title("Red, Steam Cloud y Smart App Control")
    win.geometry("760x390")
    win.minsize(680, 350)
    win.configure(bg=BG)

    tk.Label(win, text="Red, Steam Cloud y Seguridad", bg=BG, fg=TEXT, font=("Segoe UI", 13, "bold"), padx=16, pady=12).pack(anchor="w")

    c1 = tk.Frame(win, bg=SURFACE, highlightbackground=BORDER, highlightthickness=1, padx=14, pady=12)
    c1.pack(fill="x", padx=16, pady=(0, 12))
    tk.Label(c1, text="Bloqueo de ejecutables sin firma (Smart App Control / WDAC)", bg=SURFACE, fg=TEXT, font=("Segoe UI", 10, "bold")).pack(anchor="w")
    tk.Label(c1, text="Evita el error 0x11C7 en herramientas portables o juegos sin firma digital.", bg=SURFACE, fg=MUTED, font=("Segoe UI", 9)).pack(anchor="w", pady=(2, 8))
    lbl_ci = tk.Label(c1, text="Comprobando...", bg=SURFACE, fg=TEXT, font=("Consolas", 9))
    lbl_ci.pack(anchor="w", pady=(0, 8))
    r1 = tk.Frame(c1, bg=SURFACE)
    r1.pack(fill="x")
    make_btn(r1, "Permitir apps (0)", lambda: callbacks["set_ci"](0, refresh), "primary").pack(side="left", padx=(0, 8))
    make_btn(r1, "Solo avisar (2)", lambda: callbacks["set_ci"](2, refresh), "neutral").pack(side="left", padx=(0, 8))
    make_btn(r1, "Bloquear (1)", lambda: callbacks["set_ci"](1, refresh), "neutral").pack(side="left", padx=(0, 8))
    btn_force = make_btn(r1, "Forzar borrado .cip", lambda: callbacks["force_cip"](refresh), "danger")
    make_btn(r1, "Ver bloqueos (3077)", lambda: show_ci_events(root), "neutral").pack(side="right")

    c2 = tk.Frame(win, bg=SURFACE, highlightbackground=BORDER, highlightthickness=1, padx=14, pady=12)
    c2.pack(fill="x", padx=16, pady=(0, 12))
    tk.Label(c2, text="Internet y guardado en la nube (Steam Cloud / HTTPS)", bg=SURFACE, fg=TEXT, font=("Segoe UI", 10, "bold")).pack(anchor="w")
    tk.Label(c2, text="Gestiona los 8 servicios críticos para conexiones TLS y sincronización de partidas.", bg=SURFACE, fg=MUTED, font=("Segoe UI", 9)).pack(anchor="w", pady=(2, 8))
    lbl_net = tk.Label(c2, text="Comprobando...", bg=SURFACE, fg=TEXT, font=("Consolas", 9))
    lbl_net.pack(anchor="w", pady=(0, 8))
    r2 = tk.Frame(c2, bg=SURFACE)
    r2.pack(fill="x")
    make_btn(r2, "Reparar red y nube", lambda: callbacks["enable_cloud"](refresh), "primary").pack(side="left", padx=(0, 8))
    make_btn(r2, "Modo ahorro red", lambda: callbacks["minimal_net"](refresh), "neutral").pack(side="left", padx=(0, 8))
    make_btn(r2, "Probar HTTPS (443)", callbacks["test_https"], "neutral").pack(side="left", padx=(0, 8))
    make_btn(r2, "Arreglar Steam Cloud", callbacks["repair_steam"], "neutral").pack(side="left", padx=(0, 8))
    make_btn(r2, "Ver 8 servicios", lambda: show_net_details(root), "neutral").pack(side="right")

    def refresh():
        if not win.winfo_exists():
            return
        st_ci, cip_txt, cip_active = callbacks["get_ci_text"]()
        lbl_ci.config(text=f"Estado: {st_ci}  {cip_txt}", fg=OK if "Libre" in st_ci else (DANGER if "Estricto" in st_ci else WARN))
        if cip_active and "Deshabilitado" in st_ci:
            btn_force.pack(side="left", padx=(0, 8))
        else:
            btn_force.pack_forget()
        st_net, net_det, net_fg = callbacks["get_net_text"]()
        lbl_net.config(text=f"Estado: {st_net}  {net_det}", fg=net_fg)

    refresh()


def show_ci_events(root):
    win = tk.Toplevel(root)
    win.title("Eventos de Code Integrity (3077 / 3076)")
    win.geometry("760x440")
    win.configure(bg=BG)
    lbl = tk.Label(win, text="Consultando Microsoft-Windows-CodeIntegrity/Operational...", bg=BG, fg=MUTED, font=("Segoe UI", 9), pady=10, padx=14)
    lbl.pack(anchor="w")
    txt = tk.Text(win, bg=SURFACE, fg=TEXT, font=("Consolas", 9), relief="flat", wrap="word", padx=12, pady=10, state="disabled")
    txt.pack(fill="both", expand=True, padx=14, pady=(0, 14))

    def worker():
        events = query_ci_events(10)

        def render():
            if not win.winfo_exists():
                return
            txt.config(state="normal")
            txt.delete("1.0", "end")
            if not events:
                lbl.config(text="Sin eventos recientes (3077 bloqueo / 3076 auditoría).", fg=OK)
                txt.insert("end", "No se encontraron bloqueos recientes.")
            else:
                lbl.config(text=f"{len(events)} eventos detectados (3077 = Bloqueo, 3076 = Auditoría)", fg=WARN)
                for ev in events:
                    eid, t, msg = ev.get("Id", "?"), ev.get("Time", ""), (ev.get("Message") or "").strip()
                    tag = "BLOQUEO (3077)" if eid == 3077 else f"AUDITORÍA ({eid})"
                    txt.insert("end", f"[{t}] {tag}\n{msg}\n{'-' * 72}\n\n")
            txt.config(state="disabled")

        root.after(0, render)

    threading.Thread(target=worker, daemon=True).start()


def show_net_details(root):
    win = tk.Toplevel(root)
    win.title("Servicios de Red y Cloud Sync")
    win.geometry("860x360")
    win.configure(bg=BG)
    tk.Label(win, text="Servicios críticos para HTTPS/TLS, Steam Cloud y carpetas compartidas", bg=BG, fg=TEXT, font=("Segoe UI", 10, "bold"), pady=10, padx=14).pack(anchor="w")

    wrap = tk.Frame(win, bg=BG, highlightbackground=BORDER, highlightthickness=1)
    wrap.pack(fill="both", expand=True, padx=14, pady=(0, 14))
    tv = ttk.Treeview(wrap, columns=("nombre", "estado", "inicio", "impacto"), show="headings", style="Dark.Treeview")
    for cid, h, w, anc in [("nombre", "Servicio", 155, "w"), ("estado", "Estado", 95, "center"), ("inicio", "Inicio Reg", 110, "center"), ("impacto", "Impacto si se desactiva", 460, "w")]:
        tv.heading(cid, text=h)
        tv.column(cid, width=w, anchor=anc)
    tv.pack(fill="both", expand=True)
    tv.tag_configure("ok", background=BG, foreground=MUTED)
    tv.tag_configure("warn", background=ZEBRA_ALT, foreground=WARN)
    tv.tag_configure("bad", background="#261316", foreground="#F87171")

    _, _, _, details = get_net_sync_status()
    start_names = {2: "Automatic (2)", 3: "Manual (3)", 4: "Disabled (4)"}
    for name in CLOUD_SYNC_SERVICES:
        is_run, reg_start = details.get(name, (False, None))
        tag = "ok" if (is_run and reg_start == 2) else ("bad" if name in CRITICAL_NET_SERVICES else "warn")
        tv.insert("", "end", values=(name, "Running" if is_run else "Stopped", start_names.get(reg_start, str(reg_start or "N/A")), get_item_impact(name, "sys")), tags=(tag,))


def open_cleaner_panel(root, base_dir, status_bar):
    from software_cleaner_panel import build_deep_cleaner_views

    win = tk.Toplevel(root)
    win.title("Limpieza del Sistema")
    win.geometry("860x560")
    win.minsize(760, 500)
    win.configure(bg=BG)

    nav = tk.Frame(win, bg=SURFACE, padx=12)
    nav.pack(fill="x")
    c_btns, c_lines, c_frames = {}, {}, {}

    def switch_c(tid):
        for k, fr in c_frames.items():
            if k == tid:
                fr.pack(fill="both", expand=True)
                c_btns[k].config(fg=TEXT)
                c_lines[k].config(bg=ACCENT)
            else:
                fr.pack_forget()
                c_btns[k].config(fg=MUTED)
                c_lines[k].config(bg=SURFACE)

    for tid, lbl in [("quick", "Limpieza rápida y Auto"), ("large", "Archivos grandes"), ("dups", "Duplicados (SHA-256)"), ("winsxs", "Caché WinSxS")]:
        box = tk.Frame(nav, bg=SURFACE)
        box.pack(side="left", padx=(0, 4))
        b = tk.Button(box, text=lbl, command=lambda t=tid: switch_c(t), bg=SURFACE, fg=MUTED, activebackground=SURFACE, activeforeground=TEXT, relief="flat", bd=0, highlightthickness=0, padx=12, pady=7, font=("Segoe UI", 9, "bold"), cursor="hand2")
        b.pack()
        ln = tk.Frame(box, bg=SURFACE, height=2)
        ln.pack(fill="x")
        c_btns[tid], c_lines[tid] = b, ln
    tk.Frame(win, bg=BORDER, height=1).pack(fill="x")

    c_body = tk.Frame(win, bg=BG)
    c_body.pack(fill="both", expand=True)
    for tid in ("quick", "large", "dups", "winsxs"):
        c_frames[tid] = tk.Frame(c_body, bg=BG)
    q_tab = c_frames["quick"]

    top = tk.Frame(q_tab, bg=SURFACE, highlightbackground=BORDER, highlightthickness=1, padx=12, pady=10)
    top.pack(fill="x", padx=12, pady=(10, 8))
    tk.Label(top, text="Categorías a limpiar", bg=SURFACE, fg=TEXT, font=("Segoe UI", 10, "bold")).pack(side="left")
    lbl_total = tk.Label(top, text="Calculando...", bg=SURFACE, fg=MUTED, font=("Consolas", 9))
    lbl_total.pack(side="right")

    wd = os.environ.get("WINDIR", r"C:\Windows")
    la = os.environ.get("LOCALAPPDATA", "")
    pd = os.environ.get("PROGRAMDATA", r"C:\ProgramData")
    cleaners = [
        ("temp", "Clean Temporary Files", "Temporales de usuario y Windows\\Temp", [(os.environ.get("TEMP", ""), None), (os.path.join(wd, "Temp"), None)],
         "Remove-Item -Path \"$env:TEMP\\*\", \"$env:WINDIR\\Temp\\*\" -Recurse -Force -ErrorAction SilentlyContinue"),
        ("prefetch", "Clean Prefetch Files", "Archivos en C:\\Windows\\Prefetch", [(os.path.join(wd, "Prefetch"), None)],
         "Remove-Item -Path \"$env:WINDIR\\Prefetch\\*\" -Recurse -Force -ErrorAction SilentlyContinue"),
        ("recycle", "Empty Recycle Bin", "Vacía permanentemente la Papelera", [], "Clear-RecycleBin -Force -ErrorAction SilentlyContinue"),
        ("wucache", "Clean Windows Update Cache", "C:\\Windows\\SoftwareDistribution\\Download", [(os.path.join(wd, "SoftwareDistribution", "Download"), None)],
         ("$r = ((Get-Service wuauserv -ErrorAction SilentlyContinue).Status -eq 'Running'); Stop-Service wuauserv,bits -Force -ErrorAction SilentlyContinue; "
          "Remove-Item -Path \"$env:WINDIR\\SoftwareDistribution\\Download\\*\" -Recurse -Force -ErrorAction SilentlyContinue; if ($r) { Start-Service wuauserv -ErrorAction SilentlyContinue }")),
        ("thumbs", "Clear Thumbnail Cache", "Caché de miniaturas thumbcache_*.db", [(os.path.join(la, "Microsoft", "Windows", "Explorer"), "thumbcache_*.db")],
         "Remove-Item -Path \"$env:LOCALAPPDATA\\Microsoft\\Windows\\Explorer\\thumbcache_*.db\" -Force -ErrorAction SilentlyContinue"),
        ("wer", "Clear Error Reports", "Volcados CrashDumps y reportes WER", [
            (os.path.join(la, "CrashDumps"), None),
            (os.path.join(pd, "Microsoft", "Windows", "WER", "ReportQueue"), None),
            (os.path.join(pd, "Microsoft", "Windows", "WER", "ReportArchive"), None),
        ], "Remove-Item -Path \"$env:LOCALAPPDATA\\CrashDumps\\*\", \"$env:ProgramData\\Microsoft\\Windows\\WER\\ReportQueue\\*\", \"$env:ProgramData\\Microsoft\\Windows\\WER\\ReportArchive\\*\" -Recurse -Force -ErrorAction SilentlyContinue"),
    ]

    body = tk.Frame(q_tab, bg=SURFACE, highlightbackground=BORDER, highlightthickness=1, padx=12, pady=8)
    body.pack(fill="both", expand=True, padx=12, pady=(0, 8))
    vars_map, size_lbls = {}, {}

    for idx, (cid, title, desc, _paths, cmd) in enumerate(cleaners):
        var = tk.BooleanVar(value=True)
        vars_map[cid] = (var, title, cmd)
        rbg = BG if idx % 2 == 0 else ZEBRA_ALT
        row = tk.Frame(body, bg=rbg, padx=8, pady=6)
        row.pack(fill="x")
        tk.Checkbutton(row, text=title, variable=var, bg=rbg, fg=TEXT, selectcolor=BG, activebackground=rbg, activeforeground=TEXT, font=("Segoe UI", 9, "bold"), width=28, anchor="w").pack(side="left")
        lbl = tk.Label(row, text="...", bg=rbg, fg=OK, font=("Consolas", 9), width=12, anchor="e")
        lbl.pack(side="left", padx=(4, 14))
        size_lbls[cid] = lbl
        tk.Label(row, text=desc, bg=rbg, fg=MUTED, font=("Segoe UI", 9), anchor="w").pack(side="left", fill="x", expand=True)

    def calc_sizes():
        status_bar.start("Calculando espacio recuperable")

        def worker():
            grand, per = 0, {}
            for cid, _, _, paths, _ in cleaners:
                if not paths:
                    per[cid] = "Papelera"
                    continue
                sz = sum(folder_size_bytes(p, pat) for p, pat in paths)
                grand += sz
                per[cid] = format_bytes(sz)

            def _ui():
                if win.winfo_exists():
                    for k, v in per.items():
                        size_lbls[k].config(text=v)
                    lbl_total.config(text=f"Recuperable: {format_bytes(grand)}", fg=TEXT)
                status_bar.finish(True, f"Limpieza · {format_bytes(grand)} recuperables")

            root.after(0, _ui)

        threading.Thread(target=worker, daemon=True).start()

    def run_clean():
        chosen = [(t, c) for v, t, c in vars_map.values() if v.get()]
        if not chosen:
            messagebox.showinfo("Sin selección", "Marca al menos una categoría.")
            return
        status_bar.start(f"Limpiando {len(chosen)} categorías")
        cmds = [line for t, c in chosen for line in (f"Write-Output 'Limpiando: {t}'", c)]

        def _done(ok, _log):
            def _ui():
                status_bar.finish(ok, "Limpieza completada" if ok else "Limpieza cancelada o con errores")
                if win.winfo_exists():
                    calc_sizes()
            root.after(0, _ui)

        run_ps_elevated("\n".join(cmds), visible=False, cwd=base_dir, on_done=_done, on_progress=lambda ln: root.after(0, lambda: status_bar.update_detail(ln)))

    # Sección de limpieza automática programable cada N días
    TASK_NAME = "NesasioAutoCleanup"
    auto_script = os.path.join(base_dir, "auto_cleanup.ps1")

    sched_box = tk.Frame(q_tab, bg=SURFACE, highlightbackground=BORDER, highlightthickness=1, padx=12, pady=10)
    sched_box.pack(fill="x", padx=12, pady=(0, 8))

    sched_head = tk.Frame(sched_box, bg=SURFACE)
    sched_head.pack(fill="x", pady=(0, 6))
    tk.Label(sched_head, text="Limpieza automática programada", bg=SURFACE, fg=TEXT, font=("Segoe UI", 9, "bold")).pack(side="left")
    lbl_sched = tk.Label(sched_head, text="Consultando...", bg=ELEVATED, fg=MUTED, font=("Consolas", 8), padx=8, pady=2)
    lbl_sched.pack(side="right")

    sched_row = tk.Frame(sched_box, bg=SURFACE)
    sched_row.pack(fill="x")
    tk.Label(sched_row, text="Limpiar todo automáticamente cada", bg=SURFACE, fg=MUTED, font=("Segoe UI", 9)).pack(side="left", padx=(0, 6))
    days_var = tk.StringVar(value="7")
    tk.Spinbox(
        sched_row, from_=1, to=365, textvariable=days_var, width=4, justify="center",
        bg=BG, fg=TEXT, insertbackground=TEXT, buttonbackground=ELEVATED,
        relief="flat", font=("Consolas", 9), highlightbackground=BORDER, highlightthickness=1,
    ).pack(side="left", ipady=2)
    tk.Label(sched_row, text="días (en segundo plano)", bg=SURFACE, fg=MUTED, font=("Segoe UI", 9)).pack(side="left", padx=(6, 0))

    def query_auto_schedule():
        def worker():
            active, days = False, None
            try:
                cp = subprocess.run(
                    ["schtasks.exe", "/Query", "/TN", TASK_NAME, "/XML"],
                    check=False, capture_output=True, text=True, timeout=6,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
                if cp.returncode == 0 and cp.stdout:
                    active = True
                    m = re.search(r"<DaysInterval>(\d+)</DaysInterval>", cp.stdout)
                    if m:
                        days = int(m.group(1))
            except (OSError, subprocess.SubprocessError):
                active = False

            def _ui():
                if not win.winfo_exists():
                    return
                if active:
                    d_txt = f"{days} día" if days == 1 else f"{days or '?'} días"
                    lbl_sched.config(text=f"Activa · cada {d_txt}", bg="#132620", fg=OK)
                    if days:
                        days_var.set(str(days))
                    btn_disable_sched.config(state="normal")
                else:
                    lbl_sched.config(text="Desactivada", bg=ELEVATED, fg=DIM)
                    btn_disable_sched.config(state="disabled")

            root.after(0, _ui)

        threading.Thread(target=worker, daemon=True).start()

    def save_auto_schedule():
        try:
            days = int(days_var.get().strip())
            if not 1 <= days <= 365:
                raise ValueError
        except ValueError:
            messagebox.showwarning("Valor no válido", "Introduce un número de días entre 1 y 365.")
            return

        script_lines = [
            f"# Auditor Deter - Limpieza automatica cada {days} dia(s)",
            "$ErrorActionPreference = 'SilentlyContinue'",
        ]
        for _cid, title, _desc, _paths, cmd in cleaners:
            script_lines.append(f"# {title}")
            script_lines.append(cmd)
        try:
            with open(auto_script, "w", encoding="utf-8") as fh:
                fh.write("\n".join(script_lines) + "\n")
        except OSError as exc:
            messagebox.showerror("Error", f"No se pudo escribir {auto_script}:\n{exc}")
            return

        sp_esc = auto_script.replace("'", "''")
        ps = (
            f"$action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument '-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File \"{sp_esc}\"'\n"
            f"$trigger = New-ScheduledTaskTrigger -Daily -DaysInterval {days} -At 03:00\n"
            "$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Minutes 15)\n"
            "$principal = New-ScheduledTaskPrincipal -UserId \"$env:USERDOMAIN\\$env:USERNAME\" -LogonType Interactive -RunLevel Highest\n"
            f"Register-ScheduledTask -TaskName '{TASK_NAME}' -Action $action -Trigger $trigger -Settings $settings -Principal $principal -Force | Out-Null\n"
            f"Write-Output '[OK] Limpieza automatica programada cada {days} dia(s)'"
        )
        status_bar.start(f"Programando limpieza automática cada {days} día(s)")

        def _done(ok, _log):
            def _ui():
                status_bar.finish(ok, f"Limpieza automática activa cada {days} día(s)" if ok else "No se pudo programar la limpieza automática")
                if win.winfo_exists():
                    query_auto_schedule()
            root.after(0, _ui)

        run_ps_elevated(ps, visible=False, cwd=base_dir, on_done=_done, on_progress=lambda ln: root.after(0, lambda: status_bar.update_detail(ln)))

    def disable_auto_schedule():
        ps = (
            f"Unregister-ScheduledTask -TaskName '{TASK_NAME}' -Confirm:$false -ErrorAction SilentlyContinue\n"
            "Write-Output '[OK] Limpieza automatica desactivada'"
        )
        status_bar.start("Desactivando limpieza automática")

        def _done(ok, _log):
            def _ui():
                status_bar.finish(ok, "Limpieza automática desactivada" if ok else "No se pudo desactivar la tarea")
                if win.winfo_exists():
                    query_auto_schedule()
            root.after(0, _ui)

        run_ps_elevated(ps, visible=False, cwd=base_dir, on_done=_done)

    btn_disable_sched = make_btn(sched_row, "Desactivar", disable_auto_schedule, "danger", 10, 4, 9, state="disabled")
    btn_disable_sched.pack(side="right", padx=(6, 0))
    make_btn(sched_row, "Guardar programación", save_auto_schedule, "neutral", 10, 4, 9).pack(side="right")

    bottom = tk.Frame(q_tab, bg=BG)
    bottom.pack(fill="x", padx=12, pady=(0, 12))
    make_btn(bottom, "Recalcular", calc_sizes, "neutral", 10, 5, 9).pack(side="left")
    make_btn(bottom, "Limpiar seleccionados ahora", run_clean, "primary", 14, 5, 9).pack(side="right")

    build_deep_cleaner_views(c_frames["large"], c_frames["dups"], c_frames["winsxs"], root, base_dir, status_bar)
    switch_c("quick")
    calc_sizes()
    query_auto_schedule()


def build_tweaks_tab(parent, root, base_dir, status_bar, append_log):
    """Pestaña de Tweaks con columnas grid alineadas, badges SAFE/CAUTION y Guardián Tweaks."""
    inner = _make_scrollable(parent)
    inner.columnconfigure(0, minsize=78)
    inner.columnconfigure(1, minsize=310)
    inner.columnconfigure(2, minsize=95)
    inner.columnconfigure(3, weight=1)

    status_lbls, check_vars = {}, {}
    tweak_map = {tid: (name, cmd_apply) for tid, name, _, _, cmd_apply, _ in TWEAKS_CATALOG}
    guardian = {"on": False, "watched": set(), "reapplied": 0, "cooldown": {}}

    def refresh_all():
        for tid, lbl in status_lbls.items():
            ok = check_tweak_applied(tid)
            lbl.config(text="Aplicado" if ok else "No aplicado", fg=OK if ok else DIM)

    def run_cmd(title, body, visible=False, on_after=None, needs_reboot=False):
        status_bar.start(title)

        def _done(ok, _log):
            def _ui():
                if parent.winfo_exists():
                    refresh_all()
                    if on_after:
                        on_after()
                note = " · Reinicia Windows para aplicar" if (ok and needs_reboot) else ""
                status_bar.finish(ok, f"{title} completado{note}" if ok else f"{title} cancelado o con errores")
            root.after(0, _ui)

        run_ps_elevated(
            body, visible=visible, cwd=base_dir,
            on_done=_done, on_progress=lambda ln: root.after(0, lambda: status_bar.update_detail(ln)),
        )

    for idx, (tid, name, level, impact, cmd_apply, cmd_revert) in enumerate(TWEAKS_CATALOG):
        var = tk.BooleanVar(value=False)
        check_vars[tid] = (var, name, cmd_apply, cmd_revert)
        rbg = BG if idx % 2 == 0 else ZEBRA_ALT

        is_caution = level == "Caution"
        badge_bg = "#292111" if is_caution else "#132620"
        badge_fg = WARN if is_caution else OK

        b_wrap = tk.Frame(inner, bg=rbg, pady=5, padx=8)
        b_wrap.grid(row=idx, column=0, sticky="nsew")
        tk.Label(b_wrap, text="CAUTION" if is_caution else "SAFE", bg=badge_bg, fg=badge_fg, font=("Consolas", 8, "bold"), width=8, pady=2).pack(anchor="w")

        cb_wrap = tk.Frame(inner, bg=rbg, pady=4, padx=4)
        cb_wrap.grid(row=idx, column=1, sticky="nsew")
        tk.Checkbutton(
            cb_wrap, text=name, variable=var, bg=rbg, fg=TEXT, selectcolor=BG,
            activebackground=rbg, activeforeground=TEXT, font=("Segoe UI", 9), anchor="w",
        ).pack(fill="x", anchor="w")

        st_wrap = tk.Frame(inner, bg=rbg, pady=5, padx=6)
        st_wrap.grid(row=idx, column=2, sticky="nsew")
        lbl = tk.Label(st_wrap, text="...", bg=rbg, fg=DIM, font=("Consolas", 8), anchor="w")
        lbl.pack(anchor="w")
        status_lbls[tid] = lbl

        imp_wrap = tk.Frame(inner, bg=rbg, pady=5, padx=6)
        imp_wrap.grid(row=idx, column=3, sticky="nsew")
        tk.Label(imp_wrap, text=impact, bg=rbg, fg=MUTED, font=("Segoe UI", 9), anchor="w").pack(fill="x", anchor="w")

        act_wrap = tk.Frame(inner, bg=rbg, pady=4, padx=8)
        act_wrap.grid(row=idx, column=4, sticky="nsew")

        def _apply(t_id=tid, t_name=name, c=cmd_apply):
            if t_id in ("remove_edge", "core_isolation", "remove_onedrive", "block_searchhost") and not messagebox.askyesno("Confirmar", f"¿Aplicar '{t_name}'?"):
                return
            def _track():
                if guardian["on"]:
                    guardian["watched"].add(t_id)
            run_cmd(t_name, c, visible=(t_id in ("remove_edge", "remove_onedrive", "ps7_default")), on_after=_track, needs_reboot=(t_id in REBOOT_TWEAKS))

        def _revert(t_id=tid, t_name=name, c=cmd_revert):
            guardian["watched"].discard(t_id)
            run_cmd(f"Revertir {t_name}", c, needs_reboot=(t_id in REBOOT_TWEAKS))

        make_btn(act_wrap, "Revertir", _revert, "neutral", 8, 2, 8).pack(side="right", padx=(4, 0))
        make_btn(act_wrap, "Aplicar", _apply, "neutral", 8, 2, 8).pack(side="right")

    def toggle_tweak_guardian():
        guardian["on"] = not guardian["on"]
        if guardian["on"]:
            guardian["watched"] = {
                tid for tid, _, _, _, _, _ in TWEAKS_CATALOG
                if tid not in ("remove_edge", "remove_onedrive", "ps7_default") and check_tweak_applied(tid)
            }
            btn_guard.config(text=f"Guardián Tweaks: ON ({len(guardian['watched'])})", bg="#132620", fg=OK)
            append_log("Guardián Tweaks", f"Activado vigilando {len(guardian['watched'])} tweaks aplicados.")
            hint = "" if is_admin() else " (aviso: pedirá UAC si no eres Admin)"
            status_bar.finish(True, f"Guardián Tweaks activo · Vigilando {len(guardian['watched'])} tweaks{hint}")
        else:
            btn_guard.config(text="Guardián Tweaks: OFF", bg=ELEVATED, fg=TEXT)
            append_log("Guardián Tweaks", "Desactivado.")
            status_bar.set_idle("Guardián Tweaks desactivado")

    def guardian_tick():
        if not parent.winfo_exists():
            return
        if guardian["on"] and guardian["watched"]:
            now = time.monotonic()
            reverted = [
                tid for tid in list(guardian["watched"])
                if not check_tweak_applied(tid) and now - guardian["cooldown"].get(tid, 0.0) >= 30.0
            ]
            if reverted:
                cmds, names = [], []
                for tid in reverted:
                    guardian["cooldown"][tid] = now
                    t_name, c_apply = tweak_map[tid]
                    names.append(t_name)
                    cmds.append(f"Write-Output '[GUARDIAN TWEAK] Reaplicando: {t_name}'; {c_apply}")
                guardian["reapplied"] += len(reverted)
                append_log("Guardián Tweaks (auto-reaplicado)", "Detectados revertidos: " + ", ".join(names))
                run_cmd(f"Guardián reaplicando {len(reverted)} tweak(s)", "\n".join(cmds))
        parent.after(5000, guardian_tick)

    def run_selected(revert=False):
        chosen = [(tid, n, cr if revert else ca) for tid, (v, n, ca, cr) in check_vars.items() if v.get()]
        if not chosen:
            messagebox.showinfo("Sin selección", "Marca al menos un tweak.")
            return
        if (
            not revert
            and any(tid in ("remove_edge", "core_isolation", "remove_onedrive", "block_searchhost") for tid, _, _ in chosen)
            and not messagebox.askyesno("Confirmar", f"¿Aplicar {len(chosen)} tweaks seleccionados (incluye opciones Caution)?")
        ):
            return
        for tid, _, _ in chosen:
            if revert:
                guardian["watched"].discard(tid)
            elif guardian["on"] and tid not in ("remove_edge", "remove_onedrive", "ps7_default"):
                guardian["watched"].add(tid)
        verb = "Revirtiendo" if revert else "Aplicando"
        cmds = [line for _, n, c in chosen for line in (f"Write-Output '{verb}: {n}'", c)]
        run_cmd(f"{verb} {len(chosen)} tweak(s)", "\n".join(cmds), needs_reboot=any(tid in REBOOT_TWEAKS for tid, _, _ in chosen))

    # Post-Windows Update Auto-Reapply (Tarea al arrancar como SYSTEM)
    REAPPLY_TASK = "NesasioPostUpdateReapply"
    reapply_script = os.path.join(base_dir, "reapply_telemetry.ps1")
    reapply_on = [False]

    def query_post_update():
        def worker():
            active = False
            try:
                cp = subprocess.run(
                    ["schtasks.exe", "/Query", "/TN", REAPPLY_TASK],
                    check=False, capture_output=True, text=True, timeout=5,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
                active = cp.returncode == 0
            except (OSError, subprocess.SubprocessError):
                active = False

            def _ui():
                if not parent.winfo_exists():
                    return
                reapply_on[0] = active
                btn_reapply.config(
                    text="Post-Update: ON" if active else "Post-Update: OFF",
                    bg="#132620" if active else ELEVATED,
                    fg=OK if active else TEXT,
                )

            root.after(0, _ui)

        threading.Thread(target=worker, daemon=True).start()

    def toggle_post_update():
        if reapply_on[0]:
            ps = f"Unregister-ScheduledTask -TaskName '{REAPPLY_TASK}' -Confirm:$false -ErrorAction SilentlyContinue; Write-Output '[OK] Auto-Reapply post-Update desactivado'"
            run_cmd("Desactivando Post-Update Auto-Reapply", ps, on_after=query_post_update)
            return
        applied_cmds = [
            f"# {name}\n{ca}"
            for tid, name, _, _, ca, _ in TWEAKS_CATALOG
            if tid not in ("remove_edge", "remove_onedrive", "ps7_default") and check_tweak_applied(tid)
        ]
        script_body = [
            "# Auditor Deter - Auto-Reapply de telemetria y tweaks al iniciar tras Windows Update",
            "$ErrorActionPreference = 'SilentlyContinue'",
            "reg.exe add 'HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\DataCollection' /v AllowTelemetry /t REG_DWORD /d 0 /f | Out-Null",
            "reg.exe add 'HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\AdvertisingInfo' /v DisabledByGroupPolicy /t REG_DWORD /d 1 /f | Out-Null",
            "reg.exe add 'HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\CloudContent' /v DisableWindowsConsumerFeatures /t REG_DWORD /d 1 /f | Out-Null",
            *applied_cmds,
        ]
        try:
            with open(reapply_script, "w", encoding="utf-8") as fh:
                fh.write("\n".join(script_body) + "\n")
        except OSError as exc:
            messagebox.showerror("Error", f"No se pudo escribir {reapply_script}:\n{exc}")
            return
        sp_esc = reapply_script.replace("'", "''")
        ps = (
            f"$action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument '-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File \"{sp_esc}\"'\n"
            "$trigger = New-ScheduledTaskTrigger -AtStartup\n"
            "$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable\n"
            "$principal = New-ScheduledTaskPrincipal -UserId 'NT AUTHORITY\\SYSTEM' -LogonType ServiceAccount -RunLevel Highest\n"
            f"Register-ScheduledTask -TaskName '{REAPPLY_TASK}' -Action $action -Trigger $trigger -Settings $settings -Principal $principal -Force | Out-Null\n"
            f"Write-Output '[OK] Auto-Reapply post-Windows Update activado ({len(applied_cmds)} tweaks protegidos)'"
        )
        run_cmd("Activando Post-Update Auto-Reapply", ps, on_after=query_post_update)

    # Footer interno limpio (sin texto redundante arriba)
    bottom = tk.Frame(parent, bg=SURFACE, highlightbackground=BORDER, highlightthickness=1, padx=12, pady=8)
    bottom.pack(fill="x", padx=12, pady=(0, 8))
    btn_guard = make_btn(bottom, "Guardián Tweaks: OFF", toggle_tweak_guardian, "neutral", 10, 5, 9)
    btn_guard.pack(side="left", padx=(0, 6))
    btn_reapply = make_btn(bottom, "Post-Update: OFF", toggle_post_update, "neutral", 10, 5, 9)
    btn_reapply.pack(side="left", padx=(0, 6))
    make_btn(bottom, "Actualizar", refresh_all, "neutral", 10, 5, 9).pack(side="left", padx=(0, 6))
    make_btn(bottom, "Marcar seguros", lambda: [v.set(tid not in ("remove_edge", "core_isolation", "remove_onedrive", "ps7_default", "block_searchhost")) for tid, (v, _, _, _) in check_vars.items()], "neutral", 10, 5, 9).pack(side="left", padx=(0, 6))
    make_btn(bottom, "Limpiar", lambda: [v.set(False) for v, _, _, _ in check_vars.values()], "neutral", 10, 5, 9).pack(side="left")
    make_btn(bottom, "Aplicar seleccionados", lambda: run_selected(False), "primary", 12, 5, 9).pack(side="right", padx=(6, 0))
    make_btn(bottom, "Revertir seleccionados", lambda: run_selected(True), "neutral", 12, 5, 9).pack(side="right")

    refresh_all()
    query_post_update()
    parent.after(5000, guardian_tick)


def build_handles_tab(parent, root, base_dir, status_bar, is_tab_active):
    """Pestaña en vivo de Identificadores (Handles) y RAM usando la barra de estado global."""
    top = tk.Frame(parent, bg=SURFACE, highlightbackground=BORDER, highlightthickness=1, padx=12, pady=8)
    top.pack(fill="x", padx=12, pady=(8, 8))
    tk.Label(top, text="Top procesos por Identificadores (Handles) y RAM", bg=SURFACE, fg=TEXT, font=("Segoe UI", 10, "bold")).pack(side="left")
    lbl_tot = tk.Label(top, text="Midiendo...", bg=ELEVATED, fg=TEXT, font=("Consolas", 9), padx=10, pady=3)
    lbl_tot.pack(side="right")

    wrap = tk.Frame(parent, bg=BG, highlightbackground=BORDER, highlightthickness=1)
    wrap.pack(fill="both", expand=True, padx=12, pady=(0, 8))

    tv = ttk.Treeview(wrap, columns=("proc", "cnt", "handles", "ram", "nota"), show="headings", style="Dark.Treeview")
    for cid, h, w, anc in [
        ("proc", "Proceso", 230, "w"),
        ("cnt", "Instancias", 90, "center"),
        ("handles", "Identificadores", 130, "center"),
        ("ram", "RAM (MB)", 110, "center"),
        ("nota", "Tipo", 280, "w"),
    ]:
        tv.heading(cid, text=h)
        tv.column(cid, width=w, anchor=anc)
    vsb = ttk.Scrollbar(wrap, orient="vertical", command=tv.yview, style="Dark.Vertical.TScrollbar")
    tv.configure(yscrollcommand=vsb.set)
    tv.pack(side="left", fill="both", expand=True)
    vsb.pack(side="right", fill="y")

    tv.tag_configure("crit_e", background=BG, foreground=DIM)
    tv.tag_configure("crit_o", background=ZEBRA_ALT, foreground=DIM)
    tv.tag_configure("high", background="#261316", foreground="#F87171")
    tv.tag_configure("med", background="#241D12", foreground=WARN)
    tv.tag_configure("ok_e", background=BG, foreground=MUTED)
    tv.tag_configure("ok_o", background=ZEBRA_ALT, foreground=MUTED)

    paused = [False]

    def refresh():
        if not parent.winfo_exists():
            return
        if not paused[0]:
            def worker():
                tot_p, tot_h, tot_r, rows = get_process_handles_summary()

                def render():
                    if not parent.winfo_exists():
                        return
                    sel = tv.selection()
                    tv.delete(*tv.get_children())
                    for idx, (name, cnt, h, ram) in enumerate(rows[:35]):
                        is_prot = name in PROTECTED_PROCS
                        nota = "Núcleo / Protegido" if is_prot else ("Alto consumo" if h >= 1500 else "Aplicación / Proceso")
                        if is_prot:
                            tag = "crit_e" if idx % 2 == 0 else "crit_o"
                        elif h >= 2000:
                            tag = "high"
                        elif h >= 1000:
                            tag = "med"
                        else:
                            tag = "ok_e" if idx % 2 == 0 else "ok_o"
                        tv.insert("", "end", iid=name, values=(name, cnt, f"{h:,}", f"{ram:.1f}", nota), tags=(tag,))
                    if sel and tv.exists(sel[0]):
                        tv.selection_set(sel[0])
                    lbl_tot.config(text=f"{tot_p} procesos · {tot_h:,} handles · {tot_r:.0f} MB")
                    if is_tab_active():
                        status_bar.set_idle("Procesos actualizados cada 2s")

                root.after(0, render)

            threading.Thread(target=worker, daemon=True).start()
        parent.after(2000, refresh)

    def kill_selected():
        sel = tv.selection()
        if not sel:
            messagebox.showinfo("Sin selección", "Selecciona un proceso de la lista.")
            return
        name = sel[0]
        if name in PROTECTED_PROCS:
            messagebox.showwarning("Proceso protegido", f"'{name}' es crítico del sistema y no debe cerrarse.")
            return
        if not messagebox.askyesno("Cerrar proceso", f"¿Cerrar todas las instancias de '{name}.exe'?"):
            return
        status_bar.start(f"Cerrando {name}.exe")
        run_ps_elevated(
            f"taskkill.exe /F /IM '{name}.exe' /T 2>$null | Out-Null; Write-Output '[OK] Cerrado: {name}.exe'",
            visible=False, cwd=base_dir,
            on_done=lambda ok, _l: root.after(0, lambda: status_bar.finish(ok, f"{name}.exe cerrado" if ok else "No se pudo cerrar")),
        )

    def restart_explorer():
        status_bar.start("Reiniciando explorer.exe")
        ps = "Stop-Process -Name explorer -Force -ErrorAction SilentlyContinue; Start-Sleep -Seconds 1; if (-not (Get-Process explorer -ErrorAction SilentlyContinue)) { Start-Process explorer.exe }; Write-Output '[OK] Explorer reiniciado'"
        run_ps_elevated(ps, visible=False, cwd=base_dir, on_done=lambda ok, _l: root.after(0, lambda: status_bar.finish(ok, "Explorer reiniciado · Identificadores liberados")))

    def toggle_pause():
        paused[0] = not paused[0]
        btn_p.config(text="Reanudar" if paused[0] else "Pausar")

    bottom = tk.Frame(parent, bg=SURFACE, highlightbackground=BORDER, highlightthickness=1, padx=12, pady=8)
    bottom.pack(fill="x", padx=12, pady=(0, 8))
    btn_p = make_btn(bottom, "Pausar", toggle_pause, "neutral", 10, 5, 9)
    btn_p.pack(side="left", padx=(0, 6))
    make_btn(bottom, "Reiniciar Explorer", restart_explorer, "neutral", 12, 5, 9).pack(side="left")
    make_btn(bottom, "Cerrar proceso seleccionado", kill_selected, "danger", 12, 5, 9).pack(side="right")
    refresh()


def build_apps_tab(parent, root, base_dir, status_bar):
    """Pestaña Apps: Bloatware (Appx/OneDrive), Programas Win32 + Restos y Actualizador Winget."""
    from software_cleaner_panel import (
        build_win32_uninstaller_view,
        build_winget_updater_view,
    )

    sub_nav = tk.Frame(parent, bg=SURFACE, padx=12)
    sub_nav.pack(fill="x")
    a_btns, a_lines, a_frames = {}, {}, {}
    a_loaded = {"appx": False, "win32": False, "winget": False}

    def switch_a(tid):
        for k, fr in a_frames.items():
            if k == tid:
                fr.pack(fill="both", expand=True)
                a_btns[k].config(fg=TEXT)
                a_lines[k].config(bg=ACCENT)
            else:
                fr.pack_forget()
                a_btns[k].config(fg=MUTED)
                a_lines[k].config(bg=SURFACE)
        if not a_loaded[tid]:
            a_loaded[tid] = True
            if tid == "appx":
                scan_installed()
            elif tid == "win32":
                scan_win32()
            elif tid == "winget":
                scan_winget()

    for tid, lbl in [("appx", "Bloatware (Appx / OneDrive)"), ("win32", "Programas Win32 + Restos"), ("winget", "Actualizador (Winget)")]:
        box = tk.Frame(sub_nav, bg=SURFACE)
        box.pack(side="left", padx=(0, 4))
        b = tk.Button(box, text=lbl, command=lambda t=tid: switch_a(t), bg=SURFACE, fg=MUTED, activebackground=SURFACE, activeforeground=TEXT, relief="flat", bd=0, highlightthickness=0, padx=12, pady=7, font=("Segoe UI", 9, "bold"), cursor="hand2")
        b.pack()
        ln = tk.Frame(box, bg=SURFACE, height=2)
        ln.pack(fill="x")
        a_btns[tid], a_lines[tid] = b, ln
    tk.Frame(parent, bg=BORDER, height=1).pack(fill="x")

    a_body = tk.Frame(parent, bg=BG)
    a_body.pack(fill="both", expand=True)
    for tid in ("appx", "win32", "winget"):
        a_frames[tid] = tk.Frame(a_body, bg=BG)
    appx_tab = a_frames["appx"]

    top = tk.Frame(appx_tab, bg=SURFACE, highlightbackground=BORDER, highlightthickness=1, padx=12, pady=8)
    top.pack(fill="x", padx=12, pady=(10, 8))
    tk.Label(top, text="Buscar", bg=SURFACE, fg=MUTED, font=("Segoe UI", 9)).pack(side="left", padx=(0, 6))
    search_var = tk.StringVar()
    tk.Entry(top, textvariable=search_var, bg=BG, fg=TEXT, insertbackground=TEXT, relief="flat", width=26, font=("Segoe UI", 9), highlightbackground=BORDER, highlightthickness=1).pack(side="left", ipady=4, padx=(0, 10))
    only_inst_var = tk.BooleanVar(value=False)
    tk.Checkbutton(top, text="Solo instaladas", variable=only_inst_var, bg=SURFACE, fg=TEXT, selectcolor=BG, activebackground=SURFACE, activeforeground=TEXT, font=("Segoe UI", 9)).pack(side="left")
    lbl_info = tk.Label(top, text="Sin escanear", bg=ELEVATED, fg=MUTED, font=("Consolas", 9), padx=10, pady=3)
    lbl_info.pack(side="right")

    inner = _make_scrollable(appx_tab)
    state_map, rows = {}, []

    for idx, entry in enumerate(APPX_CATALOG):
        name, patterns, _safe, impact, _od = entry
        var = tk.BooleanVar(value=False)
        state_map[name] = {"var": var, "entry": entry, "installed": False}
        rbg = BG if idx % 2 == 0 else ZEBRA_ALT
        row = tk.Frame(inner, bg=rbg, padx=8, pady=4)
        tk.Checkbutton(row, text=name, variable=var, bg=rbg, fg=TEXT, selectcolor=BG, activebackground=rbg, activeforeground=TEXT, font=("Segoe UI", 9), width=26, anchor="w").pack(side="left")
        lbl_st = tk.Label(row, text="...", bg=rbg, fg=DIM, font=("Consolas", 8), width=13, anchor="w")
        lbl_st.pack(side="left", padx=(4, 8))
        tk.Label(row, text=", ".join(patterns), bg=rbg, fg=DIM, font=("Consolas", 8), width=32, anchor="w").pack(side="left", padx=(0, 8))
        tk.Label(row, text=impact, bg=rbg, fg=MUTED, font=("Segoe UI", 9), anchor="w").pack(side="left", fill="x", expand=True)
        rows.append((row, name, patterns, impact, lbl_st))

    def apply_filter(*_):
        q, only = search_var.get().strip().lower(), only_inst_var.get()
        for row, name, pats, imp, _ in rows:
            show = (not only or state_map[name]["installed"]) and (not q or q in (name + " " + " ".join(pats) + " " + imp).lower())
            (row.pack(fill="x") if show else row.pack_forget())

    search_var.trace_add("write", apply_filter)
    only_inst_var.trace_add("write", apply_filter)
    apply_filter()

    def scan_installed():
        lbl_info.config(text="Escaneando...", fg=WARN)
        status_bar.start("Escaneando paquetes Appx instalados")

        def worker():
            installed = query_installed_appx()
            cnt = 0
            for meta in state_map.values():
                _, pats, _, _, is_od = meta["entry"]
                meta["installed"] = is_appx_installed(pats, is_od, installed)
                cnt += int(meta["installed"])

            def render():
                if parent.winfo_exists():
                    for _, name, _, _, lbl_st in rows:
                        inst = state_map[name]["installed"]
                        lbl_st.config(text="Instalada" if inst else "No instalada", fg=WARN if inst else DIM)
                    lbl_info.config(text=f"{cnt} / {len(APPX_CATALOG)} instaladas", fg=OK)
                    apply_filter()
                status_bar.finish(True, f"Apps · {cnt} de {len(APPX_CATALOG)} instaladas")

            root.after(0, render)

        threading.Thread(target=worker, daemon=True).start()

    def uninstall_selected():
        chosen = [m["entry"] for m in state_map.values() if m["var"].get()]
        if not chosen:
            messagebox.showinfo("Sin selección", "Marca al menos una aplicación.")
            return
        preview = ", ".join(e[0] for e in chosen[:10]) + ("..." if len(chosen) > 10 else "")
        if not messagebox.askyesno("Confirmar", f"¿Desinstalar {len(chosen)} apps seleccionadas?\n{preview}"):
            return
        cmds = []
        for name, pats, _, _, is_od in chosen:
            cmds.append(f"Write-Output 'Desinstalando: {name.replace(chr(39), chr(39)*2)}'")
            if is_od:
                cmds.append(
                    "taskkill.exe /F /IM OneDrive.exe 2>$null | Out-Null; "
                    "$od64 = \"$env:SystemRoot\\SysWOW64\\OneDriveSetup.exe\"; $od32 = \"$env:SystemRoot\\System32\\OneDriveSetup.exe\"; "
                    "if (Test-Path $od64) { Start-Process $od64 '/uninstall' -Wait } elseif (Test-Path $od32) { Start-Process $od32 '/uninstall' -Wait }; "
                    "Remove-ItemProperty -Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run' -Name 'OneDrive' -Force -ErrorAction SilentlyContinue; "
                    "reg.exe add 'HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\OneDrive' /v DisableFileSyncNGSC /t REG_DWORD /d 1 /f | Out-Null"
                )
            for p in pats:
                pe = p.replace("'", "''")
                cmds.append(
                    f"Get-AppxPackage -AllUsers '{pe}' | Remove-AppxPackage -AllUsers -ErrorAction Continue; "
                    f"Get-AppxProvisionedPackage -Online | Where-Object {{ $_.PackageName -like '{pe}' }} | Remove-AppxProvisionedPackage -Online -ErrorAction Continue | Out-Null"
                )
        status_bar.start(f"Desinstalando {len(chosen)} app(s)")

        def _done(ok, _log):
            def _ui():
                status_bar.finish(ok, "Desinstalación completada" if ok else "Cancelado o con errores")
                if parent.winfo_exists():
                    scan_installed()
            root.after(0, _ui)

        run_ps_elevated("\n".join(cmds), visible=False, cwd=base_dir, on_done=_done, on_progress=lambda ln: root.after(0, lambda: status_bar.update_detail(ln)))

    bottom = tk.Frame(appx_tab, bg=SURFACE, highlightbackground=BORDER, highlightthickness=1, padx=12, pady=8)
    bottom.pack(fill="x", padx=12, pady=(0, 8))
    make_btn(bottom, "Seleccionar bloatware instalado", lambda: [m["var"].set(bool(m["installed"] and m["entry"][2])) for m in state_map.values()], "neutral", 10, 5, 9).pack(side="left", padx=(0, 6))
    make_btn(bottom, "Limpiar selección", lambda: [m["var"].set(False) for m in state_map.values()], "neutral", 10, 5, 9).pack(side="left", padx=(0, 6))
    make_btn(bottom, "Actualizar", scan_installed, "neutral", 10, 5, 9).pack(side="left")
    make_btn(bottom, "Desinstalar seleccionadas", uninstall_selected, "danger", 14, 5, 9).pack(side="right")

    scan_win32 = build_win32_uninstaller_view(a_frames["win32"], root, base_dir, status_bar)
    scan_winget = build_winget_updater_view(a_frames["winget"], root, base_dir, status_bar)

    def on_tab_open():
        switch_a("appx")

    return on_tab_open
