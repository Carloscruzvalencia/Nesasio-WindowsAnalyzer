import os
import re
import sys
import threading
import time
import tkinter as tk
from tkinter import messagebox, ttk

from catalogs import (
    CLOUD_SYNC_SERVICES,
    CORE_WINDOWS_SERVICES,
    OPTIONAL_NET_SERVICES,
    get_item_impact,
    get_net_sync_status,
    get_service_category,
)
from panels import (
    ACCENT,
    BG,
    BORDER,
    BTN_PALETTES,
    DANGER,
    DIM,
    ELEVATED,
    MUTED,
    OK,
    SELECT_BG,
    SURFACE,
    TEXT,
    WARN,
    ZEBRA_ALT,
    GlobalStatusBar,
    apply_window_icon,
    build_apps_tab,
    build_tweaks_tab,
    show_terms_gate,
)
from performance_panel import build_performance_tab
from win_api import (
    SERVICE_RUNNING,
    SERVICE_START_PENDING,
    format_hms,
    get_all_processes,
    get_all_services,
    get_ci_policy_status,
    get_sac_cip_path,
    get_steam_path,
    is_admin,
    load_deter_config,
    query_scheduled_tasks,
    read_reg_dword,
    read_reg_value,
    read_service_start,
    require_admin_or_relaunch,
    run_cmd_silent,
    run_ps_elevated,
    save_deter_config,
    shell32,
    terminate_pid,
    test_https_443,
)

FILTER_OPTIONS = [
    "Todos", "Con inicios (> 0)", "Activos ahora", "Todos los Servicios",
    "Detectado activo (PC)",
    "Telemetría y Diagnóstico", "Red y Acceso Remoto", "Xbox, Gaming y Store",
    "Hardware, Audio y Sensores", "Telefonía, GPS y Módem", "Nube y Cuenta de Usuario",
    "Actualizadores y Terceros", "Empresa y Dominio", "Hyper-V (VM)",
    "Sistema y Almacenamiento", "Procesos / Apps", "Tareas / Registro",
]


def _tip(widget, text):
    tip_win = [None]

    def _show(_e):
        if tip_win[0]:
            return
        tw = tk.Toplevel(widget)
        tw.wm_overrideredirect(True)
        tw.wm_geometry(f"+{widget.winfo_rootx() + 10}+{widget.winfo_rooty() + widget.winfo_height() + 6}")
        tk.Label(
            tw, text=text, bg=ELEVATED, fg=TEXT, relief="solid", borderwidth=1,
            highlightbackground=BORDER, font=("Segoe UI", 9), padx=8, pady=5, wraplength=320, justify="left",
        ).pack()
        tip_win[0] = tw

    def _hide(_e):
        if tip_win[0]:
            tip_win[0].destroy()
            tip_win[0] = None

    widget.bind("<Enter>", _show)
    widget.bind("<Leave>", _hide)
    widget.bind("<ButtonPress>", _hide)


def _btn(parent, text, command, tone="neutral", padx=10, pady=5, size=9, state="normal", tip=None):
    bg, fg, abg = BTN_PALETTES.get(tone, BTN_PALETTES["neutral"])
    btn = tk.Button(
        parent, text=text, command=command, state=state,
        bg=bg, fg=fg, activebackground=abg, activeforeground="#FFFFFF",
        relief="flat", bd=0, highlightthickness=0,
        padx=padx, pady=pady,
        font=("Segoe UI", size, "bold" if tone == "primary" else "normal"),
        cursor="hand2",
    )
    if tip:
        _tip(btn, tip)
    return btn


def _vsep(parent):
    tk.Frame(parent, bg=BORDER, width=1).pack(side="left", fill="y", padx=8, pady=2)


class AuditItem:
    __slots__ = (
        "active_seconds",
        "auto_stops",
        "categoria",
        "detalle",
        "estado",
        "expected_dword",
        "extra_path",
        "impacto",
        "inicios",
        "is_active_now",
        "is_re_enabled",
        "key",
        "kind",
        "nombre",
        "ultimo_inicio",
        "was_active",
    )

    def __init__(self, key, nombre, categoria, kind, extra_path=None, expected_dword=0):
        self.key = key
        self.nombre = nombre
        self.categoria = categoria
        self.kind = kind
        self.extra_path = extra_path
        self.expected_dword = expected_dword
        self.estado = "Pendiente"
        self.detalle = ""
        self.impacto = get_item_impact(nombre, kind)
        self.inicios = 0
        self.auto_stops = 0
        self.active_seconds = 0.0
        self.ultimo_inicio = "-"
        self.is_active_now = False
        self.is_re_enabled = False
        self.was_active = False

    def reset(self):
        self.inicios = 0
        self.auto_stops = 0
        self.active_seconds = 0.0
        self.ultimo_inicio = "-"
        self.is_active_now = False
        self.is_re_enabled = False
        self.was_active = False

    def row_values(self):
        return (
            self.nombre, self.categoria, self.estado, self.inicios,
            format_hms(self.active_seconds), self.impacto, self.detalle,
        )


class AuditorApp:
    def __init__(self, root):
        self.root = root
        self.base_dir = os.path.dirname(os.path.abspath(__file__))
        self.items = []
        self.lock = threading.RLock()
        self.is_paused = False
        self.is_closing = False
        self.guardian_on = False
        self.guardian_blocks = 0
        self._guardian_cooldown = {}
        self._cfg = load_deter_config(self.base_dir)
        self.always_stop_keys = set(self._cfg.get("always_stop_keys", []))
        self._always_stop_cd = {}
        self.session_start = time.monotonic()
        self.last_scan = time.monotonic()
        self.last_task_query = 0.0
        self.cached_tasks = {}
        self._log_entries = []
        self._sort_col = None
        self._sort_desc = False
        self._active_tab = "audit"
        self._search_placeholder = True

        root.title("Nesasio — Windows Analyzer")
        sw, sh = root.winfo_screenwidth(), root.winfo_screenheight()
        win_w = min(1240, max(980, sw - 48))
        win_h = min(740, max(580, sh - 80))
        pos_x = max(0, (sw - win_w) // 2)
        pos_y = max(0, (sh - win_h) // 2)
        root.geometry(f"{win_w}x{win_h}+{pos_x}+{pos_y}")
        root.minsize(980, 560)
        root.configure(bg=BG)

        apply_window_icon(root, self.base_dir)

        self._setup_styles()
        self._build_ui()
        self._load_items_from_script()
        self._append_log("Inicio", f"Auditor iniciado con {len(self.items)} elementos vigilados.")
        self._populate_tree()

        root.protocol("WM_DELETE_WINDOW", self._on_close)
        threading.Thread(target=self._scan_loop, daemon=True).start()
        self._ui_refresh_loop()

    def _setup_styles(self):
        style = ttk.Style()
        style.theme_use("clam")

        style.configure(
            "Dark.Treeview",
            background=BG, foreground=TEXT, fieldbackground=BG,
            borderwidth=0, relief="flat", rowheight=30, font=("Segoe UI", 9),
        )
        style.layout("Dark.Treeview", [("Dark.Treeview.treearea", {"sticky": "nswe"})])
        style.configure(
            "Dark.Treeview.Heading",
            background=SURFACE, foreground=MUTED,
            borderwidth=0, relief="flat", font=("Segoe UI", 9, "bold"), padding=(10, 8),
        )
        style.map("Dark.Treeview", background=[("selected", SELECT_BG)], foreground=[("selected", "#FFFFFF")])
        style.map("Dark.Treeview.Heading", background=[("active", ELEVATED)])

        style.configure(
            "Dark.TCombobox",
            fieldbackground=BG, background=ELEVATED, foreground=TEXT,
            arrowcolor=MUTED, bordercolor=BORDER, lightcolor=BORDER, darkcolor=BORDER, borderwidth=1,
        )
        style.map(
            "Dark.TCombobox",
            fieldbackground=[("readonly", BG)],
            foreground=[("readonly", TEXT)],
            selectbackground=[("readonly", BG)],
            selectforeground=[("readonly", TEXT)],
        )
        self.root.option_add("*TCombobox*Listbox.background", SURFACE)
        self.root.option_add("*TCombobox*Listbox.foreground", TEXT)
        self.root.option_add("*TCombobox*Listbox.selectBackground", SELECT_BG)
        self.root.option_add("*TCombobox*Listbox.selectForeground", "#FFFFFF")

        # Scrollbar vertical delgada (10px), plana y sin flechas clasicas
        style.layout(
            "Dark.Vertical.TScrollbar",
            [("Vertical.Scrollbar.trough", {"children": [("Vertical.Scrollbar.thumb", {"expand": "1", "sticky": "nswe"})], "sticky": "ns"})],
        )
        style.configure(
            "Dark.Vertical.TScrollbar",
            troughcolor=BG, background=BORDER, bordercolor=BG,
            lightcolor=BORDER, darkcolor=BORDER, width=9, relief="flat", borderwidth=0,
        )
        style.map("Dark.Vertical.TScrollbar", background=[("active", "#3A4152")])

    def _make_pill(self, parent, text, fg=TEXT):
        lbl = tk.Label(parent, text=text, bg=ELEVATED, fg=fg, font=("Consolas", 9), padx=6, pady=3)
        lbl.pack(side="left", padx=(0, 4))
        return lbl

    def _build_ui(self):
        # 1. Cabecera superior (#161920)
        header = tk.Frame(self.root, bg=SURFACE, padx=16, pady=10)
        header.pack(fill="x")

        left_h = tk.Frame(header, bg=SURFACE)
        left_h.pack(side="left")
        logo_p = os.path.join(self.base_dir, "assets", "logo_32.png")
        if os.path.isfile(logo_p):
            try:
                self._hdr_logo = tk.PhotoImage(file=logo_p)
                tk.Label(left_h, image=self._hdr_logo, bg=SURFACE).pack(side="left", padx=(0, 10))
            except tk.TclError:
                pass
        brand_txt = tk.Frame(left_h, bg=SURFACE)
        brand_txt.pack(side="left")
        tk.Label(brand_txt, text="Nesasio", bg=SURFACE, fg=TEXT, font=("Segoe UI", 14, "bold")).pack(anchor="w")
        tk.Label(brand_txt, text="Windows Analyzer · Servicios, procesos, red y políticas", bg=SURFACE, fg=MUTED, font=("Segoe UI", 9)).pack(anchor="w")

        right_h = tk.Frame(header, bg=SURFACE)
        right_h.pack(side="right", anchor="center")
        self.pill_total = self._make_pill(right_h, "0 vigilados", MUTED)
        self.pill_active = self._make_pill(right_h, "0 activos", MUTED)
        self.pill_starts = self._make_pill(right_h, "0 inicios", MUTED)
        self.pill_pending = tk.Label(right_h, text="", bg="#292111", fg=WARN, font=("Consolas", 9), padx=8, pady=3)
        self.pill_timer = self._make_pill(right_h, "00:00:00", TEXT)
        self.autostart_on = self._check_autostart()
        self.btn_autostart = _btn(
            right_h,
            "Inicio Windows: ON" if self.autostart_on else "Inicio Windows: OFF",
            self._toggle_autostart, "neutral", 9, 3, 9,
            tip="Inicia Nesasio automáticamente con permisos de Administrador al encender Windows (sin aviso UAC) para mantener los contadores activos.",
        )
        if self.autostart_on:
            self.btn_autostart.config(bg="#132620", fg=OK)
        self.btn_autostart.pack(side="left", padx=(4, 0))
        _btn(right_h, "Guía rápida", self._open_help, "neutral", 10, 3, 9, tip="Explica cómo usar la app y qué significa cada color.").pack(side="left", padx=(4, 0))

        # 2. Navegación superior plana con underline de 2px (#2563EB)
        nav = tk.Frame(self.root, bg=SURFACE, padx=16)
        nav.pack(fill="x")
        self._tab_btns = {}
        self._tab_lines = {}
        for tid, title in [
            ("perf", "Rendimiento"),
            ("audit", "Auditoría"),
            ("tweaks", "Tweaks"),
            ("apps", "Apps"),
        ]:
            box = tk.Frame(nav, bg=SURFACE)
            box.pack(side="left", padx=(0, 4))
            b = tk.Button(
                box, text=title, command=lambda t=tid: self._switch_tab(t),
                bg=SURFACE, fg=MUTED, activebackground=SURFACE, activeforeground=TEXT,
                relief="flat", bd=0, highlightthickness=0, padx=14, pady=8,
                font=("Segoe UI", 9, "bold"), cursor="hand2",
            )
            b.pack()
            line = tk.Frame(box, bg=SURFACE, height=2)
            line.pack(fill="x")
            self._tab_btns[tid] = b
            self._tab_lines[tid] = line
        tk.Frame(self.root, bg=BORDER, height=1).pack(fill="x")

        # 3. Contenedor principal de pestañas (#0F1115)
        body = tk.Frame(self.root, bg=BG)
        body.pack(fill="both", expand=True)

        # 4. Estado silencioso (sin barra inferior redundante)
        self.status_bar = GlobalStatusBar()

        self._tab_frames = {
            "perf": tk.Frame(body, bg=BG),
            "audit": tk.Frame(body, bg=BG),
            "tweaks": tk.Frame(body, bg=BG),
            "apps": tk.Frame(body, bg=BG),
        }

        self._build_audit_tab(self._tab_frames["audit"])
        self._perf_shutdown = build_performance_tab(
            self._tab_frames["perf"], self.root, self.base_dir, self.status_bar,
            lambda: self._active_tab == "perf" and self.root.state() != "withdrawn",
            on_exit=self._force_exit,
        )
        build_tweaks_tab(self._tab_frames["tweaks"], self.root, self.base_dir, self.status_bar, self._append_log)
        self._apps_scan = build_apps_tab(self._tab_frames["apps"], self.root, self.base_dir, self.status_bar)
        self._apps_loaded = False

        self._switch_tab("perf")

    def _switch_tab(self, tid):
        self._active_tab = tid
        for k, fr in self._tab_frames.items():
            if k == tid:
                fr.pack(fill="both", expand=True)
                self._tab_btns[k].config(fg=TEXT)
                self._tab_lines[k].config(bg=ACCENT)
            else:
                fr.pack_forget()
                self._tab_btns[k].config(fg=MUTED)
                self._tab_lines[k].config(bg=SURFACE)
        idle_msgs = {
            "audit": "Auditando servicios cada 1s",
            "perf": "Rendimiento en vivo (Red TCP · Disco E/S · Handles · CPU · GPU · RAM)",
            "tweaks": "Tweaks de sistema listos",
            "apps": "Desinstalador de apps y actualizador listos",
        }
        self.status_bar.set_idle(idle_msgs[tid])
        if tid == "apps" and not self._apps_loaded:
            self._apps_loaded = True
            self._apps_scan()

    def _build_audit_tab(self, tab):
        # Toolbar en 3 grupos separados por divisores de 1px (#262B36)
        tb = tk.Frame(tab, bg=SURFACE, highlightbackground=BORDER, highlightthickness=1, padx=10, pady=7)
        tb.pack(fill="x", padx=12, pady=(8, 8))

        # Grupo Izquierda: Buscar + Filtro
        self.search_var = tk.StringVar()
        self.search_entry = tk.Entry(
            tb, textvariable=self.search_var, bg=BG, fg=DIM, insertbackground=TEXT,
            relief="flat", width=17, font=("Segoe UI", 9),
            highlightbackground=BORDER, highlightcolor=ACCENT, highlightthickness=1,
        )
        self.search_entry.insert(0, "Buscar servicio...")
        self.search_entry.bind("<FocusIn>", self._on_search_focus_in)
        self.search_entry.bind("<FocusOut>", self._on_search_focus_out)
        self.search_var.trace_add("write", lambda *_: self._populate_tree())
        self.search_entry.pack(side="left", ipady=4, padx=(0, 6))

        self.filter_var = tk.StringVar(value="Todos")
        cb = ttk.Combobox(tb, textvariable=self.filter_var, state="readonly", width=15, style="Dark.TCombobox", values=FILTER_OPTIONS)
        cb.pack(side="left", ipady=2)
        cb.bind("<<ComboboxSelected>>", lambda *_: self._populate_tree())

        _vsep(tb)

        # Grupo Centro: Control de monitorización
        self.btn_guardian = _btn(tb, "Guardián: OFF", self._toggle_guardian, "neutral", 8, 4, 9, tip="Si un servicio o proceso bloqueado vuelve a arrancar, lo detiene y deshabilita automáticamente.")
        self.btn_guardian.pack(side="left", padx=(0, 4))
        _btn(tb, "Detectar activos", self._discover_running_services, "neutral", 8, 4, 9, tip="Escanea los servicios en ejecución no esenciales y los añade a la lista.").pack(side="left", padx=(0, 4))
        self.btn_pause = _btn(tb, "Pausar", self._toggle_pause, "neutral", 8, 4, 9, tip="Pausa o reanuda el contador de auditoría en vivo.")
        self.btn_pause.pack(side="left", padx=(0, 4))
        _btn(tb, "Reiniciar a 0", self._limpiar_todo, "neutral", 8, 4, 9, tip="Pone a 0 Inicios y Tiempo activo (no borra archivos).").pack(side="left")

        # Grupo Derecha: Herramientas + Acción global única (#2563EB)
        _btn(tb, "Optimizar todo", self._run_script, "primary", 10, 4, 9, tip="Ejecuta el script maestro completo (app/optimize_system.ps1).").pack(side="right", padx=(6, 0))
        _btn(tb, "Red y Seguridad", self._open_net_sac, "neutral", 8, 4, 9, tip="Controla Smart App Control y sincronización de red / Steam Cloud.").pack(side="right", padx=(4, 0))
        _btn(tb, "Limpieza", self._open_cleaner, "neutral", 8, 4, 9, tip="Borra temporales, caché de Windows Update, miniaturas, papelera y programa limpieza automática cada N días.").pack(side="right", padx=(4, 0))
        tk.Frame(tb, bg=BORDER, width=1).pack(side="right", fill="y", padx=6, pady=2)

        # Tabla principal (alta legibilidad + zebra sutil + sin bordes 3D)
        tframe = tk.Frame(tab, bg=BG, highlightbackground=BORDER, highlightthickness=1)
        tframe.pack(fill="both", expand=True, padx=12)
        cols = ("nombre", "categoria", "estado", "inicios", "tiempo", "impacto", "detalle")
        self.tree = ttk.Treeview(tframe, columns=cols, show="headings", style="Dark.Treeview", selectmode="extended")
        for cid, h, w, anc in [
            ("nombre", "Nombre", 190, "w"), ("categoria", "Categoría", 155, "w"),
            ("estado", "Estado", 160, "w"), ("inicios", "Inicios", 65, "center"),
            ("tiempo", "Tiempo activo", 104, "center"),
            ("impacto", "Posible impacto", 410, "w"), ("detalle", "Detalle", 195, "w"),
        ]:
            self.tree.heading(cid, text=h, command=lambda c=cid: self._sort_by(c))
            self.tree.column(cid, width=w, anchor=anc, minwidth=60)
        vsb = ttk.Scrollbar(tframe, orient="vertical", command=self.tree.yview, style="Dark.Vertical.TScrollbar")
        self.tree.configure(yscrollcommand=vsb.set)
        self.tree.pack(side="left", fill="both", expand=True)
        vsb.pack(side="right", fill="y")

        # Estados sobrios + zebra striping (#0F1115 / #12151B)
        for tag, bg, fg in [
            ("active", "#261316", "#F87171"),
            ("has_starts", "#241D12", WARN),
            ("re_enabled", "#241D12", WARN),
            ("ok_e", BG, MUTED),
            ("ok_o", ZEBRA_ALT, MUTED),
            ("missing_e", BG, DIM),
            ("missing_o", ZEBRA_ALT, DIM),
        ]:
            self.tree.tag_configure(tag, background=bg, foreground=fg)

        self.tree.bind("<<TreeviewSelect>>", self._on_select)
        self.tree.bind("<Button-3>", self._on_right_click)
        self.tree.bind("<Control-a>", lambda _e: self._select_all_visible())
        self.tree.bind("<Escape>", lambda _e: self._clear_selection())

        # Barra de acción sobre filas seleccionadas
        sbar = tk.Frame(tab, bg=SURFACE, highlightbackground=BORDER, highlightthickness=1, padx=12, pady=8)
        sbar.pack(fill="x", padx=12, pady=(8, 8))
        _btn(sbar, "Seleccionar todos", self._select_all_visible, "neutral", 10, 4, 9, tip="Selecciona todas las filas visibles para actuar en lote.").pack(side="left", padx=(0, 6))
        _btn(sbar, "Quitar selección", self._clear_selection, "neutral", 10, 4, 9, tip="Deselecciona las filas marcadas.").pack(side="left", padx=(0, 10))
        self.lbl_selected = tk.Label(sbar, text="Selecciona una o varias filas (Ctrl/Shift+clic)", bg=SURFACE, fg=MUTED, font=("Segoe UI", 9))
        self.lbl_selected.pack(side="left")
        self.btn_sel_delete = _btn(sbar, "Eliminar", self._act_delete, "danger", 10, 4, 9, state="disabled", tip="Borra permanentemente el servicio o política (pide confirmación).")
        self.btn_sel_stop = _btn(sbar, "Detener", self._act_stop, "neutral", 10, 4, 9, state="disabled", tip="Detiene el servicio o cierra el proceso ahora.")
        self.btn_sel_auto = _btn(sbar, "Habilitar", self._act_enable, "neutral", 10, 4, 9, state="disabled", tip="Vuelve a activar el servicio en modo Automático.")
        self.btn_sel_manual = _btn(sbar, "Manual", self._act_manual, "neutral", 10, 4, 9, state="disabled", tip="Deja el servicio en modo Manual.")
        self.btn_sel_disable = _btn(sbar, "Deshabilitar", self._act_disable, "primary", 12, 4, 9, state="disabled", tip="Detiene y bloquea los elementos seleccionados para que no vuelvan a arrancar.")
        for b in (self.btn_sel_delete, self.btn_sel_stop, self.btn_sel_auto, self.btn_sel_manual, self.btn_sel_disable):
            b.pack(side="right", padx=(6, 0))

    def _on_search_focus_in(self, _e):
        if self._search_placeholder:
            self._search_placeholder = False
            self.search_entry.delete(0, "end")
            self.search_entry.config(fg=TEXT)

    def _on_search_focus_out(self, _e):
        if not self.search_var.get().strip():
            self._search_placeholder = True
            self.search_entry.insert(0, "Buscar servicio...")
            self.search_entry.config(fg=DIM)

    # --- Lazy modal openers ---
    def _open_help(self):
        from panels import show_help_guide
        show_help_guide(self.root)

    def _open_net_sac(self):
        from panels import open_net_sac_panel
        open_net_sac_panel(self.root, {
            "set_ci": self._set_ci_state,
            "force_cip": self._force_remove_cip,
            "enable_cloud": self._enable_cloud_sync,
            "minimal_net": self._enable_minimal_net,
            "test_https": self._test_https_443,
            "repair_steam": self._repair_steam_cache,
            "get_ci_text": self._get_ci_summary,
            "get_net_text": self._get_net_summary,
        })

    def _open_cleaner(self):
        from panels import open_cleaner_panel
        open_cleaner_panel(self.root, self.base_dir, self.status_bar)

    # --- Modo Guardián (Servicios/Procesos) ---
    def _toggle_guardian(self):
        if (
            not self.guardian_on
            and not is_admin()
            and messagebox.askyesno(
                "Modo Guardián requiere Administrador",
                "Para detener servicios automáticamente en silencio (sin avisos UAC cada vez), Auditor Deter debe ejecutarse como Administrador.\n\n¿Reiniciar ahora como Administrador?",
            )
        ):
            pyw = os.path.join(os.path.dirname(sys.executable), "pythonw.exe")
            exe = pyw if os.path.exists(pyw) else sys.executable
            script = os.path.abspath(__file__)
            if shell32.ShellExecuteW(None, "runas", exe, f'-B "{script}" --guardian', self.base_dir, 1) > 32:
                self._on_close()
            return
        self.guardian_on = not self.guardian_on
        if self.guardian_on:
            self.btn_guardian.config(text="Guardián: ON", bg="#132620", fg=OK)
            self._append_log("Modo Guardián", "Activado: auto-bloqueo en vivo de servicios y procesos reactivados.")
            self.status_bar.finish(True, "Modo Guardián activo")
        else:
            self.btn_guardian.config(text="Guardián: OFF", bg=ELEVATED, fg=TEXT)
            self._append_log("Modo Guardián", "Desactivado por el usuario.")
            self.status_bar.set_idle("Modo Guardián desactivado")

    def _guardian_neutralize(self, it, svcs):
        now = time.monotonic()
        if now - self._guardian_cooldown.get(it.key, 0.0) < 20.0:
            return
        self._guardian_cooldown[it.key] = now
        did_act = False
        if it.kind in ("sys", "wild", "usr"):
            if it.kind == "wild":
                needle = it.nombre.strip("*").lower()
                names = [v[0] for k, v in svcs.items() if needle in k and v[1] in (SERVICE_RUNNING, SERVICE_START_PENDING)]
            elif it.kind == "usr":
                names = [v[0] for k, v in svcs.items() if k.startswith(it.nombre.lower()) and v[1] in (SERVICE_RUNNING, SERVICE_START_PENDING)]
            else:
                hit = svcs.get(it.nombre.lower())
                names = [hit[0]] if hit and hit[1] in (SERVICE_RUNNING, SERVICE_START_PENDING) else []
            for svc_name in names:
                run_cmd_silent(["sc.exe", "stop", svc_name])
                if run_cmd_silent(["sc.exe", "config", svc_name, "start=", "disabled"]):
                    did_act = True
        elif it.kind == "proc":
            exe = it.nombre if it.nombre.lower().endswith(".exe") else f"{it.nombre}.exe"
            if run_cmd_silent(["taskkill.exe", "/F", "/IM", exe, "/T"]):
                did_act = True
        if did_act:
            self.guardian_blocks += 1
            self._append_log("Guardián (auto-bloqueo)", f"Neutralizado automáticamente: {it.nombre}")
            msg = f"Guardián · Auto-bloqueado: {it.nombre} (Total: {self.guardian_blocks})"
            self.root.after(0, lambda m=msg: self.status_bar.finish(True, m))

    # --- Script loading & Discovery ---
    def _discover_running_services(self):
        self.status_bar.start("Buscando servicios activos no vigilados")

        def _worker():
            svcs = get_all_services()
            added = 0
            with self.lock:
                existing_names = {it.nombre.lower() for it in self.items if it.kind in ("sys", "wild", "man", "usr")}
                usr_prefixes = [it.nombre.lower() for it in self.items if it.kind == "usr"]
                wild_needles = [it.nombre.strip("*").lower() for it in self.items if it.kind in ("wild", "man") and "*" in it.nombre]
                for low, (real_name, state, _pid) in sorted(svcs.items()):
                    if state not in (SERVICE_RUNNING, SERVICE_START_PENDING):
                        continue
                    base_low = low.split("_")[0]
                    if low in CORE_WINDOWS_SERVICES or base_low in CORE_WINDOWS_SERVICES:
                        continue
                    if low in existing_names or any(low.startswith(p) for p in usr_prefixes) or any(w in low for w in wild_needles):
                        continue
                    key = f"sys:{real_name}"
                    if not any(it.key.lower() == key.lower() for it in self.items):
                        self.items.append(AuditItem(key, real_name, "Detectado activo (PC)", "sys", expected_dword=4))
                        added += 1

            def _ui():
                if self.is_closing:
                    return
                if added > 0:
                    self.filter_var.set("Detectado activo (PC)")
                self._force_scan_now()
                self.status_bar.finish(True, f"Detección lista · {added} servicio(s) nuevo(s)" if added else "Sin servicios no esenciales fuera de la lista")

            self.root.after(0, _ui)

        threading.Thread(target=_worker, daemon=True).start()

    def _load_items_from_script(self):
        ps_path = os.path.join(self.base_dir, "optimize_system.ps1")
        content = ""
        if os.path.exists(ps_path):
            with open(ps_path, encoding="utf-8", errors="replace") as f:
                content = f.read()

        def arr(var):
            m = re.search(rf"\${re.escape(var)}\s*=\s*@\(([\s\S]*?)\)", content, re.MULTILINE)
            return re.findall(r'"([^"]+)"', m.group(1)) if m else []

        seen = set()

        def add(name, cat, kind, path=None, val=0):
            key = f"{kind}:{name}"
            if key.lower() not in seen:
                seen.add(key.lower())
                self.items.append(AuditItem(key, name, cat, kind, path, val))

        for s in (arr("serviciosSistema") or ["DiagTrack", "DPS", "DoSvc", "MapsBroker", "SysMain", "WbioSrvc", "WerSvc"]) + arr("serviciosEliminar"):
            add(s, get_service_category(s), "sys", val=4)
        for s in arr("serviciosSistemaWildcard"):
            add(s, get_service_category(s), "wild", val=4)
        for s in arr("serviciosManual"):
            add(s, get_service_category(s), "man", val=3)
        for s in arr("serviciosUsuario"):
            add(s, get_service_category(s), "usr", val=4)
        for p in arr("widgetProcesos") + ["StoreExperienceHost", "SoftLandingTask", "SearchIndexer", "WinRAR", "CrossDeviceResume"]:
            add(p, "Proceso / App", "proc")
        for tp in arr("rutasTareas"):
            add(tp, "Tarea Programada", "task")
        pol = re.search(r"\$politicas\s*=\s*@\(([\s\S]*?)\n\)", content, re.MULTILINE)
        if pol:
            for m in re.finditer(r'Path\s*=\s*"([^"]+)"\s*;\s*Name\s*=\s*"([^"]+)"\s*;\s*Value\s*=\s*(\d+)', pol.group(1)):
                add(m.group(2), "Politica Registro", "reg", m.group(1), int(m.group(3)))

    # --- Filtering / Sorting ---
    def _matches(self, it):
        q = "" if self._search_placeholder else self.search_var.get().strip().lower()
        if q and q not in f"{it.nombre} {it.categoria} {it.estado} {it.impacto}".lower():
            return False
        flt = self.filter_var.get()
        if flt == "Todos":
            return True
        if flt == "Con inicios (> 0)":
            return it.inicios > 0
        if flt == "Activos ahora":
            return it.is_active_now
        if flt == "Todos los Servicios":
            return it.kind in ("sys", "wild", "man", "usr")
        if flt == "Procesos / Apps":
            return it.kind == "proc"
        if flt == "Tareas / Registro":
            return it.kind in ("task", "reg")
        return it.categoria == flt

    def _tag_for(self, it, idx):
        if it.is_active_now:
            return "active"
        if it.is_re_enabled:
            return "re_enabled"
        if it.inicios > 0:
            return "has_starts"
        even = idx % 2 == 0
        if it.estado == "No instalado":
            return "missing_e" if even else "missing_o"
        return "ok_e" if even else "ok_o"

    def _populate_tree(self):
        self.tree.delete(*self.tree.get_children())
        with self.lock:
            visible = [it for it in self.items if self._matches(it)]
            if self._sort_col:
                key_map = {
                    "nombre": lambda x: x.nombre.lower(), "categoria": lambda x: x.categoria.lower(),
                    "estado": lambda x: x.estado.lower(), "inicios": lambda x: x.inicios,
                    "tiempo": lambda x: x.active_seconds, "ultimo": lambda x: x.ultimo_inicio,
                    "impacto": lambda x: x.impacto.lower(), "detalle": lambda x: x.detalle.lower(),
                }
                visible.sort(key=key_map[self._sort_col], reverse=self._sort_desc)
            for idx, it in enumerate(visible):
                self.tree.insert("", "end", iid=it.key, values=it.row_values(), tags=(self._tag_for(it, idx),))

    def _sort_by(self, col):
        self._sort_desc = (not self._sort_desc) if self._sort_col == col else (col in ("inicios", "tiempo"))
        self._sort_col = col
        self._populate_tree()

    # --- Top controls ---
    def _limpiar_todo(self):
        with self.lock:
            for it in self.items:
                it.reset()
        self.session_start = self.last_scan = time.monotonic()
        self.is_paused = False
        self.btn_pause.config(text="Pausar")
        self.status_bar.finish(True, "Contadores reiniciados a 0")
        self._populate_tree()

    def _toggle_pause(self):
        self.is_paused = not self.is_paused
        self.btn_pause.config(text="Reanudar" if self.is_paused else "Pausar")
        self.status_bar.set_idle("Auditoría en pausa" if self.is_paused else "Auditando servicios cada 1s")
        self.last_scan = time.monotonic()

    def _append_log(self, title, body):
        ts = time.strftime("%H:%M:%S")
        clean = (body or "").strip() or "(Sin salida adicional de PowerShell)"
        self._log_entries.append(f"[{ts}] === {title} ===\n{clean}\n")

    def _exec_action(self, label, ps_code, on_extra_done=None):
        self.status_bar.start(label)

        def _prog(line):
            self.root.after(0, lambda: self.status_bar.update_detail(line))

        def _done(ok, log_txt):
            self._append_log(f"{label} ({'OK' if ok else 'AVISO/ERROR'})", log_txt)

            def _ui():
                if self.is_closing:
                    return
                self._force_scan_now()
                if on_extra_done:
                    on_extra_done()
                if ok:
                    pending = sum(1 for it in self.items if it.estado == "Pendiente de reinicio")
                    note = " · Reinicia Windows para aplicar cambios en memoria" if (pending or "optimize_system.ps1" in label) else ""
                    self.status_bar.finish(True, f"{label} · Vista actualizada{note}")
                else:
                    self.status_bar.finish(False, f"{label} cancelado o con errores (pulsa 'Ver log')")

            self.root.after(0, _ui)

        run_ps_elevated(ps_code, visible=False, cwd=self.base_dir, on_done=_done, on_progress=_prog)

    def _force_scan_now(self):
        def _worker():
            svcs, procs = get_all_services(), get_all_processes()
            self.cached_tasks = query_scheduled_tasks([i.nombre for i in self.items if i.kind == "task"])
            self.last_task_query = time.monotonic()
            with self.lock:
                for it in self.items:
                    active, re_en, est, det = self._eval_item(it, svcs, procs)
                    it.was_active = it.is_active_now = active
                    it.is_re_enabled, it.estado, it.detalle = re_en, est, det
            self.root.after(0, self._populate_tree)

        threading.Thread(target=_worker, daemon=True).start()

    def _run_script(self):
        ps_path = os.path.join(self.base_dir, "optimize_system.ps1")
        if not os.path.exists(ps_path):
            messagebox.showwarning("Aviso", "No se encontró optimize_system.ps1.")
            return
        self._exec_action("Ejecutando optimize_system.ps1 completo", f"& '{ps_path.replace(chr(39), chr(39)*2)}'")

    # --- Smart App Control & Red summaries ---
    def _get_ci_summary(self):
        state, cip = get_ci_policy_status()
        if state == 0:
            return ("Deshabilitado (Reinicio)" if cip else "Libre"), ("(.cip activo)" if cip else ""), cip
        if state == 1:
            return "Estricto (1)", "", cip
        if state == 2:
            return "Evaluación (2)", "", cip
        return "N/A", "", cip

    def _get_net_summary(self):
        ok, crit, opt, _ = get_net_sync_status()
        if ok:
            return "Cloud Sync OK", "(8/8 activos)", OK
        if crit:
            down = crit + opt
            return "Críticos inactivos", f"({', '.join(down[:3])})", DANGER
        return "Modo ahorro", f"(Inactivos: {', '.join(opt)})", WARN

    def _set_ci_state(self, target, on_done_ui=None):
        if (
            target in (1, 2)
            and get_ci_policy_status()[0] == 0
            and not messagebox.askyesno("Aviso Windows 11", f"Una vez desactivado SAC (0), Windows 11 puede restringir su reactivación.\n¿Escribir VerifiedAndReputablePolicyState = {target}?")
        ):
            return
        ps = f"reg.exe add 'HKLM\\SYSTEM\\CurrentControlSet\\Control\\CI\\Policy' /v VerifiedAndReputablePolicyState /t REG_DWORD /d {int(target)} /f"
        if target == 0:
            ps += "; Invoke-CimMethod -Namespace 'root\\Microsoft\\Windows\\CI' -ClassName 'PS_UpdateAndCompareCIPolicy' -MethodName 'Update' -ErrorAction SilentlyContinue | Out-Null"
        self._exec_action(f"Smart App Control -> {target}", ps, on_extra_done=on_done_ui)

    def _force_remove_cip(self, on_done_ui=None):
        cip = get_sac_cip_path()
        if not os.path.exists(cip) or not messagebox.askyesno("Forzar .cip", f"¿Tomar propiedad y eliminar {cip}?"):
            return
        self._exec_action("Eliminando archivo .cip", f"takeown.exe /f '{cip}' /a; icacls.exe '{cip}' /grant '*S-1-5-32-544:F'; Remove-Item '{cip}' -Force -ErrorAction Continue", on_extra_done=on_done_ui)

    def _enable_cloud_sync(self, on_done_ui=None):
        svcs = ",".join(f"'{s}'" for s in CLOUD_SYNC_SERVICES)
        ps = f"@({svcs}) | ForEach-Object {{ Set-Service $_ -StartupType Automatic -ErrorAction SilentlyContinue; reg.exe add \"HKLM\\SYSTEM\\CurrentControlSet\\Services\\$_\" /v Start /t REG_DWORD /d 2 /f | Out-Null; Start-Service $_ -ErrorAction SilentlyContinue; Write-Output \"[OK] Habilitado: $_\" }}"
        self._exec_action("Reparar red y nube", ps, on_extra_done=lambda: (self._test_https_443(), on_done_ui and on_done_ui()))

    def _enable_minimal_net(self, on_done_ui=None):
        if not messagebox.askyesno("Modo ahorro red", "Se deshabilitarán WinHttpAutoProxySvc, NlaSvc y LanmanWorkstation (puede bloquear Steam Cloud).\n¿Continuar?"):
            return
        svcs = ",".join(f"'{s}'" for s in OPTIONAL_NET_SERVICES)
        ps = f"@({svcs}) | ForEach-Object {{ Stop-Service $_ -Force -ErrorAction SilentlyContinue; Set-Service $_ -StartupType Disabled -ErrorAction SilentlyContinue; reg.exe add \"HKLM\\SYSTEM\\CurrentControlSet\\Services\\$_\" /v Start /t REG_DWORD /d 4 /f | Out-Null; Write-Output \"[OK] Deshabilitado: $_\" }}"
        self._exec_action("Modo ahorro red", ps, on_extra_done=on_done_ui)

    def _test_https_443(self):
        self.status_bar.start("Comprobando conexión HTTPS (443)")

        def worker():
            ok, msg = test_https_443()
            self.root.after(0, lambda: self.status_bar.finish(ok, msg))

        threading.Thread(target=worker, daemon=True).start()

    def _repair_steam_cache(self):
        if get_all_processes().get("steam"):
            messagebox.showwarning("Steam activo", "Cierra Steam completamente antes de limpiar remotecache.vdf.")
            return
        sp = get_steam_path()
        ud = os.path.join(sp, "userdata") if sp else ""
        if not ud or not os.path.isdir(ud):
            messagebox.showinfo("Steam", "No se encontró carpeta userdata de Steam.")
            return
        if not messagebox.askyesno("Reparar Steam Cloud", f"¿Eliminar remotecache.vdf en {ud}?\n(No borra guardados locales)"):
            return
        removed = 0
        for r, _, files in os.walk(ud):
            for fn in files:
                if fn.lower() == "remotecache.vdf":
                    try:
                        os.remove(os.path.join(r, fn))
                        removed += 1
                    except OSError:
                        pass
        self.status_bar.finish(True, f"Steam Cloud reparada: {removed} remotecache.vdf eliminados")

    # --- Batch / Per-item actions ---
    def _select_all_visible(self):
        children = self.tree.get_children()
        if children:
            self.tree.selection_set(children)
            self._on_select()
        return "break"

    def _clear_selection(self):
        self.tree.selection_remove(self.tree.selection())
        self._on_select()

    def _selected_items(self):
        sel = set(self.tree.selection())
        if not sel:
            return []
        with self.lock:
            return [it for it in self.items if it.key in sel]

    def _on_select(self, _e=None):
        items = self._selected_items()
        if not items:
            self.lbl_selected.config(text="Selecciona una o varias filas (Ctrl/Shift+clic)", fg=MUTED)
            for b in (self.btn_sel_disable, self.btn_sel_manual, self.btn_sel_auto, self.btn_sel_stop, self.btn_sel_delete):
                b.config(state="disabled")
            return
        if len(items) == 1:
            self.lbl_selected.config(text=f"Seleccionado: {items[0].nombre}  [{items[0].categoria}]", fg=TEXT)
        else:
            self.lbl_selected.config(text=f"Seleccionados: {len(items)} elementos (acción en lote)", fg=TEXT)

        kinds = {it.kind for it in items}
        has_svc = bool(kinds & {"sys", "wild", "man", "usr"})
        self.btn_sel_disable.config(state="normal" if (has_svc or bool(kinds & {"task", "reg", "proc"})) else "disabled")
        self.btn_sel_manual.config(state="normal" if has_svc else "disabled")
        self.btn_sel_auto.config(state="normal" if (has_svc or bool(kinds & {"task", "proc"})) else "disabled")
        self.btn_sel_stop.config(state="normal" if (has_svc or "proc" in kinds) else "disabled")
        self.btn_sel_delete.config(state="normal" if (has_svc or "reg" in kinds) else "disabled")

    def _toggle_always_stop(self):
        targets = [it for it in self._selected_items() if it.kind in ("sys", "wild", "man", "usr", "proc")]
        if not targets:
            return
        all_on = all(it.key in self.always_stop_keys for it in targets)
        if (
            not all_on
            and any(it.kind != "proc" for it in targets)
            and not is_admin()
            and messagebox.askyesno(
                "Permisos de Administrador recomendados",
                "Para detener servicios de Windows automáticamente en silencio con 'Siempre detener', Nesasio necesita ejecutarse como Administrador.\n\n¿Reiniciar ahora como Administrador?",
            )
        ):
            for it in targets:
                self.always_stop_keys.add(it.key)
            self._cfg["always_stop_keys"] = sorted(self.always_stop_keys)
            save_deter_config(self.base_dir, self._cfg)
            pyw = os.path.join(os.path.dirname(sys.executable), "pythonw.exe")
            exe = pyw if os.path.exists(pyw) else sys.executable
            script = os.path.abspath(__file__)
            if shell32.ShellExecuteW(None, "runas", exe, f'-B "{script}"', self.base_dir, 1) > 32:
                self._on_close()
            return

        with self.lock:
            for it in targets:
                if all_on:
                    self.always_stop_keys.discard(it.key)
                else:
                    self.always_stop_keys.add(it.key)
                    self._always_stop_cd.pop(it.key, None)
        self._cfg["always_stop_keys"] = sorted(self.always_stop_keys)
        save_deter_config(self.base_dir, self._cfg)
        names = ", ".join(it.nombre for it in targets[:5]) + ("..." if len(targets) > 5 else "")
        if all_on:
            self._append_log("Siempre detener (OFF)", f"Desactivado para: {names}")
            self.status_bar.set_idle(f"Siempre detener desactivado: {names}")
        else:
            self._append_log("Siempre detener (ON)", f"Vigilando y deteniendo automáticamente: {names}")
            self.status_bar.finish(True, f"Siempre detener activo para: {names}")
            # Ejecutar parada inmediata en hilo aparte para no bloquear UI
            def _kill_now():
                svcs, procs = get_all_services(), get_all_processes()
                hhmmss = time.strftime("%H:%M:%S")
                with self.lock:
                    for it in targets:
                        self._always_stop_kill(it, svcs, procs, hhmmss)
                self._force_scan_now()

            threading.Thread(target=_kill_now, daemon=True).start()
            return
        self._force_scan_now()

    def _always_stop_kill(self, it, svcs, procs, hhmmss):
        now = time.monotonic()
        if now - self._always_stop_cd.get(it.key, 0.0) < 1.5:
            return
        self._always_stop_cd[it.key] = now
        did_act = False
        if it.kind == "proc":
            pids = procs.get(it.nombre.lower(), [])
            for pid in pids:
                if terminate_pid(pid):
                    did_act = True
            if not did_act:
                exe = it.nombre if it.nombre.lower().endswith(".exe") else f"{it.nombre}.exe"
                did_act = run_cmd_silent(["taskkill.exe", "/F", "/IM", exe, "/T"])
        elif it.kind in ("sys", "wild", "man", "usr"):
            if it.kind == "wild":
                needle = it.nombre.strip("*").lower()
                matches = [v for k, v in svcs.items() if needle in k]
            elif it.kind == "usr" or it.nombre.endswith("*"):
                pref = it.nombre.rstrip("*").lower()
                matches = [v for k, v in svcs.items() if k.startswith(pref)]
            else:
                matches = [svcs[it.nombre.lower()]] if it.nombre.lower() in svcs else []
            for svc_name, st, _ in matches:
                if st in (SERVICE_RUNNING, SERVICE_START_PENDING) and run_cmd_silent(["sc.exe", "stop", svc_name]):
                    did_act = True
        if did_act:
            it.auto_stops += 1
            it.inicios += 1
            it.ultimo_inicio = hhmmss
            self._append_log("Siempre detener (Auto-Kill)", f"Detenido automáticamente: {it.nombre} (total detenciones: {it.auto_stops})")

    def _on_right_click(self, ev):
        rid = self.tree.identify_row(ev.y)
        if not rid:
            return
        if rid not in self.tree.selection():
            self.tree.selection_set(rid)
            self._on_select()
        items = self._selected_items()
        if not items:
            return
        suffix = f" ({len(items)})" if len(items) > 1 else ""
        kinds = {it.kind for it in items}
        has_svc = bool(kinds & {"sys", "wild", "man", "usr"})
        killables = [it for it in items if it.kind in ("sys", "wild", "man", "usr", "proc")]
        m = tk.Menu(self.root, tearoff=0, bg=SURFACE, fg=TEXT, activebackground=ACCENT, activeforeground="#FFFFFF")
        if killables:
            all_as = all(it.key in self.always_stop_keys for it in killables)
            lbl_as = f"Desactivar 'Siempre detener'{suffix}" if all_as else f"Siempre detener (Auto-Kill){suffix}"
            m.add_command(label=lbl_as, command=self._toggle_always_stop)
            m.add_separator()
        if has_svc or (kinds & {"task", "reg", "proc"}):
            m.add_command(label=f"Deshabilitar{suffix}", command=self._act_disable)
        if has_svc:
            m.add_command(label=f"Poner en Manual{suffix}", command=self._act_manual)
        if has_svc or (kinds & {"task", "proc"}):
            m.add_command(label=f"Habilitar{suffix}", command=self._act_enable)
        if has_svc or "proc" in kinds:
            m.add_command(label=f"Detener{suffix}", command=self._act_stop)
        if has_svc or "reg" in kinds:
            m.add_separator()
            m.add_command(label=f"Eliminar{suffix}", command=self._act_delete)
        try:
            m.tk_popup(ev.x_root, ev.y_root)
        finally:
            m.grab_release()

    def _svc_pat(self, it):
        return (f"{it.nombre}*" if it.kind == "usr" else it.nombre).replace("'", "''")

    def _run_batch(self, label, cmds):
        if cmds:
            self._exec_action(label, "\n".join(cmds))

    def _act_disable(self):
        cmds = []
        for it in self._selected_items():
            if it.kind in ("sys", "wild", "man", "usr"):
                pat, tpl = self._svc_pat(it), it.nombre.replace("'", "''")
                ps = (
                    f"Get-Service -Name '{pat}' -ErrorAction SilentlyContinue | ForEach-Object {{ "
                    "Stop-Service $_.Name -Force -ErrorAction SilentlyContinue; Set-Service $_.Name -StartupType Disabled -ErrorAction SilentlyContinue; "
                    "sc.exe config $_.Name start= disabled | Out-Null; sc.exe failure $_.Name reset= 0 actions= \"\" | Out-Null; "
                    "$r = 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\' + $_.Name; "
                    "if (Test-Path $r) { Set-ItemProperty $r -Name Start -Value 4 -Type DWord -Force -ErrorAction SilentlyContinue; "
                    "Set-ItemProperty $r -Name DelayedAutostart -Value 0 -Type DWord -Force -ErrorAction SilentlyContinue; "
                    "Remove-Item ($r + '\\TriggerInfo') -Recurse -Force -ErrorAction SilentlyContinue }; "
                    "Write-Output \"[OK] Deshabilitado servicio: $($_.Name)\" }"
                )
                if it.kind == "usr":
                    ps += f"; reg.exe add 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\{tpl}' /v Start /t REG_DWORD /d 4 /f | Out-Null"
                cmds.append(ps)
            elif it.kind == "proc":
                exe = it.nombre if it.nombre.lower().endswith(".exe") else f"{it.nombre}.exe"
                exe_esc = exe.replace("'", "''")
                extra = ""
                if it.nombre.lower() == "crossdeviceresume":
                    extra = (
                        "reg.exe add 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\CrossDeviceResume\\Configuration' /v IsResumeAllowed /t REG_DWORD /d 0 /f | Out-Null; "
                        "reg.exe add 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\CrossDeviceResume\\Configuration' /v IsOneDriveResumeAllowed /t REG_DWORD /d 0 /f | Out-Null; "
                    )
                cmds.append(
                    f"taskkill.exe /F /IM '{exe_esc}' /T 2>$null | Out-Null; {extra}"
                    f"reg.exe add 'HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\{exe_esc}' /v Debugger /t REG_SZ /d 'C:\\Windows\\System32\\systray.exe' /f | Out-Null; "
                    f"Write-Output '[OK] Proceso bloqueado (IFEO): {exe_esc}'"
                )
            elif it.kind == "task":
                cmds.append(f"Get-ScheduledTask -TaskPath '{it.nombre.rstrip(chr(92))}\\*' -ErrorAction SilentlyContinue | Disable-ScheduledTask | Out-Null; Write-Output '[OK] Deshabilitada ruta: {it.nombre}'")
            elif it.kind == "reg" and it.extra_path:
                rn = re.sub(r"^HK(LM|CU):\\", r"HK\1\\", it.extra_path, flags=re.IGNORECASE)
                v = int(it.expected_dword)
                reg_ps = (
                    f"reg.exe add '{rn}' /v '{it.nombre}' /t REG_DWORD /d {v} /f /reg:64 | Out-Null; "
                    f"$ok = ((Get-ItemProperty -Path '{it.extra_path}' -Name '{it.nombre}' -ErrorAction SilentlyContinue).'{it.nombre}' -eq {v}); "
                )
                if rn.upper().startswith("HKLM\\"):
                    reg_ps += (
                        f"if (-not $ok) {{ "
                        f"$a = New-ScheduledTaskAction -Execute 'reg.exe' -Argument 'add \"{rn}\" /v \"{it.nombre}\" /t REG_DWORD /d {v} /f /reg:64'; "
                        "$p = New-ScheduledTaskPrincipal -UserId 'NT AUTHORITY\\SYSTEM' -LogonType ServiceAccount -RunLevel Highest; "
                        "Register-ScheduledTask -TaskName 'TempDeterReg' -Action $a -Principal $p -Force | Out-Null; "
                        "Start-ScheduledTask -TaskName 'TempDeterReg'; Start-Sleep -Milliseconds 900; "
                        "Unregister-ScheduledTask -TaskName 'TempDeterReg' -Confirm:$false -ErrorAction SilentlyContinue }; "
                    )
                reg_ps += f"Write-Output '[OK] Politica aplicada: {it.nombre}={v}'"
                cmds.append(reg_ps)
        self._run_batch(f"Deshabilitar {len(cmds)} elemento(s)", cmds)

    def _act_manual(self):
        cmds = [
            f"Get-Service -Name '{self._svc_pat(it)}' -ErrorAction SilentlyContinue | ForEach-Object {{ Set-Service $_.Name -StartupType Manual -ErrorAction SilentlyContinue; reg.exe add \"HKLM\\SYSTEM\\CurrentControlSet\\Services\\$($_.Name)\" /v Start /t REG_DWORD /d 3 /f | Out-Null; Write-Output \"[OK] Manual: $($_.Name)\" }}"
            for it in self._selected_items() if it.kind in ("sys", "wild", "man", "usr")
        ]
        self._run_batch(f"Pasar {len(cmds)} servicio(s) a Manual", cmds)

    def _act_enable(self):
        cmds = []
        for it in self._selected_items():
            if it.kind in ("sys", "wild", "man", "usr"):
                ps = f"Get-Service -Name '{self._svc_pat(it)}' -ErrorAction SilentlyContinue | ForEach-Object {{ Set-Service $_.Name -StartupType Automatic -ErrorAction SilentlyContinue; reg.exe add \"HKLM\\SYSTEM\\CurrentControlSet\\Services\\$($_.Name)\" /v Start /t REG_DWORD /d 2 /f | Out-Null; Start-Service $_.Name -ErrorAction SilentlyContinue; Write-Output \"[OK] Habilitado: $($_.Name)\" }}"
                if it.kind == "usr":
                    ps += f"; reg.exe add 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\{it.nombre}' /v Start /t REG_DWORD /d 2 /f | Out-Null"
                cmds.append(ps)
            elif it.kind == "proc":
                exe = it.nombre if it.nombre.lower().endswith(".exe") else f"{it.nombre}.exe"
                exe_esc = exe.replace("'", "''")
                cmds.append(
                    f"reg.exe delete 'HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\{exe_esc}' /v Debugger /f 2>$null | Out-Null; "
                    f"Write-Output '[OK] Proceso desbloqueado (IFEO): {exe_esc}'"
                )
            elif it.kind == "task":
                cmds.append(f"Get-ScheduledTask -TaskPath '{it.nombre.rstrip(chr(92))}\\*' -ErrorAction SilentlyContinue | Enable-ScheduledTask | Out-Null; Write-Output '[OK] Habilitada ruta: {it.nombre}'")
        self._run_batch(f"Habilitar {len(cmds)} elemento(s)", cmds)

    def _act_stop(self):
        cmds = []
        for it in self._selected_items():
            if it.kind in ("sys", "wild", "man", "usr"):
                cmds.append(f"Get-Service -Name '{self._svc_pat(it)}' -ErrorAction SilentlyContinue | ForEach-Object {{ Stop-Service $_.Name -Force -ErrorAction SilentlyContinue; Write-Output \"[OK] Detenido: $($_.Name)\" }}")
            elif it.kind == "proc":
                exe = it.nombre if it.nombre.lower().endswith(".exe") else f"{it.nombre}.exe"
                cmds.append(f"taskkill.exe /F /IM '{exe}' /T 2>$null | Out-Null; Write-Output '[OK] Proceso detenido: {exe}'")
        self._run_batch(f"Detener {len(cmds)} elemento(s)", cmds)

    def _act_delete(self):
        targets = [it for it in self._selected_items() if it.kind in ("sys", "wild", "man", "usr") or (it.kind == "reg" and it.extra_path)]
        if not targets:
            return
        preview = ", ".join(it.nombre for it in targets[:10]) + ("..." if len(targets) > 10 else "")
        if not messagebox.askyesno("Confirmar eliminación en lote", f"¿ELIMINAR {len(targets)} elemento(s)?\n{preview}\n\nEsta acción ejecuta sc delete / Remove-ItemProperty."):
            return
        cmds = []
        for it in targets:
            if it.kind in ("sys", "wild", "man", "usr"):
                cmds.append(f"Get-Service -Name '{self._svc_pat(it)}' -ErrorAction SilentlyContinue | ForEach-Object {{ Stop-Service $_.Name -Force -ErrorAction SilentlyContinue; sc.exe delete $_.Name | Out-Null; Write-Output \"[OK] Eliminado: $($_.Name)\" }}")
            elif it.kind == "reg" and it.extra_path:
                cmds.append(f"Remove-ItemProperty -Path '{it.extra_path}' -Name '{it.nombre}' -Force -ErrorAction SilentlyContinue; Write-Output '[OK] Politica eliminada: {it.nombre}'")
        self._run_batch(f"Eliminar {len(cmds)} elemento(s)", cmds)

    # --- Audit engine ---
    @staticmethod
    def _eval_svcs(matches, exp_start, exp_lbl):
        if not matches:
            return False, False, "No instalado", "Servicio ausente"
        running = [n for n, st, _ in matches if st in (SERVICE_RUNNING, SERVICE_START_PENDING)]
        starts = [(n, read_service_start(n)) for n, _, _ in matches]
        altered = [f"{n}(Start={rs})" for n, rs in starts if rs is not None and rs < exp_start]
        if running:
            all_disabled_in_reg = all(rs == 4 for n, rs in starts if n in running and rs is not None) and any(rs == 4 for n, rs in starts if n in running)
            if all_disabled_in_reg:
                return False, True, "Pendiente de reinicio", "Start=4 · ya deshabilitado (se detendrá al reiniciar)"
            return True, bool(altered), "ACTIVO", "En ejecucion: " + ", ".join(running[:3])
        if altered:
            return False, True, "RE-HABILITADO", ", ".join(altered[:3])
        if any(rs == 4 for _, rs in starts) and exp_start == 3:
            return False, False, "Detenido (Deshabilitado)", "Start=4"
        return False, False, f"Detenido ({exp_lbl})", f"Start={exp_start}"

    def _scan_loop(self):
        while not self.is_closing:
            if not self.is_paused:
                now = time.monotonic()
                delta = now - self.last_scan
                delta = 1.0 if (delta < 0 or delta > 10) else delta
                self.last_scan = now

                svcs, procs = get_all_services(), get_all_processes()
                if now - self.last_task_query >= 4.0:
                    self.cached_tasks = query_scheduled_tasks([i.nombre for i in self.items if i.kind == "task"])
                    self.last_task_query = now
                hhmmss = time.strftime("%H:%M:%S")

                with self.lock:
                    for it in self.items:
                        active, re_en, est, det = self._eval_item(it, svcs, procs)
                        is_always = it.key in self.always_stop_keys
                        if is_always and active:
                            self._always_stop_kill(it, svcs, procs, hhmmss)
                            est = f"Auto-deteniendo ({it.auto_stops})"
                            det = f"Siempre detener activo · {it.auto_stops} detención(es)"
                        else:
                            if active and not it.was_active:
                                it.inicios += 1
                                it.ultimo_inicio = hhmmss
                            if is_always:
                                est = f"Siempre detener ({it.auto_stops})"
                                det = f"Vigilado (Auto-Kill) · {det}"
                        if active:
                            it.active_seconds += delta
                        it.was_active = it.is_active_now = active
                        it.is_re_enabled, it.estado, it.detalle = re_en, est, det
                        if self.guardian_on and active and not is_always and it.kind in ("sys", "wild", "usr", "proc"):
                            self._guardian_neutralize(it, svcs)
            time.sleep(1.0)

    def _eval_item(self, it, svcs, procs):
        if it.kind in ("sys", "man"):
            exp, lbl = (3, "Manual") if it.kind == "man" else (4, "Deshabilitado")
            matches = [v for k, v in svcs.items() if k.startswith(it.nombre[:-1].lower())] if it.nombre.endswith("*") else ([svcs[it.nombre.lower()]] if it.nombre.lower() in svcs else [])
            return self._eval_svcs(matches, exp, lbl)
        if it.kind == "wild":
            needle = it.nombre.strip("*").lower()
            return self._eval_svcs([v for k, v in svcs.items() if needle in k], 4, "Deshabilitado")
        if it.kind == "usr":
            matches = [v for k, v in svcs.items() if k.startswith(it.nombre.lower())]
            tpl = read_service_start(it.nombre)
            active, re_en, est, det = self._eval_svcs(matches, 4, "Deshabilitado")
            if tpl is not None and tpl != 4:
                return active, True, est if active else "Plantilla alterada", (det + " | " if det else "") + f"Plantilla Start={tpl}"
            if not matches and tpl is not None:
                return False, False, "Bloqueado (Plantilla)", "Start=4"
            return active, re_en, est, det
        if it.kind == "proc":
            pids = procs.get(it.nombre.lower())
            if pids:
                return True, False, "ACTIVO", "PID: " + ", ".join(map(str, pids[:4]))
            exe = it.nombre if it.nombre.lower().endswith(".exe") else f"{it.nombre}.exe"
            dbg = read_reg_value(rf"HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\{exe}", "Debugger")
            if dbg:
                return False, False, "Detenido (Bloqueado IFEO)", "IFEO Debugger activo"
            return False, False, "Detenido", "Sin procesos"
        if it.kind == "task":
            issues = self.cached_tasks.get(it.nombre, [])
            if not issues:
                return False, False, "Deshabilitada", "Sin tareas activas"
            any_run = any(x.startswith("RUN:") for x in issues)
            return any_run, not any_run, "ACTIVO (Tarea)" if any_run else "RE-HABILITADA", ", ".join(x[4:] for x in issues[:3])
        val = read_reg_dword(it.extra_path, it.nombre)
        if val is not None and val == it.expected_dword:
            return False, False, "Bloqueada", f"Valor={val}"
        return True, True, "ALTERADA", f"Esperado={it.expected_dword}, Actual={val if val is not None else 'ausente'}"

    def _ui_refresh_loop(self):
        if self.is_closing:
            return
        with self.lock:
            total = len(self.items)
            activos = sum(it.is_active_now for it in self.items)
            inicios = sum(it.inicios for it in self.items)
            pending = sum(1 for it in self.items if it.estado == "Pendiente de reinicio")

            if self.filter_var.get() in ("Con inicios (> 0)", "Activos ahora"):
                self._populate_tree()
            else:
                for idx, key in enumerate(self.tree.get_children()):
                    it = next((x for x in self.items if x.key == key), None)
                    if it:
                        self.tree.item(key, values=it.row_values(), tags=(self._tag_for(it, idx),))

        elapsed = format_hms(time.monotonic() - self.session_start) if not self.is_paused else "PAUSA"
        self.pill_total.config(text=f"{total:3d} vigilados")
        self.pill_active.config(text=f"{activos:2d} activos", fg="#F87171" if activos else MUTED)
        self.pill_starts.config(text=f"{inicios:2d} inicios", fg=WARN if inicios else MUTED)
        if pending:
            self.pill_pending.config(text=f"{pending} reinicio")
            self.pill_pending.pack(side="left", padx=(0, 6), before=self.pill_timer)
        else:
            self.pill_pending.pack_forget()
        self.pill_timer.config(text=elapsed)
        self.root.after(1000, self._ui_refresh_loop)

    def _check_autostart(self):
        return run_cmd_silent(["schtasks.exe", "/Query", "/TN", "NesasioAutoStart"], timeout=4)

    def _toggle_autostart(self):
        if self.autostart_on:
            ok = run_cmd_silent(["schtasks.exe", "/Delete", "/TN", "NesasioAutoStart", "/F"], timeout=6)
            if ok:
                self.autostart_on = False
                self.btn_autostart.config(text="Inicio Windows: OFF", bg=ELEVATED, fg=TEXT)
                self._append_log("Inicio Windows", "Tarea NesasioAutoStart eliminada.")
            else:
                messagebox.showwarning("Inicio Windows", "No se pudo desactivar el inicio automático (requiere Administrador).")
        else:
            pyw = os.path.join(os.path.dirname(sys.executable), "pythonw.exe")
            if not os.path.exists(pyw):
                pyw = sys.executable
            script = os.path.abspath(__file__)
            tr = f'"{pyw}" -B "{script}"'
            ok = run_cmd_silent(
                ["schtasks.exe", "/Create", "/TN", "NesasioAutoStart", "/SC", "ONLOGON", "/RL", "HIGHEST", "/F", "/TR", tr],
                timeout=8,
            )
            if ok:
                self.autostart_on = True
                self.btn_autostart.config(text="Inicio Windows: ON", bg="#132620", fg=OK)
                self._append_log("Inicio Windows", f"Tarea NesasioAutoStart creada ({tr}).")
            else:
                messagebox.showwarning("Inicio Windows", "No se pudo crear la tarea de inicio automático (ejecuta Nesasio como Administrador).")

    def _on_close(self):
        # Minimizar a la bandeja del sistema para mantener el icono y los contadores siempre activos
        self.root.withdraw()

    def _force_exit(self):
        self.is_closing = True
        if hasattr(self, "_perf_shutdown") and self._perf_shutdown:
            self._perf_shutdown()
        self.root.destroy()


if __name__ == "__main__":
    if not require_admin_or_relaunch(__file__):
        sys.exit(0)
    _base = os.path.dirname(os.path.abspath(__file__))
    _cfg = load_deter_config(_base)
    root = tk.Tk()
    if _cfg.get("terms_accepted_v1") is not True:
        root.withdraw()
        if show_terms_gate(root, _base) is not True:
            root.destroy()
            sys.exit(0)
        _cfg["terms_accepted_v1"] = True
        save_deter_config(_base, _cfg)
        root.deiconify()
    app = AuditorApp(root)
    if "--guardian" in sys.argv:
        app._toggle_guardian()
    root.mainloop()
