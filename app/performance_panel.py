import os
import threading
import time
import tkinter as tk
from collections import deque
from tkinter import messagebox, ttk

from net_etw import EtwNetworkMonitor, NetUsageStore
from panels import (
    ACCENT,
    BG,
    BORDER,
    DIM,
    ELEVATED,
    MUTED,
    OK,
    SURFACE,
    TEXT,
    WARN,
    ZEBRA_ALT,
    make_btn,
)
from win_api import (
    PRIORITY_CLASSES,
    format_bytes,
    get_all_processes,
    get_process_exe_path,
    get_process_gpu_usage,
    get_process_priority,
    get_running_services_by_pid,
    get_system_memory_percent,
    get_system_processes_snapshot,
    get_tcp_connections_by_pid,
    load_deter_config,
    run_ps_capture,
    run_ps_elevated,
    save_deter_config,
    set_process_affinity,
    set_process_priority,
)

PROTECTED_PROCS = {
    "system", "idle", "system idle process", "secure system", "registry",
    "memory compression", "smss", "csrss", "wininit", "services",
    "lsass", "lsaiso", "svchost", "winlogon", "dwm", "fontdrvhost",
    "audiodg", "msmpeng", "mpdefendercoreservice", "nissrv",
    "securityhealthservice", "explorer", "python", "pythonw",
}


def _is_protected_name(name):
    low = name.lower()
    return low in PROTECTED_PROCS or low.startswith("svchost [")


def build_performance_tab(parent, root, base_dir, status_bar, is_tab_active):
    """Pestaña unificada Rendimiento: Red TCP/UDP, Disco E/S, Instancias, PID, Handles, CPU, GPU, RAM, Destino, Estado y Ruta."""
    cfg = load_deter_config(base_dir)
    cpu_count = max(1, os.cpu_count() or 4)
    my_pid = os.getpid()
    etw_mon = EtwNetworkMonitor()
    etw_ok = etw_mon.start()
    net_store = NetUsageStore(base_dir)

    state = {
        "closing": False,
        "paused": False,
        "prev_cpu": {},       # pid -> (cpu_sec, mono_sec)
        "prev_pid_net": {},   # pid -> total_bytes_seen (tx+rx) para acumular en net_store
        "net_speed_hist": deque(maxlen=15),  # ~30s de muestras (bytes/s) para velocidad media
        "last_net_tick": time.monotonic(),
        "exe_cache": {},      # pid -> path
        "gpu_by_pid": {},     # pid -> gpu_pct
        "tcp_by_pid": {},     # pid -> (remote, state)
        "fw_out": set(),      # proc_name lower con envío bloqueado
        "fw_in": set(),       # proc_name lower con recepción bloqueada
        "sort_col": "proc",
        "sort_desc": False,
        "initialized": False,
        "last_rows": [],
        "row_map": {},
        "hud_win": None,
        "hud_lbls": {},
    }

    # --- Barra superior única: Pausar, Reiniciar Explorer, Prioridad/Afinidad, Buscar y Cerrar ---
    bar = tk.Frame(parent, bg=SURFACE, highlightbackground=BORDER, highlightthickness=1, padx=10, pady=8)
    bar.pack(fill="x", padx=12, pady=(8, 8))

    search_var = tk.StringVar()
    prio_var = tk.StringVar(value="Normal")
    aff_presets = {
        "Todos los núcleos": (1 << cpu_count) - 1,
        "Primera mitad": (1 << max(1, cpu_count // 2)) - 1,
        "Segunda mitad": ((1 << cpu_count) - 1) ^ ((1 << max(1, cpu_count // 2)) - 1) or 1,
        "Núcleos pares": sum(1 << i for i in range(0, cpu_count, 2)),
    }
    aff_var = tk.StringVar(value="Todos los núcleos")

    # --- Tabla unificada (ocupa todo el resto de la ventana) ---
    wrap = tk.Frame(parent, bg=BG, highlightbackground=BORDER, highlightthickness=1)
    wrap.pack(fill="both", expand=True, padx=12, pady=(0, 10))
    cols = ("proc", "tx", "rx", "net_day", "net_mon", "disk", "cnt", "pid", "handles", "cpu", "gpu", "ram", "remote", "state", "exe")
    tv = ttk.Treeview(wrap, columns=cols, show="headings", style="Dark.Treeview")

    col_defs = [
        ("proc", "Nombre", 140, "w", True),
        ("tx", "Red Env.", 76, "e", False),
        ("rx", "Red Rec.", 76, "e", False),
        ("net_day", "Red Hoy", 78, "e", False),
        ("net_mon", "Red Mes", 80, "e", False),
        ("disk", "Disco E/S", 80, "e", False),
        ("cnt", "Inst.", 44, "center", False),
        ("pid", "PID", 58, "center", False),
        ("handles", "Handles", 66, "center", False),
        ("cpu", "CPU %", 54, "center", False),
        ("gpu", "GPU %", 54, "center", False),
        ("ram", "RAM MB", 66, "center", False),
        ("remote", "Destino remoto", 140, "w", True),
        ("state", "Estado", 100, "center", False),
        ("exe", "Ruta ejecutable", 220, "w", True),
    ]

    def update_headings():
        for cid, h, *_ in col_defs:
            mark = (" ▼" if state["sort_desc"] else " ▲") if state["sort_col"] == cid else ""
            tv.heading(cid, text=h + mark)

    def sort_by(col):
        if state["sort_col"] == col:
            state["sort_desc"] = not state["sort_desc"]
        else:
            state["sort_col"] = col
            state["sort_desc"] = col not in ("proc", "remote", "state", "exe")
        update_headings()
        render_rows(state["last_rows"], resort=True)

    for cid, h, w, anc, st in col_defs:
        tv.heading(cid, text=h, command=lambda c=cid: sort_by(c))
        tv.column(cid, width=w, anchor=anc, minwidth=48, stretch=st)
    update_headings()

    vsb = ttk.Scrollbar(wrap, orient="vertical", command=tv.yview, style="Dark.Vertical.TScrollbar")
    tv.configure(yscrollcommand=vsb.set)
    tv.pack(side="left", fill="both", expand=True)
    vsb.pack(side="right", fill="y")

    tv.tag_configure("e", background=BG, foreground=MUTED)
    tv.tag_configure("o", background=ZEBRA_ALT, foreground=MUTED)
    tv.tag_configure("crit_e", background=BG, foreground=DIM)
    tv.tag_configure("crit_o", background=ZEBRA_ALT, foreground=DIM)
    tv.tag_configure("high", background="#261316", foreground="#F87171")
    tv.tag_configure("med", background="#241D12", foreground=WARN)
    tv.tag_configure("net", background=BG, foreground=TEXT)
    tv.tag_configure("rule", background="#142033", foreground=TEXT)

    def _row_tag(r, idx):
        if r["fw_blocked"] or r["high_load"]:
            return "high"
        if r["handles"] >= 1500:
            return "med"
        if r["has_rule"]:
            return "rule"
        if r["is_prot"]:
            return "crit_e" if idx % 2 == 0 else "crit_o"
        if r["state"] in ("ESTABLISHED", "UDP/QUIC"):
            return "net"
        return "e" if idx % 2 == 0 else "o"

    def _row_vals(r):
        return (
            r["proc"], format_bytes(r["tx"]), format_bytes(r["rx"]),
            format_bytes(r["net_day"]), format_bytes(r["net_mon"]), format_bytes(r["disk"]),
            r["cnt"], r["pid"], f"{r['handles']:,}",
            f"{r['cpu']:.1f}%", f"{r['gpu']:.1f}%", f"{r['ram']:.1f}",
            r["remote"], r["state"], r["exe"],
        )

    def render_rows(rows, resort=False):
        if state["closing"] or not parent.winfo_exists():
            return
        q = search_var.get().strip().lower().replace("_", " ").replace("-", " ")
        toks = q.split() if q else []
        filtered = []
        for r in rows:
            if not toks:
                filtered.append(r)
                continue
            hay = f"{r['proc']} {r['pid']} {r['remote']} {r['state']} {r['exe']}".lower().replace("_", " ").replace("-", " ")
            if all(t in hay for t in toks):
                filtered.append(r)
        by_name = {r["proc"]: r for r in filtered}
        state["row_map"] = by_name

        # Reordenar SOLO la primera vez o cuando el usuario pulsa una cabecera / cambia búsqueda
        if resort or not state["initialized"]:
            state["initialized"] = bool(filtered)
            key_fn = {
                "proc": lambda r: r["proc"],
                "tx": lambda r: r["tx"],
                "rx": lambda r: r["rx"],
                "net_day": lambda r: r["net_day"],
                "net_mon": lambda r: r["net_mon"],
                "disk": lambda r: r["disk"],
                "cnt": lambda r: r["cnt"],
                "pid": lambda r: r["pid"],
                "handles": lambda r: r["handles"],
                "cpu": lambda r: r["cpu"],
                "gpu": lambda r: r["gpu"],
                "ram": lambda r: r["ram"],
                "remote": lambda r: r["remote"],
                "state": lambda r: r["state"],
                "exe": lambda r: r["exe"],
            }.get(state["sort_col"], lambda r: r["proc"])
            filtered.sort(key=key_fn, reverse=state["sort_desc"])
            sel = tv.selection()
            tv.delete(*tv.get_children())
            for idx, r in enumerate(filtered):
                tv.insert("", "end", iid=r["proc"], values=_row_vals(r), tags=(_row_tag(r, idx),))
            if sel and tv.exists(sel[0]):
                tv.selection_set(sel[0])
            return

        # Actualización estable in-place: NO mueve ninguna fila, solo refresca datos
        existing = list(tv.get_children())
        existing_set = set(existing)
        for iid in existing:
            if iid not in by_name:
                tv.delete(iid)
        cur_children = list(tv.get_children())
        for idx, iid in enumerate(cur_children):
            r = by_name[iid]
            tv.item(iid, values=_row_vals(r), tags=(_row_tag(r, idx),))
        next_idx = len(cur_children)
        for r in filtered:
            if r["proc"] not in existing_set:
                tv.insert("", "end", iid=r["proc"], values=_row_vals(r), tags=(_row_tag(r, next_idx),))
                next_idx += 1

    search_var.trace_add("write", lambda *_: render_rows(state["last_rows"], resort=True))

    # --- Acciones de procesos y Firewall por clic derecho ---
    def toggle_pause():
        state["paused"] = not state["paused"]
        btn_pause.config(text="Reanudar" if state["paused"] else "Pausar")

    def restart_explorer():
        status_bar.start("Reiniciando explorer.exe")
        ps = "Stop-Process -Name explorer -Force -ErrorAction SilentlyContinue; Start-Sleep -Seconds 1; if (-not (Get-Process explorer -ErrorAction SilentlyContinue)) { Start-Process explorer.exe }; Write-Output '[OK] Explorer reiniciado'"
        run_ps_elevated(ps, visible=False, cwd=base_dir, on_done=lambda ok, _l: root.after(0, lambda: status_bar.finish(ok, "Explorer reiniciado · Identificadores liberados")))

    def kill_selected():
        sel = tv.selection()
        if not sel:
            messagebox.showinfo("Sin selección", "Selecciona un proceso de la lista.")
            return
        name = sel[0]
        if _is_protected_name(name):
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

    def refresh_fw_rules():
        raw = run_ps_capture(
            "Get-NetFirewallRule -DisplayName 'NesasioBlock_*' -ErrorAction SilentlyContinue | Select-Object -ExpandProperty DisplayName",
            timeout=6,
        )
        out_set, in_set = set(), set()
        for ln in raw.splitlines():
            nm = ln.strip()
            if nm.startswith("NesasioBlock_Out_"):
                out_set.add(nm.removeprefix("NesasioBlock_Out_").lower())
            elif nm.startswith("NesasioBlock_In_"):
                in_set.add(nm.removeprefix("NesasioBlock_In_").lower())
            elif nm.startswith("NesasioBlock_"):
                out_set.add(nm.removeprefix("NesasioBlock_").lower())
        state["fw_out"] = out_set
        state["fw_in"] = in_set

    def firewall_toggle(direction, block=True):
        sel = tv.selection()
        if not sel or sel[0] not in state["row_map"]:
            return
        r = state["row_map"][sel[0]]
        pname, exe = r["proc"], r["exe"]
        if direction == "both":
            ps = (
                f"Remove-NetFirewallRule -DisplayName 'NesasioBlock_Out_{pname}' -ErrorAction SilentlyContinue; "
                f"Remove-NetFirewallRule -DisplayName 'NesasioBlock_In_{pname}' -ErrorAction SilentlyContinue; "
                f"Remove-NetFirewallRule -DisplayName 'NesasioBlock_{pname}' -ErrorAction SilentlyContinue; "
                f"Write-Output '[OK] Bloqueos Firewall eliminados para: {pname}'"
            )
            title = f"Restaurando red completa para {pname}"
        else:
            is_out = direction == "out"
            rule = f"NesasioBlock_{'Out' if is_out else 'In'}_{pname}"
            fw_dir = "Outbound" if is_out else "Inbound"
            verb_es = "enviar datos" if is_out else "recibir datos"
            if block:
                if not exe or exe == "-" or not os.path.exists(exe):
                    messagebox.showwarning("Ruta no disponible", f"No se pudo obtener la ruta ejecutable de '{pname}' (ejecuta Nesasio como Administrador).")
                    return
                ps = (
                    f"Remove-NetFirewallRule -DisplayName '{rule}' -ErrorAction SilentlyContinue; "
                    f"New-NetFirewallRule -DisplayName '{rule}' -Direction {fw_dir} -Program '{exe.replace(chr(39), chr(39)*2)}' -Action Block -Profile Any | Out-Null; "
                    f"Write-Output '[OK] Prohibido {verb_es}: {pname}'"
                )
                title = f"Prohibiendo {verb_es} a {pname}"
            else:
                legacy = f"Remove-NetFirewallRule -DisplayName 'NesasioBlock_{pname}' -ErrorAction SilentlyContinue; " if is_out else ""
                ps = (
                    f"{legacy}Remove-NetFirewallRule -DisplayName '{rule}' -ErrorAction SilentlyContinue; "
                    f"Write-Output '[OK] Permitido {verb_es}: {pname}'"
                )
                title = f"Permitiendo {verb_es} a {pname}"
        status_bar.start(title)

        def _after(ok, _l):
            refresh_fw_rules()
            root.after(0, lambda: status_bar.finish(ok, title + (" · OK" if ok else " · Error")))

        run_ps_elevated(ps, visible=False, cwd=base_dir, on_done=_after)

    def on_right_click(ev):
        rid = tv.identify_row(ev.y)
        if not rid:
            return
        tv.selection_set(rid)
        pl = rid.lower()
        out_blk = pl in state["fw_out"]
        in_blk = pl in state["fw_in"]
        m = tk.Menu(root, tearoff=0, bg=SURFACE, fg=TEXT, activebackground=ACCENT, activeforeground="#FFFFFF")
        if out_blk:
            m.add_command(label="Permitir enviar datos (Quitar bloqueo)", command=lambda: firewall_toggle("out", False))
        else:
            m.add_command(label="Prohibir enviar datos (Firewall)", command=lambda: firewall_toggle("out", True))
        if in_blk:
            m.add_command(label="Permitir recibir datos (Quitar bloqueo)", command=lambda: firewall_toggle("in", False))
        else:
            m.add_command(label="Prohibir recibir datos (Firewall)", command=lambda: firewall_toggle("in", True))
        if out_blk or in_blk:
            m.add_command(label="Quitar todos los bloqueos Firewall", command=lambda: firewall_toggle("both", False))
        m.add_separator()
        m.add_command(label="Cerrar proceso", command=kill_selected)
        try:
            m.tk_popup(ev.x_root, ev.y_root)
        finally:
            m.grab_release()

    tv.bind("<Button-3>", on_right_click)

    # --- Poblar la barra superior con los controles de proceso + búsqueda ---
    def _close_hud(save_off=True):
        w = state.get("hud_win")
        state["hud_win"] = None
        state["hud_lbls"] = {}
        if w and w.winfo_exists():
            w.destroy()
        btn_hud.config(text="Mini HUD: OFF", bg=ELEVATED, fg=TEXT)
        if save_off:
            cfg["mini_hud_on"] = False
            save_deter_config(base_dir, cfg)

    def toggle_hud():
        if state["hud_win"] and state["hud_win"].winfo_exists():
            _close_hud(save_off=True)
            return
        w = tk.Toplevel(root)
        w.overrideredirect(True)
        w.attributes("-topmost", True)
        try:
            w.attributes("-alpha", 0.94)
        except tk.TclError:
            pass
        w.configure(bg=BORDER)
        card = tk.Frame(w, bg=SURFACE, padx=12, pady=9)
        card.pack(padx=1, pady=1)

        drag = {"x": 0, "y": 0}

        def _start_drag(ev):
            drag["x"], drag["y"] = ev.x_root - w.winfo_x(), ev.y_root - w.winfo_y()

        def _do_drag(ev):
            w.geometry(f"+{ev.x_root - drag['x']}+{ev.y_root - drag['y']}")

        def _end_drag(_ev):
            cfg["mini_hud_pos"] = [w.winfo_x(), w.winfo_y()]
            save_deter_config(base_dir, cfg)

        hdr = tk.Frame(card, bg=SURFACE)
        hdr.pack(fill="x", pady=(0, 4))
        t_lbl = tk.Label(hdr, text="Nesasio · Monitor", bg=SURFACE, fg=MUTED, font=("Segoe UI", 8, "bold"))
        t_lbl.pack(side="left")
        x_btn = tk.Label(hdr, text="×", bg=SURFACE, fg=MUTED, font=("Segoe UI", 10, "bold"), cursor="hand2", padx=4)
        x_btn.pack(side="right")
        x_btn.bind("<Button-1>", lambda _e: _close_hud(save_off=True))

        lbls = {}
        for key, caption in (
            ("cpu", "CPU"),
            ("ram", "Memoria"),
            ("disk", "Disco total"),
            ("net_tot", "Red total"),
            ("net_avg", "Vel. red prom."),
        ):
            row_f = tk.Frame(card, bg=SURFACE)
            row_f.pack(fill="x", pady=1)
            k_l = tk.Label(row_f, text=caption, bg=SURFACE, fg=MUTED, font=("Segoe UI", 9), anchor="w", width=13)
            k_l.pack(side="left")
            v_l = tk.Label(row_f, text="--", bg=SURFACE, fg=TEXT, font=("Consolas", 9, "bold"), anchor="e", width=11)
            v_l.pack(side="right")
            lbls[key] = v_l
            for wg in (row_f, k_l, v_l):
                wg.bind("<Button-1>", _start_drag)
                wg.bind("<B1-Motion>", _do_drag)
                wg.bind("<ButtonRelease-1>", _end_drag)

        for wg in (card, hdr, t_lbl):
            wg.bind("<Button-1>", _start_drag)
            wg.bind("<B1-Motion>", _do_drag)
            wg.bind("<ButtonRelease-1>", _end_drag)

        w.update_idletasks()
        sw, sh = w.winfo_screenwidth(), w.winfo_screenheight()
        ww, wh = w.winfo_reqwidth(), w.winfo_reqheight()
        saved_pos = cfg.get("mini_hud_pos")
        if isinstance(saved_pos, list) and len(saved_pos) == 2 and 0 <= saved_pos[0] < sw - 40 and 0 <= saved_pos[1] < sh - 40:
            w.geometry(f"+{int(saved_pos[0])}+{int(saved_pos[1])}")
        else:
            w.geometry(f"+{sw - ww - 18}+{sh - wh - 62}")
        w.lift()
        state["hud_win"] = w
        state["hud_lbls"] = lbls
        btn_hud.config(text="Mini HUD: ON", bg="#132620", fg=OK)
        cfg["mini_hud_on"] = True
        save_deter_config(base_dir, cfg)

    def _update_hud(cpu_tot, ram_pct, disk_tot, net_today, net_avg_bps):
        w = state.get("hud_win")
        lbls = state.get("hud_lbls")
        if not w or not w.winfo_exists() or not lbls:
            return
        lbls["cpu"].config(text=f"{min(100.0, cpu_tot):.0f}%")
        lbls["ram"].config(text=f"{ram_pct}%")
        lbls["disk"].config(text=format_bytes(disk_tot))
        lbls["net_tot"].config(text=format_bytes(net_today))
        lbls["net_avg"].config(text=f"{format_bytes(net_avg_bps)}/s")

    btn_pause = make_btn(bar, "Pausar", toggle_pause, "neutral", 8, 4, 9)
    btn_pause.pack(side="left", padx=(0, 4))
    make_btn(bar, "Reiniciar Explorer", restart_explorer, "neutral", 8, 4, 9).pack(side="left", padx=(0, 4))
    btn_hud = make_btn(bar, "Mini HUD: OFF", toggle_hud, "neutral", 8, 4, 9)
    btn_hud.pack(side="left", padx=(0, 6))
    tk.Frame(bar, bg=BORDER, width=1).pack(side="left", fill="y", padx=4, pady=2)
    if cfg.get("mini_hud_on", True):
        root.after(250, toggle_hud)

    ttk.Combobox(bar, textvariable=prio_var, state="readonly", width=11, style="Dark.TCombobox", values=list(PRIORITY_CLASSES.keys())).pack(side="left", padx=(4, 6))
    ttk.Combobox(bar, textvariable=aff_var, state="readonly", width=16, style="Dark.TCombobox", values=list(aff_presets.keys())).pack(side="left", padx=(0, 6))

    def apply_cpu_rule(save_persistent):
        sel = tv.selection()
        if not sel:
            messagebox.showinfo("Sin selección", "Selecciona un proceso de la lista.")
            return
        pname = sel[0]
        if _is_protected_name(pname):
            messagebox.showwarning("Proceso protegido", f"'{pname}' es un proceso crítico del sistema.")
            return
        prio = prio_var.get()
        aff_lbl = aff_var.get()
        mask = aff_presets.get(aff_lbl, (1 << cpu_count) - 1)
        procs = get_all_processes()
        ok_cnt = 0
        for pid in procs.get(pname, []):
            p_ok = set_process_priority(pid, prio)
            a_ok = set_process_affinity(pid, mask)
            if p_ok or a_ok:
                ok_cnt += 1
        if save_persistent:
            cfg["cpu_rules"][pname] = {"priority": prio, "affinity": mask, "affinity_label": aff_lbl}
            save_deter_config(base_dir, cfg)
            status_bar.finish(True, f"Regla guardada: {pname} -> {prio} / {aff_lbl}")
        else:
            status_bar.finish(ok_cnt > 0, f"Aplicado a {pname} ({ok_cnt} instancia(s))" if ok_cnt else f"No se pudo modificar {pname} (requiere Admin)")

    def remove_cpu_rule():
        sel = tv.selection()
        if sel and sel[0] in cfg["cpu_rules"]:
            del cfg["cpu_rules"][sel[0]]
            save_deter_config(base_dir, cfg)
            status_bar.finish(True, f"Regla eliminada para {sel[0]}")

    make_btn(bar, "Aplicar", lambda: apply_cpu_rule(False), "neutral", 8, 4, 9).pack(side="left", padx=(0, 4))
    make_btn(bar, "Guardar regla", lambda: apply_cpu_rule(True), "primary", 10, 4, 9).pack(side="left", padx=(0, 4))
    make_btn(bar, "Quitar regla", remove_cpu_rule, "neutral", 8, 4, 9).pack(side="left", padx=(0, 8))
    tk.Frame(bar, bg=BORDER, width=1).pack(side="left", fill="y", padx=4, pady=2)
    tk.Label(bar, text="Buscar", bg=SURFACE, fg=MUTED, font=("Segoe UI", 9)).pack(side="left", padx=(6, 6))
    tk.Entry(
        bar, textvariable=search_var, bg=BG, fg=TEXT, insertbackground=TEXT,
        relief="flat", width=18, font=("Segoe UI", 9), highlightbackground=BORDER, highlightthickness=1,
    ).pack(side="left", ipady=3)
    make_btn(bar, "Cerrar proceso", kill_selected, "danger", 10, 4, 9).pack(side="right")
    if not etw_ok:
        tk.Label(
            bar, text="Red TCP/UDP: requiere Admin", bg="#241D12", fg=WARN,
            font=("Segoe UI", 8, "bold"), padx=8, pady=3,
        ).pack(side="right", padx=(0, 8))

    # --- Hilo secundario (3s): GPU % y reglas Firewall ---
    def aux_loop():
        while not state["closing"]:
            if is_tab_active() and not state["paused"]:
                refresh_fw_rules()
                state["gpu_by_pid"] = get_process_gpu_usage()
            for _ in range(30):
                if state["closing"]:
                    break
                time.sleep(0.1)

    # --- Motor principal (2s): Red TCP real, Disco E/S, Handles, RAM, CPU %, ProBalance y reglas ---
    def engine_loop():
        while not state["closing"]:
            try:
                now = time.monotonic()
                raw_procs, pid_stats = get_system_processes_snapshot()
                svcs_by_pid = get_running_services_by_pid()
                # Desglosar cada svchost por sus servicios de Windows/Microsoft (evita ocultar servicios internos)
                procs = {}
                for pname, pids in raw_procs.items():
                    if pname == "svchost":
                        for spid in pids:
                            s_list = svcs_by_pid.get(spid)
                            lbl = f"svchost [{', '.join(s_list[:3])}{' +' + str(len(s_list) - 3) if len(s_list) > 3 else ''}]" if s_list else f"svchost [PID {spid}]"
                            procs[lbl] = [spid]
                    else:
                        procs[pname] = pids
                tcp_map = get_tcp_connections_by_pid()
                pid_net, etw_remotes = etw_mon.snapshot()
                for ep_pid, ep_val in etw_remotes.items():
                    if ep_pid not in tcp_map or tcp_map[ep_pid][1] != "ESTABLISHED":
                        tcp_map[ep_pid] = ep_val
                state["tcp_by_pid"] = tcp_map

                # 1. Reglas persistentes de prioridad/afinidad
                for rname, rmeta in list(cfg.get("cpu_rules", {}).items()):
                    for pid in procs.get(rname, []):
                        if rmeta.get("priority"):
                            set_process_priority(pid, rmeta["priority"])
                        if rmeta.get("affinity"):
                            set_process_affinity(pid, rmeta["affinity"])

                # 2. CPU %, Handles, RAM privada, Red TCP/UDP (ETW) y Disco E/S (sin red)
                new_pct, new_tx, new_rx, new_disk = {}, {}, {}, {}
                h_by_proc, ram_by_proc = {}, {}
                tick_net_delta = 0
                alive_pids = set()
                for pname, pids in procs.items():
                    p_sum, tx_sum, rx_sum, io_sum, h_sum, ram_sum = 0.0, 0, 0, 0, 0, 0.0
                    for pid in pids:
                        alive_pids.add(pid)
                        net_b = pid_net.get(pid)
                        if net_b:
                            tx_sum += net_b[0]
                            rx_sum += net_b[1]
                            cur_tot = net_b[0] + net_b[1]
                            prev_tot = state["prev_pid_net"].get(pid, 0)
                            if cur_tot > prev_tot:
                                d_b = cur_tot - prev_tot
                                tick_net_delta += d_b
                                net_store.add_bytes(pname, d_b)
                                state["prev_pid_net"][pid] = cur_tot
                        st_info = pid_stats.get(pid)
                        if st_info is not None:
                            h_c, ram_c, ct, io_c = st_info
                            h_sum += h_c
                            ram_sum += ram_c
                            io_sum += io_c
                            if pid not in (0, my_pid):
                                prev = state["prev_cpu"].get(pid)
                                state["prev_cpu"][pid] = (ct, now)
                                if prev and (now - prev[1]) > 0.2:
                                    pct = ((ct - prev[0]) / ((now - prev[1]) * cpu_count)) * 100.0
                                    p_sum += max(0.0, min(100.0, pct))
                    h_by_proc[pname] = h_sum
                    ram_by_proc[pname] = round(ram_sum, 1)
                    new_pct[pname] = round(min(100.0, p_sum), 1)
                    new_tx[pname] = tx_sum
                    new_rx[pname] = rx_sum
                    new_disk[pname] = max(0, io_sum - (tx_sum + rx_sum))

                etw_mon.prune_dead_pids(alive_pids)
                net_store.flush()
                dt_net = max(0.5, now - state["last_net_tick"])
                state["last_net_tick"] = now
                state["net_speed_hist"].append(tick_net_delta / dt_net)
                if state["hud_win"] and not state["closing"]:
                    cpu_tot = sum(new_pct.values())
                    ram_pct = get_system_memory_percent()
                    disk_tot = sum(new_disk.values())
                    net_today, _net_mon = net_store.get_grand_totals()
                    hist = state["net_speed_hist"]
                    avg_bps = (sum(hist) / len(hist)) if hist else 0.0
                    root.after(0, lambda c=cpu_tot, m=ram_pct, d=disk_tot, n=net_today, a=avg_bps: _update_hud(c, m, d, n, a))
                for dead in list(state["prev_cpu"]):
                    if dead not in alive_pids:
                        state["prev_cpu"].pop(dead, None)
                        state["prev_pid_net"].pop(dead, None)
                        state["exe_cache"].pop(dead, None)

                # 3. Combinar datos para la tabla cuando está visible y sin pausa
                if is_tab_active() and not state["paused"] and not state["closing"]:
                    gpu_map = state["gpu_by_pid"]
                    built = []
                    for pname, pids in procs.items():
                        if pname == "system idle process":
                            continue
                        cnt = len(pids)
                        h_cnt = h_by_proc.get(pname, 0)
                        ram_mb = ram_by_proc.get(pname, 0.0)
                        main_pid = pids[0] if pids else 0
                        # Preferir el PID que tenga conexión TCP activa
                        remote, net_st = "-", "-"
                        for pid in pids:
                            if pid in tcp_map:
                                r_ep, r_st = tcp_map[pid]
                                if r_st == "ESTABLISHED" or net_st == "-":
                                    main_pid, remote, net_st = pid, r_ep, r_st
                                    if r_st == "ESTABLISHED":
                                        break
                        if main_pid and main_pid not in state["exe_cache"]:
                            ep = get_process_exe_path(main_pid)
                            if not ep:
                                if pname.startswith("svchost ["):
                                    ep = r"C:\Windows\System32\svchost.exe"
                                elif _is_protected_name(pname):
                                    ep = "(Kernel / Servicio protegido Windows)"
                                else:
                                    ep = "-"
                            state["exe_cache"][main_pid] = ep
                        exe_path = state["exe_cache"].get(main_pid, "-")

                        cpu_v = new_pct.get(pname, 0.0)
                        gpu_v = round(min(100.0, sum(gpu_map.get(pid, 0.0) for pid in pids)), 1)
                        rmeta = cfg.get("cpu_rules", {}).get(pname)
                        is_prot = _is_protected_name(pname)
                        pl = pname.lower()
                        fw_o, fw_i = pl in state["fw_out"], pl in state["fw_in"]
                        if fw_o and fw_i:
                            st_show = "BLOQ (Env+Rec)"
                        elif fw_o:
                            st_show = "BLOQ (Envío)"
                        elif fw_i:
                            st_show = "BLOQ (Recibir)"
                        elif net_st != "-":
                            st_show = net_st
                        elif rmeta:
                            st_show = rmeta["priority"]
                        else:
                            st_show = get_process_priority(main_pid) if main_pid else "-"

                        d_day, d_mon = net_store.get_totals(pname)
                        built.append({
                            "proc": pname,
                            "tx": new_tx.get(pname, 0),
                            "rx": new_rx.get(pname, 0),
                            "net_day": d_day,
                            "net_mon": d_mon,
                            "disk": new_disk.get(pname, 0),
                            "cnt": cnt,
                            "pid": main_pid,
                            "handles": h_cnt,
                            "cpu": cpu_v,
                            "gpu": gpu_v,
                            "ram": ram_mb,
                            "remote": remote,
                            "state": st_show,
                            "exe": exe_path,
                            "has_rule": bool(rmeta),
                            "is_prot": is_prot,
                            "fw_blocked": fw_o or fw_i,
                            "high_load": (h_cnt >= 2000 or cpu_v >= 50.0 or gpu_v >= 50.0) and not is_prot,
                        })
                    state["last_rows"] = built
                    root.after(0, lambda b=built: render_rows(b))
            except OSError:
                pass
            for _ in range(20):
                if state["closing"]:
                    break
                time.sleep(0.1)

    def shutdown():
        state["closing"] = True
        w = state.get("hud_win")
        if w and w.winfo_exists():
            w.destroy()
        net_store.flush(force=True)
        etw_mon.stop()

    threading.Thread(target=engine_loop, daemon=True).start()
    threading.Thread(target=aux_loop, daemon=True).start()
    return shutdown
