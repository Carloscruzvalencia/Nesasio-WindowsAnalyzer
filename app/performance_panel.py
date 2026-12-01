import os
import re
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from panels import (
    ACCENT,
    BG,
    BORDER,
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
    get_all_processes,
    get_foreground_pid,
    get_process_cpu_times,
    get_process_priority,
    load_deter_config,
    resume_process,
    run_cmd_silent,
    run_ps_capture,
    save_deter_config,
    scan_steam_games,
    set_process_affinity,
    set_process_priority,
    suspend_process,
)

PROTECTED_PROCS = {
    "system", "idle", "registry", "smss", "csrss", "wininit", "services",
    "lsass", "lsaiso", "svchost", "winlogon", "dwm", "fontdrvhost",
    "memory compression", "audiodg", "msmpeng", "securityhealthservice",
    "explorer", "python", "pythonw",
}

HIGH_PERF_GUID = "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c"
BALANCED_GUID = "381b4222-f694-41f0-9685-ff5bb260df2e"


def _make_subnav(parent, tabs, on_select):
    bar = tk.Frame(parent, bg=SURFACE, padx=12)
    bar.pack(fill="x")
    btns, lines = {}, {}
    for tid, label in tabs:
        box = tk.Frame(bar, bg=SURFACE)
        box.pack(side="left", padx=(0, 4))
        b = tk.Button(
            box, text=label, command=lambda t=tid: on_select(t),
            bg=SURFACE, fg=MUTED, activebackground=SURFACE, activeforeground=TEXT,
            relief="flat", bd=0, highlightthickness=0, padx=12, pady=7,
            font=("Segoe UI", 9, "bold"), cursor="hand2",
        )
        b.pack()
        ln = tk.Frame(box, bg=SURFACE, height=2)
        ln.pack(fill="x")
        btns[tid], lines[tid] = b, ln
    tk.Frame(parent, bg=BORDER, height=1).pack(fill="x")
    return btns, lines


def _get_active_power_guid():
    out = run_ps_capture("powercfg /getactivescheme", timeout=4)
    m = re.search(r"([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})", out)
    return m.group(1) if m else BALANCED_GUID


def _get_ultimate_or_high_guid():
    out = run_ps_capture("powercfg /list", timeout=4)
    for line in out.splitlines():
        if "ultimate" in line.lower() or "máximo" in line.lower() or "maximo" in line.lower():
            m = re.search(r"([0-9a-fA-F-]{36})", line)
            if m:
                return m.group(1)
    return HIGH_PERF_GUID


def build_performance_tab(parent, root, base_dir, status_bar, append_log, is_tab_active):
    """Pestaña Rendimiento: ProBalance & CPU, Game Booster automático y App Sleep (Freezer)."""
    cfg = load_deter_config(base_dir)
    cpu_count = max(1, os.cpu_count() or 4)
    my_pid = os.getpid()

    state = {
        "closing": False,
        "sub": "cpu",
        "prev_cpu": {},       # pid -> (cpu_sec, mono_sec)
        "cpu_pct": {},        # proc_name -> pct
        "pb_restrained": {},  # pid -> proc_name
        "gb_active": False,
        "gb_manual": False,
        "gb_game": "",
        "gb_prev_guid": None,
        "frozen_pids": set(),
        "frozen_names": set(),
    }

    sub_frames = {}
    sub_btns, sub_lines = _make_subnav(
        parent,
        [("cpu", "ProBalance y CPU"), ("game", "Game Booster"), ("sleep", "Modo Sueño (Freezer)")],
        lambda t: switch_sub(t),
    )
    body = tk.Frame(parent, bg=BG)
    body.pack(fill="both", expand=True)
    for key in ("cpu", "game", "sleep"):
        sub_frames[key] = tk.Frame(body, bg=BG)

    def switch_sub(tid):
        state["sub"] = tid
        for k, fr in sub_frames.items():
            if k == tid:
                fr.pack(fill="both", expand=True)
                sub_btns[k].config(fg=TEXT)
                sub_lines[k].config(bg=ACCENT)
            else:
                fr.pack_forget()
                sub_btns[k].config(fg=MUTED)
                sub_lines[k].config(bg=SURFACE)

    # ==================== SUB-VISTA 1: PROBALANCE & CPU ====================
    f_cpu = sub_frames["cpu"]
    top_cpu = tk.Frame(f_cpu, bg=SURFACE, highlightbackground=BORDER, highlightthickness=1, padx=12, pady=8)
    top_cpu.pack(fill="x", padx=12, pady=(10, 8))

    def toggle_probalance():
        cfg["probalance_on"] = not cfg["probalance_on"]
        save_deter_config(base_dir, cfg)
        btn_pb.config(
            text="ProBalance: ON" if cfg["probalance_on"] else "ProBalance: OFF",
            bg="#132620" if cfg["probalance_on"] else ELEVATED,
            fg=OK if cfg["probalance_on"] else TEXT,
        )
        append_log("ProBalance", "Activado" if cfg["probalance_on"] else "Desactivado")

    btn_pb = make_btn(top_cpu, "ProBalance: ON" if cfg["probalance_on"] else "ProBalance: OFF", toggle_probalance, "neutral", 10, 4, 9)
    if cfg["probalance_on"]:
        btn_pb.config(bg="#132620", fg=OK)
    btn_pb.pack(side="left", padx=(0, 10))

    tk.Label(top_cpu, text="Umbral CPU (%)", bg=SURFACE, fg=MUTED, font=("Segoe UI", 9)).pack(side="left", padx=(0, 6))
    pb_thr_var = tk.StringVar(value=str(cfg.get("probalance_threshold", 65)))

    def on_thr_change(*_):
        try:
            val = max(25, min(95, int(pb_thr_var.get().strip())))
            cfg["probalance_threshold"] = val
            save_deter_config(base_dir, cfg)
        except ValueError:
            pass

    pb_thr_var.trace_add("write", on_thr_change)
    tk.Spinbox(
        top_cpu, from_=25, to=95, textvariable=pb_thr_var, width=4, justify="center",
        bg=BG, fg=TEXT, insertbackground=TEXT, buttonbackground=ELEVATED,
        relief="flat", font=("Consolas", 9), highlightbackground=BORDER, highlightthickness=1,
    ).pack(side="left", padx=(0, 12))

    lbl_pb_stat = tk.Label(top_cpu, text=f"{cpu_count} hilos lógicos · 0 procesos limitados", bg=ELEVATED, fg=MUTED, font=("Consolas", 9), padx=10, pady=3)
    lbl_pb_stat.pack(side="right")

    cpu_wrap = tk.Frame(f_cpu, bg=BG, highlightbackground=BORDER, highlightthickness=1)
    cpu_wrap.pack(fill="both", expand=True, padx=12, pady=(0, 8))
    tv_cpu = ttk.Treeview(cpu_wrap, columns=("proc", "cnt", "cpu", "prio", "rule", "pb"), show="headings", style="Dark.Treeview")
    for cid, h, w, anc in [
        ("proc", "Proceso", 220, "w"),
        ("cnt", "Instancias", 85, "center"),
        ("cpu", "CPU %", 85, "center"),
        ("prio", "Prioridad actual", 120, "center"),
        ("rule", "Regla persistente", 200, "w"),
        ("pb", "ProBalance", 140, "w"),
    ]:
        tv_cpu.heading(cid, text=h)
        tv_cpu.column(cid, width=w, anchor=anc)
    vsb_c = ttk.Scrollbar(cpu_wrap, orient="vertical", command=tv_cpu.yview, style="Dark.Vertical.TScrollbar")
    tv_cpu.configure(yscrollcommand=vsb_c.set)
    tv_cpu.pack(side="left", fill="both", expand=True)
    vsb_c.pack(side="right", fill="y")
    tv_cpu.tag_configure("e", background=BG, foreground=MUTED)
    tv_cpu.tag_configure("o", background=ZEBRA_ALT, foreground=MUTED)
    tv_cpu.tag_configure("rule", background="#142033", foreground=TEXT)
    tv_cpu.tag_configure("pb", background="#241D12", foreground=WARN)

    bar_cpu = tk.Frame(f_cpu, bg=SURFACE, highlightbackground=BORDER, highlightthickness=1, padx=12, pady=8)
    bar_cpu.pack(fill="x", padx=12, pady=(0, 8))
    tk.Label(bar_cpu, text="Prioridad", bg=SURFACE, fg=MUTED, font=("Segoe UI", 9)).pack(side="left", padx=(0, 6))
    prio_var = tk.StringVar(value="Normal")
    ttk.Combobox(bar_cpu, textvariable=prio_var, state="readonly", width=13, style="Dark.TCombobox", values=list(PRIORITY_CLASSES.keys())).pack(side="left", padx=(0, 10))

    tk.Label(bar_cpu, text="Afinidad CPU", bg=SURFACE, fg=MUTED, font=("Segoe UI", 9)).pack(side="left", padx=(0, 6))
    aff_presets = {
        "Todos los núcleos": (1 << cpu_count) - 1,
        "Primera mitad": (1 << max(1, cpu_count // 2)) - 1,
        "Segunda mitad": ((1 << cpu_count) - 1) ^ ((1 << max(1, cpu_count // 2)) - 1) or 1,
        "Núcleos pares (sin HT)": sum(1 << i for i in range(0, cpu_count, 2)),
    }
    aff_var = tk.StringVar(value="Todos los núcleos")
    ttk.Combobox(bar_cpu, textvariable=aff_var, state="readonly", width=22, style="Dark.TCombobox", values=list(aff_presets.keys())).pack(side="left", padx=(0, 10))

    def apply_cpu_rule(save_persistent):
        sel = tv_cpu.selection()
        if not sel:
            messagebox.showinfo("Sin selección", "Selecciona un proceso de la lista.")
            return
        pname = sel[0]
        if pname in PROTECTED_PROCS:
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
            status_bar.finish(True, f"Regla persistente guardada: {pname} -> {prio} / {aff_lbl}")
        else:
            status_bar.finish(ok_cnt > 0, f"Aplicado a {pname} ({ok_cnt} instancia(s))" if ok_cnt else f"No se pudo modificar {pname} (requiere Admin)")

    def remove_cpu_rule():
        sel = tv_cpu.selection()
        if sel and sel[0] in cfg["cpu_rules"]:
            del cfg["cpu_rules"][sel[0]]
            save_deter_config(base_dir, cfg)
            status_bar.finish(True, f"Regla persistente eliminada para {sel[0]}")

    make_btn(bar_cpu, "Aplicar ahora", lambda: apply_cpu_rule(False), "neutral", 10, 4, 9).pack(side="left", padx=(0, 6))
    make_btn(bar_cpu, "Guardar regla persistente", lambda: apply_cpu_rule(True), "primary", 12, 4, 9).pack(side="left", padx=(0, 6))
    make_btn(bar_cpu, "Quitar regla", remove_cpu_rule, "danger", 10, 4, 9).pack(side="right")

    # ==================== SUB-VISTA 2: GAME BOOSTER ====================
    f_gb = sub_frames["game"]
    top_gb = tk.Frame(f_gb, bg=SURFACE, highlightbackground=BORDER, highlightthickness=1, padx=12, pady=10)
    top_gb.pack(fill="x", padx=12, pady=(10, 8))

    def toggle_gb_auto():
        cfg["game_boost_on"] = not cfg["game_boost_on"]
        save_deter_config(base_dir, cfg)
        btn_gb_auto.config(
            text="Game Booster Auto: ON" if cfg["game_boost_on"] else "Game Booster Auto: OFF",
            bg="#132620" if cfg["game_boost_on"] else ELEVATED,
            fg=OK if cfg["game_boost_on"] else TEXT,
        )

    btn_gb_auto = make_btn(top_gb, "Game Booster Auto: ON" if cfg["game_boost_on"] else "Game Booster Auto: OFF", toggle_gb_auto, "neutral", 12, 5, 9)
    if cfg["game_boost_on"]:
        btn_gb_auto.config(bg="#132620", fg=OK)
    btn_gb_auto.pack(side="left", padx=(0, 8))

    def activate_boost(reason_name):
        if state["gb_active"]:
            return
        state["gb_prev_guid"] = _get_active_power_guid()
        target_guid = _get_ultimate_or_high_guid()
        run_cmd_silent(["powercfg", "/setactive", target_guid])
        state["gb_active"] = True
        state["gb_game"] = reason_name
        append_log("Game Booster", f"Activado ({reason_name}) · Plan energía: {target_guid}")
        root.after(0, lambda: lbl_gb_state.config(text=f"BOOST ACTIVO · {reason_name}", bg="#132620", fg=OK))

    def deactivate_boost():
        if not state["gb_active"]:
            return
        prev = state["gb_prev_guid"] or BALANCED_GUID
        run_cmd_silent(["powercfg", "/setactive", prev])
        state["gb_active"] = False
        state["gb_manual"] = False
        state["gb_game"] = ""
        append_log("Game Booster", f"Desactivado · Plan restaurado: {prev}")
        root.after(0, lambda: lbl_gb_state.config(text="Inactivo · Esperando juego", bg=ELEVATED, fg=MUTED))

    def toggle_manual_boost():
        if state["gb_active"]:
            threading.Thread(target=deactivate_boost, daemon=True).start()
            btn_gb_man.config(text="Activar boost manual")
        else:
            state["gb_manual"] = True
            threading.Thread(target=lambda: activate_boost("Manual"), daemon=True).start()
            btn_gb_man.config(text="Desactivar boost")

    btn_gb_man = make_btn(top_gb, "Activar boost manual", toggle_manual_boost, "primary", 12, 5, 9)
    btn_gb_man.pack(side="left")
    lbl_gb_state = tk.Label(top_gb, text="Inactivo · Esperando juego", bg=ELEVATED, fg=MUTED, font=("Consolas", 9), padx=10, pady=4)
    lbl_gb_state.pack(side="right")

    info_gb = tk.Label(
        f_gb,
        text="Cuando se detecta un juego de la lista: cambia el plan de energía a Alto/Máximo Rendimiento, sube su prioridad a High y restaura el plan anterior al cerrar el juego.",
        bg=BG, fg=MUTED, font=("Segoe UI", 9), anchor="w", justify="left",
    )
    info_gb.pack(fill="x", padx=14, pady=(0, 8))

    gb_wrap = tk.Frame(f_gb, bg=BG, highlightbackground=BORDER, highlightthickness=1)
    gb_wrap.pack(fill="both", expand=True, padx=12, pady=(0, 8))
    tv_gb = ttk.Treeview(gb_wrap, columns=("exe", "status"), show="headings", style="Dark.Treeview")
    tv_gb.heading("exe", text="Ejecutable vigilado (sin .exe)")
    tv_gb.heading("status", text="Estado actual")
    tv_gb.column("exe", width=360, anchor="w")
    tv_gb.column("status", width=220, anchor="w")
    tv_gb.pack(fill="both", expand=True)
    tv_gb.tag_configure("run", background="#132620", foreground=OK)
    tv_gb.tag_configure("idle", background=BG, foreground=MUTED)

    def refresh_gb_list(procs=None):
        procs = procs if procs is not None else get_all_processes()
        tv_gb.delete(*tv_gb.get_children())
        for ex in sorted(set(cfg.get("game_exes", []))):
            running = ex.lower() in procs
            tv_gb.insert("", "end", iid=ex, values=(ex, "EN EJECUCIÓN (Boost)" if running else "Detenido"), tags=("run" if running else "idle",))

    bar_gb = tk.Frame(f_gb, bg=SURFACE, highlightbackground=BORDER, highlightthickness=1, padx=12, pady=8)
    bar_gb.pack(fill="x", padx=12, pady=(0, 8))
    tk.Label(bar_gb, text="Añadir proceso de juego", bg=SURFACE, fg=MUTED, font=("Segoe UI", 9)).pack(side="left", padx=(0, 6))
    new_game_var = tk.StringVar()
    tk.Entry(bar_gb, textvariable=new_game_var, bg=BG, fg=TEXT, insertbackground=TEXT, relief="flat", width=26, font=("Segoe UI", 9), highlightbackground=BORDER, highlightthickness=1).pack(side="left", ipady=4, padx=(0, 8))

    def add_game():
        nm = new_game_var.get().strip().lower().removesuffix(".exe")
        if not nm:
            return
        if nm not in cfg["game_exes"]:
            cfg["game_exes"].append(nm)
            save_deter_config(base_dir, cfg)
        new_game_var.set("")
        refresh_gb_list()

    def del_game():
        sel = tv_gb.selection()
        if sel and sel[0] in cfg["game_exes"]:
            cfg["game_exes"].remove(sel[0])
            save_deter_config(base_dir, cfg)
            refresh_gb_list()

    def add_custom_game_folder():
        folder = filedialog.askdirectory(title="Seleccionar carpeta de librería de Steam o de juegos")
        if not folder:
            return
        norm = os.path.normpath(folder)
        if norm not in cfg.setdefault("steam_extra_dirs", []):
            cfg["steam_extra_dirs"].append(norm)
            save_deter_config(base_dir, cfg)
        import_steam_games(interactive=True)

    def import_steam_games(interactive=True):
        if interactive:
            status_bar.start("Buscando librerías de Steam y juegos instalados")

        def worker():
            exes, libs, err = scan_steam_games(cfg.get("steam_extra_dirs", []))

            def _ui():
                if not parent.winfo_exists():
                    return
                if err or not exes:
                    if interactive:
                        status_bar.finish(False, err or "No se detectaron juegos")
                        if messagebox.askyesno(
                            "Carpeta de Steam no encontrada",
                            f"{err or 'No se encontraron juegos en las librerías detectadas.'}\n\n"
                            "¿Quieres seleccionar manualmente tu carpeta de Steam (o cualquier carpeta donde tengas juegos instalados)?",
                        ):
                            add_custom_game_folder()
                    return
                added = 0
                for ex in exes:
                    if ex not in cfg["game_exes"]:
                        cfg["game_exes"].append(ex)
                        added += 1
                if added:
                    save_deter_config(base_dir, cfg)
                    refresh_gb_list()
                if interactive:
                    status_bar.finish(True, f"Steam · {len(libs)} librería(s), {len(exes)} juegos detectados ({added} nuevos)")
                elif added:
                    append_log("Game Booster (Steam)", f"Importados {added} juegos desde {len(libs)} librería(s) de Steam.")

            root.after(0, _ui)

        threading.Thread(target=worker, daemon=True).start()

    make_btn(bar_gb, "Añadir", add_game, "neutral", 10, 4, 9).pack(side="left", padx=(0, 6))
    make_btn(bar_gb, "Detectar juegos de Steam", lambda: import_steam_games(True), "neutral", 10, 4, 9).pack(side="left", padx=(0, 6))
    make_btn(bar_gb, "Añadir carpeta", add_custom_game_folder, "neutral", 10, 4, 9).pack(side="left")
    make_btn(bar_gb, "Quitar seleccionado", del_game, "danger", 10, 4, 9).pack(side="right")

    # ==================== SUB-VISTA 3: APP SLEEP / FREEZER ====================
    f_sl = sub_frames["sleep"]
    top_sl = tk.Frame(f_sl, bg=SURFACE, highlightbackground=BORDER, highlightthickness=1, padx=12, pady=8)
    top_sl.pack(fill="x", padx=12, pady=(10, 8))

    def toggle_auto_sleep():
        cfg["sleep_auto_on"] = not cfg["sleep_auto_on"]
        save_deter_config(base_dir, cfg)
        btn_sl_auto.config(
            text="Auto-Sleep sin foco: ON" if cfg["sleep_auto_on"] else "Auto-Sleep sin foco: OFF",
            bg="#132620" if cfg["sleep_auto_on"] else ELEVATED,
            fg=OK if cfg["sleep_auto_on"] else TEXT,
        )

    btn_sl_auto = make_btn(top_sl, "Auto-Sleep sin foco: ON" if cfg["sleep_auto_on"] else "Auto-Sleep sin foco: OFF", toggle_auto_sleep, "neutral", 12, 4, 9)
    if cfg["sleep_auto_on"]:
        btn_sl_auto.config(bg="#132620", fg=OK)
    btn_sl_auto.pack(side="left")
    lbl_sl_info = tk.Label(top_sl, text="0 procesos congelados (0% CPU)", bg=ELEVATED, fg=MUTED, font=("Consolas", 9), padx=10, pady=3)
    lbl_sl_info.pack(side="right")

    sl_wrap = tk.Frame(f_sl, bg=BG, highlightbackground=BORDER, highlightthickness=1)
    sl_wrap.pack(fill="both", expand=True, padx=12, pady=(0, 8))
    tv_sl = ttk.Treeview(sl_wrap, columns=("proc", "cnt", "state", "auto"), show="headings", style="Dark.Treeview")
    for cid, h, w, anc in [
        ("proc", "Proceso", 260, "w"),
        ("cnt", "Instancias", 90, "center"),
        ("state", "Estado", 180, "w"),
        ("auto", "Auto-Sleep sin foco", 160, "center"),
    ]:
        tv_sl.heading(cid, text=h)
        tv_sl.column(cid, width=w, anchor=anc)
    vsb_s = ttk.Scrollbar(sl_wrap, orient="vertical", command=tv_sl.yview, style="Dark.Vertical.TScrollbar")
    tv_sl.configure(yscrollcommand=vsb_s.set)
    tv_sl.pack(side="left", fill="both", expand=True)
    vsb_s.pack(side="right", fill="y")
    tv_sl.tag_configure("e", background=BG, foreground=MUTED)
    tv_sl.tag_configure("o", background=ZEBRA_ALT, foreground=MUTED)
    tv_sl.tag_configure("frozen", background="#142033", foreground="#60A5FA")

    def freeze_selected():
        sel = tv_sl.selection()
        if not sel:
            return
        pname = sel[0]
        if pname in PROTECTED_PROCS:
            messagebox.showwarning("Protegido", f"'{pname}' no puede congelarse.")
            return
        ok = 0
        for pid in get_all_processes().get(pname, []):
            if pid != my_pid and suspend_process(pid):
                state["frozen_pids"].add(pid)
                ok += 1
        if ok:
            state["frozen_names"].add(pname)
            status_bar.finish(True, f"{pname} congelado ({ok} instancia(s), 0% CPU)")
        else:
            status_bar.finish(False, f"No se pudo congelar {pname} (requiere Admin)")

    def resume_selected():
        sel = tv_sl.selection()
        if not sel:
            return
        pname = sel[0]
        ok = 0
        for pid in get_all_processes().get(pname, []):
            if resume_process(pid):
                state["frozen_pids"].discard(pid)
                ok += 1
        state["frozen_names"].discard(pname)
        status_bar.finish(ok > 0, f"{pname} reanudado ({ok} instancia(s))")

    def resume_all_frozen():
        for pid in list(state["frozen_pids"]):
            resume_process(pid)
        state["frozen_pids"].clear()
        state["frozen_names"].clear()

    def toggle_proc_autosleep():
        sel = tv_sl.selection()
        if not sel:
            return
        pname = sel[0]
        if pname in PROTECTED_PROCS:
            return
        if pname in cfg["sleep_apps"]:
            cfg["sleep_apps"].remove(pname)
            for pid in get_all_processes().get(pname, []):
                if pid in state["frozen_pids"]:
                    resume_process(pid)
                    state["frozen_pids"].discard(pid)
            state["frozen_names"].discard(pname)
        else:
            cfg["sleep_apps"].append(pname)
        save_deter_config(base_dir, cfg)

    bar_sl = tk.Frame(f_sl, bg=SURFACE, highlightbackground=BORDER, highlightthickness=1, padx=12, pady=8)
    bar_sl.pack(fill="x", padx=12, pady=(0, 8))
    make_btn(bar_sl, "Congelar ahora (Sleep)", freeze_selected, "primary", 12, 4, 9).pack(side="left", padx=(0, 6))
    make_btn(bar_sl, "Reanudar", resume_selected, "neutral", 10, 4, 9).pack(side="left", padx=(0, 6))
    make_btn(bar_sl, "Alternar Auto-Sleep", toggle_proc_autosleep, "neutral", 10, 4, 9).pack(side="left")
    make_btn(bar_sl, "Reanudar todos", lambda: (resume_all_frozen(), status_bar.finish(True, "Todos los procesos reanudados")), "danger", 10, 4, 9).pack(side="right")

    # ==================== MOTOR EN SEGUNDO PLANO (2s) ====================
    def engine_loop():
        while not state["closing"]:
            try:
                now = time.monotonic()
                procs = get_all_processes()
                fg_pid = get_foreground_pid()
                thr = cfg.get("probalance_threshold", 65)

                # 1. Aplicar reglas persistentes de prioridad/afinidad
                for rname, rmeta in list(cfg.get("cpu_rules", {}).items()):
                    for pid in procs.get(rname, []):
                        if rmeta.get("priority"):
                            set_process_priority(pid, rmeta["priority"])
                        if rmeta.get("affinity"):
                            set_process_affinity(pid, rmeta["affinity"])

                # 2. Calcular CPU% + ProBalance
                new_pct = {}
                alive_pids = set()
                for pname, pids in procs.items():
                    p_sum = 0.0
                    for pid in pids:
                        alive_pids.add(pid)
                        if pid in (0, my_pid):
                            continue
                        ct = get_process_cpu_times(pid)
                        if ct is None:
                            continue
                        prev = state["prev_cpu"].get(pid)
                        state["prev_cpu"][pid] = (ct, now)
                        if prev and (now - prev[1]) > 0.2:
                            pct = ((ct - prev[0]) / ((now - prev[1]) * cpu_count)) * 100.0
                            p_sum += max(0.0, min(100.0, pct))
                            if cfg.get("probalance_on") and pname not in PROTECTED_PROCS and pname not in cfg.get("cpu_rules", {}):
                                if pct >= thr and pid != fg_pid and pid not in state["pb_restrained"]:
                                    if set_process_priority(pid, "BelowNormal"):
                                        state["pb_restrained"][pid] = pname
                                elif pct < thr * 0.5 and pid in state["pb_restrained"]:
                                    set_process_priority(pid, "Normal")
                                    state["pb_restrained"].pop(pid, None)
                    new_pct[pname] = round(p_sum, 1)
                state["cpu_pct"] = new_pct
                for dead in list(state["prev_cpu"]):
                    if dead not in alive_pids:
                        state["prev_cpu"].pop(dead, None)
                        state["pb_restrained"].pop(dead, None)
                        state["frozen_pids"].discard(dead)

                # 3. Game Booster automático
                if cfg.get("game_boost_on"):
                    found_game = next((g for g in cfg.get("game_exes", []) if g.lower() in procs), None)
                    if found_game:
                        if not state["gb_active"]:
                            activate_boost(found_game)
                        for pid in procs.get(found_game.lower(), []):
                            set_process_priority(pid, "High")
                    elif state["gb_active"] and not state["gb_manual"]:
                        deactivate_boost()

                # 4. Auto-Sleep al perder foco
                if cfg.get("sleep_auto_on"):
                    for aname in list(cfg.get("sleep_apps", [])):
                        pids = procs.get(aname, [])
                        if not pids:
                            continue
                        if fg_pid in pids:
                            for pid in pids:
                                if pid in state["frozen_pids"]:
                                    resume_process(pid)
                                    state["frozen_pids"].discard(pid)
                            state["frozen_names"].discard(aname)
                        else:
                            for pid in pids:
                                if pid != my_pid and pid not in state["frozen_pids"] and suspend_process(pid):
                                    state["frozen_pids"].add(pid)
                                    state["frozen_names"].add(aname)

                # 5. Actualizar UI solo si la pestaña Rendimiento está visible
                if is_tab_active() and not state["closing"]:
                    root.after(0, lambda p=procs: render_ui(p))
            except OSError:
                pass
            for _ in range(20):
                if state["closing"]:
                    break
                time.sleep(0.1)

    def render_ui(procs):
        if state["closing"] or not parent.winfo_exists():
            return
        if state["sub"] == "cpu":
            sel = tv_cpu.selection()
            tv_cpu.delete(*tv_cpu.get_children())
            rows = sorted(procs.items(), key=lambda kv: (-state["cpu_pct"].get(kv[0], 0.0), kv[0]))[:45]
            for idx, (pname, pids) in enumerate(rows):
                prio = get_process_priority(pids[0]) if pids else "N/A"
                rmeta = cfg.get("cpu_rules", {}).get(pname)
                rtxt = f"{rmeta['priority']} · {rmeta.get('affinity_label', '')}" if rmeta else "-"
                pb_on = any(pid in state["pb_restrained"] for pid in pids)
                tag = "pb" if pb_on else ("rule" if rmeta else ("e" if idx % 2 == 0 else "o"))
                tv_cpu.insert("", "end", iid=pname, values=(pname, len(pids), f"{state['cpu_pct'].get(pname, 0.0):.1f}%", prio, rtxt, "Limitado (BelowNormal)" if pb_on else "-"), tags=(tag,))
            if sel and tv_cpu.exists(sel[0]):
                tv_cpu.selection_set(sel[0])
            lbl_pb_stat.config(text=f"{cpu_count} hilos lógicos · {len(state['pb_restrained'])} limitados")
        elif state["sub"] == "game":
            refresh_gb_list(procs)
        elif state["sub"] == "sleep":
            sel = tv_sl.selection()
            tv_sl.delete(*tv_sl.get_children())
            rows = sorted([(k, v) for k, v in procs.items() if k not in PROTECTED_PROCS], key=lambda kv: (kv[0] not in state["frozen_names"], kv[0] not in cfg["sleep_apps"], kv[0]))[:50]
            for idx, (pname, pids) in enumerate(rows):
                is_fr = pname in state["frozen_names"] or any(p in state["frozen_pids"] for p in pids)
                is_auto = pname in cfg.get("sleep_apps", [])
                tag = "frozen" if is_fr else ("e" if idx % 2 == 0 else "o")
                tv_sl.insert("", "end", iid=pname, values=(pname, len(pids), "CONGELADO (0% CPU)" if is_fr else "Activo", "Sí" if is_auto else "-"), tags=(tag,))
            if sel and tv_sl.exists(sel[0]):
                tv_sl.selection_set(sel[0])
            lbl_sl_info.config(text=f"{len(state['frozen_pids'])} procesos congelados (0% CPU)")

    def shutdown():
        state["closing"] = True
        resume_all_frozen()
        if state["gb_active"]:
            deactivate_boost()

    switch_sub("cpu")
    refresh_gb_list()
    import_steam_games(interactive=False)
    threading.Thread(target=engine_loop, daemon=True).start()
    return shutdown
