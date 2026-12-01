import hashlib
import os
import re
import subprocess
import threading
import tkinter as tk
from collections import defaultdict
from tkinter import filedialog, messagebox, ttk

from panels import (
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
    format_bytes,
    get_installed_win32_programs,
    run_ps_elevated,
    scan_program_leftovers,
)


def _open_leftovers_dialog(root, base_dir, status_bar, prog_name, dirs, regs):
    win = tk.Toplevel(root)
    win.title(f"Limpieza de restos · {prog_name}")
    win.geometry("760x480")
    win.minsize(640, 380)
    win.configure(bg=BG)

    top = tk.Frame(win, bg=SURFACE, highlightbackground=BORDER, highlightthickness=1, padx=12, pady=10)
    top.pack(fill="x", padx=12, pady=(12, 8))
    tk.Label(top, text=f"Restos detectados para: {prog_name}", bg=SURFACE, fg=TEXT, font=("Segoe UI", 10, "bold")).pack(side="left")
    tk.Label(top, text=f"{len(dirs)} carpetas · {len(regs)} claves", bg=ELEVATED, fg=WARN, font=("Consolas", 9), padx=8, pady=2).pack(side="right")

    wrap = tk.Frame(win, bg=BG, highlightbackground=BORDER, highlightthickness=1)
    wrap.pack(fill="both", expand=True, padx=12, pady=(0, 8))
    tv = ttk.Treeview(wrap, columns=("kind", "path"), show="headings", style="Dark.Treeview", selectmode="extended")
    tv.heading("kind", text="Tipo")
    tv.heading("path", text="Ruta / Clave de Registro")
    tv.column("kind", width=110, anchor="center")
    tv.column("path", width=590, anchor="w")
    vsb = ttk.Scrollbar(wrap, orient="vertical", command=tv.yview, style="Dark.Vertical.TScrollbar")
    tv.configure(yscrollcommand=vsb.set)
    tv.pack(side="left", fill="both", expand=True)
    vsb.pack(side="right", fill="y")

    meta = {}
    for idx, d in enumerate(dirs):
        iid = f"d_{idx}"
        meta[iid] = ("dir", d)
        tv.insert("", "end", iid=iid, values=("Carpeta", d))
    for idx, r in enumerate(regs):
        iid = f"r_{idx}"
        meta[iid] = ("reg", r)
        tv.insert("", "end", iid=iid, values=("Registro", r))
    if meta:
        tv.selection_set(list(meta.keys()))

    def wipe_selected():
        sel = tv.selection()
        if not sel:
            messagebox.showinfo("Sin selección", "Selecciona los restos que deseas eliminar.")
            return
        if not messagebox.askyesno("Confirmar eliminación", f"¿Eliminar permanentemente {len(sel)} resto(s) seleccionados?"):
            return
        cmds = []
        for iid in sel:
            kind, path = meta[iid]
            pe = path.replace("'", "''")
            if kind == "dir":
                cmds.append(f"Remove-Item -LiteralPath '{pe}' -Recurse -Force -ErrorAction SilentlyContinue; Write-Output '[OK] Carpeta borrada: {pe}'")
            else:
                cmds.append(f"reg.exe delete '{pe}' /f 2>$null | Out-Null; Write-Output '[OK] Clave borrada: {pe}'")
        status_bar.start(f"Eliminando {len(sel)} resto(s) de {prog_name}")
        run_ps_elevated(
            "\n".join(cmds), visible=False, cwd=base_dir,
            on_done=lambda ok, _l: root.after(0, lambda: (status_bar.finish(ok, "Restos eliminados" if ok else "Error al eliminar restos"), win.winfo_exists() and win.destroy())),
        )

    bar = tk.Frame(win, bg=BG)
    bar.pack(fill="x", padx=12, pady=(0, 12))
    make_btn(bar, "Seleccionar todos", lambda: tv.selection_set(tv.get_children()), "neutral", 10, 4, 9).pack(side="left", padx=(0, 6))
    make_btn(bar, "Cerrar", win.destroy, "neutral", 10, 4, 9).pack(side="left")
    make_btn(bar, "Eliminar restos seleccionados", wipe_selected, "danger", 12, 4, 9).pack(side="right")


def build_win32_uninstaller_view(parent, root, base_dir, status_bar):
    """Monitor de programas Win32/MSI instalados + desinstalador con limpieza de restos."""
    top = tk.Frame(parent, bg=SURFACE, highlightbackground=BORDER, highlightthickness=1, padx=12, pady=8)
    top.pack(fill="x", padx=12, pady=(10, 8))
    tk.Label(top, text="Buscar", bg=SURFACE, fg=MUTED, font=("Segoe UI", 9)).pack(side="left", padx=(0, 6))
    q_var = tk.StringVar()
    tk.Entry(top, textvariable=q_var, bg=BG, fg=TEXT, insertbackground=TEXT, relief="flat", width=26, font=("Segoe UI", 9), highlightbackground=BORDER, highlightthickness=1).pack(side="left", ipady=4)
    lbl_cnt = tk.Label(top, text="Sin escanear", bg=ELEVATED, fg=MUTED, font=("Consolas", 9), padx=10, pady=3)
    lbl_cnt.pack(side="right")

    wrap = tk.Frame(parent, bg=BG, highlightbackground=BORDER, highlightthickness=1)
    wrap.pack(fill="both", expand=True, padx=12, pady=(0, 8))
    tv = ttk.Treeview(wrap, columns=("name", "ver", "pub", "date"), show="headings", style="Dark.Treeview")
    for cid, h, w, anc in [
        ("name", "Programa instalado", 330, "w"),
        ("ver", "Versión", 120, "center"),
        ("pub", "Editor", 240, "w"),
        ("date", "Fecha", 100, "center"),
    ]:
        tv.heading(cid, text=h)
        tv.column(cid, width=w, anchor=anc)
    vsb = ttk.Scrollbar(wrap, orient="vertical", command=tv.yview, style="Dark.Vertical.TScrollbar")
    tv.configure(yscrollcommand=vsb.set)
    tv.pack(side="left", fill="both", expand=True)
    vsb.pack(side="right", fill="y")
    tv.tag_configure("e", background=BG, foreground=MUTED)
    tv.tag_configure("o", background=ZEBRA_ALT, foreground=MUTED)

    progs, prog_map = [], {}

    def render(*_):
        q = q_var.get().strip().lower()
        tv.delete(*tv.get_children())
        prog_map.clear()
        shown = 0
        for p in progs:
            if q and q not in f"{p['name']} {p['publisher']}".lower():
                continue
            iid = f"p_{shown}"
            prog_map[iid] = p
            tv.insert("", "end", iid=iid, values=(p["name"], p["version"], p["publisher"], p["date"]), tags=("e" if shown % 2 == 0 else "o",))
            shown += 1
        lbl_cnt.config(text=f"{shown} / {len(progs)} programas")

    q_var.trace_add("write", render)

    def scan():
        status_bar.start("Leyendo programas Win32 instalados")

        def worker():
            res = get_installed_win32_programs()

            def _ui():
                if parent.winfo_exists():
                    progs[:] = res
                    render()
                status_bar.finish(True, f"Programas Win32 · {len(res)} instalados")

            root.after(0, _ui)

        threading.Thread(target=worker, daemon=True).start()

    def scan_leftovers_only():
        sel = tv.selection()
        if not sel or sel[0] not in prog_map:
            messagebox.showinfo("Sin selección", "Selecciona un programa de la lista.")
            return
        p = prog_map[sel[0]]
        dirs, regs = scan_program_leftovers(p["name"], p["publisher"], p["install_loc"])
        if not dirs and not regs:
            messagebox.showinfo("Sin restos", f"No se detectaron carpetas ni claves sobrantes para '{p['name']}'.")
            return
        _open_leftovers_dialog(root, base_dir, status_bar, p["name"], dirs, regs)

    def uninstall_and_clean():
        sel = tv.selection()
        if not sel or sel[0] not in prog_map:
            messagebox.showinfo("Sin selección", "Selecciona un programa para desinstalar.")
            return
        p = prog_map[sel[0]]
        if not messagebox.askyesno("Desinstalar programa", f"¿Ejecutar el desinstalador de '{p['name']}' y buscar restos al finalizar?"):
            return
        cmd = p["uninstall"]
        if cmd.lower().startswith("msiexec"):
            cmd = re.sub(r"(?i)/I", "/X", cmd, count=1)
        status_bar.start(f"Desinstalando {p['name']}")
        ps = f"Write-Output 'Ejecutando desinstalador...'; Start-Process -FilePath 'cmd.exe' -ArgumentList '/c {cmd.replace(chr(39), chr(39)*2)}' -Wait"

        def _done(ok, _log):
            dirs, regs = scan_program_leftovers(p["name"], p["publisher"], p["install_loc"])

            def _ui():
                status_bar.finish(ok, f"{p['name']} · {len(dirs)} carpetas y {len(regs)} claves encontradas")
                if parent.winfo_exists():
                    scan()
                    if dirs or regs:
                        _open_leftovers_dialog(root, base_dir, status_bar, p["name"], dirs, regs)

            root.after(0, _ui)

        run_ps_elevated(ps, visible=False, cwd=base_dir, on_done=_done)

    bar = tk.Frame(parent, bg=SURFACE, highlightbackground=BORDER, highlightthickness=1, padx=12, pady=8)
    bar.pack(fill="x", padx=12, pady=(0, 8))
    make_btn(bar, "Actualizar lista", scan, "neutral", 10, 4, 9).pack(side="left", padx=(0, 6))
    make_btn(bar, "Escanear restos", scan_leftovers_only, "neutral", 10, 4, 9).pack(side="left")
    make_btn(bar, "Desinstalar + Limpiar restos", uninstall_and_clean, "danger", 12, 4, 9).pack(side="right")
    return scan


def build_winget_updater_view(parent, root, base_dir, status_bar):
    """Actualizador masivo de apps mediante Winget."""
    top = tk.Frame(parent, bg=SURFACE, highlightbackground=BORDER, highlightthickness=1, padx=12, pady=8)
    top.pack(fill="x", padx=12, pady=(10, 8))
    tk.Label(top, text="Actualizador masivo de software vía Winget (gratuito, sin suscripción)", bg=SURFACE, fg=MUTED, font=("Segoe UI", 9)).pack(side="left")
    lbl_cnt = tk.Label(top, text="Sin escanear", bg=ELEVATED, fg=MUTED, font=("Consolas", 9), padx=10, pady=3)
    lbl_cnt.pack(side="right")

    wrap = tk.Frame(parent, bg=BG, highlightbackground=BORDER, highlightthickness=1)
    wrap.pack(fill="both", expand=True, padx=12, pady=(0, 8))
    tv = ttk.Treeview(wrap, columns=("name", "id", "cur", "avail"), show="headings", style="Dark.Treeview", selectmode="extended")
    for cid, h, w, anc in [
        ("name", "Aplicación", 270, "w"),
        ("id", "ID Winget", 260, "w"),
        ("cur", "Instalada", 130, "center"),
        ("avail", "Disponible", 130, "center"),
    ]:
        tv.heading(cid, text=h)
        tv.column(cid, width=w, anchor=anc)
    vsb = ttk.Scrollbar(wrap, orient="vertical", command=tv.yview, style="Dark.Vertical.TScrollbar")
    tv.configure(yscrollcommand=vsb.set)
    tv.pack(side="left", fill="both", expand=True)
    vsb.pack(side="right", fill="y")
    tv.tag_configure("e", background=BG, foreground=TEXT)
    tv.tag_configure("o", background=ZEBRA_ALT, foreground=TEXT)

    id_map = {}

    def scan_winget():
        status_bar.start("Buscando actualizaciones con Winget")

        def worker():
            rows = []
            try:
                cp = subprocess.run(
                    ["winget.exe", "upgrade", "--accept-source-agreements"],
                    check=False, capture_output=True, text=True, encoding="utf-8", errors="replace",
                    timeout=35, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
                lines = cp.stdout.splitlines()
                sep_idx = next((i for i, ln in enumerate(lines) if set(ln.strip()) == {"-"} and len(ln.strip()) >= 20), -1)
                if sep_idx > 0:
                    for ln in lines[sep_idx + 1:]:
                        if not ln.strip() or "actualizaciones disponibles" in ln.lower() or "upgrades available" in ln.lower():
                            continue
                        parts = re.split(r"\s{2,}", ln.strip())
                        if len(parts) >= 4 and "." in parts[1]:
                            rows.append((parts[0], parts[1], parts[2], parts[3]))
            except (OSError, subprocess.SubprocessError):
                rows = []

            def _ui():
                if not parent.winfo_exists():
                    return
                tv.delete(*tv.get_children())
                id_map.clear()
                for idx, (nm, wid, cur, av) in enumerate(rows):
                    iid = f"w_{idx}"
                    id_map[iid] = (nm, wid)
                    tv.insert("", "end", iid=iid, values=(nm, wid, cur, av), tags=("e" if idx % 2 == 0 else "o",))
                lbl_cnt.config(text=f"{len(rows)} actualizaciones", fg=WARN if rows else OK)
                status_bar.finish(True, f"Winget · {len(rows)} actualización(es) disponibles")

            root.after(0, _ui)

        threading.Thread(target=worker, daemon=True).start()

    def upgrade_selected():
        sel = tv.selection()
        if not sel:
            messagebox.showinfo("Sin selección", "Selecciona una o varias aplicaciones (Ctrl/Shift+clic).")
            return
        cmds = []
        for iid in sel:
            nm, wid = id_map[iid]
            we = wid.replace("'", "''")
            cmds.append(f"Write-Output 'Actualizando: {nm.replace(chr(39), chr(39)*2)}'; winget.exe upgrade --id '{we}' --exact --silent --accept-package-agreements --accept-source-agreements")
        status_bar.start(f"Actualizando {len(sel)} aplicación(es)")
        run_ps_elevated(
            "\n".join(cmds), visible=False, cwd=base_dir,
            on_done=lambda ok, _l: root.after(0, lambda: (status_bar.finish(ok, "Actualización completada" if ok else "Finalizado con avisos"), parent.winfo_exists() and scan_winget())),
            on_progress=lambda ln: root.after(0, lambda: status_bar.update_detail(ln)),
        )

    bar = tk.Frame(parent, bg=SURFACE, highlightbackground=BORDER, highlightthickness=1, padx=12, pady=8)
    bar.pack(fill="x", padx=12, pady=(0, 8))
    make_btn(bar, "Buscar actualizaciones", scan_winget, "neutral", 10, 4, 9).pack(side="left", padx=(0, 6))
    make_btn(bar, "Seleccionar todas", lambda: tv.selection_set(tv.get_children()), "neutral", 10, 4, 9).pack(side="left")
    make_btn(bar, "Actualizar seleccionadas", upgrade_selected, "primary", 14, 4, 9).pack(side="right")
    return scan_winget


def build_deep_cleaner_views(tab_large, tab_dups, tab_winsxs, root, base_dir, status_bar):
    """Añade las 3 vistas avanzadas dentro del panel de Limpieza: Grandes, Duplicados SHA-256 y WinSxS."""
    # --- 1. ARCHIVOS GRANDES ---
    top_l = tk.Frame(tab_large, bg=SURFACE, highlightbackground=BORDER, highlightthickness=1, padx=10, pady=8)
    top_l.pack(fill="x", padx=12, pady=(8, 8))
    l_dir = tk.StringVar(value=os.path.expanduser("~"))
    l_mb = tk.StringVar(value="100")
    tk.Label(top_l, text="Carpeta", bg=SURFACE, fg=MUTED, font=("Segoe UI", 9)).pack(side="left", padx=(0, 6))
    tk.Entry(top_l, textvariable=l_dir, bg=BG, fg=TEXT, insertbackground=TEXT, relief="flat", width=34, font=("Segoe UI", 9), highlightbackground=BORDER, highlightthickness=1).pack(side="left", ipady=3, padx=(0, 6))
    make_btn(top_l, "...", lambda: (d := filedialog.askdirectory()) and l_dir.set(d), "neutral", 6, 3, 9).pack(side="left", padx=(0, 10))
    tk.Label(top_l, text="Mín. MB", bg=SURFACE, fg=MUTED, font=("Segoe UI", 9)).pack(side="left", padx=(0, 4))
    tk.Spinbox(top_l, from_=10, to=10000, textvariable=l_mb, width=5, bg=BG, fg=TEXT, buttonbackground=ELEVATED, relief="flat", font=("Consolas", 9), highlightbackground=BORDER, highlightthickness=1).pack(side="left")

    wrap_l = tk.Frame(tab_large, bg=BG, highlightbackground=BORDER, highlightthickness=1)
    wrap_l.pack(fill="both", expand=True, padx=12, pady=(0, 8))
    tv_l = ttk.Treeview(wrap_l, columns=("size", "path"), show="headings", style="Dark.Treeview", selectmode="extended")
    tv_l.heading("size", text="Tamaño")
    tv_l.heading("path", text="Ruta del archivo")
    tv_l.column("size", width=110, anchor="e")
    tv_l.column("path", width=620, anchor="w")
    vsb_l = ttk.Scrollbar(wrap_l, orient="vertical", command=tv_l.yview, style="Dark.Vertical.TScrollbar")
    tv_l.configure(yscrollcommand=vsb_l.set)
    tv_l.pack(side="left", fill="both", expand=True)
    vsb_l.pack(side="right", fill="y")
    l_paths = {}

    def scan_large():
        folder = l_dir.get().strip()
        if not os.path.isdir(folder):
            return
        try:
            min_b = max(1, int(l_mb.get().strip())) * 1024 * 1024
        except ValueError:
            min_b = 100 * 1024 * 1024
        status_bar.start(f"Buscando archivos > {min_b // (1024*1024)} MB")

        def worker():
            found = []
            for rdir, _ds, files in os.walk(folder):
                for fn in files:
                    fp = os.path.join(rdir, fn)
                    try:
                        sz = os.path.getsize(fp)
                        if sz >= min_b:
                            found.append((sz, fp))
                    except OSError:
                        pass
            found.sort(key=lambda x: x[0], reverse=True)

            def _ui():
                if not tab_large.winfo_exists():
                    return
                tv_l.delete(*tv_l.get_children())
                l_paths.clear()
                for idx, (sz, fp) in enumerate(found[:250]):
                    iid = f"lg_{idx}"
                    l_paths[iid] = fp
                    tv_l.insert("", "end", iid=iid, values=(format_bytes(sz), fp))
                status_bar.finish(True, f"Archivos grandes · {len(found)} encontrados")

            root.after(0, _ui)

        threading.Thread(target=worker, daemon=True).start()

    def delete_large():
        sel = tv_l.selection()
        if not sel or not messagebox.askyesno("Eliminar", f"¿Eliminar permanentemente {len(sel)} archivo(s)?"):
            return
        removed = 0
        for iid in sel:
            try:
                os.remove(l_paths[iid])
                tv_l.delete(iid)
                removed += 1
            except OSError:
                pass
        status_bar.finish(True, f"Eliminados {removed} archivo(s) grandes")

    bar_l = tk.Frame(tab_large, bg=BG)
    bar_l.pack(fill="x", padx=12, pady=(0, 10))
    make_btn(bar_l, "Escanear archivos grandes", scan_large, "primary", 12, 4, 9).pack(side="left")
    make_btn(bar_l, "Eliminar seleccionados", delete_large, "danger", 12, 4, 9).pack(side="right")

    # --- 2. DUPLICADOS (SHA-256) ---
    top_d = tk.Frame(tab_dups, bg=SURFACE, highlightbackground=BORDER, highlightthickness=1, padx=10, pady=8)
    top_d.pack(fill="x", padx=12, pady=(8, 8))
    d_dir = tk.StringVar(value=os.path.join(os.path.expanduser("~"), "Downloads"))
    tk.Label(top_d, text="Carpeta", bg=SURFACE, fg=MUTED, font=("Segoe UI", 9)).pack(side="left", padx=(0, 6))
    tk.Entry(top_d, textvariable=d_dir, bg=BG, fg=TEXT, insertbackground=TEXT, relief="flat", width=40, font=("Segoe UI", 9), highlightbackground=BORDER, highlightthickness=1).pack(side="left", ipady=3, padx=(0, 6))
    make_btn(top_d, "...", lambda: (d := filedialog.askdirectory()) and d_dir.set(d), "neutral", 6, 3, 9).pack(side="left")

    wrap_d = tk.Frame(tab_dups, bg=BG, highlightbackground=BORDER, highlightthickness=1)
    wrap_d.pack(fill="both", expand=True, padx=12, pady=(0, 8))
    tv_d = ttk.Treeview(wrap_d, columns=("role", "size", "path"), show="headings", style="Dark.Treeview", selectmode="extended")
    tv_d.heading("role", text="Tipo")
    tv_d.heading("size", text="Tamaño")
    tv_d.heading("path", text="Archivo duplicado")
    tv_d.column("role", width=90, anchor="center")
    tv_d.column("size", width=95, anchor="e")
    tv_d.column("path", width=550, anchor="w")
    vsb_d = ttk.Scrollbar(wrap_d, orient="vertical", command=tv_d.yview, style="Dark.Vertical.TScrollbar")
    tv_d.configure(yscrollcommand=vsb_d.set)
    tv_d.pack(side="left", fill="both", expand=True)
    vsb_d.pack(side="right", fill="y")
    tv_d.tag_configure("orig", background=BG, foreground=OK)
    tv_d.tag_configure("dup", background="#241D12", foreground=WARN)
    dup_map = {}

    def scan_dups():
        folder = d_dir.get().strip()
        if not os.path.isdir(folder):
            return
        status_bar.start("Buscando duplicados (tamaño + SHA-256)")

        def worker():
            by_size = defaultdict(list)
            for rdir, _ds, files in os.walk(folder):
                for fn in files:
                    fp = os.path.join(rdir, fn)
                    try:
                        sz = os.path.getsize(fp)
                        if sz >= 1024 * 1024:  # >= 1 MB
                            by_size[sz].append(fp)
                    except OSError:
                        pass
            groups = []
            for sz, paths in by_size.items():
                if len(paths) < 2:
                    continue
                by_hash = defaultdict(list)
                for fp in paths:
                    try:
                        h = hashlib.sha256()
                        with open(fp, "rb") as fh:
                            for chunk in iter(lambda: fh.read(131072), b""):
                                h.update(chunk)
                        by_hash[h.hexdigest()].append(fp)
                    except OSError:
                        pass
                for plist in by_hash.values():
                    if len(plist) > 1:
                        groups.append((sz, sorted(plist)))
            groups.sort(key=lambda x: x[0] * (len(x[1]) - 1), reverse=True)

            def _ui():
                if not tab_dups.winfo_exists():
                    return
                tv_d.delete(*tv_d.get_children())
                dup_map.clear()
                idx, copies = 0, 0
                for sz, plist in groups[:100]:
                    for j, fp in enumerate(plist):
                        iid = f"dp_{idx}"
                        idx += 1
                        is_dup = j > 0
                        copies += int(is_dup)
                        dup_map[iid] = (is_dup, fp)
                        tv_d.insert("", "end", iid=iid, values=("Copia" if is_dup else "Original", format_bytes(sz), fp), tags=("dup" if is_dup else "orig",))
                status_bar.finish(True, f"Duplicados · {copies} copia(s) redundantes (>=1 MB)")

            root.after(0, _ui)

        threading.Thread(target=worker, daemon=True).start()

    def select_only_dups():
        tv_d.selection_set([iid for iid, (is_dup, _) in dup_map.items() if is_dup])

    def delete_dups():
        sel = tv_d.selection()
        if not sel or not messagebox.askyesno("Eliminar duplicados", f"¿Eliminar permanentemente {len(sel)} archivo(s)?"):
            return
        removed = 0
        for iid in sel:
            try:
                os.remove(dup_map[iid][1])
                tv_d.delete(iid)
                dup_map.pop(iid, None)
                removed += 1
            except OSError:
                pass
        status_bar.finish(True, f"Eliminados {removed} duplicado(s)")

    bar_d = tk.Frame(tab_dups, bg=BG)
    bar_d.pack(fill="x", padx=12, pady=(0, 10))
    make_btn(bar_d, "Escanear duplicados", scan_dups, "primary", 12, 4, 9).pack(side="left", padx=(0, 6))
    make_btn(bar_d, "Seleccionar solo copias", select_only_dups, "neutral", 10, 4, 9).pack(side="left")
    make_btn(bar_d, "Eliminar seleccionados", delete_dups, "danger", 12, 4, 9).pack(side="right")

    # --- 3. CACHÉ WINSXS (DISM) ---
    box_w = tk.Frame(tab_winsxs, bg=SURFACE, highlightbackground=BORDER, highlightthickness=1, padx=14, pady=12)
    box_w.pack(fill="both", expand=True, padx=12, pady=(8, 8))
    tk.Label(box_w, text="Almacén de componentes de Windows (WinSxS)", bg=SURFACE, fg=TEXT, font=("Segoe UI", 10, "bold")).pack(anchor="w")
    tk.Label(box_w, text="Analiza y limpia copias antiguas de actualizaciones acumulativas usando DISM oficial de Microsoft.", bg=SURFACE, fg=MUTED, font=("Segoe UI", 9)).pack(anchor="w", pady=(2, 10))

    txt_w = tk.Text(box_w, bg=BG, fg=TEXT, font=("Consolas", 9), relief="flat", highlightbackground=BORDER, highlightthickness=1, height=13)
    txt_w.pack(fill="both", expand=True)
    txt_w.insert("1.0", "Pulsa 'Analizar WinSxS' para comprobar cuánto espacio recuperable hay en C:\\Windows\\WinSxS.")
    txt_w.config(state="disabled")

    def run_dism(action_title, arg):
        status_bar.start(action_title)

        def _done(ok, log_txt):
            def _ui():
                if tab_winsxs.winfo_exists():
                    txt_w.config(state="normal")
                    txt_w.delete("1.0", "end")
                    txt_w.insert("1.0", log_txt or "(Sin salida)")
                    txt_w.config(state="disabled")
                status_bar.finish(ok, f"{action_title} completado" if ok else f"{action_title} con errores")
            root.after(0, _ui)

        run_ps_elevated(f"dism.exe /Online /Cleanup-Image {arg}", visible=False, cwd=base_dir, on_done=_done, on_progress=lambda ln: root.after(0, lambda: status_bar.update_detail(ln)))

    bar_w = tk.Frame(tab_winsxs, bg=BG)
    bar_w.pack(fill="x", padx=12, pady=(0, 10))
    make_btn(bar_w, "Analizar WinSxS", lambda: run_dism("Analizando WinSxS (DISM)", "/AnalyzeComponentStore"), "neutral", 12, 4, 9).pack(side="left")
    make_btn(bar_w, "Limpiar WinSxS (StartComponentCleanup)", lambda: run_dism("Limpiando WinSxS (DISM)", "/StartComponentCleanup"), "primary", 14, 4, 9).pack(side="right")
