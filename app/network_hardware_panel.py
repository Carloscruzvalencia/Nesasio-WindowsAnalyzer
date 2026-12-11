import datetime
import json
import os
import re
import shutil
import subprocess
import threading
import tkinter as tk
import webbrowser
from tkinter import filedialog, messagebox, ttk

from catalogs import CLOUD_SYNC_SERVICES, OPTIONAL_NET_SERVICES
from panels import (
    ACCENT,
    BG,
    BORDER,
    DANGER,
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
    get_all_processes,
    get_process_exe_path,
    run_ps_capture,
    run_ps_elevated,
)

DRIVER_WINGET_HINTS = ("nvidia", "amd", "radeon", "intel", "realtek", "logitech", "corsair", "razer", "steelseries", "asus", "msi", "gigabyte", "driver", "chipset", "bluetooth", "wifi", "wlan")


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


def _parse_json_list(raw):
    raw = (raw or "").strip()
    if not raw:
        return []
    start = min((i for i in (raw.find("["), raw.find("{")) if i >= 0), default=-1)
    if start > 0:
        raw = raw[start:]
    try:
        data = json.loads(raw)
        return data if isinstance(data, list) else ([data] if isinstance(data, dict) else [])
    except ValueError:
        return []


def build_net_hw_tab(parent, root, base_dir, status_bar, on_health_change=None):
    """Pestaña Red y Sistema: Red (Máximo/Eco/Mínimo) + Firewall, SMART, Sensores del PC y Drivers."""
    loaded = {"net": False, "smart": False, "sensors": False, "drv": False}
    sub_frames = {}

    def switch_sub(tid):
        for k, fr in sub_frames.items():
            if k == tid:
                fr.pack(fill="both", expand=True)
                sub_btns[k].config(fg=TEXT)
                sub_lines[k].config(bg=ACCENT)
            else:
                fr.pack_forget()
                sub_btns[k].config(fg=MUTED)
                sub_lines[k].config(bg=SURFACE)
        if not loaded[tid]:
            loaded[tid] = True
            if tid == "net":
                scan_network()
                refresh_link_speed()
            elif tid == "smart":
                scan_smart()
            elif tid == "sensors":
                scan_sensors()
            elif tid == "drv":
                scan_drivers()

    sub_btns, sub_lines = _make_subnav(
        parent,
        [("net", "Red y Firewall"), ("smart", "Salud de Discos (SMART)"), ("sensors", "Sensores del PC"), ("drv", "Drivers y Backup")],
        switch_sub,
    )
    body = tk.Frame(parent, bg=BG)
    body.pack(fill="both", expand=True)
    for k in ("net", "smart", "sensors", "drv"):
        sub_frames[k] = tk.Frame(body, bg=BG)

    # ==================== SUB-VISTA 1: RED (MÁX/ECO/MÍN) Y FIREWALL ====================
    f_net = sub_frames["net"]

    # Selector de Perfil de Red: Máximo (Gigabit) / Eco / Mínimo + Velocidad de Enlace
    prof_bar = tk.Frame(f_net, bg=SURFACE, highlightbackground=BORDER, highlightthickness=1, padx=12, pady=8)
    prof_bar.pack(fill="x", padx=12, pady=(10, 6))
    tk.Label(prof_bar, text="Perfil de Red", bg=SURFACE, fg=TEXT, font=("Segoe UI", 9, "bold")).pack(side="left", padx=(0, 10))

    active_nic_info = {}

    def refresh_link_speed():
        def worker():
            ps = (
                "$rt = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Sort-Object RouteMetric, InterfaceMetric | Select-Object -First 1; "
                "$ad = if ($rt) { Get-NetAdapter -InterfaceIndex $rt.ifIndex -ErrorAction SilentlyContinue } else { $null }; "
                "if (-not $ad) { $ad = Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Up' } | Select-Object -First 1 }; "
                "if ($ad) { "
                "  $ip = (Get-NetIPAddress -InterfaceIndex $ad.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -First 1).IPAddress; "
                "  $dns = (Get-DnsClientServerAddress -InterfaceIndex $ad.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses -join ', '; "
                "  $dd = if ($ad.DriverDate) { ([datetime]$ad.DriverDate).ToString('yyyy-MM-dd') } else { '' }; "
                "  [pscustomobject]@{ Name=$ad.Name; Desc=$ad.InterfaceDescription; Speed=$ad.LinkSpeed; Status=$ad.Status.ToString(); Ip=$ip; Gw=if($rt){$rt.NextHop}else{''}; Dns=$dns; DrvProv=$ad.DriverProvider; DrvVer=$ad.DriverVersion; DrvDate=$dd; PnpId=$ad.PnPDeviceID } | ConvertTo-Json -Compress "
                "}"
            )
            items = _parse_json_list(run_ps_capture(ps, timeout=6))
            info = items[0] if items else None

            def _ui():
                if not parent.winfo_exists():
                    return
                active_nic_info.clear()
                if not info:
                    lbl_link.config(text="Sin conexión", bg="#261316", fg=DANGER)
                    lbl_conn_detail.config(text="Sin adaptador activo con salida a Internet", fg=DANGER)
                    lbl_nic_drv.config(text="Driver: N/D", bg=ELEVATED, fg=MUTED)
                    return
                active_nic_info.update(info)
                spd = str(info.get("Speed") or "N/D")
                ip = str(info.get("Ip") or "N/D")
                gw = str(info.get("Gw") or "N/D")
                dns = str(info.get("Dns") or "N/D")
                nm = str(info.get("Name") or "Red")
                desc = str(info.get("Desc") or "")
                prov = str(info.get("DrvProv") or "Desconocido")
                ver = str(info.get("DrvVer") or "N/D")
                ddate = str(info.get("DrvDate") or "")
                is_gbps = "gbps" in spd.lower()
                lbl_link.config(
                    text=f"{nm}: {spd}",
                    bg="#132620" if is_gbps else "#241D12",
                    fg=OK if is_gbps else WARN,
                )
                lbl_conn_detail.config(
                    text=f"{nm} ({desc})  ·  IPv4: {ip}  ·  GW: {gw}  ·  DNS: {dns}",
                    fg=TEXT,
                )
                is_ms_generic = prov.lower() == "microsoft" and any(v in desc.lower() for v in ("realtek", "intel", "killer", "marvell", "broadcom", "qualcomm", "mediatek"))
                is_old = False
                if len(ddate) == 10:
                    try:
                        is_old = datetime.date.fromisoformat(ddate) < (datetime.date.today() - datetime.timedelta(days=730))
                    except ValueError:
                        pass
                if is_ms_generic:
                    lbl_nic_drv.config(text=f"Driver genérico ({ddate or ver})", bg="#241D12", fg=WARN)
                elif is_old:
                    lbl_nic_drv.config(text=f"Driver antiguo ({ddate})", bg="#241D12", fg=WARN)
                else:
                    lbl_nic_drv.config(text=f"Driver OK · {prov} {ver}", bg="#132620", fg=OK)

            root.after(0, _ui)

        threading.Thread(target=worker, daemon=True).start()

    def check_nic_driver():
        status_bar.start("Comprobando estado del driver de red")

        def worker():
            ps = (
                "$rt = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Sort-Object RouteMetric, InterfaceMetric | Select-Object -First 1; "
                "$ad = if ($rt) { Get-NetAdapter -InterfaceIndex $rt.ifIndex -ErrorAction SilentlyContinue } else { Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Select-Object -First 1 }; "
                "if (-not $ad) { Write-Output '{}'; exit 0 }; "
                "$dd = if ($ad.DriverDate) { ([datetime]$ad.DriverDate).ToString('yyyy-MM-dd') } else { '' }; "
                "$wu = ''; "
                "try { "
                "  $s = New-Object -ComObject Microsoft.Update.Session; "
                "  $res = $s.CreateUpdateSearcher().Search(\"IsInstalled=0 and Type='Driver' and IsHidden=0\"); "
                "  $m = foreach ($u in $res.Updates) { if ($u.Title -match 'Realtek|Intel|Killer|Ethernet|LAN|Wi-Fi|Wireless|Net') { $u.Title } }; "
                "  if ($m) { $wu = ($m -join '; ') } "
                "} catch { $wu = 'ERR' }; "
                "[pscustomobject]@{ Name=$ad.Name; Desc=$ad.InterfaceDescription; Prov=$ad.DriverProvider; Ver=$ad.DriverVersion; Date=$dd; Pnp=$ad.PnPDeviceID; Wu=$wu } | ConvertTo-Json -Compress"
            )
            items = _parse_json_list(run_ps_capture(ps, timeout=30))
            info = items[0] if items else {}

            def _ui():
                status_bar.finish(True, "Comprobación de driver de red completada")
                if not parent.winfo_exists():
                    return
                if not info or not info.get("Desc"):
                    messagebox.showinfo("Driver de red", "No se detectó ningún adaptador de red activo.")
                    return
                desc = str(info.get("Desc", ""))
                prov = str(info.get("Prov", "Desconocido"))
                ver = str(info.get("Ver", "N/D"))
                ddate = str(info.get("Date", "N/D"))
                pnp = str(info.get("Pnp", ""))
                wu = str(info.get("Wu", ""))

                is_ms_generic = prov.lower() == "microsoft" and any(v in desc.lower() for v in ("realtek", "intel", "killer", "marvell", "broadcom", "qualcomm", "mediatek"))
                is_old = False
                if len(ddate) == 10:
                    try:
                        is_old = datetime.date.fromisoformat(ddate) < (datetime.date.today() - datetime.timedelta(days=730))
                    except ValueError:
                        pass

                detail = (
                    f"Adaptador: {desc}\n"
                    f"Proveedor: {prov}\n"
                    f"Versión: {ver}  (Fecha: {ddate})\n"
                    f"Hardware ID: {pnp}\n\n"
                )
                if wu and wu != "ERR":
                    detail += f"Actualización disponible en Windows Update:\n{wu}\n\nPuedes instalarla desde la pestaña 'Drivers y Backup'."
                    messagebox.showwarning("Driver de red desactualizado", detail)
                elif is_ms_generic or is_old:
                    vendor_url = None
                    if "realtek" in desc.lower():
                        vendor_url = "https://www.realtek.com/Download/List?cate_id=584"
                        detail += "Tu adaptador usa un driver genérico o antiguo y Windows Update no ofrece una versión más reciente.\nRecomendado: 'Win11 Auto Installation Program (NetAdapterCx) - Not Support Power Saving'.\n\n¿Abrir la página oficial de descargas de Realtek?"
                    elif "intel" in desc.lower():
                        vendor_url = "https://www.intel.com/content/www/us/en/download-center/home.html"
                        detail += "Tu adaptador usa un driver genérico o antiguo.\n\n¿Abrir el centro oficial de descargas de Intel?"
                    else:
                        detail += "Tu adaptador usa un driver genérico o con más de 2 años. Descarga la última versión desde la web oficial del fabricante de tu placa base."
                    if vendor_url:
                        if messagebox.showwarning("Driver de red desactualizado", detail) and messagebox.askyesno("Abrir web oficial", f"¿Abrir en tu navegador la web oficial de descargas?\n{vendor_url}"):
                            webbrowser.open(vendor_url)
                    else:
                        messagebox.showwarning("Driver de red desactualizado", detail)
                else:
                    detail += "El controlador del adaptador de red está actualizado y es del fabricante oficial."
                    messagebox.showinfo("Driver de red al día", detail)

            root.after(0, _ui)

        threading.Thread(target=worker, daemon=True).start()

    def open_link_diagnostic():
        status_bar.start("Ejecutando diagnóstico de conexión a Internet y pila de red")

        def worker():
            ps = (
                "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8\n"
                "Write-Output '=== CONEXION ACTIVA A INTERNET ==='\n"
                "$rt = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Sort-Object RouteMetric, InterfaceMetric | Select-Object -First 1\n"
                "if ($rt) {\n"
                "  $ad = Get-NetAdapter -InterfaceIndex $rt.ifIndex -ErrorAction SilentlyContinue\n"
                "  $ip = (Get-NetIPAddress -InterfaceIndex $rt.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -First 1).IPAddress\n"
                "  $dns = (Get-DnsClientServerAddress -InterfaceIndex $rt.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses -join ', '\n"
                "  [pscustomobject]@{ Adaptador=$ad.Name; Dispositivo=$ad.InterfaceDescription; Estado=$ad.Status; Velocidad=$ad.LinkSpeed; IPv4=$ip; PuertaEnlace=$rt.NextHop; DNS=$dns } | Format-List | Out-String\n"
                "} else { Write-Output 'Sin ruta predeterminada (0.0.0.0/0) activa en este momento.' }\n"
                "Write-Output '=== TODOS LOS ADAPTADORES DE RED (INCL. DRIVER) ==='\n"
                "Get-NetAdapter -ErrorAction SilentlyContinue | Select-Object Name, InterfaceDescription, Status, LinkSpeed, DriverProvider, DriverVersion, DriverDate | Format-Table -AutoSize | Out-String\n"
                "Write-Output '=== PROPIEDADES CLAVE (SPEED / EEE / POWER / BUFFERS) ==='\n"
                "Get-NetAdapter -Physical -ErrorAction SilentlyContinue | ForEach-Object { "
                "  Get-NetAdapterAdvancedProperty -Name $_.Name -ErrorAction SilentlyContinue | "
                "    Where-Object { $_.RegistryKeyword -match 'SpeedDuplex|EEE|Green|Power|Lite|Buffers|WolShutdown' } | "
                "    Select-Object Name, DisplayName, DisplayValue, RegistryKeyword, RegistryValue "
                "} | Format-Table -AutoSize | Out-String\n"
                "Write-Output '=== REGISTRO (THROTTLING / QOS PSCHED) ==='\n"
                "Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Multimedia\\SystemProfile' -ErrorAction SilentlyContinue | Select-Object NetworkThrottlingIndex, SystemResponsiveness | Format-Table -AutoSize | Out-String\n"
                "Get-ItemProperty 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\Psched' -ErrorAction SilentlyContinue | Select-Object NonBestEffortLimit | Format-Table -AutoSize | Out-String\n"
                "Write-Output '=== SERVICIOS DE RED Y FILTROS (NPCAP / WINDIVERT) ==='\n"
                "Get-Service Dhcp,Dnscache,NlaSvc,netprofm,nsi,Power,PlugPlay,LanmanWorkstation,WinHttpAutoProxySvc,npcap,WinDivert,WinDivert14 -ErrorAction SilentlyContinue | Select-Object Name, Status, StartType | Format-Table -AutoSize | Out-String\n"
                "Write-Output 'Nota fisica: Si tras aplicar Maximo (Gigabit) con Auto-Negotiation el enlace sigue en 100 Mbps, revisa el cable Ethernet (Cat5e/Cat6 de 8 hilos), el conector RJ45 o el puerto del router/switch.'"
            )
            out = run_ps_capture(ps, timeout=14)

            def _ui():
                status_bar.finish(True, "Diagnóstico de conexión completado")
                if not parent.winfo_exists():
                    return
                win = tk.Toplevel(root)
                win.title("Nesasio — Diagnóstico de Conexión a Internet y Pila de Red")
                win.geometry("840x540")
                win.configure(bg=BG)
                wrap = tk.Frame(win, bg=BG, highlightbackground=BORDER, highlightthickness=1)
                wrap.pack(fill="both", expand=True, padx=12, pady=12)
                txt = tk.Text(wrap, bg=SURFACE, fg=TEXT, font=("Consolas", 9), wrap="none", relief="flat", padx=10, pady=10)
                vsb = ttk.Scrollbar(wrap, orient="vertical", command=txt.yview, style="Dark.Vertical.TScrollbar")
                txt.configure(yscrollcommand=vsb.set)
                txt.insert("1.0", out or "(Sin datos)")
                txt.config(state="disabled")
                txt.pack(side="left", fill="both", expand=True)
                vsb.pack(side="right", fill="y")

            root.after(0, _ui)

        threading.Thread(target=worker, daemon=True).start()

    def apply_net_profile(mode):
        if mode == "max":
            svcs = ",".join(f"'{s}'" for s in (*CLOUD_SYNC_SERVICES, "Netman", "netprofm"))
            ps = (
                f"@({svcs}) | ForEach-Object {{ Set-Service $_ -StartupType Automatic -ErrorAction SilentlyContinue; "
                "reg.exe add \"HKLM\\SYSTEM\\CurrentControlSet\\Services\\$_\" /v Start /t REG_DWORD /d 2 /f | Out-Null; "
                "Start-Service $_ -ErrorAction SilentlyContinue }; "
                "netsh.exe int tcp set global autotuninglevel=normal | Out-Null; "
                "netsh.exe int tcp set global rss=enabled | Out-Null; "
                "powercfg.exe /setacvalueindex SCHEME_CURRENT SUB_PCIEXPRESS ASPM 0 2>$null | Out-Null; "
                "powercfg.exe /setdcvalueindex SCHEME_CURRENT SUB_PCIEXPRESS ASPM 0 2>$null | Out-Null; "
                "powercfg.exe /setactive SCHEME_CURRENT 2>$null | Out-Null; "
                "reg.exe add 'HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Multimedia\\SystemProfile' /v NetworkThrottlingIndex /t REG_DWORD /d 4294967295 /f | Out-Null; "
                "reg.exe add 'HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Multimedia\\SystemProfile' /v SystemResponsiveness /t REG_DWORD /d 0 /f | Out-Null; "
                "reg.exe add 'HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Psched' /v NonBestEffortLimit /t REG_DWORD /d 0 /f | Out-Null; "
                "$nicClass = 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e972-e325-11ce-bfc1-08002be10318}'; "
                "Get-NetAdapter -Physical -ErrorAction SilentlyContinue | ForEach-Object { "
                "  $n = $_.Name; $desc = $_.InterfaceDescription; "
                "  Disable-NetAdapterPowerManagement -Name $n -ErrorAction SilentlyContinue; "
                "  Enable-NetAdapterRss -Name $n -ErrorAction SilentlyContinue; "
                "  Set-NetAdapterAdvancedProperty -Name $n -RegistryKeyword '*SpeedDuplex' -RegistryValue 0 -ErrorAction SilentlyContinue; "
                "  Set-NetAdapterAdvancedProperty -Name $n -RegistryKeyword 'WolShutdownLinkSpeed' -RegistryValue 2 -ErrorAction SilentlyContinue; "
                "  foreach ($kw in @('*EEE','EEE','AdvancedEEE','EnableGreenEthernet','GreenEthernet','AutoDisableGigabit','GigaLite','PowerSavingMode','AutoPowerSaveModeEnabled')) { "
                "    Set-NetAdapterAdvancedProperty -Name $n -RegistryKeyword $kw -RegistryValue 0 -ErrorAction SilentlyContinue "
                "  }; "
                "  Set-NetAdapterAdvancedProperty -Name $n -RegistryKeyword '*TransmitBuffers' -RegistryValue 512 -ErrorAction SilentlyContinue; "
                "  Set-NetAdapterAdvancedProperty -Name $n -RegistryKeyword '*ReceiveBuffers' -RegistryValue 512 -ErrorAction SilentlyContinue; "
                "  Get-ChildItem $nicClass -ErrorAction SilentlyContinue | ForEach-Object { "
                "    $dd = (Get-ItemProperty $_.PSPath -Name DriverDesc -ErrorAction SilentlyContinue).DriverDesc; "
                "    if ($dd -eq $desc) { "
                "      Set-ItemProperty $_.PSPath -Name PnPCapabilities -Value 24 -Type DWord -Force -ErrorAction SilentlyContinue; "
                "      Set-ItemProperty $_.PSPath -Name PowerDownPll -Value 0 -Type String -Force -ErrorAction SilentlyContinue "
                "    } "
                "  }; "
                "  Restart-NetAdapter -Name $n -ErrorAction SilentlyContinue "
                "}; Start-Sleep -Seconds 3; "
                "Write-Output '[OK] Perfil de Red: MAXIMO (Gigabit Auto-Neg, ASPM OFF, PnPCapabilities=24, sin EEE/QoS, RSS y Cloud Sync activos)'"
            )
            title = "Aplicando Perfil de Red: Máximo (Gigabit)"
        elif mode == "eco":
            crit_auto = ",".join(f"'{s}'" for s in ("Dhcp", "Dnscache", "nsi", "Netman", "netprofm", "WinHttpAutoProxySvc"))
            opt_man = ",".join(f"'{s}'" for s in ("NlaSvc", "LanmanWorkstation"))
            ps = (
                f"@({crit_auto}) | ForEach-Object {{ Set-Service $_ -StartupType Automatic -ErrorAction SilentlyContinue; "
                "reg.exe add \"HKLM\\SYSTEM\\CurrentControlSet\\Services\\$_\" /v Start /t REG_DWORD /d 2 /f | Out-Null; "
                "Start-Service $_ -ErrorAction SilentlyContinue }; "
                f"@({opt_man}) | ForEach-Object {{ Set-Service $_ -StartupType Manual -ErrorAction SilentlyContinue; "
                "reg.exe add \"HKLM\\SYSTEM\\CurrentControlSet\\Services\\$_\" /v Start /t REG_DWORD /d 3 /f | Out-Null }; "
                "reg.exe add 'HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Multimedia\\SystemProfile' /v NetworkThrottlingIndex /t REG_DWORD /d 10 /f | Out-Null; "
                "Write-Output '[OK] Perfil de Red: ECO (Equilibrado)'"
            )
            title = "Aplicando Perfil de Red: Eco"
        else:
            svcs = ",".join(f"'{s}'" for s in OPTIONAL_NET_SERVICES)
            ps = (
                f"@({svcs}) | ForEach-Object {{ Stop-Service $_ -Force -ErrorAction SilentlyContinue; "
                "Set-Service $_ -StartupType Disabled -ErrorAction SilentlyContinue; "
                "reg.exe add \"HKLM\\SYSTEM\\CurrentControlSet\\Services\\$_\" /v Start /t REG_DWORD /d 4 /f | Out-Null }; "
                "Write-Output '[OK] Perfil de Red: MINIMO (Ahorro estricto)'"
            )
            title = "Aplicando Perfil de Red: Mínimo"
        status_bar.start(title)

        def _done(ok, _l):
            def _ui():
                status_bar.finish(ok, title + (" · Aplicado" if ok else " · Error"))
                if on_health_change:
                    on_health_change()
                refresh_link_speed()
                if ok and mode == "max" and parent.winfo_exists():
                    messagebox.showinfo(
                        "Perfil Máximo (Gigabit) aplicado",
                        "Se han aplicado los ajustes de máximo rendimiento de red (Auto-Negotiation, ASPM desactivado, sin EEE/Green Ethernet/GigaLite, buffers 512 y servicios de red activos).\n\n"
                        "Para asegurar que el enlace renegocie correctamente a máxima velocidad:\n"
                        "1. Desconecta y vuelve a conectar el cable Ethernet (hasta oír el clic).\n"
                        "2. Reinicia el ordenador para que todos los cambios de energía y Registro surtan efecto completo.",
                    )
            root.after(0, _ui)

        run_ps_elevated(ps, visible=False, cwd=base_dir, on_done=_done)

    def reset_network_stack():
        if not messagebox.askyesno(
            "Reset completo de pila de red",
            "Se ejecutarán 'netsh winsock reset', 'netsh int ip reset' e 'ipconfig /flushdns' para limpiar cualquier configuración corrupta de TCP/IP.\n\n"
            "Deberás reiniciar Windows al finalizar. ¿Continuar?",
        ):
            return
        ps = (
            "Write-Output 'Restableciendo Winsock...'; netsh.exe winsock reset; "
            "Write-Output 'Restableciendo pila TCP/IP...'; netsh.exe int ip reset; "
            "Write-Output 'Limpiando caché DNS...'; ipconfig.exe /flushdns; "
            "Write-Output '[OK] Pila de red restablecida · Reinicia Windows para completar'"
        )
        status_bar.start("Restableciendo pila de red (Winsock + TCP/IP)")
        run_ps_elevated(
            ps, visible=False, cwd=base_dir,
            on_done=lambda ok, _l: root.after(0, lambda: status_bar.finish(ok, "Pila de red restablecida · Reinicia Windows" if ok else "Error al restablecer pila de red")),
        )

    make_btn(prof_bar, "Máximo (Gigabit)", lambda: apply_net_profile("max"), "primary", 10, 4, 9).pack(side="left", padx=(0, 6))
    make_btn(prof_bar, "Eco", lambda: apply_net_profile("eco"), "neutral", 10, 4, 9).pack(side="left", padx=(0, 6))
    make_btn(prof_bar, "Mínimo", lambda: apply_net_profile("min"), "neutral", 10, 4, 9).pack(side="left", padx=(0, 6))
    make_btn(prof_bar, "Diagnóstico Enlace", open_link_diagnostic, "neutral", 10, 4, 9).pack(side="left", padx=(0, 6))
    make_btn(prof_bar, "Reset pila TCP/IP", reset_network_stack, "neutral", 10, 4, 9).pack(side="left")
    lbl_net_cnt = tk.Label(prof_bar, text="Sin escanear", bg=ELEVATED, fg=MUTED, font=("Consolas", 9), padx=8, pady=3)
    lbl_net_cnt.pack(side="right")
    lbl_link = tk.Label(prof_bar, text="Enlace: ...", bg=ELEVATED, fg=MUTED, font=("Consolas", 9), padx=8, pady=3)
    lbl_link.pack(side="right", padx=(0, 6))

    # Franja visible con la conexión activa a Internet (Adaptador, IPv4, Gateway, DNS + estado del driver)
    conn_bar = tk.Frame(f_net, bg=SURFACE, highlightbackground=BORDER, highlightthickness=1, padx=12, pady=6)
    conn_bar.pack(fill="x", padx=12, pady=(0, 8))
    tk.Label(conn_bar, text="Conexión a Internet", bg=SURFACE, fg=MUTED, font=("Segoe UI", 8, "bold")).pack(side="left", padx=(0, 8))
    lbl_conn_detail = tk.Label(conn_bar, text="Detectando adaptador activo...", bg=SURFACE, fg=MUTED, font=("Consolas", 9), anchor="w")
    lbl_conn_detail.pack(side="left", fill="x", expand=True)
    make_btn(conn_bar, "Comprobar driver", check_nic_driver, "neutral", 8, 2, 8).pack(side="right", padx=(6, 0))
    lbl_nic_drv = tk.Label(conn_bar, text="Driver: ...", bg=ELEVATED, fg=MUTED, font=("Consolas", 8), padx=8, pady=2)
    lbl_nic_drv.pack(side="right")

    net_wrap = tk.Frame(f_net, bg=BG, highlightbackground=BORDER, highlightthickness=1)
    net_wrap.pack(fill="both", expand=True, padx=12, pady=(0, 8))
    tv_net = ttk.Treeview(net_wrap, columns=("proc", "pid", "remote", "state", "fw", "exe"), show="headings", style="Dark.Treeview")
    for cid, h, w, anc in [
        ("proc", "Proceso", 160, "w"),
        ("pid", "PID", 70, "center"),
        ("remote", "Destino remoto", 190, "w"),
        ("state", "Estado", 110, "center"),
        ("fw", "Firewall Nesasio", 125, "center"),
        ("exe", "Ruta ejecutable", 330, "w"),
    ]:
        tv_net.heading(cid, text=h)
        tv_net.column(cid, width=w, anchor=anc)
    vsb_n = ttk.Scrollbar(net_wrap, orient="vertical", command=tv_net.yview, style="Dark.Vertical.TScrollbar")
    tv_net.configure(yscrollcommand=vsb_n.set)
    tv_net.pack(side="left", fill="both", expand=True)
    vsb_n.pack(side="right", fill="y")
    tv_net.tag_configure("e", background=BG, foreground=MUTED)
    tv_net.tag_configure("o", background=ZEBRA_ALT, foreground=MUTED)
    tv_net.tag_configure("est", background=BG, foreground=TEXT)
    tv_net.tag_configure("blocked", background="#261316", foreground="#F87171")

    net_meta = {}

    def scan_network():
        status_bar.start("Escaneando conexiones TCP y reglas Firewall")

        def worker():
            # Mapa PID -> nombre desde Win32 snapshot (instantáneo, sin bugs de tipo int/uint32)
            pid_to_name = {}
            for pname, pids in get_all_processes().items():
                for pid in pids:
                    pid_to_name[pid] = pname

            fw_raw = run_ps_capture("Get-NetFirewallRule -DisplayName 'NesasioBlock_*' -ErrorAction SilentlyContinue | Select-Object -ExpandProperty DisplayName", timeout=6)
            blocked_names = {ln.strip().removeprefix("NesasioBlock_").lower() for ln in fw_raw.splitlines() if ln.strip().startswith("NesasioBlock_")}

            items = []
            try:
                cp = subprocess.run(
                    ["netstat.exe", "-ano", "-p", "tcp"],
                    check=False, capture_output=True, text=True, encoding="oem", errors="replace",
                    timeout=8, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
                exe_cache = {}
                seen_conn = set()
                for line in cp.stdout.splitlines():
                    parts = line.split()
                    if len(parts) < 5 or parts[0].upper() != "TCP":
                        continue
                    local_ep, remote_ep, st_raw, pid_s = parts[1], parts[2], parts[3].upper(), parts[4]
                    if not pid_s.isdigit():
                        continue
                    pid = int(pid_s)
                    if pid == 0:
                        continue
                    if "ESTAB" in st_raw:
                        st = "ESTABLISHED"
                    elif "LISTEN" in st_raw or "ESCUCH" in st_raw:
                        st = "LISTENING"
                    elif "SYN" in st_raw:
                        st = "SYN_SENT"
                    elif "CLOSE" in st_raw or "CERR" in st_raw:
                        st = "CLOSE_WAIT"
                    else:
                        continue
                    pname = pid_to_name.get(pid, f"PID {pid}")
                    dedup_key = (pname, remote_ep if st != "LISTENING" else local_ep, st)
                    if dedup_key in seen_conn:
                        continue
                    seen_conn.add(dedup_key)
                    if pid not in exe_cache:
                        exe_cache[pid] = get_process_exe_path(pid)
                    items.append({
                        "Proc": pname,
                        "Pid": pid,
                        "Remote": remote_ep if st != "LISTENING" else f"(Escucha) {local_ep}",
                        "State": st,
                        "Blocked": pname.lower() in blocked_names,
                        "Exe": exe_cache[pid],
                    })
            except (OSError, subprocess.SubprocessError):
                items = []

            # Ordenar: bloqueados primero, luego ESTABLISHED, luego resto
            items.sort(key=lambda x: (not x["Blocked"], x["State"] != "ESTABLISHED", x["Proc"].lower()))

            def render():
                if not parent.winfo_exists():
                    return
                tv_net.delete(*tv_net.get_children())
                net_meta.clear()
                for idx, it in enumerate(items[:150]):
                    iid = f"n_{idx}"
                    net_meta[iid] = it
                    blk = bool(it["Blocked"])
                    tag = "blocked" if blk else ("est" if it["State"] == "ESTABLISHED" else ("e" if idx % 2 == 0 else "o"))
                    tv_net.insert("", "end", iid=iid, values=(
                        it["Proc"], it["Pid"], it["Remote"], it["State"],
                        "BLOQUEADO" if blk else "Permitido", it["Exe"] or "-",
                    ), tags=(tag,))
                lbl_net_cnt.config(text=f"{len(items)} conexiones")
                status_bar.finish(True, f"Monitor de Red · {len(items)} conexiones activas")

            root.after(0, render)

        threading.Thread(target=worker, daemon=True).start()

    def block_fw_selected(block=True):
        sel = tv_net.selection()
        if not sel or sel[0] not in net_meta:
            messagebox.showinfo("Sin selección", "Selecciona una conexión de la lista.")
            return
        it = net_meta[sel[0]]
        pname = str(it.get("Proc", "")).strip()
        exe = str(it.get("Exe", "")).strip()
        rule = f"NesasioBlock_{pname}"
        if block:
            if not exe or not os.path.exists(exe):
                messagebox.showwarning("Ruta no disponible", f"No se pudo obtener la ruta del ejecutable para '{pname}' (ejecuta Auditor Deter como Administrador).")
                return
            ps = (
                f"Remove-NetFirewallRule -DisplayName '{rule}' -ErrorAction SilentlyContinue; "
                f"New-NetFirewallRule -DisplayName '{rule}' -Direction Outbound -Program '{exe.replace(chr(39), chr(39)*2)}' -Action Block -Profile Any | Out-Null; "
                f"Write-Output '[OK] Salida bloqueada en Firewall: {pname}'"
            )
            title = f"Bloqueando {pname} en Firewall"
        else:
            ps = (
                f"Remove-NetFirewallRule -DisplayName '{rule}' -ErrorAction SilentlyContinue; "
                f"Write-Output '[OK] Regla Firewall eliminada: {pname}'"
            )
            title = f"Desbloqueando {pname} en Firewall"
        status_bar.start(title)
        run_ps_elevated(ps, visible=False, cwd=base_dir, on_done=lambda ok, _l: root.after(0, lambda: (status_bar.finish(ok, title + (" · OK" if ok else " · Error")), scan_network())))

    bar_n = tk.Frame(f_net, bg=SURFACE, highlightbackground=BORDER, highlightthickness=1, padx=12, pady=8)
    bar_n.pack(fill="x", padx=12, pady=(0, 8))
    make_btn(bar_n, "Actualizar conexiones", lambda: (scan_network(), refresh_link_speed()), "neutral", 10, 4, 9).pack(side="left")
    make_btn(bar_n, "Bloquear salida (Firewall)", lambda: block_fw_selected(True), "danger", 12, 4, 9).pack(side="right", padx=(6, 0))
    make_btn(bar_n, "Desbloquear", lambda: block_fw_selected(False), "neutral", 10, 4, 9).pack(side="right")

    # ==================== SUB-VISTA 2: SALUD DE DISCOS (SMART) ====================
    f_sm = sub_frames["smart"]
    top_s = tk.Frame(f_sm, bg=SURFACE, highlightbackground=BORDER, highlightthickness=1, padx=12, pady=8)
    top_s.pack(fill="x", padx=12, pady=(10, 8))
    tk.Label(top_s, text="Estado SMART, desgaste de SSD, temperatura y errores de lectura/escritura", bg=SURFACE, fg=MUTED, font=("Segoe UI", 9)).pack(side="left")
    lbl_sm_cnt = tk.Label(top_s, text="Sin escanear", bg=ELEVATED, fg=MUTED, font=("Consolas", 9), padx=10, pady=3)
    lbl_sm_cnt.pack(side="right")

    sm_wrap = tk.Frame(f_sm, bg=BG, highlightbackground=BORDER, highlightthickness=1)
    sm_wrap.pack(fill="both", expand=True, padx=12, pady=(0, 8))
    tv_sm = ttk.Treeview(sm_wrap, columns=("model", "type", "size", "health", "wear", "temp", "errs", "hours"), show="headings", style="Dark.Treeview")
    for cid, h, w, anc in [
        ("model", "Disco físico", 250, "w"),
        ("type", "Tipo / Bus", 110, "center"),
        ("size", "Capacidad", 95, "center"),
        ("health", "Salud", 100, "center"),
        ("wear", "Desgaste SSD", 105, "center"),
        ("temp", "Temp.", 80, "center"),
        ("errs", "Errores R/W", 100, "center"),
        ("hours", "Horas encendido", 120, "center"),
    ]:
        tv_sm.heading(cid, text=h)
        tv_sm.column(cid, width=w, anchor=anc)
    tv_sm.pack(fill="both", expand=True)
    tv_sm.tag_configure("ok", background=BG, foreground=OK)
    tv_sm.tag_configure("warn", background="#241D12", foreground=WARN)
    tv_sm.tag_configure("bad", background="#261316", foreground=DANGER)

    def scan_smart():
        status_bar.start("Consultando sensores SMART de discos")

        def worker():
            ps = (
                "$disks = Get-PhysicalDisk -ErrorAction SilentlyContinue; "
                "$out = foreach ($d in $disks) { "
                "  $c = $d | Get-StorageReliabilityCounter -ErrorAction SilentlyContinue; "
                "  [pscustomobject]@{ "
                "    Model=$d.FriendlyName; Media=$d.MediaType; Bus=$d.BusType; "
                "    SizeGB=[math]::Round($d.Size / 1GB, 1); Health=$d.HealthStatus; "
                "    Wear=if($c -and $null -ne $c.Wear){$c.Wear}else{-1}; "
                "    Temp=if($c -and $null -ne $c.Temperature){$c.Temperature}else{-1}; "
                "    ReadErr=if($c -and $null -ne $c.ReadErrorsTotal){$c.ReadErrorsTotal}else{0}; "
                "    WriteErr=if($c -and $null -ne $c.WriteErrorsTotal){$c.WriteErrorsTotal}else{0}; "
                "    Hours=if($c -and $null -ne $c.PowerOnHours){$c.PowerOnHours}else{-1} "
                "  } "
                "}; $out | ConvertTo-Json -Compress"
            )
            items = _parse_json_list(run_ps_capture(ps, timeout=10))

            def render():
                if not parent.winfo_exists():
                    return
                tv_sm.delete(*tv_sm.get_children())
                for it in items:
                    wear, temp = it.get("Wear", -1), it.get("Temp", -1)
                    re_e, we_e = it.get("ReadErr", 0), it.get("WriteErr", 0)
                    hrs, hlth = it.get("Hours", -1), str(it.get("Health", "Unknown"))
                    tag = "bad" if (hlth.lower() != "healthy" or wear >= 90 or temp >= 70) else ("warn" if (wear >= 75 or temp >= 55 or re_e + we_e > 0) else "ok")
                    tv_sm.insert("", "end", values=(
                        it.get("Model", "Disco"), f"{it.get('Media', '?')} / {it.get('Bus', '?')}",
                        f"{it.get('SizeGB', 0)} GB", hlth, f"{wear}%" if wear >= 0 else "N/D",
                        f"{temp} °C" if temp >= 0 else "N/D", f"{re_e} / {we_e}", f"{hrs:,} h" if hrs >= 0 else "N/D",
                    ), tags=(tag,))
                lbl_sm_cnt.config(text=f"{len(items)} disco(s) detectados")
                status_bar.finish(True, f"SMART · {len(items)} disco(s) analizados")

            root.after(0, render)

        threading.Thread(target=worker, daemon=True).start()

    bar_s = tk.Frame(f_sm, bg=SURFACE, highlightbackground=BORDER, highlightthickness=1, padx=12, pady=8)
    bar_s.pack(fill="x", padx=12, pady=(0, 8))
    make_btn(bar_s, "Actualizar sensores SMART", scan_smart, "primary", 12, 4, 9).pack(side="left")
    tk.Label(bar_s, text="Nota: algunos controladores RAID/USB requieren ejecutar como Administrador para leer temperatura y desgaste.", bg=SURFACE, fg=DIM, font=("Segoe UI", 8)).pack(side="right")

    # ==================== SUB-VISTA 3: SENSORES DEL PC ====================
    f_sen = sub_frames["sensors"]
    top_sen = tk.Frame(f_sen, bg=SURFACE, highlightbackground=BORDER, highlightthickness=1, padx=12, pady=8)
    top_sen.pack(fill="x", padx=12, pady=(10, 8))
    tk.Label(top_sen, text="Lectura completa de sensores y telemetría de hardware (CPU, GPU, Temperaturas, Batería, RAM, Discos y PnP)", bg=SURFACE, fg=MUTED, font=("Segoe UI", 9)).pack(side="left")
    lbl_sen_cnt = tk.Label(top_sen, text="Sin escanear", bg=ELEVATED, fg=MUTED, font=("Consolas", 9), padx=10, pady=3)
    lbl_sen_cnt.pack(side="right")

    sen_wrap = tk.Frame(f_sen, bg=BG, highlightbackground=BORDER, highlightthickness=1)
    sen_wrap.pack(fill="both", expand=True, padx=12, pady=(0, 8))
    tv_sen = ttk.Treeview(sen_wrap, columns=("cat", "name", "val", "det"), show="headings", style="Dark.Treeview")
    for cid, h, w, anc in [
        ("cat", "Categoría", 150, "w"),
        ("name", "Sensor / Parámetro", 260, "w"),
        ("val", "Valor", 210, "w"),
        ("det", "Detalle / Origen", 340, "w"),
    ]:
        tv_sen.heading(cid, text=h)
        tv_sen.column(cid, width=w, anchor=anc)
    vsb_sen = ttk.Scrollbar(sen_wrap, orient="vertical", command=tv_sen.yview, style="Dark.Vertical.TScrollbar")
    tv_sen.configure(yscrollcommand=vsb_sen.set)
    tv_sen.pack(side="left", fill="both", expand=True)
    vsb_sen.pack(side="right", fill="y")
    tv_sen.tag_configure("e", background=BG, foreground=TEXT)
    tv_sen.tag_configure("o", background=ZEBRA_ALT, foreground=TEXT)
    tv_sen.tag_configure("ok", background="#132620", foreground=OK)
    tv_sen.tag_configure("warn", background="#241D12", foreground=WARN)
    tv_sen.tag_configure("bad", background="#261316", foreground="#F87171")

    sensor_rows = []

    def scan_sensors():
        status_bar.start("Extrayendo sensores de hardware del sistema")

        def worker():
            ps = (
                "$rows = New-Object System.Collections.Generic.List[object]\n"
                "function Add-Row($c,$n,$v,$d,$s='info') { $rows.Add([pscustomobject]@{Cat=$c;Name=$n;Val=[string]$v;Det=[string]$d;Sev=$s}) }\n"
                "# 1. CPU & Placa\n"
                "$cpu = Get-CimInstance Win32_Processor -ErrorAction SilentlyContinue | Select-Object -First 1\n"
                "if ($cpu) {\n"
                "  Add-Row 'CPU' 'Procesador' $cpu.Name ($cpu.NumberOfCores.ToString() + ' núcleos / ' + $cpu.NumberOfLogicalProcessors + ' hilos')\n"
                "  Add-Row 'CPU' 'Frecuencia actual / máxima' ($cpu.CurrentClockSpeed.ToString() + ' MHz / ' + $cpu.MaxClockSpeed + ' MHz') ('Carga: ' + $cpu.LoadPercentage + '%')\n"
                "  if ($cpu.CurrentVoltage) { Add-Row 'CPU' 'Voltaje CPU (WMI)' ([math]::Round($cpu.CurrentVoltage/10.0, 2).ToString() + ' V') 'Win32_Processor' }\n"
                "}\n"
                "$bb = Get-CimInstance Win32_BaseBoard -ErrorAction SilentlyContinue | Select-Object -First 1\n"
                "$bios = Get-CimInstance Win32_BIOS -ErrorAction SilentlyContinue | Select-Object -First 1\n"
                "if ($bb) { Add-Row 'Placa y BIOS' 'Placa base' ($bb.Manufacturer + ' ' + $bb.Product) ('BIOS: ' + $bios.SMBIOSBIOSVersion) }\n"
                "# 2. Zonas térmicas ACPI / PerfCounters\n"
                "$tz = Get-CimInstance -Namespace root/wmi -ClassName MSAcpi_ThermalZoneTemperature -ErrorAction SilentlyContinue\n"
                "foreach ($t in $tz) {\n"
                "  $c = [math]::Round(($t.CurrentTemperature - 2732) / 10.0, 1)\n"
                "  $sev = if ($c -ge 85) { 'bad' } elseif ($c -ge 70) { 'warn' } else { 'ok' }\n"
                "  Add-Row 'Temperatura (ACPI)' $t.InstanceName ($c.ToString() + ' °C') 'MSAcpi_ThermalZoneTemperature' $sev\n"
                "}\n"
                "$tzp = Get-CimInstance Win32_PerfFormattedData_Counters_ThermalZoneInformation -ErrorAction SilentlyContinue\n"
                "foreach ($t in $tzp) {\n"
                "  if ($t.Temperature -gt 200) {\n"
                "    $c = [math]::Round($t.Temperature - 273.15, 1)\n"
                "    $sev = if ($c -ge 85) { 'bad' } elseif ($c -ge 70) { 'warn' } else { 'ok' }\n"
                "    Add-Row 'Temperatura (Zona)' $t.Name ($c.ToString() + ' °C') ('Throttle: ' + $t.ThrottleReasons) $sev\n"
                "  }\n"
                "}\n"
                "# 3. GPU (NVIDIA nvidia-smi + Win32_VideoController)\n"
                "$nv = Get-Command nvidia-smi.exe -ErrorAction SilentlyContinue\n"
                "if ($nv) {\n"
                "  $nvOut = & $nv.Source --query-gpu=name,temperature.gpu,utilization.gpu,memory.used,memory.total,power.draw,fan.speed,clocks.current.graphics,clocks.current.memory --format=csv,noheader,nounits 2>$null\n"
                "  foreach ($ln in $nvOut) {\n"
                "    $p = $ln -split ',\\s*'\n"
                "    if ($p.Count -ge 9) {\n"
                "      $gt = [double]$p[1]; $gsev = if ($gt -ge 83) { 'bad' } elseif ($gt -ge 72) { 'warn' } else { 'ok' }\n"
                "      Add-Row 'GPU (NVIDIA)' 'Modelo y temperatura' ($p[0] + ' · ' + $p[1] + ' °C') ('Uso GPU: ' + $p[2] + '% · Fan: ' + $p[6] + '%') $gsev\n"
                "      Add-Row 'GPU (NVIDIA)' 'VRAM usada / total' ($p[3] + ' MB / ' + $p[4] + ' MB') ('Consumo: ' + $p[5] + ' W')\n"
                "      Add-Row 'GPU (NVIDIA)' 'Frecuencias (Core / Mem)' ($p[7] + ' MHz / ' + $p[8] + ' MHz') 'nvidia-smi en vivo'\n"
                "    }\n"
                "  }\n"
                "}\n"
                "Get-CimInstance Win32_VideoController -ErrorAction SilentlyContinue | ForEach-Object {\n"
                "  $res = if ($_.CurrentHorizontalResolution) { $_.CurrentHorizontalResolution.ToString() + 'x' + $_.CurrentVerticalResolution + ' @ ' + $_.CurrentRefreshRate + ' Hz' } else { '-' }\n"
                "  Add-Row 'GPU (Windows)' $_.Name ('Driver ' + $_.DriverVersion) $res\n"
                "}\n"
                "# 4. Batería y Energía\n"
                "$bat = Get-CimInstance Win32_Battery -ErrorAction SilentlyContinue | Select-Object -First 1\n"
                "$bst = Get-CimInstance -Namespace root/wmi -ClassName BatteryStatus -ErrorAction SilentlyContinue | Select-Object -First 1\n"
                "$bsd = Get-CimInstance -Namespace root/wmi -ClassName BatteryStaticData -ErrorAction SilentlyContinue | Select-Object -First 1\n"
                "$bfc = Get-CimInstance -Namespace root/wmi -ClassName BatteryFullChargedCapacity -ErrorAction SilentlyContinue | Select-Object -First 1\n"
                "$bcc = Get-CimInstance -Namespace root/wmi -ClassName BatteryCycleCount -ErrorAction SilentlyContinue | Select-Object -First 1\n"
                "if ($bat) {\n"
                "  $stTxt = if ($bst -and $bst.Charging) { 'Cargando' } elseif ($bst -and $bst.Discharging) { 'Descargando' } elseif ($bst -and $bst.PowerOnline) { 'Enchufada (En espera / Conservación)' } else { 'Batería' }\n"
                "  Add-Row 'Batería' ('Carga actual (' + $bat.Name + ')') ($bat.EstimatedChargeRemaining.ToString() + '% · ' + $stTxt) ('Voltaje: ' + $(if($bst){[math]::Round($bst.Voltage/1000.0,2).ToString() + ' V'}else{'N/D'}))\n"
                "  if ($bsd -and $bfc -and $bsd.DesignedCapacity -gt 0) {\n"
                "    $health = [math]::Round(($bfc.FullChargedCapacity / $bsd.DesignedCapacity) * 100, 1)\n"
                "    $wear = [math]::Round(100 - $health, 1)\n"
                "    $bsev = if ($health -lt 60) { 'bad' } elseif ($health -lt 80) { 'warn' } else { 'ok' }\n"
                "    Add-Row 'Batería' 'Salud / Desgaste batería' ($health.ToString() + '% salud (' + $wear + '% desgaste)') ($bfc.FullChargedCapacity.ToString() + ' / ' + $bsd.DesignedCapacity + ' mWh · Ciclos: ' + $(if($bcc){$bcc.CycleCount}else{'N/D'})) $bsev\n"
                "  }\n"
                "  if ($bst) {\n"
                "    Add-Row 'Batería' 'Tasa carga / descarga' ('+' + $bst.ChargeRate + ' mW / -' + $bst.DischargeRate + ' mW') ('Capacidad restante: ' + $bst.RemainingCapacity + ' mWh')\n"
                "  }\n"
                "}\n"
                "$pwr = (powercfg /getactivescheme 2>$null) -join ' '\n"
                "if ($pwr) { Add-Row 'Energía' 'Plan de energía activo' ($pwr -replace '^.*\\((.+)\\).*$','$1') $pwr }\n"
                "# 5. Memoria RAM física\n"
                "$os = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue\n"
                "if ($os) {\n"
                "  $tot = [math]::Round($os.TotalVisibleMemorySize / 1MB, 2)\n"
                "  $free = [math]::Round($os.FreePhysicalMemory / 1MB, 2)\n"
                "  $used = [math]::Round($tot - $free, 2)\n"
                "  Add-Row 'Memoria RAM' 'Uso actual' ($used.ToString() + ' GB / ' + $tot + ' GB') ('Libre: ' + $free + ' GB')\n"
                "}\n"
                "Get-CimInstance Win32_PhysicalMemory -ErrorAction SilentlyContinue | ForEach-Object {\n"
                "  $gb = [math]::Round($_.Capacity / 1GB, 0)\n"
                "  Add-Row 'Memoria RAM' ('Módulo ' + $_.DeviceLocator) ($gb.ToString() + ' GB @ ' + $_.ConfiguredClockSpeed + ' MHz') ($_.Manufacturer + ' · ' + $_.ConfiguredVoltage + ' mV')\n"
                "}\n"
                "# 6. Discos (SMART Temperatura y Desgaste)\n"
                "Get-PhysicalDisk -ErrorAction SilentlyContinue | ForEach-Object {\n"
                "  $c = $_ | Get-StorageReliabilityCounter -ErrorAction SilentlyContinue\n"
                "  $t = if ($c -and $null -ne $c.Temperature) { $c.Temperature.ToString() + ' °C' } else { 'N/D' }\n"
                "  $w = if ($c -and $null -ne $c.Wear) { $c.Wear.ToString() + '% desgaste' } else { 'Desgaste N/D' }\n"
                "  Add-Row 'Disco (SMART)' $_.FriendlyName ($t + ' · ' + $w) ($_.MediaType + ' / ' + $_.BusType + ' · Salud: ' + $_.HealthStatus)\n"
                "}\n"
                "# 7. Ventiladores, Sondas y Sensores PnP\n"
                "Get-CimInstance Win32_Fan -ErrorAction SilentlyContinue | ForEach-Object { Add-Row 'Ventilador' $_.Name ($_.Status) 'Win32_Fan' }\n"
                "Get-PnpDevice -Class Sensor -ErrorAction SilentlyContinue | ForEach-Object { Add-Row 'Sensor PnP' $_.FriendlyName $_.Status $_.InstanceId }\n"
                "$rows | ConvertTo-Json -Compress"
            )
            items = _parse_json_list(run_ps_capture(ps, timeout=18))

            def _ui():
                if not parent.winfo_exists():
                    return
                sensor_rows[:] = items
                tv_sen.delete(*tv_sen.get_children())
                for idx, it in enumerate(items):
                    sev = str(it.get("Sev") or "info")
                    tag = sev if sev in ("ok", "warn", "bad") else ("e" if idx % 2 == 0 else "o")
                    tv_sen.insert("", "end", values=(
                        it.get("Cat", ""), it.get("Name", ""), it.get("Val", ""), it.get("Det", ""),
                    ), tags=(tag,))
                lbl_sen_cnt.config(text=f"{len(items)} lecturas detectadas")
                status_bar.finish(True, f"Sensores del PC · {len(items)} lecturas de hardware")

            root.after(0, _ui)

        threading.Thread(target=worker, daemon=True).start()

    def copy_sensors_report():
        if not sensor_rows:
            messagebox.showinfo("Sin datos", "Primero pulsa 'Actualizar sensores'.")
            return
        lines = [f"[{r.get('Cat','')}] {r.get('Name','')}: {r.get('Val','')} ({r.get('Det','')})" for r in sensor_rows]
        root.clipboard_clear()
        root.clipboard_append("\n".join(lines))
        status_bar.finish(True, f"Copiadas {len(lines)} lecturas de sensores al portapapeles")

    bar_sen = tk.Frame(f_sen, bg=SURFACE, highlightbackground=BORDER, highlightthickness=1, padx=12, pady=8)
    bar_sen.pack(fill="x", padx=12, pady=(0, 8))
    make_btn(bar_sen, "Actualizar sensores", scan_sensors, "primary", 12, 4, 9).pack(side="left", padx=(0, 6))
    make_btn(bar_sen, "Copiar reporte", copy_sensors_report, "neutral", 10, 4, 9).pack(side="left")
    tk.Label(bar_sen, text="Nota: ejecutar como Administrador habilita zonas térmicas ACPI y contadores SMART adicionales.", bg=SURFACE, fg=DIM, font=("Segoe UI", 8)).pack(side="right")

    # ==================== SUB-VISTA 3: DRIVERS, ACTUALIZACIONES Y BACKUP ====================
    f_dr = sub_frames["drv"]
    session_installed_ids = set()

    upd_box = tk.Frame(f_dr, bg=SURFACE, highlightbackground=BORDER, highlightthickness=1, padx=12, pady=8)
    upd_box.pack(fill="x", padx=12, pady=(10, 8))
    upd_head = tk.Frame(upd_box, bg=SURFACE)
    upd_head.pack(fill="x", pady=(0, 6))
    tk.Label(upd_head, text="Actualizaciones de drivers disponibles (Windows Update + Winget / Chocolatey)", bg=SURFACE, fg=TEXT, font=("Segoe UI", 9, "bold")).pack(side="left")
    lbl_upd_st = tk.Label(upd_head, text="Sin comprobar", bg=ELEVATED, fg=MUTED, font=("Consolas", 9), padx=10, pady=2)
    lbl_upd_st.pack(side="right")

    upd_wrap = tk.Frame(upd_box, bg=BG, highlightbackground=BORDER, highlightthickness=1)
    upd_wrap.pack(fill="x", pady=(0, 6))
    tv_upd = ttk.Treeview(upd_wrap, columns=("src", "title", "mfr", "ver", "size"), show="headings", style="Dark.Treeview", height=4, selectmode="extended")
    for cid, h, w, anc in [
        ("src", "Origen", 95, "center"),
        ("title", "Actualización disponible", 380, "w"),
        ("mfr", "Fabricante / ID", 170, "w"),
        ("ver", "Versión / Fecha", 115, "center"),
        ("size", "Tamaño", 80, "center"),
    ]:
        tv_upd.heading(cid, text=h)
        tv_upd.column(cid, width=w, anchor=anc)
    vsb_u = ttk.Scrollbar(upd_wrap, orient="vertical", command=tv_upd.yview, style="Dark.Vertical.TScrollbar")
    tv_upd.configure(yscrollcommand=vsb_u.set)
    tv_upd.pack(side="left", fill="both", expand=True)
    vsb_u.pack(side="right", fill="y")
    tv_upd.tag_configure("avail", background="#132620", foreground=OK)
    tv_upd.tag_configure("done_sess", background="#241D12", foreground=WARN)

    upd_map = {}

    def _scan_winget_choco_drivers():
        """Busca actualizaciones de paquetes de drivers/hardware vía Winget y Chocolatey (gratuito, local)."""
        found = []
        # 1. Winget upgrade (filtra por palabras clave de hardware/drivers)
        if shutil.which("winget.exe"):
            try:
                cp = subprocess.run(
                    ["winget.exe", "upgrade", "--accept-source-agreements"],
                    check=False, capture_output=True, text=True, encoding="utf-8", errors="replace",
                    timeout=25, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
                lines = cp.stdout.splitlines()
                sep = next((i for i, ln in enumerate(lines) if set(ln.strip()) == {"-"} and len(ln.strip()) >= 20), -1)
                if sep > 0:
                    for ln in lines[sep + 1:]:
                        parts = re.split(r"\s{2,}", ln.strip())
                        if len(parts) >= 4 and "." in parts[1]:
                            blob = (parts[0] + " " + parts[1]).lower()
                            if any(h in blob for h in DRIVER_WINGET_HINTS):
                                found.append({"Source": "Winget", "Id": parts[1], "Title": parts[0], "Mfr": parts[1], "Date": f"{parts[2]} -> {parts[3]}", "SizeMB": 0})
            except (OSError, subprocess.SubprocessError):
                pass
        # 2. Chocolatey outdated (si está instalado)
        if shutil.which("choco.exe"):
            try:
                cp = subprocess.run(
                    ["choco.exe", "outdated", "-r"],
                    check=False, capture_output=True, text=True, encoding="utf-8", errors="replace",
                    timeout=20, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
                for ln in cp.stdout.splitlines():
                    p = ln.strip().split("|")
                    if len(p) >= 3 and any(h in p[0].lower() for h in DRIVER_WINGET_HINTS):
                        found.append({"Source": "Choco", "Id": p[0], "Title": p[0], "Mfr": "Chocolatey", "Date": f"{p[1]} -> {p[2]}", "SizeMB": 0})
            except (OSError, subprocess.SubprocessError):
                pass
        return found

    def search_driver_updates():
        lbl_upd_st.config(text="Buscando (WU + Winget/Choco)...", bg=ELEVATED, fg=WARN)
        status_bar.start("Buscando actualizaciones de drivers")

        def worker():
            ps = (
                "$svc = Get-Service wuauserv -ErrorAction SilentlyContinue; "
                "if ($svc -and $svc.StartType -eq 'Disabled') { Write-Output 'WUAUSERV_DISABLED'; exit 0 }; "
                "try { "
                "  $s = New-Object -ComObject Microsoft.Update.Session; "
                "  $res = $s.CreateUpdateSearcher().Search(\"IsInstalled=0 and Type='Driver' and IsHidden=0\"); "
                "  $list = foreach ($u in $res.Updates) { "
                "    [pscustomobject]@{ "
                "      Source='WinUpdate'; Id=$u.Identity.UpdateID; Title=$u.Title; "
                "      Mfr=$u.DriverManufacturer; "
                "      Date=if($u.DriverVerDate){$u.DriverVerDate.ToString('yyyy-MM-dd')}else{'-'}; "
                "      SizeMB=[math]::Round(($u.MaxDownloadSize / 1MB), 1) "
                "    } "
                "  }; "
                "  if ($list) { $list | ConvertTo-Json -Compress } else { '[]' } "
                "} catch { Write-Output ('ERR:' + $_.Exception.Message) }"
            )
            raw = run_ps_capture(ps, timeout=45).strip()
            wu_disabled = "WUAUSERV_DISABLED" in raw
            wu_items = [] if (wu_disabled or raw.startswith("ERR:")) else _parse_json_list(raw)
            pkg_items = _scan_winget_choco_drivers()

            # Deduplicar por (Source, Id) y filtrar los ya instalados en esta sesión
            all_items, seen_ids = [], set()
            for it in wu_items + pkg_items:
                uid = f"{it.get('Source', 'WinUpdate')}:{it.get('Id', '')}"
                if uid in seen_ids:
                    continue
                seen_ids.add(uid)
                it["_uid"] = uid
                it["_done"] = uid in session_installed_ids
                all_items.append(it)

            def _ui():
                if not parent.winfo_exists():
                    return
                tv_upd.delete(*tv_upd.get_children())
                upd_map.clear()
                pending_iids = []
                for idx, it in enumerate(all_items):
                    iid = f"u_{idx}"
                    upd_map[iid] = it
                    sz = it.get("SizeMB", 0)
                    title_txt = (f"[Instalado · Reiniciar] {it.get('Title', '')}" if it["_done"] else it.get("Title", "Driver"))
                    tv_upd.insert("", "end", iid=iid, values=(
                        it.get("Source", "WinUpdate"), title_txt, it.get("Mfr") or "-",
                        it.get("Date") or "-", f"{sz} MB" if sz else "-",
                    ), tags=("done_sess" if it["_done"] else "avail",))
                    if not it["_done"]:
                        pending_iids.append(iid)

                if pending_iids:
                    tv_upd.selection_set(pending_iids)
                    lbl_upd_st.config(text=f"{len(pending_iids)} actualización(es) disponibles", bg="#132620", fg=OK)
                    status_bar.finish(True, f"Drivers · {len(pending_iids)} actualización(es) listas para instalar")
                elif all_items:
                    lbl_upd_st.config(text="Instalados · Reinicio pendiente", bg="#241D12", fg=WARN)
                    status_bar.finish(True, "Drivers recién instalados · Reinicia Windows para completar el cambio")
                elif wu_disabled:
                    lbl_upd_st.config(text="wuauserv deshabilitado", bg="#241D12", fg=WARN)
                    status_bar.finish(False, "Windows Update (wuauserv) está deshabilitado")
                    if messagebox.askyesno(
                        "Windows Update deshabilitado",
                        "El servicio Windows Update (wuauserv) está deshabilitado, así que no se pudo consultar el catálogo oficial de drivers.\n\n"
                        "¿Quieres pasarlo a Manual ahora y buscar actualizaciones?",
                    ):
                        ps_en = "Set-Service wuauserv -StartupType Manual; reg.exe add 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\wuauserv' /v Start /t REG_DWORD /d 3 /f | Out-Null; Start-Service wuauserv -ErrorAction SilentlyContinue"
                        run_ps_elevated(ps_en, visible=False, cwd=base_dir, on_done=lambda ok, _l: root.after(0, lambda: ok and search_driver_updates()))
                else:
                    lbl_upd_st.config(text="Todos los drivers al día", bg=ELEVATED, fg=OK)
                    status_bar.finish(True, "Drivers · No hay versiones más recientes disponibles")

            root.after(0, _ui)

        threading.Thread(target=worker, daemon=True).start()

    def install_driver_updates():
        sel = [i for i in tv_upd.selection() if i in upd_map and not upd_map[i].get("_done")]
        if not sel:
            messagebox.showinfo("Sin selección", "Selecciona al menos una actualización pendiente de instalar.")
            return
        if not messagebox.askyesno("Descargar e instalar drivers", f"¿Descargar e instalar {len(sel)} actualización(es) seleccionadas?"):
            return

        wu_ids = [upd_map[i]["Id"] for i in sel if upd_map[i].get("Source") == "WinUpdate"]
        wg_ids = [upd_map[i]["Id"] for i in sel if upd_map[i].get("Source") == "Winget"]
        ch_ids = [upd_map[i]["Id"] for i in sel if upd_map[i].get("Source") == "Choco"]
        uids_to_mark = [upd_map[i]["_uid"] for i in sel]

        cmds = []
        if wu_ids:
            id_arr = ",".join(f"'{x.replace(chr(39), chr(39)*2)}'" for x in wu_ids)
            cmds.append(
                f"$targetIds = @({id_arr}); $s = New-Object -ComObject Microsoft.Update.Session; "
                "$res = $s.CreateUpdateSearcher().Search(\"IsInstalled=0 and Type='Driver' and IsHidden=0\"); "
                "$coll = New-Object -ComObject Microsoft.Update.UpdateColl; "
                "foreach ($u in $res.Updates) { if ($targetIds -contains $u.Identity.UpdateID) { [void]$coll.Add($u); Write-Output ('Preparado: ' + $u.Title) } }; "
                "if ($coll.Count -gt 0) { "
                "  Write-Output ('Descargando ' + $coll.Count + ' driver(s) de Windows Update...'); "
                "  $dl = $s.CreateUpdateDownloader(); $dl.Updates = $coll; $null = $dl.Download(); "
                "  Write-Output ('Instalando ' + $coll.Count + ' driver(s)...'); "
                "  $inst = $s.CreateUpdateInstaller(); $inst.Updates = $coll; $r = $inst.Install(); "
                "  Write-Output ('[OK] WinUpdate ResultCode=' + $r.ResultCode + ' RebootRequired=' + $r.RebootRequired) }"
            )
        for wid in wg_ids:
            we = wid.replace("'", "''")
            cmds.append(f"Write-Output 'Actualizando con Winget: {we}'; winget.exe upgrade --id '{we}' --exact --silent --accept-package-agreements --accept-source-agreements")
        for cid_pkg in ch_ids:
            ce = cid_pkg.replace("'", "''")
            cmds.append(f"Write-Output 'Actualizando con Chocolatey: {ce}'; choco.exe upgrade '{ce}' -y --no-progress")

        status_bar.start(f"Descargando e instalando {len(sel)} driver(s)")

        def _done(ok, log_txt):
            if ok:
                session_installed_ids.update(uids_to_mark)
            needs_rb = "RebootRequired=True" in (log_txt or "")

            def _ui():
                msg = "Drivers instalados · Reinicia Windows para completar" if (ok and needs_rb) else ("Drivers instalados correctamente" if ok else "Error al instalar drivers (ver log)")
                status_bar.finish(ok, msg)
                if parent.winfo_exists():
                    search_driver_updates()
                    scan_drivers()
            root.after(0, _ui)

        run_ps_elevated("\n".join(cmds), visible=False, cwd=base_dir, on_done=_done, on_progress=lambda ln: root.after(0, lambda: status_bar.update_detail(ln)))

    upd_bar = tk.Frame(upd_box, bg=SURFACE)
    upd_bar.pack(fill="x")
    make_btn(upd_bar, "Buscar actualizaciones de drivers", search_driver_updates, "primary", 12, 4, 9).pack(side="left", padx=(0, 6))
    make_btn(upd_bar, "Descargar e instalar seleccionados", install_driver_updates, "neutral", 12, 4, 9).pack(side="left")

    # Inventario deduplicado de controladores instalados + Backup
    top_d = tk.Frame(f_dr, bg=SURFACE, highlightbackground=BORDER, highlightthickness=1, padx=12, pady=8)
    top_d.pack(fill="x", padx=12, pady=(0, 8))
    tk.Label(top_d, text="Buscar", bg=SURFACE, fg=MUTED, font=("Segoe UI", 9)).pack(side="left", padx=(0, 6))
    drv_q = tk.StringVar()
    tk.Entry(top_d, textvariable=drv_q, bg=BG, fg=TEXT, insertbackground=TEXT, relief="flat", width=24, font=("Segoe UI", 9), highlightbackground=BORDER, highlightthickness=1).pack(side="left", ipady=4, padx=(0, 10))
    only_old_var = tk.BooleanVar(value=False)
    tk.Checkbutton(top_d, text="Solo antiguos (>2 años)", variable=only_old_var, bg=SURFACE, fg=TEXT, selectcolor=BG, activebackground=SURFACE, activeforeground=TEXT, font=("Segoe UI", 9)).pack(side="left")
    lbl_drv_cnt = tk.Label(top_d, text="Sin escanear", bg=ELEVATED, fg=MUTED, font=("Consolas", 9), padx=10, pady=3)
    lbl_drv_cnt.pack(side="right")

    dr_wrap = tk.Frame(f_dr, bg=BG, highlightbackground=BORDER, highlightthickness=1)
    dr_wrap.pack(fill="both", expand=True, padx=12, pady=(0, 8))
    tv_dr = ttk.Treeview(dr_wrap, columns=("dev", "prov", "ver", "date", "inf", "age"), show="headings", style="Dark.Treeview")
    for cid, h, w, anc in [
        ("dev", "Dispositivo (deduplicado)", 295, "w"),
        ("prov", "Fabricante", 160, "w"),
        ("ver", "Versión", 125, "center"),
        ("date", "Fecha", 95, "center"),
        ("inf", "Archivo INF", 115, "center"),
        ("age", "Estado", 125, "center"),
    ]:
        tv_dr.heading(cid, text=h)
        tv_dr.column(cid, width=w, anchor=anc)
    vsb_d = ttk.Scrollbar(dr_wrap, orient="vertical", command=tv_dr.yview, style="Dark.Vertical.TScrollbar")
    tv_dr.configure(yscrollcommand=vsb_d.set)
    tv_dr.pack(side="left", fill="both", expand=True)
    vsb_d.pack(side="right", fill="y")
    tv_dr.tag_configure("e", background=BG, foreground=MUTED)
    tv_dr.tag_configure("o", background=ZEBRA_ALT, foreground=MUTED)
    tv_dr.tag_configure("old", background="#241D12", foreground=WARN)

    drv_rows = []

    def render_drivers(*_):
        q = drv_q.get().strip().lower()
        only_old = only_old_var.get()
        tv_dr.delete(*tv_dr.get_children())
        shown = 0
        for row in drv_rows:
            if only_old and not row["is_old"]:
                continue
            if q and q not in f"{row['dev']} {row['prov']} {row['inf']}".lower():
                continue
            tag = "old" if row["is_old"] else ("e" if shown % 2 == 0 else "o")
            tv_dr.insert("", "end", values=(row["dev"], row["prov"], row["ver"], row["date"], row["inf"], "Antiguo (>2a)" if row["is_old"] else "Actual"), tags=(tag,))
            shown += 1
        lbl_drv_cnt.config(text=f"{shown} / {len(drv_rows)} drivers únicos")

    drv_q.trace_add("write", render_drivers)
    only_old_var.trace_add("write", render_drivers)

    def scan_drivers():
        status_bar.start("Escaneando controladores instalados")

        def worker():
            ps = (
                "Get-CimInstance Win32_PnPSignedDriver -ErrorAction SilentlyContinue | "
                "Where-Object { ($_.FriendlyName -or $_.DeviceName -or $_.Description) -and $_.DriverVersion -and $_.InfName } | "
                "Select-Object @{N='Name';E={if($_.FriendlyName){$_.FriendlyName}elseif($_.DeviceName){$_.DeviceName}else{$_.Description}}}, "
                "DriverProviderName, DriverVersion, InfName, @{N='Date';E={if($_.DriverDate){$_.DriverDate.ToString('yyyy-MM-dd')}else{''}}} | "
                "ConvertTo-Json -Compress"
            )
            items = _parse_json_list(run_ps_capture(ps, timeout=14))
            cutoff = datetime.date.today() - datetime.timedelta(days=730)
            grouped = {}
            for it in items:
                nm = str(it.get("Name") or "").strip()
                inf = str(it.get("InfName") or "").strip()
                ver = str(it.get("DriverVersion") or "-").strip()
                if not nm:
                    continue
                key = (nm.lower(), inf.lower(), ver.lower())
                if key in grouped:
                    grouped[key]["count"] += 1
                    continue
                ds = str(it.get("Date") or "")
                is_old = False
                if len(ds) == 10:
                    try:
                        is_old = datetime.date.fromisoformat(ds) < cutoff
                    except ValueError:
                        pass
                grouped[key] = {
                    "raw_dev": nm,
                    "prov": str(it.get("DriverProviderName") or "-").strip(),
                    "ver": ver,
                    "date": ds or "-",
                    "inf": inf or "-",
                    "is_old": is_old,
                    "count": 1,
                }
            parsed = []
            for meta in sorted(grouped.values(), key=lambda x: x["raw_dev"].lower()):
                meta["dev"] = f"{meta['raw_dev']} (×{meta['count']})" if meta["count"] > 1 else meta["raw_dev"]
                parsed.append(meta)

            def _ui():
                if not parent.winfo_exists():
                    return
                drv_rows[:] = parsed
                render_drivers()
                old_c = sum(1 for r in drv_rows if r["is_old"])
                status_bar.finish(True, f"Drivers · {len(drv_rows)} únicos ({old_c} con más de 2 años)")

            root.after(0, _ui)

        threading.Thread(target=worker, daemon=True).start()

    def backup_drivers():
        dest = filedialog.askdirectory(title="Seleccionar carpeta destino para copia de seguridad de drivers")
        if not dest:
            return
        folder = os.path.join(dest, f"DriversBackup_{datetime.date.today().isoformat()}")
        f_esc = folder.replace("'", "''")
        ps = (
            f"New-Item -ItemType Directory -Path '{f_esc}' -Force | Out-Null; "
            f"Write-Output 'Exportando controladores a: {f_esc}'; "
            f"pnputil.exe /export-driver * '{f_esc}'; "
            f"Write-Output '[OK] Copia de seguridad finalizada en {f_esc}'"
        )
        status_bar.start("Exportando copia de seguridad de drivers")
        run_ps_elevated(ps, visible=False, cwd=base_dir, on_done=lambda ok, _l: root.after(0, lambda: status_bar.finish(ok, f"Backup guardado en {folder}" if ok else "Error o cancelación al exportar drivers")), on_progress=lambda ln: root.after(0, lambda: status_bar.update_detail(ln)))

    bar_d = tk.Frame(f_dr, bg=SURFACE, highlightbackground=BORDER, highlightthickness=1, padx=12, pady=8)
    bar_d.pack(fill="x", padx=12, pady=(0, 8))
    make_btn(bar_d, "Actualizar lista", scan_drivers, "neutral", 10, 4, 9).pack(side="left")
    make_btn(bar_d, "Copia de seguridad completa de drivers", backup_drivers, "neutral", 14, 4, 9).pack(side="right")

    def on_tab_open():
        switch_sub("net")

    return on_tab_open
