import csv
import ctypes
import fnmatch
import io
import json
import os
import socket
import ssl
import subprocess
import tempfile
import threading
import winreg
from ctypes import wintypes

advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
shell32 = ctypes.WinDLL("shell32", use_last_error=True)
psapi = ctypes.WinDLL("psapi", use_last_error=True)
ntdll = ctypes.WinDLL("ntdll", use_last_error=True)
user32 = ctypes.WinDLL("user32", use_last_error=True)

advapi32.OpenSCManagerW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD]
advapi32.OpenSCManagerW.restype = wintypes.HANDLE
advapi32.CloseServiceHandle.argtypes = [wintypes.HANDLE]
advapi32.CloseServiceHandle.restype = wintypes.BOOL
advapi32.EnumServicesStatusExW.argtypes = [
    wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD, wintypes.DWORD,
    ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
    ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.DWORD), wintypes.LPCWSTR,
]
advapi32.EnumServicesStatusExW.restype = wintypes.BOOL

kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
kernel32.CloseHandle.restype = wintypes.BOOL
kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
kernel32.WaitForSingleObject.restype = wintypes.DWORD
kernel32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
kernel32.GetExitCodeProcess.restype = wintypes.BOOL
kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
kernel32.OpenProcess.restype = wintypes.HANDLE
kernel32.GetProcessHandleCount.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
kernel32.GetProcessHandleCount.restype = wintypes.BOOL
kernel32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
kernel32.TerminateProcess.restype = wintypes.BOOL
kernel32.QueryFullProcessImageNameW.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]
kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL


def terminate_pid(pid):
    """Termina un proceso directamente vía Win32 TerminateProcess (más rápido y fiable que taskkill)."""
    if not pid:
        return False
    hp = kernel32.OpenProcess(0x0001, False, int(pid))  # PROCESS_TERMINATE
    if not hp:
        return False
    try:
        return bool(kernel32.TerminateProcess(hp, 1))
    finally:
        kernel32.CloseHandle(hp)


def get_process_exe_path(pid):
    """Devuelve la ruta completa del ejecutable de un PID usando QueryFullProcessImageNameW."""
    if not pid:
        return ""
    hp = kernel32.OpenProcess(0x1000, False, int(pid))
    if not hp:
        return ""
    try:
        buf = ctypes.create_unicode_buffer(1024)
        sz = wintypes.DWORD(len(buf))
        if kernel32.QueryFullProcessImageNameW(hp, 0, buf, ctypes.byref(sz)):
            return buf.value
        return ""
    finally:
        kernel32.CloseHandle(hp)


class _ProcessMemoryCounters(ctypes.Structure):
    _fields_ = [
        ("cb", wintypes.DWORD),
        ("PageFaultCount", wintypes.DWORD),
        ("PeakWorkingSetSize", ctypes.c_size_t),
        ("WorkingSetSize", ctypes.c_size_t),
        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
        ("PagefileUsage", ctypes.c_size_t),
        ("PeakPagefileUsage", ctypes.c_size_t),
    ]


psapi.GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.POINTER(_ProcessMemoryCounters), wintypes.DWORD]
psapi.GetProcessMemoryInfo.restype = wintypes.BOOL


def is_admin():
    try:
        return bool(shell32.IsUserAnAdmin())
    except OSError:
        return False


def get_process_handles_summary():
    """Devuelve (total_procs, total_handles, total_ram_mb, [(name, count, handles, ram_mb), ...])."""
    procs = get_all_processes()
    grouped = []
    total_procs = 0
    total_handles = 0
    total_ram = 0.0
    pmc = _ProcessMemoryCounters()
    pmc.cb = ctypes.sizeof(_ProcessMemoryCounters)
    hcount = wintypes.DWORD(0)

    for base_low, pids in procs.items():
        cnt = len(pids)
        total_procs += cnt
        h_sum = 0
        ram_sum = 0.0
        for pid in pids:
            if pid == 0:
                continue
            hp = kernel32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
            if not hp:
                continue
            try:
                if kernel32.GetProcessHandleCount(hp, ctypes.byref(hcount)):
                    h_sum += hcount.value
                if psapi.GetProcessMemoryInfo(hp, ctypes.byref(pmc), pmc.cb):
                    ram_sum += pmc.WorkingSetSize / (1024.0 * 1024.0)
            finally:
                kernel32.CloseHandle(hp)
        total_handles += h_sum
        total_ram += ram_sum
        grouped.append((base_low, cnt, h_sum, round(ram_sum, 1)))

    grouped.sort(key=lambda x: x[2], reverse=True)
    return total_procs, total_handles, round(total_ram, 1), grouped


def run_cmd_silent(args, timeout=6):
    """Ejecuta un comando nativo sin ventana (usado por Modo Guardian cuando ya es Admin)."""
    try:
        proc = subprocess.run(
            args, check=False, capture_output=True, text=True,
            timeout=timeout, startupinfo=_hidden_startupinfo(),
        )
        return proc.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False

SERVICE_START_PENDING = 2
SERVICE_RUNNING = 4
INVALID_HANDLE = ctypes.c_void_p(-1).value

CI_POLICY_SUBKEY = r"SYSTEM\CurrentControlSet\Control\CI\Policy"
CI_POLICY_VALUE = "VerifiedAndReputablePolicyState"
SAC_CIP_GUID = "{0283ac0f-fff1-49ae-ada1-8a933130cad6}"


class _ServiceStatusProcess(ctypes.Structure):
    _fields_ = [
        ("dwServiceType", wintypes.DWORD),
        ("dwCurrentState", wintypes.DWORD),
        ("dwControlsAccepted", wintypes.DWORD),
        ("dwWin32ExitCode", wintypes.DWORD),
        ("dwServiceSpecificExitCode", wintypes.DWORD),
        ("dwCheckPoint", wintypes.DWORD),
        ("dwWaitHint", wintypes.DWORD),
        ("dwProcessId", wintypes.DWORD),
        ("dwServiceFlags", wintypes.DWORD),
    ]


class _EnumServiceStatusProcessW(ctypes.Structure):
    _fields_ = [
        ("lpServiceName", wintypes.LPWSTR),
        ("lpDisplayName", wintypes.LPWSTR),
        ("ServiceStatusProcess", _ServiceStatusProcess),
    ]


class _ProcessEntry32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("th32DefaultHeapID", ctypes.POINTER(ctypes.c_ulong)),
        ("th32ModuleID", wintypes.DWORD),
        ("cntThreads", wintypes.DWORD),
        ("th32ParentProcessID", wintypes.DWORD),
        ("pcPriClassBase", wintypes.LONG),
        ("dwFlags", wintypes.DWORD),
        ("szExeFile", wintypes.WCHAR * 260),
    ]


class _ShellExecuteInfoW(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.DWORD),
        ("fMask", wintypes.ULONG),
        ("hwnd", wintypes.HWND),
        ("lpVerb", wintypes.LPCWSTR),
        ("lpFile", wintypes.LPCWSTR),
        ("lpParameters", wintypes.LPCWSTR),
        ("lpDirectory", wintypes.LPCWSTR),
        ("nShow", ctypes.c_int),
        ("hInstApp", wintypes.HINSTANCE),
        ("lpIDList", ctypes.c_void_p),
        ("lpClass", wintypes.LPCWSTR),
        ("hkeyClass", wintypes.HKEY),
        ("dwHotKey", wintypes.DWORD),
        ("hIcon", wintypes.HANDLE),
        ("hProcess", wintypes.HANDLE),
    ]


shell32.ShellExecuteExW.argtypes = [ctypes.POINTER(_ShellExecuteInfoW)]
shell32.ShellExecuteExW.restype = wintypes.BOOL


def _hidden_startupinfo():
    si = subprocess.STARTUPINFO()
    si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    return si


def run_ps_elevated(ps_code, visible=False, cwd=None, on_done=None, on_progress=None):
    """Ejecuta PowerShell elevado mediante archivo .ps1 temporal (sin limite de longitud en ShellExecuteExW)."""
    fd_log, log_path = tempfile.mkstemp(prefix="deter_", suffix=".log")
    os.close(fd_log)
    fd_ps, ps_path = tempfile.mkstemp(prefix="deter_", suffix=".ps1")
    os.close(fd_ps)

    log_esc = log_path.replace("'", "''")
    wrapped = (
        "$ErrorActionPreference = 'Continue'\n"
        f"& {{\n{ps_code}\n}} *>&1 | ForEach-Object {{ $_.ToString() | Out-File -FilePath '{log_esc}' -Encoding UTF8 -Append }}\n"
    )
    with open(ps_path, "w", encoding="utf-8-sig") as f:
        f.write(wrapped)

    flag = "" if visible else "-WindowStyle Hidden "
    params = f'-NoProfile -ExecutionPolicy Bypass {flag}-File "{ps_path}"'

    sei = _ShellExecuteInfoW()
    sei.cbSize = ctypes.sizeof(_ShellExecuteInfoW)
    sei.fMask = 0x00000040 | 0x00000400  # SEE_MASK_NOCLOSEPROCESS | SEE_MASK_FLAG_NO_UI
    sei.lpVerb = "runas"
    sei.lpFile = "powershell.exe"
    sei.lpParameters = params
    sei.lpDirectory = cwd
    sei.nShow = 1 if visible else 0

    def _cleanup(*paths):
        for p in paths:
            try:
                os.remove(p)
            except OSError:
                pass

    if not shell32.ShellExecuteExW(ctypes.byref(sei)):
        _cleanup(log_path, ps_path)
        if on_done:
            on_done(False, "Operacion cancelada o sin permisos UAC.")
        return False

    hproc = sei.hProcess

    def _read_log():
        try:
            with open(log_path, encoding="utf-8-sig", errors="replace") as f:
                return f.read().strip()
        except OSError:
            return ""

    def _waiter():
        code = wintypes.DWORD(0)
        last_seen = ""
        if hproc:
            while kernel32.WaitForSingleObject(hproc, 300) == 0x00000102:  # WAIT_TIMEOUT
                if on_progress:
                    txt = _read_log()
                    lines = [ln.strip() for ln in txt.splitlines() if ln.strip()]
                    if lines and lines[-1] != last_seen:
                        last_seen = lines[-1]
                        on_progress(last_seen)
            kernel32.GetExitCodeProcess(hproc, ctypes.byref(code))
            kernel32.CloseHandle(hproc)
        log_txt = _read_log()
        _cleanup(log_path, ps_path)
        if on_done:
            on_done(code.value == 0, log_txt)

    threading.Thread(target=_waiter, daemon=True).start()
    return True


def run_ps_capture(ps_code, timeout=8):
    try:
        proc = subprocess.run(
            ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps_code],
            check=False, capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=timeout, startupinfo=_hidden_startupinfo(),
        )
        return proc.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return ""


def get_all_services():
    result = {}
    scm = advapi32.OpenSCManagerW(None, None, 0x0004)
    if not scm:
        return result
    try:
        needed, count, resume = wintypes.DWORD(0), wintypes.DWORD(0), wintypes.DWORD(0)
        advapi32.EnumServicesStatusExW(
            scm, 0, 0x30, 0x03, None, 0,
            ctypes.byref(needed), ctypes.byref(count), ctypes.byref(resume), None,
        )
        if not needed.value:
            return result
        buf = (ctypes.c_byte * needed.value)()
        if not advapi32.EnumServicesStatusExW(
            scm, 0, 0x30, 0x03, ctypes.byref(buf), needed.value,
            ctypes.byref(needed), ctypes.byref(count), ctypes.byref(resume), None,
        ):
            return result
        arr = ctypes.cast(ctypes.byref(buf), ctypes.POINTER(_EnumServiceStatusProcessW * count.value)).contents
        for e in arr:
            if e.lpServiceName:
                sp = e.ServiceStatusProcess
                result[e.lpServiceName.lower()] = (e.lpServiceName, sp.dwCurrentState, sp.dwProcessId)
    finally:
        advapi32.CloseServiceHandle(scm)
    return result


def get_all_processes():
    procs = {}
    snap = kernel32.CreateToolhelp32Snapshot(0x02, 0)
    if snap == INVALID_HANDLE:
        return procs
    try:
        pe = _ProcessEntry32W()
        pe.dwSize = ctypes.sizeof(_ProcessEntry32W)
        if kernel32.Process32FirstW(snap, ctypes.byref(pe)):
            while True:
                exe = pe.szExeFile
                if exe:
                    base = exe[:-4] if exe.lower().endswith(".exe") else exe
                    procs.setdefault(base.lower(), []).append(pe.th32ProcessID)
                if not kernel32.Process32NextW(snap, ctypes.byref(pe)):
                    break
    finally:
        kernel32.CloseHandle(snap)
    return procs


def _split_reg_path(ps_path):
    up = ps_path.upper()
    if up.startswith("HKLM:\\"):
        return winreg.HKEY_LOCAL_MACHINE, ps_path[6:]
    if up.startswith("HKCU:\\"):
        return winreg.HKEY_CURRENT_USER, ps_path[6:]
    return None, None


def read_reg_value(ps_path, value_name):
    root, sub = _split_reg_path(ps_path)
    if not root:
        return None
    try:
        with winreg.OpenKey(root, sub, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as k:
            val, _ = winreg.QueryValueEx(k, value_name)
            return val
    except OSError:
        return None


def read_reg_dword(ps_path, value_name):
    val = read_reg_value(ps_path, value_name)
    return val if isinstance(val, int) else None


def read_service_start(service_name):
    return read_reg_dword(rf"HKLM:\SYSTEM\CurrentControlSet\Services\{service_name}", "Start")


def query_scheduled_tasks(target_paths):
    issues = {}
    if not target_paths:
        return issues
    try:
        proc = subprocess.run(
            ["schtasks.exe", "/Query", "/FO", "CSV", "/NH"],
            check=False, capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=5, startupinfo=_hidden_startupinfo(),
        )
        if proc.returncode != 0:
            return issues
        for row in csv.reader(io.StringIO(proc.stdout)):
            if len(row) < 3:
                continue
            full_name, status = row[0], row[2].strip().lower()
            if "disabled" in status or "deshabilitad" in status:
                continue
            for tp in target_paths:
                if full_name.lower().startswith(tp.lower()):
                    tag = "RUN:" if ("running" in status or "ejecuci" in status) else "ENA:"
                    short = full_name[len(tp):] if len(full_name) > len(tp) else full_name
                    issues.setdefault(tp, []).append(tag + short)
    except (OSError, subprocess.SubprocessError, csv.Error):
        return issues
    return issues


def get_sac_cip_path():
    windir = os.environ.get("WINDIR", r"C:\Windows")
    return os.path.join(windir, "System32", "CodeIntegrity", "CiPolicies", "Active", f"{SAC_CIP_GUID}.cip")


def get_ci_policy_status():
    return read_reg_dword(rf"HKLM:\{CI_POLICY_SUBKEY}", CI_POLICY_VALUE), os.path.exists(get_sac_cip_path())


def query_ci_events(max_events=10):
    ps = (
        "$ev = Get-WinEvent -LogName 'Microsoft-Windows-CodeIntegrity/Operational' -MaxEvents 40 -ErrorAction SilentlyContinue "
        "| Where-Object { $_.Id -eq 3077 -or $_.Id -eq 3076 } "
        f"| Select-Object -First {int(max_events)} Id, @{{N='Time';E={{$_.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')}}}}, Message; "
        "if ($ev) { $ev | ConvertTo-Json -Compress }"
    )
    out = run_ps_capture(ps, timeout=8)
    if not out:
        return []
    try:
        data = json.loads(out)
        return [data] if isinstance(data, dict) else (data if isinstance(data, list) else [])
    except json.JSONDecodeError:
        return []


def test_https_443(host="store.steampowered.com", timeout=4.0):
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=timeout) as sock, ctx.wrap_socket(sock, server_hostname=host):
            return True, f"HTTPS 443 OK ({host})"
    except (OSError, ssl.SSLError) as exc:
        return False, f"Fallo HTTPS 443 ({host}): {exc}"


def get_steam_path():
    val = read_reg_value(r"HKCU:\Software\Valve\Steam", "SteamPath")
    return os.path.normpath(val) if isinstance(val, str) and val else None


def query_installed_appx():
    ps = (
        "$p = Get-AppxPackage -AllUsers -ErrorAction SilentlyContinue; "
        "if (-not $p) { $p = Get-AppxPackage -ErrorAction SilentlyContinue }; "
        "if ($p) { $p | Select-Object -ExpandProperty Name -Unique }"
    )
    return {line.strip().lower() for line in run_ps_capture(ps, timeout=12).splitlines() if line.strip()}


def is_onedrive_installed():
    roots = [
        os.path.join(os.environ.get("LOCALAPPDATA", ""), "Microsoft", "OneDrive", "OneDrive.exe"),
        os.path.join(os.environ.get("PROGRAMFILES", r"C:\Program Files"), "Microsoft OneDrive", "OneDrive.exe"),
        os.path.join(os.environ.get("PROGRAMFILES(X86)", r"C:\Program Files (x86)"), "Microsoft OneDrive", "OneDrive.exe"),
    ]
    return any(os.path.exists(p) for p in roots)


def folder_size_bytes(path, pattern=None):
    total = 0
    if not path or not os.path.exists(path):
        return 0
    try:
        for root_dir, _dirs, files in os.walk(path):
            for fn in files:
                if pattern and not fnmatch.fnmatch(fn.lower(), pattern.lower()):
                    continue
                try:
                    total += os.path.getsize(os.path.join(root_dir, fn))
                except OSError:
                    pass
    except OSError:
        pass
    return total


def format_bytes(num):
    for unit in ("B", "KB", "MB", "GB"):
        if num < 1024.0:
            return f"{int(num)} B" if unit == "B" else f"{num:.2f} {unit}"
        num /= 1024.0
    return f"{num:.2f} TB"


def format_hms(seconds):
    total = int(seconds)
    return f"{total // 3600:02d}:{(total % 3600) // 60:02d}:{total % 60:02d}"


# --- Win32 Process Control (Priority, Affinity, Suspend/Resume, Foreground, CPU) ---
PRIORITY_CLASSES = {
    "Idle": 0x00000040,
    "BelowNormal": 0x00004000,
    "Normal": 0x00000020,
    "AboveNormal": 0x00008000,
    "High": 0x00000080,
    "Realtime": 0x00000100,
}
PRIORITY_NAMES = {v: k for k, v in PRIORITY_CLASSES.items()}

kernel32.SetPriorityClass.argtypes = [wintypes.HANDLE, wintypes.DWORD]
kernel32.SetPriorityClass.restype = wintypes.BOOL
kernel32.GetPriorityClass.argtypes = [wintypes.HANDLE]
kernel32.GetPriorityClass.restype = wintypes.DWORD
kernel32.SetProcessAffinityMask.argtypes = [wintypes.HANDLE, ctypes.c_size_t]
kernel32.SetProcessAffinityMask.restype = wintypes.BOOL
kernel32.GetProcessTimes.argtypes = [
    wintypes.HANDLE,
    ctypes.POINTER(wintypes.FILETIME),
    ctypes.POINTER(wintypes.FILETIME),
    ctypes.POINTER(wintypes.FILETIME),
    ctypes.POINTER(wintypes.FILETIME),
]
kernel32.GetProcessTimes.restype = wintypes.BOOL
ntdll.NtSuspendProcess.argtypes = [wintypes.HANDLE]
ntdll.NtSuspendProcess.restype = ctypes.c_long
ntdll.NtResumeProcess.argtypes = [wintypes.HANDLE]
ntdll.NtResumeProcess.restype = ctypes.c_long
user32.GetForegroundWindow.argtypes = []
user32.GetForegroundWindow.restype = wintypes.HWND
user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
user32.GetWindowThreadProcessId.restype = wintypes.DWORD


def get_foreground_pid():
    hwnd = user32.GetForegroundWindow()
    if not hwnd:
        return 0
    pid = wintypes.DWORD(0)
    user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
    return int(pid.value)


def get_process_priority(pid):
    hp = kernel32.OpenProcess(0x1000, False, int(pid))
    if not hp:
        return "N/A"
    try:
        val = kernel32.GetPriorityClass(hp)
        return PRIORITY_NAMES.get(val, "Normal" if val else "N/A")
    finally:
        kernel32.CloseHandle(hp)


def set_process_priority(pid, prio_name):
    code = PRIORITY_CLASSES.get(prio_name)
    if not code:
        return False
    hp = kernel32.OpenProcess(0x0200, False, int(pid))  # PROCESS_SET_INFORMATION
    if not hp:
        return False
    try:
        return bool(kernel32.SetPriorityClass(hp, code))
    finally:
        kernel32.CloseHandle(hp)


def set_process_affinity(pid, mask):
    if not mask or mask <= 0:
        return False
    hp = kernel32.OpenProcess(0x0200, False, int(pid))  # PROCESS_SET_INFORMATION
    if not hp:
        return False
    try:
        return bool(kernel32.SetProcessAffinityMask(hp, int(mask)))
    finally:
        kernel32.CloseHandle(hp)


def suspend_process(pid):
    hp = kernel32.OpenProcess(0x0800, False, int(pid))  # PROCESS_SUSPEND_RESUME
    if not hp:
        return False
    try:
        return ntdll.NtSuspendProcess(hp) == 0
    finally:
        kernel32.CloseHandle(hp)


def resume_process(pid):
    hp = kernel32.OpenProcess(0x0800, False, int(pid))  # PROCESS_SUSPEND_RESUME
    if not hp:
        return False
    try:
        return ntdll.NtResumeProcess(hp) == 0
    finally:
        kernel32.CloseHandle(hp)


def get_process_cpu_times(pid):
    """Devuelve tiempo CPU acumulado (kernel + user) en segundos, o None si no accesible."""
    hp = kernel32.OpenProcess(0x1000, False, int(pid))
    if not hp:
        return None
    try:
        ct, et, kt, ut = wintypes.FILETIME(), wintypes.FILETIME(), wintypes.FILETIME(), wintypes.FILETIME()
        if not kernel32.GetProcessTimes(hp, ctypes.byref(ct), ctypes.byref(et), ctypes.byref(kt), ctypes.byref(ut)):
            return None
        k_ticks = (kt.dwHighDateTime << 32) | kt.dwLowDateTime
        u_ticks = (ut.dwHighDateTime << 32) | ut.dwLowDateTime
        return (k_ticks + u_ticks) / 1e7
    finally:
        kernel32.CloseHandle(hp)


def get_installed_win32_programs():
    """Lee programas Win32/MSI instalados desde las ramas Uninstall del Registro."""
    roots = [
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
    ]
    seen, out = set(), []
    for hive, sub in roots:
        try:
            with winreg.OpenKey(hive, sub) as k:
                i = 0
                while True:
                    try:
                        sk_name = winreg.EnumKey(k, i)
                        i += 1
                    except OSError:
                        break
                    try:
                        with winreg.OpenKey(k, sk_name) as sk:
                            def _rv(nm, key=sk):
                                try:
                                    v, _ = winreg.QueryValueEx(key, nm)
                                    return str(v).strip() if v is not None else ""
                                except OSError:
                                    return ""

                            if _rv("SystemComponent") == "1" or _rv("ParentKeyName"):
                                continue
                            name = _rv("DisplayName")
                            uninst = _rv("QuietUninstallString") or _rv("UninstallString")
                            if not name or not uninst:
                                continue
                            dedup = name.lower()
                            if dedup in seen:
                                continue
                            seen.add(dedup)
                            out.append({
                                "name": name,
                                "version": _rv("DisplayVersion") or "-",
                                "publisher": _rv("Publisher") or "-",
                                "date": _rv("InstallDate") or "-",
                                "install_loc": _rv("InstallLocation"),
                                "uninstall": uninst,
                            })
                    except OSError:
                        continue
        except OSError:
            continue
    out.sort(key=lambda x: x["name"].lower())
    return out


def scan_program_leftovers(display_name, publisher="", install_loc=""):
    """Busca carpetas y claves de registro huérfanas tras desinstalar un programa Win32."""
    tokens = []
    clean = "".join(ch if ch.isalnum() or ch == " " else " " for ch in display_name).strip()
    if len(clean) >= 4:
        tokens.append(clean.lower())
    parts = [p for p in clean.split() if len(p) >= 4 and p.lower() not in {"microsoft", "windows", "update", "setup", "runtime", "driver", "client", "edition", "studio"}]
    if parts:
        tokens.append(parts[0].lower())
    pub_clean = "".join(ch if ch.isalnum() or ch == " " else " " for ch in (publisher or "")).strip().lower()
    if len(pub_clean) >= 5 and pub_clean not in {"microsoft corporation", "microsoft", "unknown"}:
        tokens.append(pub_clean.split()[0])
    tokens = list(dict.fromkeys(tokens))

    found_dirs = []
    if install_loc and os.path.isdir(install_loc):
        found_dirs.append(os.path.normpath(install_loc))

    search_roots = [
        os.environ.get("LOCALAPPDATA", ""),
        os.environ.get("APPDATA", ""),
        os.environ.get("PROGRAMDATA", r"C:\ProgramData"),
        os.environ.get("PROGRAMFILES", r"C:\Program Files"),
        os.environ.get("PROGRAMFILES(X86)", r"C:\Program Files (x86)"),
    ]
    protected_dirs = {"microsoft", "windows", "windowsapps", "packages", "temp", "common files", "internet explorer", "windows defender", "windows nt", "windows security", "deter"}
    for root_dir in search_roots:
        if not root_dir or not os.path.isdir(root_dir):
            continue
        try:
            for entry in os.scandir(root_dir):
                if not entry.is_dir():
                    continue
                low = entry.name.lower()
                if low in protected_dirs:
                    continue
                if any(t in low for t in tokens):
                    norm = os.path.normpath(entry.path)
                    if norm not in found_dirs:
                        found_dirs.append(norm)
        except OSError:
            continue

    found_regs = []
    for hive, hive_lbl in [(winreg.HKEY_CURRENT_USER, "HKCU"), (winreg.HKEY_LOCAL_MACHINE, "HKLM")]:
        try:
            with winreg.OpenKey(hive, "SOFTWARE") as k:
                i = 0
                while True:
                    try:
                        sk = winreg.EnumKey(k, i)
                        i += 1
                    except OSError:
                        break
                    low = sk.lower()
                    if low in protected_dirs or low in {"classes", "policies", "clients", "registeredapplications", "wow6432node"}:
                        continue
                    if any(t in low for t in tokens):
                        found_regs.append(f"{hive_lbl}\\SOFTWARE\\{sk}")
        except OSError:
            continue

    return found_dirs[:30], found_regs[:20]


def load_deter_config(base_dir):
    path = os.path.join(base_dir, "nesasio_config.json")
    default = {
        "terms_accepted_v1": False,
        "always_stop_keys": [],
        "probalance_on": False,
        "probalance_threshold": 65,
        "cpu_rules": {},
        "game_boost_on": False,
        "game_exes": ["cs2", "valorant-win64-shipping", "fortniteclient-win64-shipping", "gta5", "cyberpunk2077", "eldenring", "r5apex", "cod"],
        "steam_extra_dirs": [],
        "sleep_auto_on": False,
        "sleep_apps": [],
    }
    try:
        if os.path.exists(path):
            with open(path, encoding="utf-8") as fh:
                data = json.load(fh)
            if isinstance(data, dict):
                default.update(data)
    except (OSError, ValueError):
        pass
    return default


def save_deter_config(base_dir, cfg):
    path = os.path.join(base_dir, "nesasio_config.json")
    try:
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(cfg, fh, indent=2, ensure_ascii=False)
    except OSError:
        pass


_SKIP_EXE_TOKENS = (
    "unins", "setup", "install", "redist", "vcredist", "dxsetup", "dotnet",
    "crashhandler", "crashreport", "unitycrash", "bugsplat", "easyanticheat",
    "battleye", "beclient", "beservice", "vc_redist", "physx", "launcher_helper",
    "cefprocess", "webhelper", "updater", "patcher", "ueprereq",
)
_SKIP_DIR_TOKENS = {"_commonredist", "redist", "directx", "vcredist", "dotnet", "installers", "easyanticheat", "battleye"}


def _pick_main_game_exe(game_dir):
    """Elige el ejecutable principal (mayor .exe no auxiliar) dentro de la carpeta de un juego."""
    best = (0, None)
    base_depth = game_dir.rstrip("\\/").count(os.sep)
    try:
        for rdir, dirs, files in os.walk(game_dir):
            depth = rdir.rstrip("\\/").count(os.sep) - base_depth
            dirs[:] = [d for d in dirs if d.lower() not in _SKIP_DIR_TOKENS] if depth < 3 else []
            for fn in files:
                low = fn.lower()
                if not low.endswith(".exe"):
                    continue
                if any(tok in low for tok in _SKIP_EXE_TOKENS):
                    continue
                fp = os.path.join(rdir, fn)
                try:
                    sz = os.path.getsize(fp)
                except OSError:
                    continue
                if sz > best[0]:
                    best = (sz, low[:-4])
    except OSError:
        return None
    return best[1]


def scan_steam_games(extra_dirs=None):
    """Descubre librerías de Steam (libraryfolders.vdf) y extrae ejecutables de juegos instalados.
    Devuelve (found_exes_list, libraries_found_list, error_msg_or_None).
    """
    import re

    libraries = []
    steam_candidates = []
    sp = get_steam_path()
    if sp:
        steam_candidates.append(sp)
    for fallback in (r"C:\Program Files (x86)\Steam", r"C:\Program Files\Steam"):
        if fallback not in steam_candidates and os.path.isdir(fallback):
            steam_candidates.append(fallback)

    for root_steam in steam_candidates:
        if os.path.isdir(os.path.join(root_steam, "steamapps")):
            norm = os.path.normpath(root_steam)
            if norm not in libraries:
                libraries.append(norm)
        vdf = os.path.join(root_steam, "steamapps", "libraryfolders.vdf")
        if os.path.isfile(vdf):
            try:
                with open(vdf, encoding="utf-8", errors="ignore") as fh:
                    txt = fh.read()
                for m in re.finditer(r'"path"\s+"([^"]+)"', txt):
                    lib = os.path.normpath(m.group(1).replace("\\\\", "\\"))
                    if os.path.isdir(lib) and lib not in libraries:
                        libraries.append(lib)
            except OSError:
                pass

    for extra in (extra_dirs or []):
        if extra and os.path.isdir(extra):
            norm = os.path.normpath(extra)
            if norm not in libraries:
                libraries.append(norm)

    if not libraries:
        return [], [], "No se encontró ninguna carpeta de librería de Steam."

    found_exes = []
    seen = set()
    for lib in libraries:
        sa = os.path.join(lib, "steamapps")
        common = os.path.join(sa, "common")
        # 1. Leer manifiestos appmanifest_*.acf si existen
        game_dirs = []
        if os.path.isdir(sa):
            try:
                for fn in os.listdir(sa):
                    if fn.lower().startswith("appmanifest_") and fn.lower().endswith(".acf"):
                        try:
                            with open(os.path.join(sa, fn), encoding="utf-8", errors="ignore") as fh:
                                acf = fh.read()
                            m_dir = re.search(r'"installdir"\s+"([^"]+)"', acf)
                            if m_dir:
                                gd = os.path.join(common, m_dir.group(1))
                                if os.path.isdir(gd) and gd not in game_dirs:
                                    game_dirs.append(gd)
                        except OSError:
                            pass
            except OSError:
                pass
        # 2. Si es una carpeta añadida manualmente (o sin .acf), escanear subcarpetas directas
        scan_root = common if os.path.isdir(common) else lib
        if not game_dirs and os.path.isdir(scan_root):
            try:
                for entry in os.scandir(scan_root):
                    if entry.is_dir() and entry.name.lower() not in _SKIP_DIR_TOKENS:
                        game_dirs.append(entry.path)
            except OSError:
                pass

        for gd in game_dirs:
            exe = _pick_main_game_exe(gd)
            if exe and exe not in seen:
                seen.add(exe)
                found_exes.append(exe)

    if not found_exes:
        return [], libraries, "Se encontraron carpetas pero ningún ejecutable de juego."
    return sorted(found_exes), libraries, None
