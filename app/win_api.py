import csv
import ctypes
import fnmatch
import io
import json
import os
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import winreg
from ctypes import wintypes

advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
shell32 = ctypes.WinDLL("shell32", use_last_error=True)
user32 = ctypes.WinDLL("user32", use_last_error=True)
iphlpapi = ctypes.WinDLL("iphlpapi", use_last_error=True)
ntdll = ctypes.WinDLL("ntdll", use_last_error=True)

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


class _UnicodeString(ctypes.Structure):
    _fields_ = [
        ("Length", wintypes.USHORT),
        ("MaximumLength", wintypes.USHORT),
        ("Buffer", wintypes.LPWSTR),
    ]


class _SystemProcessInfo(ctypes.Structure):
    _fields_ = [
        ("NextEntryOffset", wintypes.ULONG),
        ("NumberOfThreads", wintypes.ULONG),
        ("WorkingSetPrivateSize", ctypes.c_longlong),
        ("HardFaultCount", wintypes.ULONG),
        ("NumberOfThreadsHighWatermark", wintypes.ULONG),
        ("CycleTime", ctypes.c_ulonglong),
        ("CreateTime", ctypes.c_longlong),
        ("UserTime", ctypes.c_longlong),
        ("KernelTime", ctypes.c_longlong),
        ("ImageName", _UnicodeString),
        ("BasePriority", wintypes.LONG),
        ("UniqueProcessId", ctypes.c_void_p),
        ("InheritedFromUniqueProcessId", ctypes.c_void_p),
        ("HandleCount", wintypes.ULONG),
        ("SessionId", wintypes.ULONG),
        ("UniqueProcessKey", ctypes.c_size_t),
        ("PeakVirtualSize", ctypes.c_size_t),
        ("VirtualSize", ctypes.c_size_t),
        ("PageFaultCount", wintypes.ULONG),
        ("PeakWorkingSetSize", ctypes.c_size_t),
        ("WorkingSetSize", ctypes.c_size_t),
        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
        ("PagefileUsage", ctypes.c_size_t),
        ("PeakPagefileUsage", ctypes.c_size_t),
        ("PrivatePageCount", ctypes.c_size_t),
        ("ReadOperationCount", ctypes.c_longlong),
        ("WriteOperationCount", ctypes.c_longlong),
        ("OtherOperationCount", ctypes.c_longlong),
        ("ReadTransferCount", ctypes.c_longlong),
        ("WriteTransferCount", ctypes.c_longlong),
        ("OtherTransferCount", ctypes.c_longlong),
    ]


class _Luid(ctypes.Structure):
    _fields_ = [("LowPart", wintypes.DWORD), ("HighPart", wintypes.LONG)]


class _LuidAndAttributes(ctypes.Structure):
    _fields_ = [("Luid", _Luid), ("Attributes", wintypes.DWORD)]


class _TokenPrivileges(ctypes.Structure):
    _fields_ = [("PrivilegeCount", wintypes.DWORD), ("Privileges", _LuidAndAttributes * 1)]


advapi32.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
advapi32.OpenProcessToken.restype = wintypes.BOOL
advapi32.LookupPrivilegeValueW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, ctypes.POINTER(_Luid)]
advapi32.LookupPrivilegeValueW.restype = wintypes.BOOL
advapi32.AdjustTokenPrivileges.argtypes = [
    wintypes.HANDLE, wintypes.BOOL, ctypes.POINTER(_TokenPrivileges),
    wintypes.DWORD, ctypes.c_void_p, ctypes.c_void_p,
]
advapi32.AdjustTokenPrivileges.restype = wintypes.BOOL
kernel32.GetCurrentProcess.argtypes = []
kernel32.GetCurrentProcess.restype = wintypes.HANDLE


def is_admin():
    try:
        return bool(shell32.IsUserAnAdmin())
    except OSError:
        return False


def enable_debug_privilege():
    """Activa SeDebugPrivilege en el token actual (si es Admin) para inspeccionar servicios SYSTEM/Session 0."""
    tok = wintypes.HANDLE()
    if not advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), 0x0028, ctypes.byref(tok)):  # ADJUST_PRIVILEGES | QUERY
        return False
    try:
        luid = _Luid()
        if not advapi32.LookupPrivilegeValueW(None, "SeDebugPrivilege", ctypes.byref(luid)):
            return False
        tp = _TokenPrivileges()
        tp.PrivilegeCount = 1
        tp.Privileges[0].Luid = luid
        tp.Privileges[0].Attributes = 0x00000002  # SE_PRIVILEGE_ENABLED
        return bool(advapi32.AdjustTokenPrivileges(tok, False, ctypes.byref(tp), 0, None, None))
    finally:
        kernel32.CloseHandle(tok)


shell32.ShellExecuteW.argtypes = [
    wintypes.HWND, wintypes.LPCWSTR, wintypes.LPCWSTR,
    wintypes.LPCWSTR, wintypes.LPCWSTR, ctypes.c_int,
]
shell32.ShellExecuteW.restype = ctypes.c_void_p


def require_admin_or_relaunch(script_path):
    """Obliga a ejecutar Nesasio como Administrador (salvo en pruebas headless con NESASIO_NO_ELEVATE=1)."""
    if is_admin() or os.environ.get("NESASIO_NO_ELEVATE") == "1":
        enable_debug_privilege()
        return True
    params = f'-B "{os.path.abspath(script_path)}"'
    rc = shell32.ShellExecuteW(None, "runas", sys.executable, params, os.path.dirname(os.path.abspath(script_path)), 1)
    return (rc or 0) <= 32


def get_system_processes_snapshot():
    """Lee 100% de los procesos del kernel (incluidos PPL/Sistema) vía NtQuerySystemInformation(5).
    Devuelve (procs_by_name, pid_stats) donde pid_stats[pid] = (handles, ram_mb, cpu_sec, io_bytes).
    """
    procs = {}
    pid_stats = {}
    sz = wintypes.ULONG(256 * 1024)
    buf = None
    for _ in range(8):
        buf = ctypes.create_string_buffer(sz.value)
        ret = wintypes.ULONG(0)
        st = ntdll.NtQuerySystemInformation(5, buf, sz.value, ctypes.byref(ret)) & 0xFFFFFFFF
        if st == 0xC0000004:  # STATUS_INFO_LENGTH_MISMATCH
            sz.value = max(ret.value + 65536, sz.value * 2)
            continue
        if st != 0:
            return get_all_processes(), {}
        break
    else:
        return get_all_processes(), {}

    off = 0
    while True:
        spi = _SystemProcessInfo.from_buffer(buf, off)
        pid = int(spi.UniqueProcessId or 0)
        raw_name = spi.ImageName.Buffer or ("System Idle Process" if pid == 0 else "System")
        base = raw_name[:-4] if raw_name.lower().endswith(".exe") else raw_name
        key = base.lower()
        procs.setdefault(key, []).append(pid)
        ram_bytes = spi.WorkingSetPrivateSize if spi.WorkingSetPrivateSize > 0 else spi.PrivatePageCount
        cpu_sec = (spi.KernelTime + spi.UserTime) / 1e7
        rd_bytes = max(0, int(spi.ReadTransferCount))
        wr_bytes = max(0, int(spi.WriteTransferCount))
        pid_stats[pid] = (int(spi.HandleCount), ram_bytes / (1024.0 * 1024.0), cpu_sec, rd_bytes, wr_bytes)
        if not spi.NextEntryOffset:
            break
        off += spi.NextEntryOffset
    return procs, pid_stats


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
            scm, 0, 0x3B, 0x03, None, 0,
            ctypes.byref(needed), ctypes.byref(count), ctypes.byref(resume), None,
        )
        if not needed.value:
            return result
        buf = (ctypes.c_byte * needed.value)()
        if not advapi32.EnumServicesStatusExW(
            scm, 0, 0x3B, 0x03, ctypes.byref(buf), needed.value,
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


def get_running_services_by_pid():
    """Devuelve {pid: [ServiceName, ...]} para todos los servicios activos (incluidos protegidos y de usuario)."""
    by_pid = {}
    for name, st, pid in get_all_services().values():
        if pid and st == SERVICE_RUNNING:
            by_pid.setdefault(int(pid), []).append(name)
    for lst in by_pid.values():
        lst.sort(key=str.lower)
    return by_pid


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


_TCP_STATES = {
    2: "LISTENING",
    3: "SYN_SENT",
    4: "SYN_RCVD",
    5: "ESTABLISHED",
    8: "CLOSE_WAIT",
}


class _MibTcpRowOwnerPid(ctypes.Structure):
    _fields_ = [
        ("dwState", wintypes.DWORD),
        ("dwLocalAddr", wintypes.DWORD),
        ("dwLocalPort", wintypes.DWORD),
        ("dwRemoteAddr", wintypes.DWORD),
        ("dwRemotePort", wintypes.DWORD),
        ("dwOwningPid", wintypes.DWORD),
    ]


class _MibTcp6RowOwnerPid(ctypes.Structure):
    _fields_ = [
        ("ucLocalAddr", ctypes.c_ubyte * 16),
        ("dwLocalScopeId", wintypes.DWORD),
        ("dwLocalPort", wintypes.DWORD),
        ("ucRemoteAddr", ctypes.c_ubyte * 16),
        ("dwRemoteScopeId", wintypes.DWORD),
        ("dwRemotePort", wintypes.DWORD),
        ("dwState", wintypes.DWORD),
        ("dwOwningPid", wintypes.DWORD),
    ]


class _Guid(ctypes.Structure):
    _fields_ = [
        ("Data1", wintypes.DWORD),
        ("Data2", wintypes.WORD),
        ("Data3", wintypes.WORD),
        ("Data4", ctypes.c_ubyte * 8),
    ]


class _MibIfRow2(ctypes.Structure):
    _fields_ = [
        ("InterfaceLuid", ctypes.c_ulonglong),
        ("InterfaceIndex", wintypes.ULONG),
        ("InterfaceGuid", _Guid),
        ("Alias", wintypes.WCHAR * 257),
        ("Description", wintypes.WCHAR * 257),
        ("PhysicalAddressLength", wintypes.ULONG),
        ("PhysicalAddress", ctypes.c_ubyte * 32),
        ("PermanentPhysicalAddress", ctypes.c_ubyte * 32),
        ("Mtu", wintypes.ULONG),
        ("Type", wintypes.ULONG),
        ("TunnelType", wintypes.ULONG),
        ("MediaType", wintypes.ULONG),
        ("PhysicalMediumType", wintypes.ULONG),
        ("AccessType", wintypes.ULONG),
        ("DirectionType", wintypes.ULONG),
        ("InterfaceAndOperStatusFlags", ctypes.c_ubyte),
        ("OperStatus", wintypes.ULONG),
        ("AdminStatus", wintypes.ULONG),
        ("MediaConnectState", wintypes.ULONG),
        ("NetworkGuid", _Guid),
        ("ConnectionType", wintypes.ULONG),
        ("TransmitLinkSpeed", ctypes.c_ulonglong),
        ("ReceiveLinkSpeed", ctypes.c_ulonglong),
        ("InOctets", ctypes.c_ulonglong),
        ("InUcastPkts", ctypes.c_ulonglong),
        ("InNUcastPkts", ctypes.c_ulonglong),
        ("InDiscards", ctypes.c_ulonglong),
        ("InErrors", ctypes.c_ulonglong),
        ("InUnknownProtos", ctypes.c_ulonglong),
        ("InUcastOctets", ctypes.c_ulonglong),
        ("InMulticastOctets", ctypes.c_ulonglong),
        ("InBroadcastOctets", ctypes.c_ulonglong),
        ("OutOctets", ctypes.c_ulonglong),
        ("OutUcastPkts", ctypes.c_ulonglong),
        ("OutNUcastPkts", ctypes.c_ulonglong),
        ("OutDiscards", ctypes.c_ulonglong),
        ("OutErrors", ctypes.c_ulonglong),
        ("OutUcastOctets", ctypes.c_ulonglong),
        ("OutMulticastOctets", ctypes.c_ulonglong),
        ("OutBroadcastOctets", ctypes.c_ulonglong),
        ("OutQLen", ctypes.c_ulonglong),
    ]


iphlpapi.GetIfTable2.argtypes = [ctypes.POINTER(ctypes.c_void_p)]
iphlpapi.GetIfTable2.restype = wintypes.ULONG
iphlpapi.FreeMibTable.argtypes = [ctypes.c_void_p]
iphlpapi.FreeMibTable.restype = None


def get_hardware_net_bytes():
    """Devuelve (out_bytes, in_bytes) exactos de 64 bits de los adaptadores físicos activos (Ethernet/Wi-Fi) vía GetIfTable2."""
    ptr = ctypes.c_void_p()
    if iphlpapi.GetIfTable2(ctypes.byref(ptr)) != 0 or not ptr.value:
        return 0, 0
    out_b, in_b = 0, 0
    try:
        num = ctypes.c_ulong.from_address(ptr.value).value
        base = ptr.value + 8  # ULONG NumEntries + 4 bytes padding en x64
        rsz = ctypes.sizeof(_MibIfRow2)
        for i in range(num):
            row = _MibIfRow2.from_address(base + i * rsz)
            flags = int(row.InterfaceAndOperStatusFlags)
            # Solo adaptadores físicos activos (HardwareInterface=0x01, sin FilterInterface=0x02)
            if row.OperStatus == 1 and row.Type in (6, 71) and (flags & 0x01) and not (flags & 0x02):
                out_b += int(row.OutOctets)
                in_b += int(row.InOctets)
    finally:
        iphlpapi.FreeMibTable(ptr)
    return out_b, in_b


def format_speed_bps(bytes_per_sec):
    """Formatea velocidad de red en bps/Kbps/Mbps/Gbps (igual que Speedtest y el Administrador de tareas)."""
    bits = max(0.0, float(bytes_per_sec) * 8.0)
    if bits >= 1_000_000_000:
        return f"{bits / 1_000_000_000:.2f} Gbps"
    if bits >= 1_000_000:
        return f"{bits / 1_000_000:.1f} Mbps"
    if bits >= 1_000:
        return f"{bits / 1_000:.0f} Kbps"
    return f"{bits:.0f} bps"


def get_tcp_connections_by_pid():
    """Devuelve {pid: (remote_endpoint, state)} leyendo GetExtendedTcpTable (IPv4 + IPv6) nativo."""
    tcp_by_pid = {}
    for af, is_v6, row_cls in ((2, False, _MibTcpRowOwnerPid), (23, True, _MibTcp6RowOwnerPid)):
        sz = wintypes.DWORD(0)
        iphlpapi.GetExtendedTcpTable(None, ctypes.byref(sz), False, af, 5, 0)
        if sz.value < 4:
            continue
        buf = ctypes.create_string_buffer(sz.value)
        if iphlpapi.GetExtendedTcpTable(buf, ctypes.byref(sz), False, af, 5, 0) != 0:
            continue
        cnt = struct.unpack_from("<I", buf, 0)[0]
        rsz = ctypes.sizeof(row_cls)
        for i in range(cnt):
            if 4 + (i + 1) * rsz > sz.value:
                break
            row = row_cls.from_buffer(buf, 4 + i * rsz)
            pid = int(row.dwOwningPid)
            st = _TCP_STATES.get(int(row.dwState))
            if pid == 0 or not st:
                continue
            lport = socket.ntohs(row.dwLocalPort & 0xFFFF)
            rport = socket.ntohs(row.dwRemotePort & 0xFFFF)
            if is_v6:
                lip = socket.inet_ntop(socket.AF_INET6, bytes(row.ucLocalAddr))
                rip = socket.inet_ntop(socket.AF_INET6, bytes(row.ucRemoteAddr))
                ep = f"[{rip}]:{rport}" if st != "LISTENING" else f"(Escucha) [{lip}]:{lport}"
            else:
                lip = socket.inet_ntoa(struct.pack("<I", row.dwLocalAddr))
                rip = socket.inet_ntoa(struct.pack("<I", row.dwRemoteAddr))
                ep = f"{rip}:{rport}" if st != "LISTENING" else f"(Escucha) {lip}:{lport}"
            prev = tcp_by_pid.get(pid)
            if not prev or (prev[1] != "ESTABLISHED" and st == "ESTABLISHED"):
                tcp_by_pid[pid] = (ep, st)
    return tcp_by_pid


def get_process_gpu_usage():
    """Devuelve {pid: gpu_pct} leyendo los contadores nativos de GPU de Windows 10/11."""
    import re

    ps = (
        "$s = (Get-Counter '\\GPU Engine(pid_*)\\Utilization Percentage' -ErrorAction SilentlyContinue).CounterSamples; "
        "if ($s) { $s | Where-Object { $_.CookedValue -gt 0.05 } | ForEach-Object { \"$($_.Path)|$([math]::Round($_.CookedValue,1))\" } }"
    )
    out = run_ps_capture(ps, timeout=10)
    by_pid = {}
    for line in out.splitlines():
        if "|" not in line:
            continue
        path_part, val_part = line.rsplit("|", 1)
        m = re.search(r"pid_(\d+)_", path_part, re.IGNORECASE)
        if not m:
            continue
        try:
            pid = int(m.group(1))
            val = float(val_part.replace(",", "."))
            by_pid[pid] = min(100.0, max(by_pid.get(pid, 0.0), val))
        except ValueError:
            continue
    return by_pid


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
