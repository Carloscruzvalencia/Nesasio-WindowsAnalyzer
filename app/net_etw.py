import ctypes
import json
import os
import socket
import struct
import threading
import time
from ctypes import wintypes

advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)

SESSION_NAME = "NesasioNetMon"
EVENT_TRACE_CONTROL_STOP = 1
EVENT_TRACE_REAL_TIME_MODE = 0x00000100
PROCESS_TRACE_MODE_REAL_TIME = 0x00000100
PROCESS_TRACE_MODE_EVENT_RECORD = 0x10000000
EVENT_CONTROL_CODE_ENABLE_PROVIDER = 1
TRACE_LEVEL_INFORMATION = 4
KEYWORD_IPV4_IPV6 = 0x30  # KERNEL_NETWORK_KEYWORD_IPV4 | KERNEL_NETWORK_KEYWORD_IPV6

# Microsoft-Windows-Kernel-Network Event IDs:
# 10=TCPv4 Send, 11=TCPv4 Recv, 26=TCPv6 Send, 27=TCPv6 Recv
# 42=UDPv4 Send, 43=UDPv4 Recv, 58=UDPv6 Send, 59=UDPv6 Recv
_SEND_IDS = {10, 26, 42, 58}
_RECV_IDS = {11, 27, 43, 59}
_IPV6_IDS = {26, 27, 58, 59}
_UDP_IDS = {42, 43, 58, 59}
_ALL_IDS = _SEND_IDS | _RECV_IDS


class _Guid(ctypes.Structure):
    _fields_ = [
        ("Data1", wintypes.DWORD),
        ("Data2", wintypes.WORD),
        ("Data3", wintypes.WORD),
        ("Data4", ctypes.c_ubyte * 8),
    ]


# {7DD42A49-5329-4832-8DFD-43D979153A88} = Microsoft-Windows-Kernel-Network
_KERNEL_NET_GUID = _Guid(
    0x7DD42A49, 0x5329, 0x4832,
    (ctypes.c_ubyte * 8)(0x8D, 0xFD, 0x43, 0xD9, 0x79, 0x15, 0x3A, 0x88),
)


class _WnodeHeader(ctypes.Structure):
    _fields_ = [
        ("BufferSize", wintypes.ULONG),
        ("ProviderId", wintypes.ULONG),
        ("HistoricalContext", ctypes.c_ulonglong),
        ("TimeStamp", ctypes.c_longlong),
        ("Guid", _Guid),
        ("ClientContext", wintypes.ULONG),
        ("Flags", wintypes.ULONG),
    ]


class _EventTracePropertiesBase(ctypes.Structure):
    _fields_ = [
        ("Wnode", _WnodeHeader),
        ("BufferSize", wintypes.ULONG),
        ("MinimumBuffers", wintypes.ULONG),
        ("MaximumBuffers", wintypes.ULONG),
        ("MaximumFileSize", wintypes.ULONG),
        ("LogFileMode", wintypes.ULONG),
        ("FlushTimer", wintypes.ULONG),
        ("EnableFlags", wintypes.ULONG),
        ("AgeLimit", wintypes.LONG),
        ("NumberOfBuffers", wintypes.ULONG),
        ("FreeBuffers", wintypes.ULONG),
        ("EventsLost", wintypes.ULONG),
        ("BuffersWritten", wintypes.ULONG),
        ("LogBuffersLost", wintypes.ULONG),
        ("RealTimeBuffersLost", wintypes.ULONG),
        ("LoggerThreadId", wintypes.HANDLE),
        ("LogFileNameOffset", wintypes.ULONG),
        ("LoggerNameOffset", wintypes.ULONG),
    ]


class _EventTraceProperties(ctypes.Structure):
    _fields_ = [
        ("Props", _EventTracePropertiesBase),
        ("LoggerName", wintypes.WCHAR * 128),
    ]


class _SystemTime(ctypes.Structure):
    _fields_ = [
        ("wYear", wintypes.WORD), ("wMonth", wintypes.WORD),
        ("wDayOfWeek", wintypes.WORD), ("wDay", wintypes.WORD),
        ("wHour", wintypes.WORD), ("wMinute", wintypes.WORD),
        ("wSecond", wintypes.WORD), ("wMilliseconds", wintypes.WORD),
    ]


class _TimeZoneInfo(ctypes.Structure):
    _fields_ = [
        ("Bias", wintypes.LONG),
        ("StandardName", wintypes.WCHAR * 32),
        ("StandardDate", _SystemTime),
        ("StandardBias", wintypes.LONG),
        ("DaylightName", wintypes.WCHAR * 32),
        ("DaylightDate", _SystemTime),
        ("DaylightBias", wintypes.LONG),
    ]


class _EventTraceHeader(ctypes.Structure):
    _fields_ = [
        ("Size", wintypes.USHORT), ("HeaderType", wintypes.USHORT),
        ("Version", wintypes.ULONG), ("ThreadId", wintypes.ULONG),
        ("ProcessId", wintypes.ULONG), ("TimeStamp", ctypes.c_longlong),
        ("Guid", _Guid), ("KernelTime", wintypes.ULONG), ("UserTime", wintypes.ULONG),
    ]


class _EventTrace(ctypes.Structure):
    _fields_ = [
        ("Header", _EventTraceHeader),
        ("InstanceId", wintypes.ULONG), ("ParentInstanceId", wintypes.ULONG),
        ("ParentGuid", _Guid), ("MofData", ctypes.c_void_p),
        ("MofLength", wintypes.ULONG), ("BufferContext", wintypes.ULONG),
    ]


class _TraceLogfileHeader(ctypes.Structure):
    _fields_ = [
        ("BufferSize", wintypes.ULONG), ("Version", wintypes.ULONG),
        ("ProviderVersion", wintypes.ULONG), ("NumberOfProcessors", wintypes.ULONG),
        ("EndTime", ctypes.c_longlong), ("TimerResolution", wintypes.ULONG),
        ("MaximumFileSize", wintypes.ULONG), ("LogFileMode", wintypes.ULONG),
        ("BuffersWritten", wintypes.ULONG), ("LogInstanceGuid", _Guid),
        ("LoggerName", wintypes.LPWSTR), ("LogFileName", wintypes.LPWSTR),
        ("TimeZone", _TimeZoneInfo), ("BootTime", ctypes.c_longlong),
        ("PerfFreq", ctypes.c_longlong), ("StartTime", ctypes.c_longlong),
        ("ReservedFlags", wintypes.ULONG), ("BuffersLost", wintypes.ULONG),
    ]


class _EventDescriptor(ctypes.Structure):
    _fields_ = [
        ("Id", wintypes.USHORT), ("Version", ctypes.c_ubyte),
        ("Channel", ctypes.c_ubyte), ("Level", ctypes.c_ubyte),
        ("Opcode", ctypes.c_ubyte), ("Task", wintypes.USHORT),
        ("Keyword", ctypes.c_ulonglong),
    ]


class _EventHeader(ctypes.Structure):
    _fields_ = [
        ("Size", wintypes.USHORT), ("HeaderType", wintypes.USHORT),
        ("Flags", wintypes.USHORT), ("EventProperty", wintypes.USHORT),
        ("ThreadId", wintypes.ULONG), ("ProcessId", wintypes.ULONG),
        ("TimeStamp", ctypes.c_longlong), ("ProviderId", _Guid),
        ("EventDescriptor", _EventDescriptor),
        ("KernelTime", wintypes.ULONG), ("UserTime", wintypes.ULONG),
        ("ActivityId", _Guid),
    ]


class _EventRecord(ctypes.Structure):
    _fields_ = [
        ("EventHeader", _EventHeader),
        ("BufferContext", ctypes.c_ubyte * 4),
        ("ExtendedDataCount", wintypes.USHORT),
        ("UserDataLength", wintypes.USHORT),
        ("ExtendedData", ctypes.c_void_p),
        ("UserData", ctypes.c_void_p),
        ("UserContext", ctypes.c_void_p),
    ]


_EVENT_RECORD_CB = ctypes.WINFUNCTYPE(None, ctypes.POINTER(_EventRecord))


class _EventTraceLogfileW(ctypes.Structure):
    _fields_ = [
        ("LogFileName", wintypes.LPWSTR),
        ("LoggerName", wintypes.LPWSTR),
        ("CurrentTime", ctypes.c_longlong),
        ("BuffersRead", wintypes.ULONG),
        ("ProcessTraceMode", wintypes.ULONG),
        ("CurrentEvent", _EventTrace),
        ("LogfileHeader", _TraceLogfileHeader),
        ("BufferCallback", ctypes.c_void_p),
        ("BufferSize", wintypes.ULONG),
        ("Filled", wintypes.ULONG),
        ("EventsLost", wintypes.ULONG),
        ("EventRecordCallback", _EVENT_RECORD_CB),
        ("IsKernelTrace", wintypes.ULONG),
        ("Context", ctypes.c_void_p),
    ]


advapi32.StartTraceW.argtypes = [ctypes.POINTER(ctypes.c_ulonglong), wintypes.LPCWSTR, ctypes.c_void_p]
advapi32.StartTraceW.restype = wintypes.ULONG
advapi32.ControlTraceW.argtypes = [ctypes.c_ulonglong, wintypes.LPCWSTR, ctypes.c_void_p, wintypes.ULONG]
advapi32.ControlTraceW.restype = wintypes.ULONG
advapi32.EnableTraceEx2.argtypes = [
    ctypes.c_ulonglong, ctypes.POINTER(_Guid), wintypes.ULONG, ctypes.c_ubyte,
    ctypes.c_ulonglong, ctypes.c_ulonglong, wintypes.ULONG, ctypes.c_void_p,
]
advapi32.EnableTraceEx2.restype = wintypes.ULONG
advapi32.OpenTraceW.argtypes = [ctypes.POINTER(_EventTraceLogfileW)]
advapi32.OpenTraceW.restype = ctypes.c_ulonglong
advapi32.ProcessTrace.argtypes = [ctypes.POINTER(ctypes.c_ulonglong), wintypes.ULONG, ctypes.c_void_p, ctypes.c_void_p]
advapi32.ProcessTrace.restype = wintypes.ULONG
advapi32.CloseTrace.argtypes = [ctypes.c_ulonglong]
advapi32.CloseTrace.restype = wintypes.ULONG


def _make_props():
    p = _EventTraceProperties()
    p.Props.Wnode.BufferSize = ctypes.sizeof(_EventTraceProperties)
    p.Props.Wnode.Flags = 0x00020000  # WNODE_FLAG_TRACED_GUID
    p.Props.Wnode.ClientContext = 1
    p.Props.BufferSize = 256
    p.Props.MinimumBuffers = 8
    p.Props.MaximumBuffers = 64
    p.Props.LogFileMode = EVENT_TRACE_REAL_TIME_MODE
    p.Props.FlushTimer = 1
    p.Props.LoggerNameOffset = ctypes.sizeof(_EventTracePropertiesBase)
    return p


def parse_kernel_net_event(ev_id, buf):
    """Parsea un payload binario de Microsoft-Windows-Kernel-Network.
    Devuelve (pid, size, is_send, remote_ep, proto) o None si no es evento de datos.
    """
    if ev_id not in _ALL_IDS or len(buf) < 8:
        return None
    pid, size = struct.unpack_from("<II", buf, 0)
    if pid == 0 or size == 0:
        return None
    is_send = ev_id in _SEND_IDS
    ep = None
    if ev_id in _IPV6_IDS and len(buf) >= 42:
        rip = socket.inet_ntop(socket.AF_INET6, buf[8:24])
        rport = struct.unpack_from(">H", buf, 40)[0]
        ep = f"[{rip}]:{rport}"
    elif ev_id not in _IPV6_IDS and len(buf) >= 18:
        rip = socket.inet_ntoa(buf[8:12])
        rport = struct.unpack_from(">H", buf, 16)[0]
        ep = f"{rip}:{rport}"
    proto = "UDP/QUIC" if ev_id in _UDP_IDS else "ESTABLISHED"
    return pid, size, is_send, ep, proto


class EtwNetworkMonitor:
    """Monitor de red de kernel (ETW Microsoft-Windows-Kernel-Network): mide TCP + UDP (QUIC/HTTP3) por PID sin disco."""

    def __init__(self):
        self._lock = threading.Lock()
        self._pid_totals = {}  # pid -> [tx_bytes, rx_bytes]
        self._pid_remote = {}  # pid -> (remote_ep, state_str)
        self._session_handle = ctypes.c_ulonglong(0)
        self._trace_handle = ctypes.c_ulonglong(0)
        self._cb_ref = None
        self.active = False

    def start(self):
        # Detener sesión previa huérfana si existiera
        stop_p = _make_props()
        advapi32.ControlTraceW(0, SESSION_NAME, ctypes.byref(stop_p), EVENT_TRACE_CONTROL_STOP)

        props = _make_props()
        sh = ctypes.c_ulonglong(0)
        rc = advapi32.StartTraceW(ctypes.byref(sh), SESSION_NAME, ctypes.byref(props))
        if rc != 0:
            self.active = False
            return False

        rc2 = advapi32.EnableTraceEx2(
            sh.value, ctypes.byref(_KERNEL_NET_GUID),
            EVENT_CONTROL_CODE_ENABLE_PROVIDER, TRACE_LEVEL_INFORMATION,
            KEYWORD_IPV4_IPV6, 0, 0, None,
        )
        if rc2 != 0:
            advapi32.ControlTraceW(sh.value, SESSION_NAME, ctypes.byref(_make_props()), EVENT_TRACE_CONTROL_STOP)
            self.active = False
            return False

        self._session_handle = sh

        def _on_event(rec_ptr):
            try:
                rec = rec_ptr.contents
                ev_id = rec.EventHeader.EventDescriptor.Id
                if ev_id not in _ALL_IDS:
                    return
                ulen = rec.UserDataLength
                if ulen < 8 or not rec.UserData:
                    return
                buf = ctypes.string_at(rec.UserData, min(ulen, 48))
                parsed = parse_kernel_net_event(ev_id, buf)
                if not parsed:
                    return
                pid, size, is_send, ep, proto = parsed
                with self._lock:
                    tot = self._pid_totals.get(pid)
                    if tot is None:
                        self._pid_totals[pid] = [size, 0] if is_send else [0, size]
                    elif is_send:
                        tot[0] += size
                    else:
                        tot[1] += size
                    if ep:
                        self._pid_remote[pid] = (ep, proto)
            except (OSError, struct.error, ValueError):
                pass

        self._cb_ref = _EVENT_RECORD_CB(_on_event)
        logfile = _EventTraceLogfileW()
        logfile.LoggerName = SESSION_NAME
        logfile.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD
        logfile.EventRecordCallback = self._cb_ref

        th = advapi32.OpenTraceW(ctypes.byref(logfile))
        if th == 0xFFFFFFFFFFFFFFFF:
            advapi32.ControlTraceW(sh.value, SESSION_NAME, ctypes.byref(_make_props()), EVENT_TRACE_CONTROL_STOP)
            self.active = False
            return False

        self._trace_handle = ctypes.c_ulonglong(th)
        self.active = True
        threading.Thread(
            target=lambda: advapi32.ProcessTrace(ctypes.byref(self._trace_handle), 1, None, None),
            daemon=True,
        ).start()
        return True

    def snapshot(self):
        with self._lock:
            totals = {pid: (v[0], v[1]) for pid, v in self._pid_totals.items()}
            remotes = dict(self._pid_remote)
        return totals, remotes

    def prune_dead_pids(self, alive_pids):
        with self._lock:
            for dead in list(self._pid_totals):
                if dead not in alive_pids:
                    self._pid_totals.pop(dead, None)
                    self._pid_remote.pop(dead, None)

    def stop(self):
        if not self.active:
            return
        self.active = False
        if self._trace_handle.value:
            advapi32.CloseTrace(self._trace_handle.value)
            self._trace_handle = ctypes.c_ulonglong(0)
        if self._session_handle.value:
            advapi32.ControlTraceW(
                self._session_handle.value, SESSION_NAME,
                ctypes.byref(_make_props()), EVENT_TRACE_CONTROL_STOP,
            )
            self._session_handle = ctypes.c_ulonglong(0)


class NetUsageStore:
    """Persiste el consumo total de red (Hoy y Mes) por proceso en JSON atómico con reinicio automático diario/mensual."""

    def __init__(self, base_dir):
        self._path = os.path.join(base_dir, "nesasio_net_history.json")
        self._lock = threading.Lock()
        self._dirty = False
        self._last_flush = time.monotonic()
        self._day = time.strftime("%Y-%m-%d")
        self._month = time.strftime("%Y-%m")
        self._daily = {}    # proc_lower -> bytes
        self._monthly = {}  # proc_lower -> bytes
        self._daily_tx = 0
        self._daily_rx = 0
        self._load()

    def _rollover_if_needed(self):
        cur_day = time.strftime("%Y-%m-%d")
        cur_mon = time.strftime("%Y-%m")
        if cur_day != self._day:
            self._day = cur_day
            self._daily = {}
            self._daily_tx = 0
            self._daily_rx = 0
            self._dirty = True
        if cur_mon != self._month:
            self._month = cur_mon
            self._monthly = {}
            self._dirty = True

    def _load(self):
        try:
            if not os.path.exists(self._path):
                return
            with open(self._path, encoding="utf-8") as fh:
                data = json.load(fh)
            if not isinstance(data, dict):
                return
            if data.get("day") == self._day and isinstance(data.get("daily"), dict):
                self._daily = {str(k).lower(): int(v) for k, v in data["daily"].items() if isinstance(v, (int, float)) and v > 0}
                self._daily_tx = int(data.get("daily_tx", 0) or 0)
                self._daily_rx = int(data.get("daily_rx", 0) or 0)
            if data.get("month") == self._month and isinstance(data.get("monthly"), dict):
                self._monthly = {str(k).lower(): int(v) for k, v in data["monthly"].items() if isinstance(v, (int, float)) and v > 0}
        except (OSError, ValueError):
            pass

    def add_tx_rx(self, proc_name, d_tx, d_rx):
        d_tx = max(0, int(d_tx))
        d_rx = max(0, int(d_rx))
        delta = d_tx + d_rx
        if delta <= 0 or not proc_name:
            return
        key = proc_name.lower()
        with self._lock:
            self._rollover_if_needed()
            self._daily[key] = self._daily.get(key, 0) + delta
            self._monthly[key] = self._monthly.get(key, 0) + delta
            self._daily_tx += d_tx
            self._daily_rx += d_rx
            self._dirty = True

    def get_totals(self, proc_name):
        key = proc_name.lower()
        with self._lock:
            self._rollover_if_needed()
            return self._daily.get(key, 0), self._monthly.get(key, 0)

    def get_today_tx_rx(self):
        with self._lock:
            self._rollover_if_needed()
            return self._daily_tx, self._daily_rx

    def flush(self, force=False):
        now = time.monotonic()
        with self._lock:
            if not self._dirty or (not force and (now - self._last_flush) < 10.0):
                return
            payload = {
                "day": self._day,
                "month": self._month,
                "daily": dict(self._daily),
                "monthly": dict(self._monthly),
                "daily_tx": self._daily_tx,
                "daily_rx": self._daily_rx,
            }
            self._dirty = False
            self._last_flush = now
        tmp = self._path + ".tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(payload, fh, ensure_ascii=False)
            os.replace(tmp, self._path)
        except OSError:
            pass
