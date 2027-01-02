r"""Monitor ETW de escritura en disco por unidad (C:, D:, etc.) por PID sin dependencias externas.

Usa el proveedor nativo Microsoft-Windows-Kernel-File ({EDD08927-9CC4-4E65-B970-C2560FB5C289})
y QueryDosDeviceW para traducir rutas NT (\Device\HarddiskVolumeX\...) a letras de unidad.
"""

import ctypes
import logging
import os
import struct
import threading
import time

from net_etw import (
    EVENT_CONTROL_CODE_ENABLE_PROVIDER,
    EVENT_TRACE_CONTROL_STOP,
    PROCESS_TRACE_MODE_EVENT_RECORD,
    PROCESS_TRACE_MODE_REAL_TIME,
    TRACE_LEVEL_INFORMATION,
    _EVENT_RECORD_CB,
    _EventTraceLogfileW,
    _Guid,
    _make_props,
    advapi32,
)
from win_api import format_bytes

_LOG = logging.getLogger("nesasio")

DISK_SESSION_NAME = "NesasioDiskMon"
EVENT_CONTROL_CODE_CAPTURE_STATE = 2

# Keywords Microsoft-Windows-Kernel-File (verificado en manifiesto Windows 11):
# 0x10=FILENAME, 0x20=FILEIO, 0x80=CREATE, 0x200=WRITE, 0x1000=CREATE_NEW_FILE
KEYWORD_FILENAME = 0x10
KEYWORD_FILEIO = 0x20
KEYWORD_CREATE = 0x80
KEYWORD_WRITE = 0x200
KEYWORD_CREATE_NEW_FILE = 0x1000
DISK_KEYWORDS = KEYWORD_FILENAME | KEYWORD_FILEIO | KEYWORD_CREATE | KEYWORD_WRITE | KEYWORD_CREATE_NEW_FILE

# {EDD08927-9CC4-4E65-B970-C2560FB5C289} = Microsoft-Windows-Kernel-File
_KERNEL_FILE_GUID = _Guid(
    0xEDD08927, 0x9CC4, 0x4E65,
    (ctypes.c_ubyte * 8)(0xB9, 0x70, 0xC2, 0x56, 0x0F, 0xB5, 0xC2, 0x89),
)

_ID_NAME_CREATE = 10
_ID_NAME_DELETE = 11
_ID_CREATE = 12
_ID_CLOSE = 14
_ID_WRITE = 16
_ID_CREATE_NEW = 30
_WATCH_IDS = {_ID_NAME_CREATE, _ID_NAME_DELETE, _ID_CREATE, _ID_CLOSE, _ID_WRITE, _ID_CREATE_NEW}

_MAX_CACHE = 20000


def build_volume_drive_map():
    """Construye una lista ordenada [(prefijo_nt_lower, 'C:'), ...] con QueryDosDeviceW."""
    if os.name != "nt":
        return []
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    buf = ctypes.create_unicode_buffer(512)
    n = k32.GetLogicalDriveStringsW(512, buf)
    if not n:
        return []
    drives = [d.rstrip("\\") for d in buf[:n].split("\x00") if d]
    dev_buf = ctypes.create_unicode_buffer(1024)
    pairs = []
    for drv in drives:
        res = k32.QueryDosDeviceW(drv, dev_buf, 1024)
        if res:
            target = dev_buf.value.split("\x00", 1)[0].strip().lower().rstrip("\\")
            if target:
                pairs.append((target, drv.upper()))
    pairs.sort(key=lambda p: len(p[0]), reverse=True)
    return pairs


def extract_drive_from_path(raw_path, vol_map):
    """Extrae la letra de unidad ('C:', 'D:', ...) desde una ruta NT o DOS."""
    if not raw_path:
        return ""
    p = str(raw_path).strip()
    if p.startswith("\\\\?\\") or p.startswith("\\??\\"):
        p = p[4:]
    if len(p) >= 2 and p[1] == ":" and p[0].isalpha():
        return p[:2].upper()
    low = p.lower()
    for prefix, drv in vol_map:
        if low == prefix or (low.startswith(prefix) and len(low) > len(prefix) and low[len(prefix)] == "\\"):
            return drv
    return ""


def _decode_utf16z(raw):
    if not raw:
        return ""
    # Truncar a longitud par por seguridad
    even = len(raw) & ~1
    if even <= 0:
        return ""
    txt = raw[:even].decode("utf-16-le", errors="ignore")
    nul = txt.find("\x00")
    return txt[:nul] if nul >= 0 else txt


def parse_kernel_file_event(ev_id, version, buf):
    """Parsea un payload binario (x64) de Microsoft-Windows-Kernel-File.

    Devuelve:
      - ('name', file_key, file_name) para ID=10
      - ('create', file_obj, file_name) para ID=12/30
      - ('close', file_obj, file_key) para ID=14
      - ('write', file_obj, file_key, io_size) para ID=16
      - None si no aplica o el buffer está truncado.
    """
    n = len(buf)
    if ev_id in (_ID_NAME_CREATE, _ID_NAME_DELETE):
        if n < 10:
            return None
        file_key = struct.unpack_from("<Q", buf, 0)[0]
        return ("name", file_key, _decode_utf16z(buf[8:]))
    if ev_id in (_ID_CREATE, _ID_CREATE_NEW):
        if version == 0:
            if n < 38:
                return None
            file_obj = struct.unpack_from("<Q", buf, 16)[0]
            return ("create", file_obj, _decode_utf16z(buf[36:]))
        if n < 34:
            return None
        file_obj = struct.unpack_from("<Q", buf, 8)[0]
        return ("create", file_obj, _decode_utf16z(buf[32:]))
    if ev_id == _ID_CLOSE:
        if version == 0:
            if n < 32:
                return None
            _, _, file_obj, file_key = struct.unpack_from("<QQQQ", buf, 0)
            return ("close", file_obj, file_key)
        if n < 24:
            return None
        _, file_obj, file_key = struct.unpack_from("<QQQ", buf, 0)
        return ("close", file_obj, file_key)
    if ev_id == _ID_WRITE:
        if version == 0:
            if n < 44:
                return None
            file_obj, file_key, io_size = struct.unpack_from("<QQI", buf, 24)
            return ("write", file_obj, file_key, int(io_size))
        if n < 40:
            return None
        file_obj, file_key = struct.unpack_from("<QQ", buf, 16)
        io_size = struct.unpack_from("<I", buf, 36)[0]
        return ("write", file_obj, file_key, int(io_size))
    return None


def format_drives_summary(drive_bytes, max_drives=4):
    """Devuelve etiqueta compacta ('C:' o 'C: D:') y detalle ('C: 4.2 MB | D: 120 KB')."""
    if not drive_bytes:
        return "-", ""
    known = {d: b for d, b in drive_bytes.items() if d != "?"}
    unknown_b = int(drive_bytes.get("?", 0))
    if not known:
        if unknown_b > 0:
            return "?", f"Escritura activa sin letra resuelta (handle abierto antes de iniciar): {format_bytes(unknown_b)}"
        return "-", ""
    ordered = sorted(known.items(), key=lambda kv: kv[1], reverse=True)
    shown = ordered[:max_drives]
    compact = " ".join(d for d, _ in shown)
    if len(ordered) > max_drives:
        compact += f" +{len(ordered) - max_drives}"
    detail = " | ".join(f"{d} {format_bytes(b)}" for d, b in ordered)
    if unknown_b > 0:
        detail += f" | Sin mapear: {format_bytes(unknown_b)}"
    return compact, detail


class EtwDiskMonitor:
    """Monitor de escritura por unidad de disco (C:, D:, ...) por PID usando ETW nativo."""

    def __init__(self, vol_map=None):
        self._lock = threading.Lock()
        self._vol_map = vol_map if vol_map is not None else build_volume_drive_map()
        self._obj_drive = {}   # FileObject -> 'C:'
        self._key_drive = {}   # FileKey -> 'C:'
        self._pid_drives = {}  # pid -> { 'C:': bytes_written, ... }
        self._session_handle = ctypes.c_ulonglong(0)
        self._trace_handle = ctypes.c_ulonglong(0)
        self._cb_ref = None
        self.active = False

    def _remember(self, table, ptr, drv):
        if not ptr or not drv:
            return
        if len(table) >= _MAX_CACHE:
            # Desalojar una porción antigua manteniendo coste O(n) acotado
            for k in list(table)[: _MAX_CACHE // 4]:
                table.pop(k, None)
        table[ptr] = drv

    def ingest_event(self, ev_id, version, pid, buf):
        """Procesa un evento Kernel-File ya extraído (apto para tests sin admin)."""
        parsed = parse_kernel_file_event(ev_id, version, buf)
        if not parsed:
            return False
        kind = parsed[0]
        if kind == "name":
            _, fkey, fname = parsed
            drv = extract_drive_from_path(fname, self._vol_map)
            if drv:
                with self._lock:
                    self._remember(self._key_drive, fkey, drv)
            return bool(drv)
        if kind == "create":
            _, fobj, fname = parsed
            drv = extract_drive_from_path(fname, self._vol_map)
            if drv:
                with self._lock:
                    self._remember(self._obj_drive, fobj, drv)
            return bool(drv)
        if kind == "close":
            _, fobj, _fkey = parsed
            with self._lock:
                self._obj_drive.pop(fobj, None)
            return True
        if kind == "write":
            _, fobj, fkey, io_size = parsed
            if io_size <= 0 or pid <= 0:
                return False
            with self._lock:
                drv = self._obj_drive.get(fobj) or self._key_drive.get(fkey) or "?"
                dmap = self._pid_drives.get(pid)
                if dmap is None:
                    self._pid_drives[pid] = {drv: io_size}
                else:
                    dmap[drv] = dmap.get(drv, 0) + io_size
            return True
        return False

    def start(self):
        if os.name != "nt":
            return False
        stop_p = _make_props()
        advapi32.ControlTraceW(0, DISK_SESSION_NAME, ctypes.byref(stop_p), EVENT_TRACE_CONTROL_STOP)

        props = _make_props()
        props.Props.BufferSize = 512
        props.Props.MaximumBuffers = 96
        sh = ctypes.c_ulonglong(0)
        rc = advapi32.StartTraceW(ctypes.byref(sh), DISK_SESSION_NAME, ctypes.byref(props))
        if rc != 0:
            self.active = False
            return False

        rc2 = advapi32.EnableTraceEx2(
            sh.value, ctypes.byref(_KERNEL_FILE_GUID),
            EVENT_CONTROL_CODE_ENABLE_PROVIDER, TRACE_LEVEL_INFORMATION,
            DISK_KEYWORDS, 0, 0, None,
        )
        if rc2 != 0:
            advapi32.ControlTraceW(sh.value, DISK_SESSION_NAME, ctypes.byref(_make_props()), EVENT_TRACE_CONTROL_STOP)
            self.active = False
            return False

        # Solicitar rundown de nombres para archivos ya abiertos
        advapi32.EnableTraceEx2(
            sh.value, ctypes.byref(_KERNEL_FILE_GUID),
            EVENT_CONTROL_CODE_CAPTURE_STATE, TRACE_LEVEL_INFORMATION,
            KEYWORD_FILENAME, 0, 0, None,
        )
        self._session_handle = sh

        def _on_event(rec_ptr):
            try:
                rec = rec_ptr.contents
                ev_id = rec.EventHeader.EventDescriptor.Id
                if ev_id not in _WATCH_IDS:
                    return
                ulen = rec.UserDataLength
                if ulen < 10 or not rec.UserData:
                    return
                pid = int(rec.EventHeader.ProcessId)
                ver = int(rec.EventHeader.EventDescriptor.Version)
                buf = ctypes.string_at(rec.UserData, min(ulen, 2048))
                self.ingest_event(ev_id, ver, pid, buf)
            except (OSError, struct.error, ValueError) as exc:
                _LOG.debug("ETW disk event parse skipped: %s", exc)

        self._cb_ref = _EVENT_RECORD_CB(_on_event)
        logfile = _EventTraceLogfileW()
        logfile.LoggerName = DISK_SESSION_NAME
        logfile.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD
        logfile.EventRecordCallback = self._cb_ref

        th = advapi32.OpenTraceW(ctypes.byref(logfile))
        if th == 0xFFFFFFFFFFFFFFFF:
            advapi32.ControlTraceW(sh.value, DISK_SESSION_NAME, ctypes.byref(_make_props()), EVENT_TRACE_CONTROL_STOP)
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
            return {pid: dict(dmap) for pid, dmap in self._pid_drives.items()}

    def prune_dead_pids(self, alive_pids):
        with self._lock:
            for dead in list(self._pid_drives):
                if dead not in alive_pids:
                    self._pid_drives.pop(dead, None)

    def stop(self):
        self.active = False
        if self._trace_handle.value:
            try:
                advapi32.CloseTrace(self._trace_handle)
            except OSError:
                pass
            self._trace_handle = ctypes.c_ulonglong(0)
        if self._session_handle.value:
            try:
                advapi32.ControlTraceW(self._session_handle, DISK_SESSION_NAME, ctypes.byref(_make_props()), EVENT_TRACE_CONTROL_STOP)
            except OSError:
                pass
            self._session_handle = ctypes.c_ulonglong(0)
