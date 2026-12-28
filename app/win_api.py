import csv
import ctypes
import fnmatch
import io
import json
import logging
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

_LOG = logging.getLogger("nesasio")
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
    """Obliga a ejecutar Nesasio SIEMPRE como Administrador (salvo NESASIO_NO_ELEVATE=1 para tests headless).

    Si el usuario cancela el UAC o la elevación falla, muestra aviso en su idioma y devuelve False
    para que la aplicación NO se ejecute sin privilegios de Administrador.
    """
    if is_admin():
        enable_debug_privilege()
        return True
    if os.environ.get("NESASIO_NO_ELEVATE") == "1":
        return True
    abs_script = os.path.abspath(script_path)
    extra_args = " ".join(f'"{a}"' if " " in a else a for a in sys.argv[1:])
    params = f'-B "{abs_script}"' + (f" {extra_args}" if extra_args else "")
    rc = shell32.ShellExecuteW(None, "runas", sys.executable, params, os.path.dirname(abs_script), 1)
    if (rc or 0) <= 32:
        try:
            import tkinter as _tk
            from tkinter import messagebox as _mb
            from i18n import tr as _tr
            _r = _tk.Tk()
            _r.withdraw()
            _mb.showerror(
                _tr("Permisos de Administrador requeridos", "Administrator Privileges Required"),
                _tr(
                    "Nesasio debe ejecutarse SIEMPRE como Administrador.\n\n"
                    "Se canceló o rechazó la solicitud de UAC. La aplicación se cerrará.",
                    "Nesasio MUST ALWAYS run as Administrator.\n\n"
                    "The UAC elevation prompt was cancelled or denied. The application will exit.",
                ),
            )
            _r.destroy()
        except Exception as exc:
            _LOG.debug("UAC error dialog skipped: %s", exc)
    return False


def get_system_processes_extended():
    """Lee 100% de los procesos del kernel (incluidos PPL/Sistema) vía NtQuerySystemInformation(5).
    Devuelve (procs_by_name, pid_stats, pid_meta) donde:
      pid_stats[pid] = (handles, ram_priv_mb, cpu_sec, rd_bytes, wr_bytes)
      pid_meta[pid]  = {ppid, ws_mb, priv_mb, threads, name, session, create_time, cpu_sec, handles, rd_bytes, wr_bytes}
    """
    procs = {}
    pid_stats = {}
    pid_meta = {}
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
            return get_all_processes(), {}, {}
        break
    else:
        return get_all_processes(), {}, {}

    off = 0
    while True:
        spi = _SystemProcessInfo.from_buffer(buf, off)
        pid = int(spi.UniqueProcessId or 0)
        ppid = int(spi.InheritedFromUniqueProcessId or 0)
        raw_name = spi.ImageName.Buffer or ("System Idle Process" if pid == 0 else "System")
        base = raw_name[:-4] if raw_name.lower().endswith(".exe") else raw_name
        key = base.lower()
        procs.setdefault(key, []).append(pid)
        priv_bytes = spi.WorkingSetPrivateSize if spi.WorkingSetPrivateSize > 0 else spi.PrivatePageCount
        ws_bytes = spi.WorkingSetSize if spi.WorkingSetSize > 0 else priv_bytes
        cpu_sec = (spi.KernelTime + spi.UserTime) / 1e7
        rd_bytes = max(0, int(spi.ReadTransferCount))
        wr_bytes = max(0, int(spi.WriteTransferCount))
        h_cnt = int(spi.HandleCount)
        priv_mb = priv_bytes / (1024.0 * 1024.0)
        ws_mb = ws_bytes / (1024.0 * 1024.0)
        pid_stats[pid] = (h_cnt, priv_mb, cpu_sec, rd_bytes, wr_bytes)
        pid_meta[pid] = {
            "ppid": ppid,
            "name": base,
            "raw_name": raw_name,
            "ws_mb": ws_mb,
            "priv_mb": priv_mb,
            "threads": int(spi.NumberOfThreads),
            "session": int(spi.SessionId),
            "create_time": int(spi.CreateTime),
            "handles": h_cnt,
            "cpu_sec": cpu_sec,
            "rd_bytes": rd_bytes,
            "wr_bytes": wr_bytes,
        }
        if not spi.NextEntryOffset:
            break
        off += spi.NextEntryOffset
    return procs, pid_stats, pid_meta


def get_system_processes_snapshot():
    """Lee 100% de los procesos del kernel (incluidos PPL/Sistema) vía NtQuerySystemInformation(5).
    Devuelve (procs_by_name, pid_stats) donde pid_stats[pid] = (handles, ram_mb, cpu_sec, io_bytes).
    """
    procs, pid_stats, _ = get_system_processes_extended()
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


def run_ps_elevated(ps_code, visible=False, cwd=None, on_done=None, on_progress=None, cancel_event=None):
    """Ejecuta PowerShell elevado mediante archivo .ps1 temporal (streaming en tiempo real si ya es Admin)."""
    def _cleanup(*paths):
        for p in paths:
            try:
                os.remove(p)
            except OSError as exc:
                _LOG.debug("Temp cleanup skipped (%s): %s", p, exc)

    if is_admin() and not visible:
        fd_ps, ps_path = tempfile.mkstemp(prefix="deter_", suffix=".ps1")
        os.close(fd_ps)
        wrapped = (
            "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8\n"
            "$OutputEncoding = [System.Text.Encoding]::UTF8\n"
            "$ErrorActionPreference = 'Continue'\n"
            f"& {{\n{ps_code}\n}} *>&1 | ForEach-Object {{ $_.ToString() }}\n"
        )
        with open(ps_path, "w", encoding="utf-8-sig") as f:
            f.write(wrapped)

        def _stream_worker():
            output_lines = []
            cancelled = False
            rc = 1
            proc = None
            try:
                proc = subprocess.Popen(
                    ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", ps_path],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    bufsize=1,
                    cwd=cwd,
                    startupinfo=_hidden_startupinfo(),
                )
                stop_watch = threading.Event()
                if cancel_event is not None:
                    def _cancel_watcher():
                        nonlocal cancelled
                        while not stop_watch.is_set() and proc.poll() is None:
                            if cancel_event.wait(0.15):
                                if proc.poll() is None:
                                    cancelled = True
                                    run_cmd_silent(["taskkill.exe", "/F", "/T", "/PID", str(proc.pid)], timeout=4)
                                    try:
                                        proc.kill()
                                    except OSError:
                                        pass
                                break

                    threading.Thread(target=_cancel_watcher, daemon=True).start()

                try:
                    if proc.stdout is not None:
                        for raw in proc.stdout:
                            clean = raw.strip()
                            if clean:
                                output_lines.append(clean)
                                if on_progress:
                                    on_progress(clean)
                finally:
                    stop_watch.set()
                rc = proc.wait()
            except (OSError, subprocess.SubprocessError) as exc:
                output_lines.append(f"[ERROR] {exc}")
                rc = 1
            finally:
                if proc is not None and proc.stdout is not None:
                    try:
                        proc.stdout.close()
                    except OSError:
                        pass
                _cleanup(ps_path)
            if cancel_event is not None and cancel_event.is_set():
                cancelled = True
            if on_done:
                on_done((rc == 0 and not cancelled), "\n".join(output_lines))

        threading.Thread(target=_stream_worker, daemon=True).start()
        return True

    fd_log, log_path = tempfile.mkstemp(prefix="deter_", suffix=".log")
    os.close(fd_log)
    fd_ps, ps_path = tempfile.mkstemp(prefix="deter_", suffix=".ps1")
    os.close(fd_ps)

    log_esc = log_path.replace("'", "''")
    wrapped = (
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8\n"
        "$OutputEncoding = [System.Text.Encoding]::UTF8\n"
        "$ErrorActionPreference = 'Continue'\n"
        f"& {{\n{ps_code}\n}} *>&1 | ForEach-Object {{ $_.ToString() | Out-File -FilePath '{log_esc}' -Encoding UTF8 -Append }}\n"
    )
    with open(ps_path, "w", encoding="utf-8-sig") as f:
        f.write(wrapped)

    flag = "" if visible else "-WindowStyle Hidden "
    params = f'-NoProfile -ExecutionPolicy Bypass {flag}-File "{ps_path}"'

    def _read_log_lines():
        try:
            with open(log_path, encoding="utf-8-sig", errors="replace") as f:
                return [ln.strip() for ln in f.read().splitlines() if ln.strip()]
        except OSError:
            return []

    def _elevated_worker():
        sei = _ShellExecuteInfoW()
        sei.cbSize = ctypes.sizeof(_ShellExecuteInfoW)
        sei.fMask = 0x00000040 | 0x00000400  # SEE_MASK_NOCLOSEPROCESS | SEE_MASK_FLAG_NO_UI
        sei.lpVerb = "runas"
        sei.lpFile = "powershell.exe"
        sei.lpParameters = params
        sei.lpDirectory = cwd
        sei.nShow = 1 if visible else 0

        if not shell32.ShellExecuteExW(ctypes.byref(sei)):
            _cleanup(log_path, ps_path)
            if on_done:
                on_done(False, "Operacion cancelada o sin permisos UAC.")
            return

        hproc = sei.hProcess
        code = wintypes.DWORD(0)
        cancelled = False
        emitted_count = 0

        def _emit_new_lines():
            nonlocal emitted_count
            if not on_progress:
                return
            lines = _read_log_lines()
            if len(lines) > emitted_count:
                for ln in lines[emitted_count:]:
                    on_progress(ln)
                emitted_count = len(lines)

        if hproc:
            while kernel32.WaitForSingleObject(hproc, 200) == 0x00000102:  # WAIT_TIMEOUT
                if cancel_event is not None and cancel_event.is_set():
                    cancelled = True
                    kernel32.TerminateProcess(hproc, 1)
                    break
                _emit_new_lines()
            if cancelled:
                kernel32.WaitForSingleObject(hproc, 1500)
            else:
                kernel32.GetExitCodeProcess(hproc, ctypes.byref(code))
            kernel32.CloseHandle(hproc)

        _emit_new_lines()
        log_txt = "\n".join(_read_log_lines())
        _cleanup(log_path, ps_path)
        if on_done:
            on_done((code.value == 0 and not cancelled), log_txt)

    threading.Thread(target=_elevated_worker, daemon=True).start()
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


def get_service_metadata(service_name):
    """Lee (Type, Start, ImagePath, DisplayName) de un servicio/driver desde el Registro."""
    if not service_name:
        return None, None, "", ""
    sub = rf"SYSTEM\CurrentControlSet\Services\{service_name}"
    svc_type = None
    svc_start = None
    image_path = ""
    display_name = ""
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, sub, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as k:
            for field in ("Type", "Start", "ImagePath", "DisplayName"):
                try:
                    val, _ = winreg.QueryValueEx(k, field)
                except OSError:
                    continue
                if field == "Type" and isinstance(val, int):
                    svc_type = val
                elif field == "Start" and isinstance(val, int):
                    svc_start = val
                elif field == "ImagePath":
                    image_path = str(val or "")
                elif field == "DisplayName":
                    display_name = str(val or "")
    except OSError:
        return None, None, "", ""
    return svc_type, svc_start, image_path, display_name


def query_all_scheduled_tasks():
    """Devuelve {full_task_name: status_code} para todas las tareas programadas del equipo.
    status_code es 'RUN', 'ENA' o 'DIS'.
    """
    tasks = {}
    try:
        proc = subprocess.run(
            ["schtasks.exe", "/Query", "/FO", "CSV", "/NH"],
            check=False, capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=8, startupinfo=_hidden_startupinfo(),
        )
        if proc.returncode != 0:
            return tasks
        for row in csv.reader(io.StringIO(proc.stdout)):
            if len(row) < 3:
                continue
            full_name = row[0].strip()
            if not full_name.startswith("\\"):
                continue
            status = row[2].strip().lower()
            if "disabled" in status or "deshabilitad" in status:
                code = "DIS"
            elif "running" in status or "ejecuci" in status:
                code = "RUN"
            else:
                code = "ENA"
            tasks[full_name] = code
    except (OSError, subprocess.SubprocessError, csv.Error):
        return tasks
    return tasks


def query_scheduled_tasks(target_paths, all_tasks=None):
    issues = {}
    if not target_paths:
        return issues
    if all_tasks is None:
        all_tasks = query_all_scheduled_tasks()
    for full_name, code in all_tasks.items():
        if code == "DIS":
            continue
        low_full = full_name.lower()
        for tp in target_paths:
            low_tp = tp.lower()
            if low_tp.endswith("\\"):
                if low_full.startswith(low_tp):
                    short = full_name[len(tp):] if len(full_name) > len(tp) else full_name
                    issues.setdefault(tp, []).append(f"{code}:{short}")
            elif low_full == low_tp:
                short = full_name.rsplit("\\", 1)[-1]
                issues.setdefault(tp, []).append(f"{code}:{short}")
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
                except OSError as exc:
                    _LOG.debug("getsize skipped: %s", exc)
    except OSError as exc:
        _LOG.debug("folder_size_bytes walk skipped (%s): %s", path, exc)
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


import win_programs as _win_programs  # noqa: E402


def get_installed_win32_programs():
    return _win_programs.get_installed_win32_programs()


def scan_program_leftovers(display_name, publisher="", install_loc=""):
    return _win_programs.scan_program_leftovers(display_name, publisher, install_loc)


def load_deter_config(base_dir):
    return _win_programs.load_deter_config(base_dir)


def save_deter_config(base_dir, cfg):
    return _win_programs.save_deter_config(base_dir, cfg)
