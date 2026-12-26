import base64
import ctypes
import logging
import os
import struct
import threading
import zlib
from ctypes import wintypes

_LOG = logging.getLogger("nesasio")

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
ntdll = ctypes.WinDLL("ntdll", use_last_error=True)
shell32 = ctypes.WinDLL("shell32", use_last_error=True)
user32 = ctypes.WinDLL("user32", use_last_error=True)
gdi32 = ctypes.WinDLL("gdi32", use_last_error=True)
version_dll = ctypes.WinDLL("version", use_last_error=True)
wintrust = ctypes.WinDLL("wintrust", use_last_error=True)

_VERSION_CACHE = {}
_SIGN_CACHE = {}
_APPCONT_CACHE = {}
_ICON_B64_CACHE = {}
_CACHE_LOCK = threading.RLock()

# --- Argtypes / Restypes ---
version_dll.GetFileVersionInfoSizeW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(wintypes.DWORD)]
version_dll.GetFileVersionInfoSizeW.restype = wintypes.DWORD
version_dll.GetFileVersionInfoW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p]
version_dll.GetFileVersionInfoW.restype = wintypes.BOOL
version_dll.VerQueryValueW.argtypes = [
    ctypes.c_void_p, wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wintypes.UINT),
]
version_dll.VerQueryValueW.restype = wintypes.BOOL

advapi32.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
advapi32.OpenProcessToken.restype = wintypes.BOOL
advapi32.GetTokenInformation.argtypes = [
    wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
]
advapi32.GetTokenInformation.restype = wintypes.BOOL

kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
kernel32.OpenProcess.restype = wintypes.HANDLE
kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
kernel32.CloseHandle.restype = wintypes.BOOL
kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE

ntdll.NtQueryInformationProcess.argtypes = [
    wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.ULONG, ctypes.POINTER(wintypes.ULONG),
]
ntdll.NtQueryInformationProcess.restype = ctypes.c_long
ntdll.NtQuerySystemInformation.argtypes = [
    ctypes.c_int, ctypes.c_void_p, wintypes.ULONG, ctypes.POINTER(wintypes.ULONG),
]
ntdll.NtQuerySystemInformation.restype = ctypes.c_long
ntdll.NtSuspendProcess.argtypes = [wintypes.HANDLE]
ntdll.NtSuspendProcess.restype = ctypes.c_long
ntdll.NtResumeProcess.argtypes = [wintypes.HANDLE]
ntdll.NtResumeProcess.restype = ctypes.c_long

shell32.ExtractIconExW.argtypes = [
    wintypes.LPCWSTR, ctypes.c_int,
    ctypes.POINTER(wintypes.HICON), ctypes.POINTER(wintypes.HICON), wintypes.UINT,
]
shell32.ExtractIconExW.restype = wintypes.UINT
user32.DestroyIcon.argtypes = [wintypes.HICON]
user32.DestroyIcon.restype = wintypes.BOOL
user32.GetDC.argtypes = [wintypes.HWND]
user32.GetDC.restype = wintypes.HDC
user32.ReleaseDC.argtypes = [wintypes.HWND, wintypes.HDC]
user32.ReleaseDC.restype = ctypes.c_int
user32.DrawIconEx.argtypes = [
    wintypes.HDC, ctypes.c_int, ctypes.c_int, wintypes.HICON,
    ctypes.c_int, ctypes.c_int, wintypes.UINT, wintypes.HBRUSH, wintypes.UINT,
]
user32.DrawIconEx.restype = wintypes.BOOL
gdi32.CreateCompatibleDC.argtypes = [wintypes.HDC]
gdi32.CreateCompatibleDC.restype = wintypes.HDC
gdi32.DeleteDC.argtypes = [wintypes.HDC]
gdi32.DeleteDC.restype = wintypes.BOOL
gdi32.CreateDIBSection.argtypes = [
    wintypes.HDC, ctypes.c_void_p, wintypes.UINT,
    ctypes.POINTER(ctypes.c_void_p), wintypes.HANDLE, wintypes.DWORD,
]
gdi32.CreateDIBSection.restype = wintypes.HBITMAP
gdi32.SelectObject.argtypes = [wintypes.HDC, wintypes.HGDIOBJ]
gdi32.SelectObject.restype = wintypes.HGDIOBJ
gdi32.DeleteObject.argtypes = [wintypes.HGDIOBJ]
gdi32.DeleteObject.restype = wintypes.BOOL

wintrust.WinVerifyTrust.argtypes = [wintypes.HWND, ctypes.c_void_p, ctypes.c_void_p]
wintrust.WinVerifyTrust.restype = ctypes.c_long

INVALID_HANDLE = ctypes.c_void_p(-1).value

# Descripciones integradas para entidades del núcleo / PPL sin FileVersionInfo accesible
KERNEL_BUILTIN_INFO = {
    "system idle process": ("Tiempo libre de CPU", "Microsoft Corporation"),
    "interrupts": ("Hardware Interrupts and DPCs", "Sistema Windows (Kernel)"),
    "system": ("Núcleo del sistema operativo (NT Kernel)", "Microsoft Corporation"),
    "secure system": ("Entorno aislado VBS / HVCI (Virtual Secure Mode)", "Microsoft Corporation"),
    "registry": ("Contenedor del Registro de Windows en memoria", "Microsoft Corporation"),
    "memory compression": ("Compresión de páginas de memoria RAM", "Microsoft Corporation"),
    "lsaiso": ("LSA Isolated (Credential Guard / VBS)", "Microsoft Corporation"),
    "smss": ("Windows Session Manager", "Microsoft Corporation"),
    "csrss": ("Client Server Runtime Process", "Microsoft Corporation"),
    "wininit": ("Windows Start-Up Application", "Microsoft Corporation"),
    "services": ("Administrador de servicios y controladores (SCM)", "Microsoft Corporation"),
    "lsass": ("Local Security Authority Subsystem", "Microsoft Corporation"),
    "msmpeng": ("Microsoft Defender Antimalware Service", "Microsoft Corporation"),
    "mpdefendercoreservice": ("Microsoft Defender Core Service", "Microsoft Corporation"),
    "defendersessionhelper": ("Microsoft Defender Session Helper", "Microsoft Corporation"),
    "nissrv": ("Microsoft Defender Network Inspection Service", "Microsoft Corporation"),
    "securityhealthservice": ("Windows Security Health Service", "Microsoft Corporation"),
    "wudfhost": ("Windows Driver Foundation (User-Mode Driver Host)", "Microsoft Corporation"),
    "esif_uf": ("Intel(R) Dynamic Tuning Manager", "Intel Corporation"),
}


class _UnicodeString(ctypes.Structure):
    _fields_ = [
        ("Length", wintypes.USHORT),
        ("MaximumLength", wintypes.USHORT),
        ("Buffer", wintypes.LPWSTR),
    ]


class _SystemProcessorPerfInfo(ctypes.Structure):
    _fields_ = [
        ("IdleTime", ctypes.c_longlong),
        ("KernelTime", ctypes.c_longlong),
        ("UserTime", ctypes.c_longlong),
        ("DpcTime", ctypes.c_longlong),
        ("InterruptTime", ctypes.c_longlong),
        ("InterruptCount", wintypes.ULONG),
    ]


class _ModuleEntry32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("th32ModuleID", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("GlblcntUsage", wintypes.DWORD),
        ("ProccntUsage", wintypes.DWORD),
        ("modBaseAddr", ctypes.c_void_p),
        ("modBaseSize", wintypes.DWORD),
        ("hModule", wintypes.HMODULE),
        ("szModule", wintypes.WCHAR * 256),
        ("szExePath", wintypes.WCHAR * 260),
    ]


kernel32.Module32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_ModuleEntry32W)]
kernel32.Module32FirstW.restype = wintypes.BOOL
kernel32.Module32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_ModuleEntry32W)]
kernel32.Module32NextW.restype = wintypes.BOOL


class _Guid(ctypes.Structure):
    _fields_ = [
        ("Data1", wintypes.DWORD),
        ("Data2", wintypes.WORD),
        ("Data3", wintypes.WORD),
        ("Data4", ctypes.c_ubyte * 8),
    ]


class _WintrustFileInfo(ctypes.Structure):
    _fields_ = [
        ("cbStruct", wintypes.DWORD),
        ("pcwszFilePath", wintypes.LPCWSTR),
        ("hFile", wintypes.HANDLE),
        ("pgKnownSubject", ctypes.POINTER(_Guid)),
    ]


class _WintrustData(ctypes.Structure):
    _fields_ = [
        ("cbStruct", wintypes.DWORD),
        ("pPolicyCallbackData", ctypes.c_void_p),
        ("pSIPClientData", ctypes.c_void_p),
        ("dwUIChoice", wintypes.DWORD),
        ("fdwRevocationChecks", wintypes.DWORD),
        ("dwUnionChoice", wintypes.DWORD),
        ("pFileOrCat", ctypes.c_void_p),
        ("dwStateAction", wintypes.DWORD),
        ("hWVTStateData", wintypes.HANDLE),
        ("pwszURLReference", wintypes.LPCWSTR),
        ("dwProvFlags", wintypes.DWORD),
        ("dwUIContext", wintypes.DWORD),
        ("pSignatureSettings", ctypes.c_void_p),
    ]


class _BitmapInfoHeader(ctypes.Structure):
    _fields_ = [
        ("biSize", wintypes.DWORD),
        ("biWidth", wintypes.LONG),
        ("biHeight", wintypes.LONG),
        ("biPlanes", wintypes.WORD),
        ("biBitCount", wintypes.WORD),
        ("biCompression", wintypes.DWORD),
        ("biSizeImage", wintypes.DWORD),
        ("biXPelsPerMeter", wintypes.LONG),
        ("biYPelsPerMeter", wintypes.LONG),
        ("biClrUsed", wintypes.DWORD),
        ("biClrImportant", wintypes.DWORD),
    ]


class _WintrustCatalogInfo(ctypes.Structure):
    _fields_ = [
        ("cbStruct", wintypes.DWORD),
        ("dwCatalogVersion", wintypes.DWORD),
        ("pcwszCatalogFilePath", wintypes.LPCWSTR),
        ("pcwszMemberTag", wintypes.LPCWSTR),
        ("pcwszMemberFilePath", wintypes.LPCWSTR),
        ("hMemberFile", wintypes.HANDLE),
        ("pbCalculatedFileHash", ctypes.c_void_p),
        ("cbCalculatedFileHash", wintypes.ULONG),
        ("pcCatalogContext", ctypes.c_void_p),
        ("hCatAdmin", wintypes.HANDLE),
    ]


class _CatalogInfo(ctypes.Structure):
    _fields_ = [
        ("cbStruct", wintypes.DWORD),
        ("wszCatalogFile", wintypes.WCHAR * 260),
    ]


_WINTRUST_ACTION_GENERIC_VERIFY_V2 = _Guid(
    0x00AAC56B, 0xCD44, 0x11D0,
    (ctypes.c_ubyte * 8)(0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE),
)

kernel32.CreateFileW.argtypes = [
    wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
    wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
]
kernel32.CreateFileW.restype = wintypes.HANDLE

wintrust.CryptCATAdminAcquireContext.argtypes = [ctypes.POINTER(wintypes.HANDLE), ctypes.c_void_p, wintypes.DWORD]
wintrust.CryptCATAdminAcquireContext.restype = wintypes.BOOL
wintrust.CryptCATAdminReleaseContext.argtypes = [wintypes.HANDLE, wintypes.DWORD]
wintrust.CryptCATAdminReleaseContext.restype = wintypes.BOOL
wintrust.CryptCATAdminCalcHashFromFileHandle.argtypes = [
    wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p, wintypes.DWORD,
]
wintrust.CryptCATAdminCalcHashFromFileHandle.restype = wintypes.BOOL
wintrust.CryptCATAdminEnumCatalogFromHash.argtypes = [
    wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE),
]
wintrust.CryptCATAdminEnumCatalogFromHash.restype = wintypes.HANDLE
wintrust.CryptCATAdminReleaseCatalogContext.argtypes = [wintypes.HANDLE, wintypes.HANDLE, wintypes.DWORD]
wintrust.CryptCATAdminReleaseCatalogContext.restype = wintypes.BOOL
wintrust.CryptCATCatalogInfoFromContext.argtypes = [wintypes.HANDLE, ctypes.POINTER(_CatalogInfo), wintypes.DWORD]
wintrust.CryptCATCatalogInfoFromContext.restype = wintypes.BOOL


def _read_ver_string(buf, lang_cp, key):
    val_ptr = ctypes.c_void_p()
    val_len = wintypes.UINT(0)
    sub = f"\\StringFileInfo\\{lang_cp}\\{key}"
    if version_dll.VerQueryValueW(buf, sub, ctypes.byref(val_ptr), ctypes.byref(val_len)) and val_ptr.value and val_len.value > 0:
        return ctypes.wstring_at(val_ptr.value).strip()
    return ""


def get_file_version_info(exe_path, pname=""):
    """Devuelve (FileDescription, CompanyName) usando version.dll nativo con caché por ruta."""
    pl = str(pname or "").lower()
    if pl in KERNEL_BUILTIN_INFO:
        return KERNEL_BUILTIN_INFO[pl]
    if not exe_path or exe_path.startswith("(") or exe_path == "-":
        return ("", "")
    key = exe_path.lower()
    with _CACHE_LOCK:
        cached = _VERSION_CACHE.get(key)
    if cached is not None:
        return cached
    if not os.path.isfile(exe_path):
        return ("", "")

    desc, company = "", ""
    dummy = wintypes.DWORD(0)
    sz = version_dll.GetFileVersionInfoSizeW(exe_path, ctypes.byref(dummy))
    if sz:
        buf = ctypes.create_string_buffer(sz)
        if version_dll.GetFileVersionInfoW(exe_path, 0, sz, buf):
            tr_ptr = ctypes.c_void_p()
            tr_len = wintypes.UINT(0)
            candidates = ["040904b0", "040904e4", "0c0a04b0", "040a04b0", "000004b0"]
            if version_dll.VerQueryValueW(buf, "\\VarFileInfo\\Translation", ctypes.byref(tr_ptr), ctypes.byref(tr_len)) and tr_ptr.value and tr_len.value >= 4:
                raw = ctypes.string_at(tr_ptr.value, 4)
                lang, cp = struct.unpack("<HH", raw)
                candidates.insert(0, f"{lang:04x}{cp:04x}")
            for lcp in candidates:
                if not desc:
                    desc = _read_ver_string(buf, lcp, "FileDescription")
                if not company:
                    company = _read_ver_string(buf, lcp, "CompanyName")
                if desc and company:
                    break
    res = (desc, company)
    with _CACHE_LOCK:
        _VERSION_CACHE[key] = res
    return res


def is_app_container_pid(pid):
    """Detecta si un proceso corre dentro de un AppContainer (UWP / Immersive / Store)."""
    if not pid or pid <= 4:
        return False
    with _CACHE_LOCK:
        cached = _APPCONT_CACHE.get(pid)
    if cached is not None:
        return cached
    hp = kernel32.OpenProcess(0x1000, False, int(pid))  # PROCESS_QUERY_LIMITED_INFORMATION
    if not hp:
        return False
    val = False
    try:
        tok = wintypes.HANDLE()
        if advapi32.OpenProcessToken(hp, 0x0008, ctypes.byref(tok)):  # TOKEN_QUERY
            try:
                out = wintypes.DWORD(0)
                ret = wintypes.DWORD(0)
                if advapi32.GetTokenInformation(tok, 29, ctypes.byref(out), ctypes.sizeof(out), ctypes.byref(ret)):
                    val = bool(out.value)
            finally:
                kernel32.CloseHandle(tok)
    finally:
        kernel32.CloseHandle(hp)
    with _CACHE_LOCK:
        if len(_APPCONT_CACHE) > 2048:
            _APPCONT_CACHE.clear()
        _APPCONT_CACHE[pid] = val
    return val


def get_process_cmdline(pid):
    """Lee la línea de comandos de un proceso usando NtQueryInformationProcess(60)."""
    if not pid or pid <= 4:
        return ""
    hp = kernel32.OpenProcess(0x1000, False, int(pid))  # PROCESS_QUERY_LIMITED_INFORMATION
    if not hp:
        return ""
    try:
        needed = wintypes.ULONG(0)
        ntdll.NtQueryInformationProcess(hp, 60, None, 0, ctypes.byref(needed))
        if not needed.value or needed.value > 65536:
            return ""
        buf = ctypes.create_string_buffer(needed.value)
        st = ntdll.NtQueryInformationProcess(hp, 60, buf, needed.value, ctypes.byref(needed))
        if st != 0:
            return ""
        us = _UnicodeString.from_buffer(buf)
        if not us.Buffer or not us.Length:
            return ""
        return ctypes.wstring_at(us.Buffer, us.Length // 2).strip()
    finally:
        kernel32.CloseHandle(hp)


def suspend_or_resume_process(pid, suspend=True):
    """Suspende o reanuda un proceso vía NtSuspendProcess / NtResumeProcess."""
    if not pid or pid <= 4:
        return False
    hp = kernel32.OpenProcess(0x0800, False, int(pid))  # PROCESS_SUSPEND_RESUME
    if not hp:
        return False
    try:
        st = ntdll.NtSuspendProcess(hp) if suspend else ntdll.NtResumeProcess(hp)
        return st == 0
    finally:
        kernel32.CloseHandle(hp)


def _verify_catalog_signature(exe_path):
    """Comprueba firma de catálogo de Windows (.cat) para binarios del SO como cmd.exe / svchost.exe."""
    hfile = kernel32.CreateFileW(exe_path, 0x80000000, 1 | 2 | 4, None, 3, 0, None)  # GENERIC_READ, OPEN_EXISTING
    if hfile == INVALID_HANDLE or not hfile:
        return None
    hcat_admin = wintypes.HANDLE()
    hcat_ctx = None
    try:
        if not wintrust.CryptCATAdminAcquireContext(ctypes.byref(hcat_admin), None, 0):
            return None
        hash_sz = wintypes.DWORD(0)
        wintrust.CryptCATAdminCalcHashFromFileHandle(hfile, ctypes.byref(hash_sz), None, 0)
        if not hash_sz.value:
            return None
        hash_buf = (ctypes.c_ubyte * hash_sz.value)()
        if not wintrust.CryptCATAdminCalcHashFromFileHandle(hfile, ctypes.byref(hash_sz), hash_buf, 0):
            return None
        hcat_ctx = wintrust.CryptCATAdminEnumCatalogFromHash(hcat_admin, hash_buf, hash_sz.value, 0, None)
        if not hcat_ctx:
            return None
        ci = _CatalogInfo()
        ci.cbStruct = ctypes.sizeof(_CatalogInfo)
        if not wintrust.CryptCATCatalogInfoFromContext(hcat_ctx, ctypes.byref(ci), 0):
            return None
        tag = "".join(f"{b:02X}" for b in hash_buf)
        wci = _WintrustCatalogInfo()
        wci.cbStruct = ctypes.sizeof(_WintrustCatalogInfo)
        wci.pcwszCatalogFilePath = ci.wszCatalogFile
        wci.pcwszMemberTag = tag
        wci.pcwszMemberFilePath = exe_path
        wci.hMemberFile = hfile
        wci.pbCalculatedFileHash = ctypes.cast(hash_buf, ctypes.c_void_p)
        wci.cbCalculatedFileHash = hash_sz.value
        wci.hCatAdmin = hcat_admin

        wd = _WintrustData()
        wd.cbStruct = ctypes.sizeof(_WintrustData)
        wd.dwUIChoice = 2  # WTD_UI_NONE
        wd.fdwRevocationChecks = 0  # WTD_REVOKE_NONE
        wd.dwUnionChoice = 2  # WTD_CHOICE_CATALOG
        wd.pFileOrCat = ctypes.cast(ctypes.byref(wci), ctypes.c_void_p)
        wd.dwStateAction = 1  # VERIFY
        wd.dwProvFlags = 0x00000010 | 0x00000400  # SAFER | CACHE_ONLY_URL_RETRIEVAL
        guid = _Guid(
            _WINTRUST_ACTION_GENERIC_VERIFY_V2.Data1,
            _WINTRUST_ACTION_GENERIC_VERIFY_V2.Data2,
            _WINTRUST_ACTION_GENERIC_VERIFY_V2.Data3,
            _WINTRUST_ACTION_GENERIC_VERIFY_V2.Data4,
        )
        rc = wintrust.WinVerifyTrust(None, ctypes.byref(guid), ctypes.byref(wd)) & 0xFFFFFFFF
        wd.dwStateAction = 2  # CLOSE
        wintrust.WinVerifyTrust(None, ctypes.byref(guid), ctypes.byref(wd))
        return rc
    finally:
        if hcat_ctx:
            wintrust.CryptCATAdminReleaseCatalogContext(hcat_admin, hcat_ctx, 0)
        if hcat_admin.value:
            wintrust.CryptCATAdminReleaseContext(hcat_admin, 0)
        kernel32.CloseHandle(hfile)


def verify_file_signature(exe_path):
    """Verifica firma Authenticode incrustada y firma de catálogo de Windows (.cat) con caché por ruta."""
    if not exe_path or exe_path.startswith("(") or exe_path == "-" or not os.path.isfile(exe_path):
        return "N/A"
    key = exe_path.lower()
    with _CACHE_LOCK:
        cached = _SIGN_CACHE.get(key)
    if cached is not None:
        return cached

    fi = _WintrustFileInfo()
    fi.cbStruct = ctypes.sizeof(_WintrustFileInfo)
    fi.pcwszFilePath = exe_path
    fi.hFile = None
    fi.pgKnownSubject = None

    wd = _WintrustData()
    wd.cbStruct = ctypes.sizeof(_WintrustData)
    wd.dwUIChoice = 2       # WTD_UI_NONE
    wd.fdwRevocationChecks = 0  # WTD_REVOKE_NONE (offline / rápido)
    wd.dwUnionChoice = 1    # WTD_CHOICE_FILE
    wd.pFileOrCat = ctypes.cast(ctypes.byref(fi), ctypes.c_void_p)
    wd.dwStateAction = 1    # WTD_STATEACTION_VERIFY
    wd.dwProvFlags = 0x00000010 | 0x00000400  # SAFER | CACHE_ONLY_URL_RETRIEVAL

    guid = _Guid(
        _WINTRUST_ACTION_GENERIC_VERIFY_V2.Data1,
        _WINTRUST_ACTION_GENERIC_VERIFY_V2.Data2,
        _WINTRUST_ACTION_GENERIC_VERIFY_V2.Data3,
        _WINTRUST_ACTION_GENERIC_VERIFY_V2.Data4,
    )
    res_code = wintrust.WinVerifyTrust(None, ctypes.byref(guid), ctypes.byref(wd)) & 0xFFFFFFFF
    wd.dwStateAction = 2  # WTD_STATEACTION_CLOSE
    wintrust.WinVerifyTrust(None, ctypes.byref(guid), ctypes.byref(wd))

    if res_code == 0x800B0100:  # Sin firma incrustada -> comprobar catálogo (.cat)
        cat_rc = _verify_catalog_signature(exe_path)
        if cat_rc is not None:
            res_code = cat_rc

    if res_code == 0:
        status = "Firmada (OK)"
    elif res_code == 0x800B0100:  # TRUST_E_NOSIGNATURE
        status = "Sin firma"
    elif res_code in (0x800B0101, 0x800B0109, 0x80096010):
        status = "Firma inválida/caducada"
    else:
        status = f"No verificada (0x{res_code:X})"

    with _CACHE_LOCK:
        _SIGN_CACHE[key] = status
    return status


def get_system_perf_counters():
    """Lee contadores globales de CPU (Idle, Kernel, User, DPC, Interrupt) vía NtQuerySystemInformation(8)."""
    ncpu = max(1, os.cpu_count() or 1)
    rsz = ctypes.sizeof(_SystemProcessorPerfInfo)
    buf = ctypes.create_string_buffer(rsz * ncpu)
    ret = wintypes.ULONG(0)
    st = ntdll.NtQuerySystemInformation(8, buf, len(buf), ctypes.byref(ret)) & 0xFFFFFFFF
    if st != 0 or ret.value < rsz:
        return None
    cnt = min(ncpu, ret.value // rsz)
    idle = kernel = user = dpc = intr = 0
    for i in range(cnt):
        info = _SystemProcessorPerfInfo.from_buffer(buf, i * rsz)
        idle += info.IdleTime
        kernel += info.KernelTime
        user += info.UserTime
        dpc += info.DpcTime
        intr += info.InterruptTime
    return (idle, kernel, user, dpc, intr)


def compute_cpu_idle_and_interrupts(prev_sample, cur_sample):
    """Devuelve (idle_pct, interrupts_dpc_pct) entre dos muestras de get_system_perf_counters()."""
    if not prev_sample or not cur_sample:
        return 0.0, 0.0
    d_idle = max(0, cur_sample[0] - prev_sample[0])
    d_kern = max(0, cur_sample[1] - prev_sample[1])
    d_user = max(0, cur_sample[2] - prev_sample[2])
    d_dpc = max(0, cur_sample[3] - prev_sample[3])
    d_intr = max(0, cur_sample[4] - prev_sample[4])
    total = d_kern + d_user  # En Windows, KernelTime ya incluye IdleTime
    if total <= 0:
        return 0.0, 0.0
    idle_pct = max(0.0, min(100.0, (d_idle / total) * 100.0))
    int_dpc_pct = max(0.0, min(100.0, ((d_dpc + d_intr) / total) * 100.0))
    return idle_pct, int_dpc_pct


def get_process_modules(pid, max_items=150):
    """Devuelve [(module_name, full_path), ...] cargados por un PID usando Toolhelp32."""
    mods = []
    if not pid or pid <= 4:
        return mods
    snap = kernel32.CreateToolhelp32Snapshot(0x08 | 0x10, int(pid))  # SNAPMODULE | SNAPMODULE32
    if snap == INVALID_HANDLE:
        return mods
    try:
        me = _ModuleEntry32W()
        me.dwSize = ctypes.sizeof(_ModuleEntry32W)
        if kernel32.Module32FirstW(snap, ctypes.byref(me)):
            while len(mods) < max_items:
                mods.append((me.szModule, me.szExePath))
                if not kernel32.Module32NextW(snap, ctypes.byref(me)):
                    break
    finally:
        kernel32.CloseHandle(snap)
    return mods


def find_processes_using_module(needle, raw_procs):
    """Busca qué procesos tienen cargado un módulo/DLL/ejecutable que coincida con needle."""
    q = str(needle or "").strip().lower()
    if not q:
        return []
    hits = []
    seen = set()
    for pname, pids in raw_procs.items():
        for pid in pids:
            if pid <= 4:
                continue
            for mname, mpath in get_process_modules(pid, max_items=400):
                if q in mname.lower() or q in mpath.lower():
                    key = (pid, mpath.lower())
                    if key not in seen:
                        seen.add(key)
                        hits.append((pid, pname, mname, mpath))
    hits.sort(key=lambda r: (r[1].lower(), r[0]))
    return hits


def _png_chunk(chunk_type, data):
    return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", zlib.crc32(chunk_type + data) & 0xFFFFFFFF)


def extract_exe_icon_png_b64(exe_path, size=16):
    """Extrae el icono nativo 16x16 de un .exe como PNG RGBA base64 (sin Pillow)."""
    if not exe_path or exe_path.startswith("(") or exe_path == "-":
        return ""
    key = exe_path.lower()
    with _CACHE_LOCK:
        if key in _ICON_B64_CACHE:
            return _ICON_B64_CACHE[key]
    if not os.path.isfile(exe_path):
        return ""

    hsmall = wintypes.HICON()
    count = shell32.ExtractIconExW(exe_path, 0, None, ctypes.byref(hsmall), 1)
    if not count or not hsmall.value:
        with _CACHE_LOCK:
            _ICON_B64_CACHE[key] = ""
        return ""

    b64 = ""
    screen_dc = user32.GetDC(None)
    mem_dc = gdi32.CreateCompatibleDC(screen_dc) if screen_dc else None
    try:
        if screen_dc and mem_dc:
            bih = _BitmapInfoHeader()
            bih.biSize = ctypes.sizeof(_BitmapInfoHeader)
            bih.biWidth = size
            bih.biHeight = -size  # top-down DIB
            bih.biPlanes = 1
            bih.biBitCount = 32
            bih.biCompression = 0  # BI_RGB
            bits = ctypes.c_void_p()
            hbmp = gdi32.CreateDIBSection(mem_dc, ctypes.byref(bih), 0, ctypes.byref(bits), None, 0)
            if hbmp and bits.value:
                old = gdi32.SelectObject(mem_dc, hbmp)
                try:
                    ctypes.memset(bits.value, 0, size * size * 4)
                    user32.DrawIconEx(mem_dc, 0, 0, hsmall, size, size, 0, None, 0x0003)  # DI_NORMAL
                    bgra = ctypes.string_at(bits.value, size * size * 4)
                    # Convertir BGRA -> RGBA (algunos iconos viejos dejan alpha=0)
                    has_alpha = any(bgra[i + 3] for i in range(0, len(bgra), 4))
                    rgba = bytearray(len(bgra))
                    for i in range(0, len(bgra), 4):
                        b, g, r, a = bgra[i], bgra[i + 1], bgra[i + 2], bgra[i + 3]
                        rgba[i] = r
                        rgba[i + 1] = g
                        rgba[i + 2] = b
                        rgba[i + 3] = a if has_alpha else (255 if (r or g or b) else 0)
                    raw_rows = bytearray()
                    stride = size * 4
                    for y in range(size):
                        raw_rows.append(0)
                        raw_rows.extend(rgba[y * stride:(y + 1) * stride])
                    ihdr = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)
                    idat = zlib.compress(bytes(raw_rows), 9)
                    png = b"\x89PNG\r\n\x1a\n" + _png_chunk(b"IHDR", ihdr) + _png_chunk(b"IDAT", idat) + _png_chunk(b"IEND", b"")
                    b64 = base64.b64encode(png).decode("ascii")
                finally:
                    gdi32.SelectObject(mem_dc, old)
                    gdi32.DeleteObject(hbmp)
    except OSError as exc:
        _LOG.debug("extract_exe_icon_png_b64 failed (%s): %s", exe_path, exc)
    finally:
        if mem_dc:
            gdi32.DeleteDC(mem_dc)
        if screen_dc:
            user32.ReleaseDC(None, screen_dc)
        user32.DestroyIcon(hsmall)

    with _CACHE_LOCK:
        _ICON_B64_CACHE[key] = b64
    return b64


def format_cpu_pct(val):
    """Formatea porcentaje CPU con precisión '< 0.01%' para cargas mínimas (como Process Explorer)."""
    v = max(0.0, float(val or 0.0))
    if 0.0 < v < 0.01:
        return "< 0.01%"
    if v < 0.1 and v > 0.0:
        return f"{v:.2f}%"
    return f"{v:.1f}%"


def build_process_tree(pid_meta):
    """Construye la jerarquía padre→hijo desde pid_meta={pid: {ppid, name, create_time, ...}}.
    Devuelve una lista de raíces [(pid, children_pids), ...] y el dict children_map.
    Evita ciclos por reutilización de PID comparando CreateTime cuando esté disponible.
    """
    all_pids = set(pid_meta.keys())
    children = {pid: [] for pid in all_pids}
    roots = []
    for pid, meta in pid_meta.items():
        ppid = meta.get("ppid", 0)
        is_valid_parent = (
            ppid in all_pids
            and ppid != pid
            and pid != 0
            and (
                not meta.get("create_time")
                or not pid_meta[ppid].get("create_time")
                or pid_meta[ppid]["create_time"] <= meta["create_time"]
            )
        )
        if is_valid_parent:
            children[ppid].append(pid)
        else:
            roots.append(pid)

    def _sort_key(p):
        m = pid_meta.get(p, {})
        return (m.get("create_time", 0), str(m.get("name", "")).lower(), p)

    roots.sort(key=_sort_key)
    for lst in children.values():
        lst.sort(key=_sort_key)
    return roots, children
