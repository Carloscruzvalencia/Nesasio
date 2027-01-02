"""Guardia de instancia única en Windows (Mutex + Evento nombrado para traer al frente)."""

import ctypes
import os
import threading
from ctypes import wintypes

_ERROR_ALREADY_EXISTS = 183
_EVENT_MODIFY_STATE = 0x0002
_SYNCHRONIZE = 0x00100000
_WAIT_OBJECT_0 = 0
_WAIT_TIMEOUT = 0x00000102

DEFAULT_MUTEX_NAME = r"Local\NesasioSingleInstanceMutex"
DEFAULT_EVENT_NAME = r"Local\NesasioActivateEvent"

if os.name == "nt":
    _k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _adv = ctypes.WinDLL("advapi32", use_last_error=True)
    _u32 = ctypes.WinDLL("user32", use_last_error=True)

    class _SecurityAttributes(ctypes.Structure):
        _fields_ = [
            ("nLength", wintypes.DWORD),
            ("lpSecurityDescriptor", ctypes.c_void_p),
            ("bInheritHandle", wintypes.BOOL),
        ]

    _k32.CreateMutexW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.LPCWSTR]
    _k32.CreateMutexW.restype = wintypes.HANDLE
    _k32.OpenMutexW.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.LPCWSTR]
    _k32.OpenMutexW.restype = wintypes.HANDLE
    _k32.CreateEventW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.BOOL, wintypes.LPCWSTR]
    _k32.CreateEventW.restype = wintypes.HANDLE
    _k32.OpenEventW.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.LPCWSTR]
    _k32.OpenEventW.restype = wintypes.HANDLE
    _k32.SetEvent.argtypes = [wintypes.HANDLE]
    _k32.SetEvent.restype = wintypes.BOOL
    _k32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    _k32.WaitForSingleObject.restype = wintypes.DWORD
    _k32.CloseHandle.argtypes = [wintypes.HANDLE]
    _k32.CloseHandle.restype = wintypes.BOOL
    _k32.LocalFree.argtypes = [ctypes.c_void_p]
    _k32.LocalFree.restype = ctypes.c_void_p
    _adv.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wintypes.ULONG),
    ]
    _adv.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL
    _u32.AllowSetForegroundWindow.argtypes = [wintypes.DWORD]
    _u32.AllowSetForegroundWindow.restype = wintypes.BOOL


def _make_au_signal_sa():
    """SD de mínimo privilegio: usuarios autenticados solo pueden señalizar el evento (0x0002)."""
    sd_ptr = ctypes.c_void_p()
    # SDDL: AU = EVENT_MODIFY_STATE (0x2), BA/SY = Generic All
    ok = _adv.ConvertStringSecurityDescriptorToSecurityDescriptorW(
        "D:(A;;0x0002;;;AU)(A;;GA;;;BA)(A;;GA;;;SY)",
        1,
        ctypes.byref(sd_ptr),
        None,
    )
    if not ok or not sd_ptr.value:
        return None, None
    sa = _SecurityAttributes()
    sa.nLength = ctypes.sizeof(_SecurityAttributes)
    sa.lpSecurityDescriptor = sd_ptr.value
    sa.bInheritHandle = False
    return sa, sd_ptr


def _make_au_mutex_sa():
    """SD de mínimo privilegio para Mutex: AU = SYNCHRONIZE (0x00100000), BA/SY = Generic All."""
    sd_ptr = ctypes.c_void_p()
    ok = _adv.ConvertStringSecurityDescriptorToSecurityDescriptorW(
        "D:(A;;0x00100000;;;AU)(A;;GA;;;BA)(A;;GA;;;SY)",
        1,
        ctypes.byref(sd_ptr),
        None,
    )
    if not ok or not sd_ptr.value:
        return None, None
    sa = _SecurityAttributes()
    sa.nLength = ctypes.sizeof(_SecurityAttributes)
    sa.lpSecurityDescriptor = sd_ptr.value
    sa.bInheritHandle = False
    return sa, sd_ptr


def try_activate_existing(mutex_name=DEFAULT_MUTEX_NAME, event_name=DEFAULT_EVENT_NAME):
    """Devuelve True si ya hay otra instancia abierta (e intenta traerla al frente)."""
    if os.name != "nt":
        return False
    exists = False
    mh = _k32.OpenMutexW(_SYNCHRONIZE, False, mutex_name)
    if mh:
        exists = True
        _k32.CloseHandle(mh)
    eh = _k32.OpenEventW(_EVENT_MODIFY_STATE, False, event_name)
    if eh:
        exists = True
        _u32.AllowSetForegroundWindow(0xFFFFFFFF)
        _k32.SetEvent(eh)
        _k32.CloseHandle(eh)
    return exists


class SingleInstanceGuard:
    """Mantiene un Mutex nombrado y escucha señales de activación de segundas instancias."""

    def __init__(self, mutex_name=DEFAULT_MUTEX_NAME, event_name=DEFAULT_EVENT_NAME):
        self.mutex_name = mutex_name
        self.event_name = event_name
        self._mutex = None
        self._event = None
        self._stop = threading.Event()
        self.acquired = False

    def acquire(self):
        if os.name != "nt":
            self.acquired = True
            return True
        sa_m, sd_m = _make_au_mutex_sa()
        try:
            ctypes.set_last_error(0)
            mh = _k32.CreateMutexW(ctypes.byref(sa_m) if sa_m else None, False, self.mutex_name)
            err = ctypes.get_last_error()
        finally:
            if sd_m and sd_m.value:
                _k32.LocalFree(sd_m)
        if not mh:
            # Si falla por acceso denegado al mutex existente, señalizar y no duplicar
            try_activate_existing(self.mutex_name, self.event_name)
            self.acquired = False
            return False
        if err == _ERROR_ALREADY_EXISTS:
            _k32.CloseHandle(mh)
            try_activate_existing(self.mutex_name, self.event_name)
            self.acquired = False
            return False
        self._mutex = mh

        sa_e, sd_e = _make_au_signal_sa()
        try:
            self._event = _k32.CreateEventW(ctypes.byref(sa_e) if sa_e else None, False, False, self.event_name)
        finally:
            if sd_e and sd_e.value:
                _k32.LocalFree(sd_e)
        self.acquired = True
        return True

    def start_activation_listener(self, on_activate):
        if os.name != "nt" or not self._event or not on_activate:
            return

        def _wait():
            while not self._stop.is_set() and self._event:
                rc = _k32.WaitForSingleObject(self._event, 300)
                if self._stop.is_set():
                    break
                if rc == _WAIT_OBJECT_0:
                    on_activate()
                elif rc != _WAIT_TIMEOUT:
                    break

        threading.Thread(target=_wait, daemon=True).start()

    def close(self):
        self._stop.set()
        if os.name != "nt":
            return
        if self._event:
            _k32.SetEvent(self._event)
            _k32.CloseHandle(self._event)
            self._event = None
        if self._mutex:
            _k32.CloseHandle(self._mutex)
            self._mutex = None
