import base64
import re
import struct
import zlib

# Tipos de servicio Win32 que corresponden a controladores de kernel / sistema de archivos
DRIVER_SERVICE_TYPES = 0x01 | 0x02 | 0x08  # KERNEL_DRIVER | FILE_SYSTEM_DRIVER | RECOGNIZER_DRIVER

# Reglas por palabras clave de hardware y subsistemas críticos del sistema.
# - "substrings": coincidencias directas en cualquier parte del nombre (ej. "disk" en "diskch34.etc").
# - "tokens": coincidencias por palabra/segmento (separadores, camelCase y límites letra/dígito,
#   ej. "ram" coincide con "RamDisk", "my_ram_drv", "ram1", sin falsos positivos como "program").
CRITICAL_KEYWORD_GROUPS = [
    {
        "id": "storage",
        "label": "Disco / Almacenamiento",
        "reason": (
            "Este servicio o driver parece encargarse de tu disco duro, SSD NVMe, "
            "particiones o sistema de archivos. Deshabilitarlo o detenerlo puede impedir "
            "que Windows arranque (pantallazo azul INACCESSIBLE_BOOT_DEVICE)."
        ),
        "substrings": (
            "disk", "nvme", "stornvme", "storahci", "ahci", "sata", "raid", "scsi",
            "iastor", "partmgr", "volmgr", "volsnap", "volume", "mountmgr", "ntfs",
            "exfat", "refs", "fltmgr", "iorate", "fvevol", "bitlock", "spaceport",
            "classpnp", "ehstor", "uaspstor", "usbstor", "vdrvroot", "rdyboost",
            "cdrom", "storport", "atapi", "pciide", "intelide", "amdide", "vdisk",
            "ramdisk", "harddisk", "chkdsk", "diskpart", "btrfs", "ext4", "cdfs",
            "udfs", "fileinfo", "vhdmp", "nvmedisk", "sdstor", "sdbus",
            "fastfat", "fat32", "rdbss", "srv2", "srvnet", "bowser",
        ),
        "tokens": (
            "stor", "hdd", "ssd", "fat", "ide", "vmd", "rst", "lun", "mbr",
            "gpt", "efs", "vhd", "vhdx", "vds", "fs", "sas", "m2", "mup", "wof",
        ),
    },
    {
        "id": "memory_kernel",
        "label": "RAM / Núcleo y Arranque",
        "reason": (
            "Este servicio o driver parece gestionar la memoria RAM, el núcleo (kernel) "
            "o la fase de arranque de Windows. Bloquearlo puede colgar el equipo o impedir "
            "que el sistema operativo inicie."
        ),
        "substrings": (
            "ramdrv", "ramdrive", "memory", "vmem", "ntoskrnl", "kernel", "winload",
            "bootmgr", "wdf01000", "kmdf", "umdf", "ksec", "crashdmp", "watchdog",
            "hvax64", "hvix64", "vmbus", "pagefile", "memtest", "memctl", "sysram",
            "zram", "pmem", "nvdimm", "pagemgr", "mmcss", "clfs",
            "cmimcext", "werkernel", "ntosext", "pshed", "kdcom",
            "kdnic", "winhv", "vmgid", "hvservice", "hyperv",
        ),
        "tokens": (
            "ram", "mem", "hal", "wdf", "boot", "efi", "uefi", "page", "paging",
            "swap", "heap", "pool", "kd", "hv", "vsm", "ntos", "kdd", "dam",
            "bam", "ktm", "tm",
        ),
    },
    {
        "id": "motherboard_cpu",
        "label": "Placa base / CPU / Energía",
        "reason": (
            "Este servicio o driver parece controlar hardware crítico de la placa base, "
            "CPU, energía, batería, sensores térmicos, TPM o buses PCI/ACPI."
        ),
        "substrings": (
            "acpi", "pcie", "chipset", "smbus", "motherboard", "isapnp", "plugplay",
            "intelppm", "amdppm", "cmbatt", "acadapter", "thermal", "thunderbolt",
            "iommu", "gpio", "meix64", "heci", "processor", "cpuid",
            "microcode", "nvram", "serenum", "whea", "powermgr", "acpiex",
            "acpipagr", "acpitime", "amdgpio", "amdi2c", "intelpep",
            "pci", "tpm", "ipmi", "watchdog",
            "battery", "hpet", "i8042", "msisadrv", "vdrv", "wmiacpi", "compositebus",
            "umbus", "swenum", "rdpbus", "ndisvirtualbus", "rootmodem",
        ),
        "tokens": (
            "cpu", "bus", "pnp", "dma", "irq", "apic", "ioapic", "ppm", "i2c",
            "spi", "uart", "lpc", "pwr", "power", "batt", "fan", "clk", "rtc",
            "mei", "ec", "tb", "smm", "bios", "dmar", "intc", "pmc", "iss",
        ),
    },
    {
        "id": "input_usb_gpu",
        "label": "USB / Teclado / Ratón / GPU",
        "reason": (
            "Este servicio o driver parece controlar puertos USB, teclado, ratón "
            "o la tarjeta gráfica/pantalla. Detenerlo puede dejarte sin control o sin imagen."
        ),
        "substrings": (
            "xhci", "ehci", "ohci", "uhci", "usbhub", "usbccgp", "usbport", "usbxhci",
            "usbehci", "usbuhci", "usbohci", "hidusb", "hidclass", "hidserv", "hidi2c",
            "hidspi", "kbdclass", "kbdhid", "keyboard", "mouclass", "mouhid", "mouse",
            "basicdisplay", "basicrender", "nvlddmkm", "amdkmdag", "igdkmd", "dxgkrnl",
            "dxgmms", "win32k", "framebuffer", "touchpad", "i8042prt", "mtconfig",
            "monitor", "dwm", "graphics", "videoprt",
        ),
        "tokens": (
            "usb", "usbd", "hid", "kbd", "mou", "ps2", "vga", "gpu", "display",
            "dxg", "screen", "nvld", "igfx",
        ),
    },
    {
        "id": "network_core",
        "label": "Pila de Red Base",
        "reason": (
            "Este servicio o driver forma parte de la pila base de red de Windows "
            "(TCP/IP, NDIS, filtrado o adaptadores). Deshabilitarlo puede cortar toda la red "
            "o provocar inestabilidad."
        ),
        "substrings": (
            "ndis", "tcpip", "wfplwfs", "netio", "netbt", "fwpkclnt", "winsock",
            "ws2ifsl", "netbios", "ipnat", "vfpext", "ethernet",
            "nsiproxy", "pacer", "netadapter", "vwififlt", "wdiwifi", "rt640x64",
            "e1i65x64", "netwtw",
        ),
        "tokens": (
            "nsi", "dhcp", "dns", "nic", "lan", "eth", "wan", "arp", "icmp",
            "wifi", "wlan", "afd", "tdx", "e1d",
        ),
    },
    {
        "id": "security_core",
        "label": "Seguridad / Autenticación Base",
        "reason": (
            "Este servicio o driver protege la autenticación, cifrado, integridad de código "
            "o arranque seguro de Windows. Deshabilitarlo puede impedir iniciar sesión o "
            "comprometer el sistema."
        ),
        "substrings": (
            "lsass", "samss", "kerberos", "dpapi", "wdfilter", "wdboot", "windefend",
            "mpssvc", "mpsdrv", "cnghwassist", "codeintegrity", "hvci", "mssecflt",
            "secureboot", "secboot", "credssp", "cryptsvc", "ksecdd", "ksecpkg",
            "peauth", "appid", "sgrmagent", "sgrmbroker", "wininit",
            "csrss", "smss", "winlogon", "fontdrvhost", "sihost",
        ),
        "tokens": (
            "sam", "auth", "lsa", "vbs", "ci", "sec", "cng", "services",
        ),
    },
]

# Procesos críticos que nunca pueden detenerse/bloquearse
CRITICAL_PROCESS_NAMES = {
    "system", "idle", "system idle process", "interrupts", "registry", "smss", "csrss",
    "wininit", "services", "lsass", "lsaiso", "svchost", "dwm", "fontdrvhost",
    "winlogon", "sihost", "msmpeng", "mpdefendercoreservice", "defendersessionhelper",
    "nissrv", "securityhealthservice", "ntoskrnl", "secure system",
    "memory compression", "audiodg", "spoolsv", "wudfhost", "esif_uf",
}

_SPLIT_CAMEL_RE = re.compile(r"[^a-z0-9]+|(?<=[a-z])(?=[A-Z])|(?<=[a-zA-Z])(?=[0-9])|(?<=[0-9])(?=[a-zA-Z])")
_DEFAULT_CORE_REASON = (
    "Servicio esencial de Windows protegido para evitar inestabilidad, "
    "pérdida de red/audio/seguridad o problemas de arranque."
)
_DRIVER_REASON = (
    "Controlador (driver) de kernel o sistema de archivos de Windows. Nesasio muestra todos "
    "sus datos para que tengas control y visibilidad total, pero lo mantiene blindado: "
    "detenerlo o deshabilitarlo puede provocar pantallazo azul (INACCESSIBLE_BOOT_DEVICE) "
    "o impedir que Windows arranque."
)
_BOOT_REASON = (
    "Este elemento arranca en la fase crítica de inicio del sistema (Boot/System Start). "
    "Bloquearlo o detenerlo puede impedir que Windows vuelva a iniciar."
)

# Nombres que no deben ser bloqueados solo por un substring incidental si no son drivers
# (la comprobación de Type/Start/ImagePath .sys siempre tiene prioridad absoluta).
_SAFE_USER_SERVICE_EXCEPTIONS = set()


def _tokenize_identifier(text):
    if not text:
        return set()
    parts = _SPLIT_CAMEL_RE.split(str(text))
    return {p.lower() for p in parts if p}


def match_critical_keywords(nombre, image_path="", display_name=""):
    """Devuelve lista de coincidencias [(label, reason, trigger_str), ...] para palabras críticas."""
    raw_name = str(nombre or "").strip()
    low_name = raw_name.lower()
    if low_name in _SAFE_USER_SERVICE_EXCEPTIONS:
        return []

    # Analizar nombre del servicio/driver + nombre de archivo de imagen (sin ruta larga)
    img_base = ""
    if image_path:
        img_base = str(image_path).replace("/", "\\").rsplit("\\", 1)[-1].split(" ")[0]
        if img_base.lower().endswith(".sys"):
            img_base_stem = img_base[:-4]
        else:
            img_base_stem = img_base
    else:
        img_base_stem = ""

    combined_texts = [t for t in (raw_name, img_base_stem) if t]
    combined_low = [t.lower() for t in combined_texts]
    tokens = set()
    for t in combined_texts:
        tokens.update(_tokenize_identifier(t))

    matches = []
    seen_groups = set()
    for grp in CRITICAL_KEYWORD_GROUPS:
        hit = None
        for sub in grp["substrings"]:
            if any(sub in t for t in combined_low):
                hit = f"Palabra '{sub}'"
                break
        if hit is None:
            for tok in grp["tokens"]:
                if tok in tokens:
                    hit = f"Término '{tok}'"
                    break
        if hit is not None and grp["id"] not in seen_groups:
            seen_groups.add(grp["id"])
            matches.append((grp["label"], grp["reason"], hit))
    return matches


def evaluate_shield(
    nombre,
    kind="sys",
    svc_type=None,
    svc_start=None,
    image_path="",
    display_name="",
    core_services=None,
):
    """Evalúa si un elemento debe estar blindado como [SYSTEM].

    Devuelve dict con {shielded, badge, category, reason, triggers} o None si NO está blindado.
    Todos los elementos siguen siendo visibles; el blindaje solo impide acciones destructivas.
    """
    raw = str(nombre or "").strip()
    low = raw.lower()
    low_base = low.rstrip("*").split("_", 1)[0]
    triggers = []
    labels = []
    reasons = []

    if kind == "proc":
        exe_stem = low[:-4] if low.endswith(".exe") else low
        if exe_stem in CRITICAL_PROCESS_NAMES:
            triggers.append(f"Proceso crítico '{exe_stem}'")
            labels.append("Proceso crítico del sistema")
            reasons.append(_DEFAULT_CORE_REASON)
        kw_hits = match_critical_keywords(exe_stem, image_path=image_path, display_name=display_name)
        for lbl, rsn, trig in kw_hits:
            labels.append(lbl)
            reasons.append(rsn)
            triggers.append(trig)
        if not triggers:
            return None
        return {
            "shielded": True,
            "badge": "SYSTEM",
            "category": labels[0],
            "reason": reasons[0],
            "triggers": triggers,
        }

    # Tareas programadas / políticas de registro: solo blindar tareas críticas explícitas si no son del script
    if kind in ("task", "reg"):
        return None

    # 1. Comprobación real por tipo de servicio (driver de kernel / sistema de archivos)
    is_driver_type = isinstance(svc_type, int) and bool(svc_type & DRIVER_SERVICE_TYPES)
    img_low = str(image_path or "").lower()
    is_sys_binary = img_low.endswith(".sys") or ("\\drivers\\" in img_low)
    if is_driver_type or is_sys_binary:
        if is_driver_type:
            type_lbl = "KernelDriver" if (svc_type & 0x01) else ("FileSystemDriver" if (svc_type & 0x02) else "RecognizerDriver")
            triggers.append(f"Tipo={type_lbl} (0x{svc_type:X})")
        else:
            triggers.append("Binario de driver (.sys)")
        labels.append("Driver de Kernel / Sistema")
        reasons.append(_DRIVER_REASON)

    # 2. Comprobación real por fase de arranque (Boot=0, System=1)
    if isinstance(svc_start, int) and svc_start in (0, 1):
        mode = "Boot (0)" if svc_start == 0 else "System (1)"
        triggers.append(f"Inicio={mode}")
        labels.append("Arranque crítico (Boot/System)")
        reasons.append(_BOOT_REASON)

    # 3. Lista de servicios esenciales de Windows
    if core_services and (low in core_services or low_base in core_services):
        triggers.append("Servicio esencial CORE")
        labels.append("Servicio esencial de Windows")
        reasons.append(_DEFAULT_CORE_REASON)

    # 4. Diccionario de palabras clave críticas (incluye disco, RAM, kernel, CPU, placa, USB, GPU, etc.)
    kw_hits = match_critical_keywords(raw, image_path=image_path, display_name=display_name)
    for lbl, rsn, trig in kw_hits:
        if lbl not in labels:
            labels.append(lbl)
        if rsn not in reasons:
            reasons.append(rsn)
        triggers.append(trig)

    if not triggers:
        return None

    # Priorizar la explicación más específica de hardware (ej. Disco / RAM) sobre la genérica
    best_cat = labels[0]
    best_reason = reasons[0]
    for lbl, rsn, _trig in kw_hits:
        if lbl in ("Disco / Almacenamiento", "RAM / Núcleo y Arranque", "Placa base / CPU / Energía"):
            best_cat = f"{lbl} [SYSTEM]" if is_driver_type else lbl
            best_reason = rsn + (" (Además es un driver de kernel/arranque protegido.)" if (is_driver_type or is_sys_binary) else "")
            break

    return {
        "shielded": True,
        "badge": "SYSTEM",
        "category": best_cat,
        "reason": best_reason,
        "triggers": triggers,
    }


def format_shield_tooltip(info):
    if not info:
        return ""
    trigs = ", ".join(info.get("triggers", [])[:4])
    return f"[SYSTEM BLINDADO · {info.get('category', 'Sistema')}] {info.get('reason', '')} ({trigs})"


# --- Generador puro Python de icono PNG RGBA: Escudo rojo con letras "SYSTEM" ---
_FONT_5X7 = {
    "S": ["01110", "10001", "10000", "01110", "00001", "10001", "01110"],
    "Y": ["10001", "10001", "01010", "00100", "00100", "00100", "00100"],
    "T": ["11111", "00100", "00100", "00100", "00100", "00100", "00100"],
    "E": ["11111", "10000", "10000", "11110", "10000", "10000", "11111"],
    "M": ["10001", "11011", "10101", "10101", "10001", "10001", "10001"],
}


def _png_chunk(chunk_type, data):
    return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", zlib.crc32(chunk_type + data) & 0xFFFFFFFF)


def build_system_shield_png_bytes():
    """Genera un PNG RGBA nítido (68x20) con un escudo rojo y las letras 'SYSTEM' en blanco."""
    w, h = 68, 20
    buf = bytearray(w * h * 4)

    def put(x, y, rgba):
        if 0 <= x < w and 0 <= y < h:
            idx = (y * w + x) * 4
            buf[idx:idx + 4] = bytes(rgba)

    red_fill = (220, 38, 38, 255)      # #DC2626
    red_bright = (248, 113, 113, 255)  # #F87171
    red_dark = (127, 29, 29, 255)      # #7F1D1D
    pill_bg = (59, 17, 23, 255)        # #3B1117
    white = (255, 255, 255, 255)

    # Cápsula derecha "SYSTEM" (x=16..66, y=3..16)
    for y in range(3, 17):
        for x in range(16, 67):
            if x == 66 and y in (3, 16):
                continue
            is_border = (y in (3, 16) or x == 66)
            put(x, y, red_fill if is_border else pill_bg)

    # Silueta del escudo rojo a la izquierda (x=1..16, y=1..18)
    shield_widths = {
        1: (5, 12),
        2: (3, 14),
        3: (2, 15),
        4: (1, 16),
        5: (1, 16),
        6: (1, 16),
        7: (1, 16),
        8: (1, 16),
        9: (2, 15),
        10: (2, 15),
        11: (3, 14),
        12: (3, 14),
        13: (4, 13),
        14: (5, 12),
        15: (6, 11),
        16: (7, 10),
        17: (8, 9),
    }
    for y, (x0, x1) in shield_widths.items():
        for x in range(x0, x1 + 1):
            if x == x0 or x == x1 or y == 1 or y == 17:
                put(x, y, red_dark)
            elif x == x0 + 1 or y == 2:
                put(x, y, red_bright)
            else:
                put(x, y, red_fill)

    # Símbolo "!" blanco centrado dentro del escudo (x=8..9, y=4..12)
    for y in range(4, 10):
        put(8, y, white)
        put(9, y, white)
    for y in (11, 12):
        put(8, y, white)
        put(9, y, white)

    # Texto "SYSTEM" en fuente 5x7 centrada en la cápsula (x=21..61, y=6..12)
    text = "SYSTEM"
    start_x = 22
    start_y = 6
    step_x = 7  # 5px + 2px de espacio -> 22 + 5*7 + 5 = 62 (centrado en 17..65)
    for idx, ch in enumerate(text):
        glyph = _FONT_5X7[ch]
        gx = start_x + idx * step_x
        for gy, row in enumerate(glyph):
            for rx, bit in enumerate(row):
                if bit == "1":
                    put(gx + rx, start_y + gy, white)

    raw_rows = bytearray()
    stride = w * 4
    for y in range(h):
        raw_rows.append(0)
        raw_rows.extend(buf[y * stride:(y + 1) * stride])

    ihdr = struct.pack(">IIBBBBB", w, h, 8, 6, 0, 0, 0)
    idat = zlib.compress(bytes(raw_rows), 9)
    return b"\x89PNG\r\n\x1a\n" + _png_chunk(b"IHDR", ihdr) + _png_chunk(b"IDAT", idat) + _png_chunk(b"IEND", b"")


def build_system_shield_png_b64():
    return base64.b64encode(build_system_shield_png_bytes()).decode("ascii")
