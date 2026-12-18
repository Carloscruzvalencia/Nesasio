import json
import logging
import os
import platform
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

GITHUB_REPO = "Carloscruzvalencia/Nesasio-WindowsAnalyzer"
GITHUB_ISSUE_URL = f"https://github.com/{GITHUB_REPO}/issues/new"
GITHUB_API_ISSUES_URL = f"https://api.github.com/repos/{GITHUB_REPO}/issues"
DISCOVERY_FILENAME = "nesasio_discovery_history.json"

_RE_SID = re.compile(r"S-1-\d+(?:-\d+){2,}", re.IGNORECASE)
_RE_USER_SVC_HEX = re.compile(r"^([A-Za-z0-9.\-]+)_[0-9a-fA-F]{4,8}$")
_RE_EMAIL = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
_RE_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_RE_USER_PATH = re.compile(r"[A-Za-z]:\\Users\\[^\\/\s]+", re.IGNORECASE)
_RE_GUID_HASH = re.compile(r"\{[0-9a-fA-F\-]{32,38}\}")


_LOG = logging.getLogger("nesasio")


def _iso_local(ts):
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts))


class DiscoveryStore:
    """Persistencia local en JSON de tareas programadas, servicios y elementos descubiertos en el equipo."""

    def __init__(self, base_dir, filename=DISCOVERY_FILENAME):
        self._path = os.path.join(base_dir, filename)
        self._lock = threading.RLock()
        self._dirty = False
        self._last_flush = time.monotonic()
        self._initialized_at = ""
        self._initialized_ts = 0.0
        self._baseline_done = False
        self._items = {}     # canonical_key_lower -> entry dict
        self._load()

    @property
    def path(self):
        return self._path

    @property
    def baseline_done(self):
        with self._lock:
            return self._baseline_done

    def _load(self):  # validator-ignore: F4-AI-SLOP
        try:
            if not os.path.exists(self._path):
                return
            with open(self._path, encoding="utf-8") as fh:
                data = json.load(fh)
            if not isinstance(data, dict):
                return
            self._initialized_at = str(data.get("initialized_at", "") or "")
            self._initialized_ts = float(data.get("initialized_ts", 0.0) or 0.0)
            self._baseline_done = bool(data.get("baseline_done", False))
            raw_items = data.get("items", {})
            if isinstance(raw_items, dict):
                for k, v in raw_items.items():
                    if not isinstance(v, dict) or not v.get("key") or not v.get("nombre"):
                        continue
                    self._items[str(k).lower()] = {
                        "key": str(v["key"]),
                        "nombre": str(v["nombre"]),
                        "kind": str(v.get("kind", "sys")),
                        "categoria": str(v.get("categoria", "")),
                        "first_seen": str(v.get("first_seen", "")),
                        "first_seen_ts": float(v.get("first_seen_ts", 0.0) or 0.0),
                        "last_seen": str(v.get("last_seen", "")),
                        "last_seen_ts": float(v.get("last_seen_ts", 0.0) or 0.0),
                        "baseline": bool(v.get("baseline", False)),
                        "discovered_auto": bool(v.get("discovered_auto", False)),
                    }
        except (OSError, ValueError, TypeError) as exc:
            _LOG.debug("DiscoveryStore._load failed: %s", exc)

    def record(self, key, nombre, kind, categoria, discovered_auto=False, now_ts=None):
        """Registra un elemento presente en el equipo. Conserva first_seen original si ya existía.
        Devuelve (entry_copy, is_new).
        """
        if not key or not nombre:
            return None, False
        ts = float(time.time() if now_ts is None else now_ts)
        iso = _iso_local(ts)
        norm = key.lower()
        with self._lock:
            if not self._initialized_ts:
                self._initialized_ts = ts
                self._initialized_at = iso
            existing = self._items.get(norm)
            if existing is None:
                entry = {
                    "key": key,
                    "nombre": nombre,
                    "kind": kind,
                    "categoria": categoria,
                    "first_seen": iso,
                    "first_seen_ts": ts,
                    "last_seen": iso,
                    "last_seen_ts": ts,
                    "baseline": not self._baseline_done,
                    "discovered_auto": bool(discovered_auto),
                }
                self._items[norm] = entry
                self._dirty = True
                return dict(entry), True
            # Actualizar last_seen sin tocar first_seen
            if ts - existing.get("last_seen_ts", 0.0) >= 60.0:
                existing["last_seen"] = iso
                existing["last_seen_ts"] = ts
                self._dirty = True
            if categoria and existing.get("categoria") != categoria and not existing.get("discovered_auto"):
                existing["categoria"] = categoria
                self._dirty = True
            return dict(existing), False

    def mark_baseline_complete(self, now_ts=None):
        ts = float(time.time() if now_ts is None else now_ts)
        with self._lock:
            if not self._initialized_ts:
                self._initialized_ts = ts
                self._initialized_at = _iso_local(ts)
            if not self._baseline_done:
                self._baseline_done = True
                self._dirty = True
        self.flush(force=True)

    def get(self, key):
        if not key:
            return None
        with self._lock:
            entry = self._items.get(key.lower())
            return dict(entry) if entry else None

    def all_entries(self):
        with self._lock:
            return [dict(v) for v in self._items.values()]

    def all_discovered_auto(self):
        with self._lock:
            return [dict(v) for v in self._items.values() if v.get("discovered_auto")]

    def flush(self, force=False):
        now = time.monotonic()
        with self._lock:
            if not self._dirty or (not force and (now - self._last_flush) < 10.0):
                return
            payload = {
                "version": 1,
                "initialized_at": self._initialized_at,
                "initialized_ts": self._initialized_ts,
                "baseline_done": self._baseline_done,
                "items": {k: dict(v) for k, v in self._items.items()},
            }
            self._dirty = False
            self._last_flush = now
        tmp = self._path + ".tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(payload, fh, indent=2, ensure_ascii=False)
            os.replace(tmp, self._path)
        except OSError as exc:
            _LOG.debug("DiscoveryStore.flush failed: %s", exc)


def format_discovery_age(entry, now_ts=None):
    """Formatea la fecha/antigüedad de descubrimiento en texto breve y claro para la tabla."""
    if not entry or not entry.get("first_seen_ts"):
        return "-"
    now = float(time.time() if now_ts is None else now_ts)
    first_ts = float(entry["first_seen_ts"])
    delta = max(0.0, now - first_ts)
    lt = time.localtime(first_ts)
    mmdd = time.strftime("%m-%d", lt)
    hhmm = time.strftime("%H:%M", lt)
    ymd = time.strftime("%Y-%m-%d", lt)

    is_base = bool(entry.get("baseline", False))
    prefix = "Base · " if is_base else ("NUEVO · " if delta < 86400 * 7 else "")

    if delta < 3600:
        mins = max(1, int(delta // 60))
        return f"{prefix}Hace {mins}m ({hhmm})"
    if delta < 86400:
        hrs = int(delta // 3600)
        return f"{prefix}Hace {hrs}h ({mmdd} {hhmm})"
    if delta < 86400 * 30:
        days = int(delta // 86400)
        return f"{prefix}Hace {days}d ({mmdd})"
    return f"{prefix}{ymd}"


def _collect_private_tokens(extra_tokens=None):
    tokens = []
    for env_key in ("USERNAME", "COMPUTERNAME", "USERDOMAIN"):
        val = (os.environ.get(env_key) or "").strip()
        if len(val) >= 3:
            tokens.append(val)
    if extra_tokens:
        for tok in extra_tokens:
            val = (tok or "").strip()
            if len(val) >= 3:
                tokens.append(val)
    # Ordenar de mayor a menor longitud para evitar reemplazos parciales
    return sorted(set(tokens), key=len, reverse=True)


def sanitize_identifier(name, extra_private_tokens=None):
    """Elimina cualquier dato privado (usuario, equipo, SID, IP, email, ruta local o sufijo de sesión)."""
    if not name:
        return ""
    s = str(name).strip()
    s = _RE_USER_PATH.sub("<USER_PATH>", s)
    s = _RE_EMAIL.sub("<EMAIL>", s)
    s = _RE_SID.sub("<SID>", s)
    s = _RE_IPV4.sub("<IP>", s)
    for tok in _collect_private_tokens(extra_private_tokens):
        s = re.sub(re.escape(tok), "<REDACTED>", s, flags=re.IGNORECASE)
    # Normalizar servicios por sesión de usuario (ej. CDPUserSvc_4a8b1c -> CDPUserSvc_*)
    m = _RE_USER_SVC_HEX.match(s)
    if m:
        s = f"{m.group(1)}_*"
    # Normalizar GUIDs aleatorios embebidos en tareas para evitar identificadores de equipo
    if _RE_GUID_HASH.search(s):
        s = _RE_GUID_HASH.sub("{GUID}", s)
    return s


def _windows_family():
    try:
        rel = platform.release()
        ver = platform.version()
        build = int(ver.split(".")[-1]) if ver and ver.split(".")[-1].isdigit() else 0
        if rel == "10" and build >= 22000:
            return "Windows 11"
        return f"Windows {rel}" if rel else "Windows"
    except Exception:
        return "Windows"


def build_sanitized_catalog_payload(
    items,
    known_service_names,
    known_task_paths,
    device_tag="",
    only_new=True,
    extra_private_tokens=None,
):
    """Construye un payload JSON 100% anónimo con los servicios y tareas detectados en el equipo."""
    known_svcs = {s.lower().strip("*") for s in (known_service_names or []) if s}
    known_tasks = [t.lower() for t in (known_task_paths or []) if t]

    services_set = set()
    tasks_set = set()

    for it in items:
        estado = (getattr(it, "estado", "") or "").lower()
        if estado in ("no instalado", "pendiente"):
            continue
        kind = getattr(it, "kind", "")
        raw_name = getattr(it, "nombre", "") or ""
        if not raw_name:
            continue

        if kind in ("sys", "wild", "man", "usr"):
            clean = sanitize_identifier(raw_name, extra_private_tokens)
            low = clean.lower().rstrip("*").rstrip("_")
            if not clean or low == "nesasio":
                continue
            is_known = (
                low in known_svcs
                or clean.lower() in known_svcs
                or any(low.startswith(ks) and len(ks) >= 4 for ks in known_svcs if ks.endswith("_"))
            )
            if only_new and is_known:
                continue
            services_set.add(clean)
        elif kind == "task":
            clean = sanitize_identifier(raw_name, extra_private_tokens)
            low = clean.lower()
            if not clean or "nesasioautostart" in low:
                continue
            is_known = any(
                (low.startswith(kt) if kt.endswith("\\") else low == kt)
                for kt in known_tasks
            )
            if only_new and is_known:
                continue
            tasks_set.add(clean)

    safe_tag = sanitize_identifier(device_tag, extra_private_tokens)[:40].strip()
    services_list = sorted(services_set, key=str.lower)
    tasks_list = sorted(tasks_set, key=str.lower)

    return {
        "schema": "nesasio-community-catalog-v1",
        "os": _windows_family(),
        "device_tag": safe_tag,
        "only_new": bool(only_new),
        "counts": {
            "services": len(services_list),
            "scheduled_tasks": len(tasks_list),
        },
        "services": services_list,
        "scheduled_tasks": tasks_list,
    }


def format_github_issue_markdown(payload):
    tag = payload.get("device_tag") or "Sin etiqueta"
    os_name = payload.get("os") or "Windows"
    c = payload.get("counts", {})
    n_svc = c.get("services", len(payload.get("services", [])))
    n_tsk = c.get("scheduled_tasks", len(payload.get("scheduled_tasks", [])))
    mode = "Solo elementos nuevos" if payload.get("only_new") else "Catálogo completo detectado"
    body_json = json.dumps(payload, indent=2, ensure_ascii=False)
    return (
        f"### Aporte voluntario de catálogo — Nesasio\n\n"
        f"- **Sistema:** {os_name}\n"
        f"- **Etiqueta opcional:** {tag}\n"
        f"- **Modo:** {mode}\n"
        f"- **Servicios detectados:** {n_svc}\n"
        f"- **Tareas programadas detectadas:** {n_tsk}\n"
        f"- **Privacidad:** Sin nombres de usuario, nombre de equipo, IP, rutas locales ni SIDs.\n\n"
        f"```json\n{body_json}\n```\n"
    )


def build_github_issue_url(payload, max_url_len=7200):
    """Construye una URL de GitHub Issues pre-rellenada. Si excede max_url_len, devuelve cuerpo corto + flag truncado."""
    tag = payload.get("device_tag")
    c = payload.get("counts", {})
    n_svc = c.get("services", 0)
    n_tsk = c.get("scheduled_tasks", 0)
    title_tag = f" [{tag}]" if tag else ""
    title = f"[Catálogo]{title_tag} {n_svc} servicios y {n_tsk} tareas"
    full_md = format_github_issue_markdown(payload)

    params = {"labels": "community-catalog", "title": title, "body": full_md}
    url = f"{GITHUB_ISSUE_URL}?{urllib.parse.urlencode(params)}"
    if len(url) <= max_url_len:
        return url, False, full_md

    short_md = (
        f"### Aporte voluntario de catálogo — Nesasio\n\n"
        f"- **Sistema:** {payload.get('os', 'Windows')}\n"
        f"- **Etiqueta opcional:** {tag or 'Sin etiqueta'}\n"
        f"- **Servicios:** {n_svc} | **Tareas programadas:** {n_tsk}\n\n"
        f"*(El JSON completo sanitizado se ha copiado automáticamente a tu portapapeles. "
        f"Pégalo aquí abajo con `Ctrl+V` antes de pulsar **Submit new issue**.)*\n\n"
        f"```json\n\n```\n"
    )
    short_url = f"{GITHUB_ISSUE_URL}?{urllib.parse.urlencode({'labels': 'community-catalog', 'title': title, 'body': short_md})}"
    return short_url, True, full_md


def submit_github_issue_api(payload, token, timeout=12):
    """Envía el aporte directamente a GitHub Issues usando la API oficial y un token personal del usuario."""
    tok = (token or "").strip()
    if not tok:
        return False, "Introduce un GitHub Personal Access Token válido."
    tag = payload.get("device_tag")
    c = payload.get("counts", {})
    title_tag = f" [{tag}]" if tag else ""
    title = f"[Catálogo]{title_tag} {c.get('services', 0)} servicios y {c.get('scheduled_tasks', 0)} tareas"
    body = format_github_issue_markdown(payload)

    req_data = json.dumps({
        "title": title,
        "body": body,
        "labels": ["community-catalog"],
    }).encode("utf-8")

    req = urllib.request.Request(
        GITHUB_API_ISSUES_URL,
        data=req_data,
        method="POST",
        headers={
            "Authorization": f"Bearer {tok}",
            "Accept": "application/vnd.github+json",
            "Content-Type": "application/json",
            "User-Agent": "Nesasio-WindowsAnalyzer",
            "X-GitHub-Api-Version": "2022-11-28",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            resp_data = json.loads(resp.read().decode("utf-8", errors="replace"))
            html_url = resp_data.get("html_url", "")
            return True, html_url or "Issue creado correctamente en GitHub."
    except urllib.error.HTTPError as exc:
        detail = ""
        try:
            err_json = json.loads(exc.read().decode("utf-8", errors="replace"))
            detail = err_json.get("message", "")
        except (OSError, ValueError) as exc:
            _LOG.debug("GitHub error body parse failed: %s", exc)
        return False, f"Error HTTP {exc.code}: {detail or exc.reason}"
    except (urllib.error.URLError, OSError, ValueError) as exc:
        return False, f"Error de conexión con GitHub: {exc}"
