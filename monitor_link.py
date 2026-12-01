"""Monitor de qualidade do link de internet: o "dedo-duro" da operadora.

- Testa vários destinos independentes AO MESMO TEMPO (rajadas TCP), mais o
  roteador local (ping) e a resolução DNS, para separar falha da operadora de
  problema na rede local (Wi-Fi, cabo, roteador).
- Mede perda de pacotes, latência e jitter; abre/fecha ocorrências com
  histerese (pega oscilações curtas sem gerar enxurrada de avisos).
- Avisos por e-mail, Telegram e ntfy com fila persistente: o aviso gerado
  durante a queda é reenviado assim que o link volta.
- Speed test em paralelo (Ookla CLI se instalado, senão Cloudflare) comparado
  com a velocidade contratada.
- Relatório mensal imprimível e exportação CSV para reclamação.
"""
from __future__ import annotations

import atexit
import csv
import hashlib
import hmac
import html
import http.cookiejar
import io
import json
import logging
import math
import os
import re
import secrets
import shutil
import smtplib
import socket
import sqlite3
import ssl
import statistics
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from contextlib import contextmanager
from datetime import datetime
from email.message import EmailMessage
from email.utils import getaddresses
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from logging.handlers import RotatingFileHandler
from pathlib import Path
from urllib.parse import parse_qs, urlparse

ROOT = Path(__file__).resolve().parent
DATA = Path(os.environ.get("LINKMON_HOME", str(Path.home() / ".monitor_link")))
DATA.mkdir(parents=True, exist_ok=True)
CFG = DATA / "config.json"
DB = DATA / "monitor.db"
LOG = DATA / "monitor.log"
PORT = int(os.environ.get("LINKMON_PORT", "8765"))
IS_WIN = os.name == "nt"
UA = {"User-Agent": "Mozilla/5.0 (monitor-link)"}
KEYRING_SERVICE = "monitor_link"
SECRET_KEYS = ("smtp_password", "telegram_token", "unifi_password", "unifi_api_key")

logging.basicConfig(
    level=logging.INFO,
    handlers=[RotatingFileHandler(LOG, maxBytes=2_000_000, backupCount=3, encoding="utf-8")],
    format="%(asctime)s %(levelname)s [%(threadName)s] %(message)s",
)

# ---------------------------------------------------------------------------
# Configuração
# ---------------------------------------------------------------------------
DEFAULT = {
    "isp": "Meu provedor",
    "plan_download_mbps": 0,
    "plan_upload_mbps": 0,
    # Destinos testados em paralelo (host:porta TCP). Use IPs para não depender de DNS.
    "targets": ["1.1.1.1:443", "8.8.8.8:443", "9.9.9.9:443", "208.67.222.222:443", "94.140.14.14:443"],
    "gateway": "auto",  # "auto", IP do roteador, ou vazio para não testar
    "dns_names": ["www.google.com", "www.cloudflare.com", "www.uol.com.br"],
    "interval_seconds": 30,
    "burst_count": 5,
    "probe_timeout_ms": 2000,
    "latency_limit_ms": 150,
    "loss_limit_pct": 10,
    "jitter_limit_ms": 50,
    "gateway_limit_ms": 50,
    "alert_window": 5,       # janela de ciclos analisada
    "loss_alert_count": 3,   # ciclos ruins dentro da janela para abrir ocorrência
    "recovery_count": 4,     # ciclos bons seguidos para encerrar
    "speed_method": "auto",  # auto | cloudflare | ookla | off
    "speedtest_minutes": 30,
    "speedtest_seconds": 8,
    "speed_instant_pct": 40,
    "speed_average_pct": 80,
    "speed_alert_count": 2,
    "retention_days": 400,
    "smtp_host": "", "smtp_port": 587, "smtp_user": "", "smtp_password": "",
    "email_from": "", "email_to": "", "smtp_ssl": False,
    "telegram_token": "", "telegram_chat_id": "",
    "ntfy_url": "",
    # Acesso remoto (fora do computador). Sempre exige senha.
    "remote_enabled": False,
    "remote_mode": "cloudflare",      # cloudflare (túnel grátis automático) | custom (Tailscale, ngrok...)
    "remote_hosts": [],               # endereços próprios aceitos, ex.: meu-pc.tail1234.ts.net
    "remote_allow_admin": False,      # permitir alterar configurações pelo acesso remoto
    "remote_password_hash": "",       # PBKDF2; nunca a senha em texto
    "remote_secret": "",              # chave das sessões (troca quando a senha muda)
    # Equipamentos UniFi (APs, switches, gateway) via controlador
    "unifi_enabled": False,
    "unifi_url": "",                  # https://192.168.1.1 (UniFi OS) ou https://IP:8443 (controlador clássico)
    "unifi_site": "default",
    "unifi_user": "", "unifi_password": "",
    "unifi_api_key": "",              # UniFi Network 9+: dispensa usuário/senha
    "unifi_verify_tls": False,        # controladores locais usam certificado autoassinado
    "unifi_interval": 60,
    "unifi_alert_polls": 2,           # leituras ruins seguidas antes de avisar
}
PROTECTED_KEYS = ("remote_password_hash", "remote_secret")  # nunca vêm do formulário nem vão para o painel
LIMITS = {
    "interval_seconds": (10, 3600), "burst_count": (1, 20), "probe_timeout_ms": (300, 10000),
    "latency_limit_ms": (10, 5000), "loss_limit_pct": (1, 100), "jitter_limit_ms": (0, 5000),
    "gateway_limit_ms": (0, 5000), "alert_window": (1, 60), "loss_alert_count": (1, 60),
    "recovery_count": (1, 60), "speedtest_minutes": (5, 1440), "speedtest_seconds": (3, 30),
    "speed_instant_pct": (1, 100), "speed_average_pct": (1, 100), "speed_alert_count": (1, 20),
    "retention_days": (7, 3650), "smtp_port": (1, 65535),
    "plan_download_mbps": (0, 100000), "plan_upload_mbps": (0, 100000),
    "unifi_interval": (20, 3600), "unifi_alert_polls": (1, 20),
}
_cfg_lock = threading.Lock()
_cfg_cache: dict = {"mtime": None, "data": None}


def _as_list(v) -> list[str]:
    if isinstance(v, str):
        v = re.split(r"[,;\n]+", v)
    return [str(x).strip() for x in (v or []) if str(x).strip()]


def normalize(raw: dict) -> dict:
    out = {}
    for k, d in DEFAULT.items():
        v = raw.get(k, d)
        try:
            if isinstance(d, bool):
                v = v if isinstance(v, bool) else str(v).strip().lower() in ("1", "true", "on", "sim")
            elif isinstance(d, int):
                v = int(round(float(v)))
            elif isinstance(d, list):
                v = _as_list(v)
            else:
                v = str(v if v is not None else "").strip()
        except (TypeError, ValueError):
            v = d
        if k in LIMITS:
            lo, hi = LIMITS[k]
            v = min(hi, max(lo, v))
        out[k] = v
    out["targets"] = out["targets"][:16] or list(DEFAULT["targets"])
    out["dns_names"] = out["dns_names"][:8]
    out["alert_window"] = max(out["alert_window"], out["loss_alert_count"])
    if out["speed_method"] not in ("auto", "cloudflare", "ookla", "off"):
        out["speed_method"] = "auto"
    if out["remote_mode"] not in ("cloudflare", "custom"):
        out["remote_mode"] = "cloudflare"
    out["remote_hosts"] = [h for h in (_clean_host(x) for x in out["remote_hosts"][:10]) if h]
    return out


def _clean_host(h: str) -> str:
    """'https://Meu-PC.ts.net/' -> 'meu-pc.ts.net'"""
    h = h.strip().lower()
    if "://" in h:
        h = urlparse(h).netloc
    return h.split("/")[0].strip()


def _raw_config() -> dict:
    try:
        data = json.loads(CFG.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except FileNotFoundError:
        return {}
    except Exception:
        logging.exception("config.json inválido; usando valores padrão")
        return {}


def config() -> dict:
    try:
        mtime = CFG.stat().st_mtime
    except FileNotFoundError:
        mtime = None
    with _cfg_lock:
        if _cfg_cache["data"] is None or mtime != _cfg_cache["mtime"]:
            _cfg_cache.update(mtime=mtime, data=normalize({**DEFAULT, **_raw_config()}))
        return dict(_cfg_cache["data"])


def _write_config(c: dict) -> None:
    tmp = CFG.with_suffix(".tmp")
    tmp.write_text(json.dumps(c, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, CFG)
    with _cfg_lock:
        _cfg_cache["data"] = None


# --- Segredos: Gerenciador de Credenciais do Windows (keyring) quando disponível
def _load_keyring():
    try:
        import keyring
        from keyring.backends import fail
        if isinstance(keyring.get_keyring(), fail.Keyring):
            return None
        return keyring
    except Exception:
        return None


KEYRING = _load_keyring()
_SECRETS: dict[str, str] = {}


def secret(c: dict, key: str) -> str:
    if c.get(key):
        return c[key]
    if key not in _SECRETS and KEYRING:
        try:
            _SECRETS[key] = KEYRING.get_password(KEYRING_SERVICE, key) or ""
        except Exception:
            logging.exception("Falha ao ler credencial %s", key)
            return ""
    return _SECRETS.get(key, "")


def _set_secret(key: str, value: str) -> bool:
    """Grava no keyring. Retorna True se ficou guardado lá (e não precisa ir para o arquivo)."""
    _SECRETS.pop(key, None)
    if not KEYRING:
        return False
    try:
        if value:
            KEYRING.set_password(KEYRING_SERVICE, key, value)
            if KEYRING.get_password(KEYRING_SERVICE, key) != value:
                return False
        else:
            try:
                KEYRING.delete_password(KEYRING_SERVICE, key)
            except Exception:
                pass
        _SECRETS[key] = value
        return True
    except Exception:
        logging.exception("Falha ao gravar credencial %s no keyring", key)
        return False


def hash_password(pw: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", pw.encode("utf-8"), salt, 300_000)
    return f"pbkdf2_sha256$300000${salt.hex()}${dk.hex()}"


def check_password(pw: str, stored: str) -> bool:
    try:
        _, it, salt, h = stored.split("$")
        dk = hashlib.pbkdf2_hmac("sha256", pw.encode("utf-8"), bytes.fromhex(salt), int(it))
        return hmac.compare_digest(dk.hex(), h)
    except Exception:
        return False


def save_config(data: dict) -> str | None:
    """Grava a configuração. Retorna uma mensagem de erro, ou None se deu certo."""
    merged = _raw_config()
    pw = str(data.get("remote_password") or "")
    if pw:
        if len(pw) < 8:
            return "A senha de acesso remoto precisa ter pelo menos 8 caracteres."
        merged["remote_password_hash"] = hash_password(pw)
        merged["remote_secret"] = secrets.token_hex(32)  # derruba sessões antigas
    if data.get("remote_enabled") and not merged.get("remote_password_hash"):
        return "Defina uma senha de acesso remoto (mínimo 8 caracteres) antes de ligar o acesso remoto."
    if not merged.get("remote_secret"):
        merged["remote_secret"] = secrets.token_hex(32)
    for k, v in data.items():
        if k in DEFAULT and k not in SECRET_KEYS and k not in PROTECTED_KEYS:
            if isinstance(DEFAULT[k], int) and not isinstance(DEFAULT[k], bool):
                try:
                    float(v)
                except (TypeError, ValueError):
                    continue  # valor inválido: mantém o anterior
            merged[k] = v
    for k in SECRET_KEYS:
        if data.get("clear_" + k):
            _set_secret(k, "")
            merged[k] = ""
        elif data.get(k):
            val = str(data[k])
            merged[k] = "" if _set_secret(k, val) else val
    _write_config(normalize({**DEFAULT, **merged}))
    return None


def migrate_secrets() -> None:
    raw = _raw_config()
    moved = [k for k in SECRET_KEYS if raw.get(k) and _set_secret(k, str(raw[k]))]
    if moved:
        for k in moved:
            raw[k] = ""
        _write_config(normalize({**DEFAULT, **raw}))
        logging.info("Credenciais movidas do config.json para o cofre do sistema: %s", ", ".join(moved))


# ---------------------------------------------------------------------------
# Utilidades
# ---------------------------------------------------------------------------
def iso(t: float) -> str:
    return datetime.fromtimestamp(t).astimezone().isoformat(timespec="seconds")


def fmt_dt(t: float | None) -> str:
    return datetime.fromtimestamp(t).strftime("%d/%m/%Y %H:%M:%S") if t else "—"


def fmt_dur(s: float | None) -> str:
    if s is None:
        return "—"
    s = int(round(s))
    h, rem = divmod(s, 3600)
    m, sec = divmod(rem, 60)
    if h >= 24:
        d, h = divmod(h, 24)
        return f"{d}d {h}h{m:02d}min"
    return f"{h}h{m:02d}min" if h else (f"{m}min{sec:02d}s" if m else f"{sec}s")


def br(v, d: int = 1, suf: str = "") -> str:
    if v is None:
        return "—"
    s = f"{v:,.{d}f}".replace(",", "X").replace(".", ",").replace("X", ".")
    return s + suf


def _median(vals):
    vals = [v for v in vals if v is not None]
    return round(statistics.median(vals), 1) if vals else None


def _pct(vals, p):
    vals = sorted(v for v in vals if v is not None)
    if not vals:
        return None
    k = (len(vals) - 1) * p
    lo, hi = math.floor(k), math.ceil(k)
    return round(vals[lo] + (vals[hi] - vals[lo]) * (k - lo), 1)


def _run(cmd: list[str], timeout: float) -> str:
    kw = {"capture_output": True, "timeout": timeout}
    if IS_WIN:
        kw["creationflags"] = 0x08000000  # CREATE_NO_WINDOW: sem piscar console
    r = subprocess.run(cmd, **kw)
    return (r.stdout or b"").decode(errors="replace") + (r.stderr or b"").decode(errors="replace")


def _short_err(e: Exception) -> str:
    return f"{type(e).__name__}: {getattr(e, 'strerror', None) or e}"[:160]


# ---------------------------------------------------------------------------
# Banco de dados
# ---------------------------------------------------------------------------
@contextmanager
def dbc():
    c = sqlite3.connect(DB, timeout=30)
    c.row_factory = sqlite3.Row
    try:
        yield c
        c.commit()
    finally:
        c.close()


def _add_cols(c, table, spec):
    have = {r[1] for r in c.execute(f"PRAGMA table_info({table})")}
    for name, typ in spec:
        if name not in have:
            c.execute(f"ALTER TABLE {table} ADD COLUMN {name} {typ}")


def _epoch(ts):
    try:
        return datetime.fromisoformat(ts).timestamp()
    except Exception:
        return None


def init_db() -> None:
    with dbc() as c:
        c.execute("PRAGMA journal_mode=WAL")
        c.execute("CREATE TABLE IF NOT EXISTS samples(id INTEGER PRIMARY KEY, ts TEXT, latency REAL, download REAL, upload REAL, ok INTEGER, note TEXT)")
        c.execute('CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, start TEXT, "end" TEXT, reason TEXT, notified INTEGER DEFAULT 0)')
        _add_cols(c, "samples", [("t", "REAL"), ("loss", "REAL"), ("jitter", "REAL"), ("kind", "TEXT"),
                                 ("gw_ms", "REAL"), ("gw_loss", "REAL"), ("dns_ok", "INTEGER"),
                                 ("skipped", "INTEGER DEFAULT 0"), ("detail", "TEXT")])
        _add_cols(c, "events", [("start_t", "REAL"), ("end_t", "REAL"), ("kind", "TEXT"),
                                ("worst_loss", "REAL"), ("worst_latency", "REAL"), ("note", "TEXT")])
        c.execute("CREATE TABLE IF NOT EXISTS speedtests(id INTEGER PRIMARY KEY, ts TEXT, t REAL, download REAL, upload REAL, latency REAL, method TEXT, server TEXT, error TEXT, below_plan INTEGER DEFAULT 0)")
        c.execute("CREATE TABLE IF NOT EXISTS gaps(id INTEGER PRIMARY KEY, start TEXT, \"end\" TEXT, start_t REAL, end_t REAL, reason TEXT)")
        c.execute("CREATE TABLE IF NOT EXISTS unifi_events(id INTEGER PRIMARY KEY, mac TEXT, name TEXT, model TEXT, dtype TEXT, state TEXT, label TEXT, start_t REAL, end_t REAL, note TEXT)")
        c.execute("CREATE TABLE IF NOT EXISTS outbox(id INTEGER PRIMARY KEY, created_t REAL, channel TEXT, subject TEXT, body TEXT, attempts INTEGER DEFAULT 0, last_error TEXT, last_try_t REAL, sent_t REAL, given_up INTEGER DEFAULT 0)")
        # Migração de dados da versão anterior
        for table, src, dst in (("samples", "ts", "t"), ("events", "start", "start_t"), ("events", '"end"', "end_t")):
            rows = c.execute(f"SELECT id, {src} FROM {table} WHERE {dst} IS NULL AND {src} IS NOT NULL").fetchall()
            c.executemany(f"UPDATE {table} SET {dst}=? WHERE id=?", [(_epoch(r[1]), r[0]) for r in rows])
        c.execute("UPDATE samples SET kind=CASE WHEN ok=1 THEN 'ok' WHEN note LIKE 'Lat%' THEN 'latencia' ELSE 'queda' END, "
                  "loss=CASE WHEN latency IS NULL THEN 100 ELSE 0 END WHERE kind IS NULL")
        c.execute("UPDATE events SET kind=CASE WHEN reason LIKE 'Lat%' THEN 'latencia' ELSE 'queda' END WHERE kind IS NULL")
        for sql in ("CREATE INDEX IF NOT EXISTS ix_samples_t ON samples(t)",
                    "CREATE INDEX IF NOT EXISTS ix_events_start ON events(start_t)",
                    "CREATE INDEX IF NOT EXISTS ix_speed_t ON speedtests(t)",
                    "CREATE INDEX IF NOT EXISTS ix_gaps_start ON gaps(start_t)",
                    "CREATE INDEX IF NOT EXISTS ix_outbox_pending ON outbox(sent_t, given_up)"):
            c.execute(sql)


# ---------------------------------------------------------------------------
# Medições
# ---------------------------------------------------------------------------
def parse_target(s: str) -> tuple[str, int]:
    s = s.strip()
    if s.startswith("["):
        host, _, rest = s[1:].partition("]")
        port = rest.lstrip(":")
    elif s.count(":") == 1:
        host, port = s.split(":")
    else:
        host, port = s, ""
    try:
        return host.strip(), int(port) if port else 443
    except ValueError:
        return host.strip(), 443


def _stats(name: str, rtts: list[float], sent: int, error: str) -> dict:
    recv = len(rtts)
    d = {"name": name, "sent": sent, "recv": recv,
         "loss": round(100 * (sent - recv) / sent, 1) if sent else 100.0,
         "avg": None, "min": None, "max": None, "jitter": None,
         "error": "" if recv == sent else error}
    if rtts:
        d.update(avg=round(sum(rtts) / recv, 1), min=round(min(rtts), 1), max=round(max(rtts), 1))
        d["jitter"] = round(sum(abs(a - b) for a, b in zip(rtts, rtts[1:])) / (recv - 1), 1) if recv > 1 else 0.0
    return d


def tcp_burst(target: str, count: int, timeout: float) -> dict:
    host, port = parse_target(target)
    rtts, error = [], ""
    for i in range(count):
        start = time.perf_counter()
        try:
            with socket.create_connection((host, port), timeout=timeout):
                pass
            rtts.append((time.perf_counter() - start) * 1000)
        except ConnectionRefusedError:
            error = "conexão recusada (porta fechada? use host:porta aberta)"
        except TimeoutError:
            error = f"sem resposta em {timeout:.1f}s"
        except OSError as e:
            error = _short_err(e)
        if i < count - 1:
            time.sleep(0.2)
    return _stats(target, rtts, count, error)


def _is_ipv4(s: str) -> bool:
    try:
        socket.inet_aton(s)
        return s.count(".") == 3
    except OSError:
        return False


def detect_gateway() -> str:
    try:
        if IS_WIN:
            best = None
            for line in _run(["route", "print", "-4", "0.0.0.0"], 10).splitlines():
                p = line.split()
                if len(p) >= 5 and p[0] == "0.0.0.0" and p[1] == "0.0.0.0" and _is_ipv4(p[2]):
                    metric = int(p[4]) if p[4].isdigit() else 9999
                    if best is None or metric < best[0]:
                        best = (metric, p[2])
            return best[1] if best else ""
        if sys.platform.startswith("linux"):
            best = None
            for line in Path("/proc/net/route").read_text().splitlines()[1:]:
                p = line.split()
                if len(p) > 7 and p[1] == "00000000" and int(p[3], 16) & 2:
                    gw = socket.inet_ntoa(int(p[2], 16).to_bytes(4, "little"))
                    if best is None or int(p[6]) < best[0]:
                        best = (int(p[6]), gw)
            return best[1] if best else ""
        m = re.search(r"gateway:\s*(\S+)", _run(["route", "-n", "get", "default"], 10))
        return m.group(1) if m else ""
    except Exception:
        logging.exception("Falha ao detectar o roteador (gateway)")
        return ""


def ping_burst(host: str, count: int, timeout_ms: int) -> dict | None:
    """Ping ICMP pelo comando do sistema (não exige administrador). None se 'ping' não existir."""
    if IS_WIN:
        cmd = ["ping", "-n", str(count), "-w", str(timeout_ms), host]
    elif sys.platform == "darwin":
        cmd = ["ping", "-c", str(count), "-W", str(timeout_ms), host]
    else:
        cmd = ["ping", "-c", str(count), "-i", "0.2", "-W", str(max(1, round(timeout_ms / 1000))), host]
    name = f"Roteador {host}"
    try:
        out = _run(cmd, count * (timeout_ms / 1000 + 1.2) + 5)
    except FileNotFoundError:
        return None
    except subprocess.TimeoutExpired:
        return _stats(name, [], count, "ping excedeu o tempo")
    rtts = []
    for line in out.splitlines():
        if "ttl=" in line.lower():
            m = re.search(r"([=<])\s*([\d.,]+)\s*ms", line)
            if m:
                v = float(m.group(2).replace(",", "."))
                rtts.append(v / 2 if m.group(1) == "<" else v)
    return _stats(name, rtts, count, "sem resposta ao ping")


def dns_check(names: list[str], timeout: float = 4.0) -> list[dict]:
    res: dict[str, dict] = {}

    def one(n):
        start = time.perf_counter()
        try:
            socket.getaddrinfo(n, 443, type=socket.SOCK_STREAM)
            res[n] = {"name": n, "ms": round((time.perf_counter() - start) * 1000, 1), "error": ""}
        except Exception as e:
            res[n] = {"name": n, "ms": None, "error": _short_err(e)}

    ths = [threading.Thread(target=one, args=(n,), daemon=True, name="dns") for n in names]
    for th in ths:
        th.start()
    deadline = time.monotonic() + timeout
    for th in ths:
        th.join(max(0, deadline - time.monotonic()))
    return [res.get(n) or {"name": n, "ms": None, "error": f"sem resposta em {timeout:.0f}s"} for n in names]


KINDS = {  # rótulo, causa, gravidade (maior = mais grave)
    "ok": ("Link estável", "ok", 0),
    "local": ("Problema na rede local", "local", 1),
    "latencia": ("Latência alta", "operadora", 2),
    "jitter": ("Jitter alto (instabilidade)", "operadora", 3),
    "perda": ("Perda de pacotes", "operadora", 4),
    "dns": ("Falha de DNS", "operadora", 5),
    "rota": ("Falha parcial de rota", "operadora", 6),
    "queda": ("Queda do link", "operadora", 7),
}
OUTAGE = {"queda", "rota", "dns"}
DEGRADED = {"perda", "latencia", "jitter"}


def kind_label(k: str | None) -> str:
    return KINDS.get(k or "queda", KINDS["queda"])[0]


def rank(k: str | None) -> int:
    return KINDS.get(k or "queda", KINDS["queda"])[2]


def blame_text(kind: str, gw_trusted: bool) -> str:
    if kind == "ok":
        return ""
    if kind == "local":
        return "Causa provável: rede local (roteador, cabo ou Wi-Fi). Não conta contra a operadora."
    if gw_trusted:
        return "Causa provável: operadora. O roteador local respondeu normalmente durante a falha."
    return ("Causa provável: operadora. Atenção: o roteador não responde a ping, então "
            "não foi possível descartar a rede local.")


def evaluate(c: dict, targets: list[dict], gw: dict | None, gw_trusted: bool, dns: list[dict] | None) -> dict:
    n = len(targets)
    dead = [t for t in targets if t["recv"] == 0]
    alive = [t for t in targets if t["recv"] > 0]
    majority = max(2, math.ceil(n / 2)) if n > 1 else 1
    ignored = dead if 0 < len(dead) < majority else []
    counted = [t for t in targets if t not in ignored]
    sent = sum(t["sent"] for t in counted)
    recv = sum(t["recv"] for t in counted)
    loss = round(100 * (sent - recv) / sent, 1) if sent else 100.0
    latency = _median(t["avg"] for t in alive)
    jitter = _median(t["jitter"] for t in alive)
    gw_dead = gw is not None and gw_trusted and gw["recv"] == 0
    gw_bad = gw is not None and gw["recv"] > 0 and (
        (c["gateway_limit_ms"] and gw["avg"] > c["gateway_limit_ms"]) or gw["loss"] >= c["loss_limit_pct"])
    dns_fail = bool(dns) and all(d["ms"] is None for d in dns)

    kind, reason = "ok", ""
    if not alive:
        if gw_dead:
            kind, reason = "local", f"{gw['name']} e todos os destinos sem resposta: cabo, Wi-Fi ou roteador"
        else:
            kind, reason = "queda", f"Nenhum dos {n} destinos respondeu"
    elif len(dead) >= majority:
        kind = "rota"
        reason = f"{len(dead)} de {n} destinos sem resposta: " + ", ".join(t["name"] for t in dead)
    else:
        if dns_fail:
            kind, reason = "dns", "Nenhum nome DNS resolveu (os IPs respondem normalmente)"
        elif loss >= c["loss_limit_pct"]:
            kind, reason = "perda", f"Perda de pacotes de {br(loss)}% (limite {c['loss_limit_pct']}%)"
        elif latency is not None and latency > c["latency_limit_ms"]:
            kind, reason = "latencia", f"Latência de {br(latency)} ms (limite {c['latency_limit_ms']} ms)"
        elif c["jitter_limit_ms"] and jitter is not None and jitter > c["jitter_limit_ms"]:
            kind, reason = "jitter", f"Jitter de {br(jitter)} ms (limite {c['jitter_limit_ms']} ms)"
        if kind in DEGRADED and gw_bad:
            kind = "local"
            reason += (f". O próprio roteador já responde mal ({br(gw['avg'])} ms, {br(gw['loss'])}% de perda): "
                       "Wi-Fi, cabo ou rede local")
    notes = [f"{t['name']} sem resposta (ignorado: os demais destinos respondem)" for t in ignored]
    return {"kind": kind, "reason": reason, "loss": loss, "latency": latency, "jitter": jitter,
            "notes": notes, "dns_ok": None if dns is None else int(not dns_fail)}


def describe(sample: dict) -> str:
    lines = [f"  Perda: {br(sample['loss'])}%   Latência (mediana): {br(sample['latency'])} ms   Jitter: {br(sample['jitter'])} ms"]
    gw = sample.get("gw")
    if gw:
        lines.append(f"  • {gw['name']}: " + ("sem resposta" if gw["recv"] == 0 else f"{br(gw['avg'])} ms, perda {br(gw['loss'])}%"))
    for t in sample.get("targets", []):
        if t["recv"] == 0:
            lines.append(f"  • {t['name']}: sem resposta" + (f" ({t['error']})" if t["error"] else ""))
        else:
            lines.append(f"  • {t['name']}: {br(t['avg'])} ms, perda {br(t['loss'])}%, jitter {br(t['jitter'])} ms")
    if sample.get("dns"):
        lines.append("  • DNS: " + ", ".join(f"{d['name']} {'ok' if d['ms'] is not None else 'FALHOU'}" for d in sample["dns"]))
    for n in sample.get("notes", []):
        lines.append(f"  Obs.: {n}")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Speed test
# ---------------------------------------------------------------------------
CF = "https://speed.cloudflare.com"
_CHUNK = b"0" * 65536
_ookla_cache = {"t": 0.0, "path": None}


def find_ookla() -> str | None:
    if time.time() - _ookla_cache["t"] < 3600:
        return _ookla_cache["path"]
    found = None
    cands = [ROOT / "speedtest.exe", ROOT / "speedtest"]
    local = os.environ.get("LOCALAPPDATA")
    if IS_WIN and local:  # instalado pelo winget (Ookla.Speedtest.CLI)
        cands.append(Path(local) / "Microsoft" / "WinGet" / "Links" / "speedtest.exe")
        cands += sorted((Path(local) / "Microsoft" / "WinGet" / "Packages").glob("Ookla.Speedtest.CLI*/speedtest.exe"))
    cands.append(shutil.which("speedtest"))  # cuidado: o antigo speedtest-cli (Python) também se chama assim
    for cand in cands:
        if cand and Path(cand).exists():
            try:
                if "Ookla" in _run([str(cand), "--version"], 15):
                    found = str(cand)
                    break
            except Exception:
                continue
    _ookla_cache.update(t=time.time(), path=found)
    return found


def _cf_measure(direction: str, seconds: int, streams: int = 4) -> float:
    totals = [0] * streams
    stop = threading.Event()
    errors: list[str] = []

    def down(i):
        while not stop.is_set():
            try:
                req = urllib.request.Request(f"{CF}/__down?bytes=50000000", headers=UA)  # >50 MB dá 403
                with urllib.request.urlopen(req, timeout=10) as r:
                    while not stop.is_set():
                        b = r.read(131072)
                        if not b:
                            break
                        totals[i] += len(b)
            except Exception as e:
                errors.append(_short_err(e))
                if "429" in str(e):
                    return  # limitado pela Cloudflare: insistir só piora
                time.sleep(0.5)

    def up(i):
        # Tamanho de cada envio se ajusta à velocidade (~3 s por envio): poucos pedidos evitam o
        # HTTP 429 da Cloudflare, e nenhum envio fica pela metade quando o tempo acaba.
        size = 2_000_000

        def body(n):
            sent = 0
            while sent < n:
                k = min(len(_CHUNK), n - sent)
                sent += k
                if not stop.is_set():
                    totals[i] += k
                yield _CHUNK[:k]

        while not stop.is_set():
            try:
                start = time.perf_counter()
                req = urllib.request.Request(f"{CF}/__up", data=body(size), method="POST", headers={
                    **UA, "Content-Type": "application/octet-stream", "Content-Length": str(size)})
                with urllib.request.urlopen(req, timeout=20) as r:
                    r.read()
                rate = size / max(time.perf_counter() - start, 0.05)
                size = int(min(48_000_000, max(1_000_000, rate * 3)))
            except Exception as e:
                if not stop.is_set():
                    errors.append(_short_err(e))
                    if "429" in str(e):
                        return
                    time.sleep(0.5)

    ths = [threading.Thread(target=down if direction == "down" else up, args=(i,), daemon=True, name="speed")
           for i in range(streams)]
    for th in ths:
        th.start()
    time.sleep(1.5)  # aquecimento (TCP slow start) fora da conta
    b1, t1 = sum(totals), time.perf_counter()
    time.sleep(seconds)
    b2, t2 = sum(totals), time.perf_counter()
    stop.set()
    for th in ths:
        th.join(timeout=5)
    if b2 <= b1:
        raise RuntimeError("sem tráfego" + (f": {errors[-1]}" if errors else ""))
    return round((b2 - b1) * 8 / (t2 - t1) / 1e6, 2)


CF_429_MSG = ("A Cloudflare limitou o teste por excesso de pedidos deste endereço (HTTP 429). O monitor espera 1 h "
              "para tentar de novo. Para evitar isso, instale o Speedtest da Ookla (rode o 'Iniciar Monitor.bat' e responda S).")


def speed_test(c: dict) -> dict:
    method = c["speed_method"]
    ookla = find_ookla() if method in ("auto", "ookla") else None
    if method == "ookla" and not ookla:
        return {"method": "ookla", "error": "Speedtest da Ookla não encontrado: rode o 'Iniciar Monitor.bat' e aceite "
                                            "instalar, ou coloque o speedtest.exe na pasta do programa."}
    if ookla:
        r = _ookla_run(ookla)
        if r.get("download") is not None or method == "ookla":
            return r
        logging.warning("Speed test Ookla falhou (%s); usando Cloudflare", r.get("error"))
    return _cloudflare_run(c)


def _ookla_run(ookla: str) -> dict:
    try:
        out = _run([ookla, "--format=json", "--accept-license", "--accept-gdpr"], 180)
        data = next((json.loads(l) for l in reversed(out.splitlines())
                     if l.strip().startswith("{") and '"type":"result"' in l.replace(" ", "")), None)
        if not data:
            return {"method": "ookla", "error": "Ookla CLI sem resultado: " + out.strip()[-200:]}
        server = data.get("server", {})
        return {"method": "ookla",
                "download": round(data["download"]["bandwidth"] * 8 / 1e6, 2),
                "upload": round(data["upload"]["bandwidth"] * 8 / 1e6, 2),
                "latency": round(data.get("ping", {}).get("latency", 0) or 0, 1) or None,
                "server": f"{server.get('name', '')} ({server.get('location', '')})"}
    except Exception as e:
        return {"method": "ookla", "error": _short_err(e)}


def _cloudflare_run(c: dict) -> dict:
    res = {"method": "cloudflare", "server": "speed.cloudflare.com"}
    errs = []
    for key, direction in (("download", "down"), ("upload", "up")):
        try:
            res[key] = _cf_measure(direction, c["speedtest_seconds"])
        except Exception as e:
            errs.append(f"{key}: {_short_err(e)}")
    if errs:
        logging.warning("Speed test Cloudflare: %s", "; ".join(errs))
        res["error"] = CF_429_MSG if any("429" in x for x in errs) else "; ".join(errs)
    return res


# ---------------------------------------------------------------------------
# Avisos (fila persistente: reenvia quando o link volta)
# ---------------------------------------------------------------------------
OUTBOX_WAKE = threading.Event()


def channels(c: dict) -> list[str]:
    ch = []
    if c["smtp_host"] and c["email_from"] and c["email_to"]:
        ch.append("email")
    if c["telegram_chat_id"] and secret(c, "telegram_token"):
        ch.append("telegram")
    if c["ntfy_url"]:
        ch.append("ntfy")
    return ch


def notify(subject: str, body: str) -> None:
    c = config()
    ch = channels(c)
    logging.warning("AVISO: %s", subject)
    if not ch:
        logging.warning("Nenhum canal de aviso configurado; aviso apenas registrado no log")
        return
    with dbc() as db:
        db.executemany("INSERT INTO outbox(created_t, channel, subject, body) VALUES(?,?,?,?)",
                       [(time.time(), x, subject, body) for x in ch])
    OUTBOX_WAKE.set()


def send_email(c: dict, subject: str, body: str) -> tuple[bool, str]:
    if not all(c.get(k) for k in ("smtp_host", "email_from", "email_to")):
        return False, "Preencha servidor SMTP, remetente e destinatário."
    recipients = [a for _, a in getaddresses([str(c["email_to"])]) if a]
    if not recipients:
        return False, "Informe ao menos um e-mail destinatário."
    m = EmailMessage()
    m["Subject"], m["From"], m["To"] = subject, c["email_from"], ", ".join(recipients)
    m.set_content(body)
    password = secret(c, "smtp_password")
    try:
        # Porta 465 = TLS implícito; 587 = STARTTLS.
        if int(c["smtp_port"]) == 465 or c["smtp_ssl"]:
            smtp = smtplib.SMTP_SSL(c["smtp_host"], int(c["smtp_port"]), timeout=20)
        else:
            smtp = smtplib.SMTP(c["smtp_host"], int(c["smtp_port"]), timeout=20)
        with smtp as s:
            if not (int(c["smtp_port"]) == 465 or c["smtp_ssl"]):
                s.starttls()
            if c["smtp_user"]:
                s.login(c["smtp_user"], password)
            s.send_message(m, to_addrs=recipients)
        return True, "e-mail enviado para " + ", ".join(recipients)
    except Exception as e:
        logging.warning("Falha SMTP %s:%s: %s", c["smtp_host"], c["smtp_port"], _short_err(e))
        return False, f"Falha SMTP: {_short_err(e)}"


def _post(url: str, data: bytes, headers: dict) -> None:
    req = urllib.request.Request(url, data=data, method="POST", headers={**UA, **headers})
    with urllib.request.urlopen(req, timeout=20) as r:
        r.read()


def send_telegram(c: dict, subject: str, body: str) -> tuple[bool, str]:
    try:
        payload = json.dumps({"chat_id": c["telegram_chat_id"], "text": f"{subject}\n\n{body}"[:4000]}).encode()
        _post(f"https://api.telegram.org/bot{secret(c, 'telegram_token')}/sendMessage", payload,
              {"Content-Type": "application/json"})
        return True, "Telegram enviado"
    except urllib.error.HTTPError as e:
        try:
            desc = json.loads(e.read()).get("description", "")
        except Exception:
            desc = ""
        hint = {401: "token inválido", 400: "chat ID errado ou você ainda não mandou mensagem para o bot",
                403: "o bot foi bloqueado ou não está no grupo"}.get(e.code, "confira token e chat ID")
        return False, f"Telegram recusou (HTTP {e.code}: {desc or hint}). Provável causa: {hint}."
    except Exception as e:
        return False, f"Falha Telegram: {_short_err(e)}"


def send_ntfy(c: dict, subject: str, body: str) -> tuple[bool, str]:
    try:
        url = c["ntfy_url"]
        url += ("&" if "?" in url else "?") + urllib.parse.urlencode({"title": subject})
        _post(url, body.encode("utf-8"), {"Content-Type": "text/plain; charset=utf-8"})
        return True, "ntfy enviado"
    except Exception as e:
        return False, f"Falha ntfy: {_short_err(e)}"


SENDERS = {"email": send_email, "telegram": send_telegram, "ntfy": send_ntfy}
CHANNEL_NAMES = {"email": "E-mail", "telegram": "Telegram", "ntfy": "ntfy"}
MISSING_HINT = {"email": "preencha servidor SMTP, e-mail remetente e destinatário",
                "telegram": "preencha o token do bot e o chat ID",
                "ntfy": "preencha a URL do tópico"}


def test_config(form) -> dict:
    """Config salva + o que está digitado no formulário (sem salvar), para testar antes de gravar."""
    form = form if isinstance(form, dict) else {}
    saved = config()
    c = normalize({**saved, **{k: v for k, v in form.items() if k in DEFAULT and k not in SECRET_KEYS}})
    for k in SECRET_KEYS:
        c[k] = "" if form.get("clear_" + k) else (str(form.get(k) or "") or secret(saved, k))
    return c


def outbox_loop(mon: "Monitor") -> None:
    while True:
        OUTBOX_WAKE.wait(30)
        OUTBOX_WAKE.clear()
        try:
            cur = mon.state.get("current")
            if cur and cur["kind"] in ("queda", "local"):
                continue  # sem link: tenta de novo quando voltar
            c, now = config(), time.time()
            with dbc() as db:
                rows = db.execute("SELECT * FROM outbox WHERE sent_t IS NULL AND given_up=0 ORDER BY id LIMIT 50").fetchall()
            for r in rows:
                backoff = min(30 * 2 ** r["attempts"], 1800)
                if r["last_try_t"] and now - r["last_try_t"] < backoff:
                    continue
                body, delay = r["body"], now - r["created_t"]
                if delay > 120:
                    body += (f"\n\n(Aviso gerado em {fmt_dt(r['created_t'])} e entregue com atraso de {fmt_dur(delay)}, "
                             "porque o link estava indisponível.)")
                sender = SENDERS.get(r["channel"])
                ok, msg = sender(c, r["subject"], body) if sender else (False, "canal desconhecido")
                with dbc() as db:
                    if ok:
                        db.execute("UPDATE outbox SET sent_t=?, attempts=attempts+1, last_try_t=?, last_error=NULL WHERE id=?",
                                   (time.time(), time.time(), r["id"]))
                        logging.info("Aviso #%s entregue via %s", r["id"], r["channel"])
                    else:
                        db.execute("UPDATE outbox SET attempts=attempts+1, last_try_t=?, last_error=?, given_up=? WHERE id=?",
                                   (time.time(), msg, int(delay > 72 * 3600), r["id"]))
        except Exception:
            logging.exception("Falha no envio de avisos")


# ---------------------------------------------------------------------------
# Monitor
# ---------------------------------------------------------------------------
_pool = ThreadPoolExecutor(max_workers=24, thread_name_prefix="probe")


class Monitor:
    def __init__(self):
        now = time.time()
        self.state = {"started_t": now, "last_cycle_t": None, "next_check_t": now,
                      "next_speed_t": now + 90, "speed_running": False, "current": None,
                      "gw_seen": {}}
        self.window: deque = deque(maxlen=60)
        self.good_streak = 0
        self.first_good: tuple[float, str] | None = None
        self.event: dict | None = None
        self.speed_skip_until = 0.0
        self.speed_below = 0
        self.thread: threading.Thread | None = None

    # --- Estado após reinício / suspensão
    def _gap_limit(self, c):
        return max(3 * c["interval_seconds"], c["interval_seconds"] + 90)

    def _record_gap(self, db, start_t, end_t, reason):
        db.execute('INSERT INTO gaps(start, "end", start_t, end_t, reason) VALUES(?,?,?,?,?)',
                   (iso(start_t), iso(end_t), start_t, end_t, reason))
        logging.warning("Sem medições de %s a %s (%s)", fmt_dt(start_t), fmt_dt(end_t), reason)

    def _close_event(self, db, ev_id, end_t, note=None):
        db.execute("UPDATE events SET \"end\"=?, end_t=?, note=TRIM(COALESCE(note, '') || ' ' || ?) WHERE id=?",
                   (iso(end_t), end_t, note or "", ev_id))

    def recover(self, c):
        now = time.time()
        with dbc() as db:
            last = db.execute("SELECT t FROM samples WHERE t IS NOT NULL ORDER BY t DESC LIMIT 1").fetchone()
            open_events = db.execute('SELECT * FROM events WHERE "end" IS NULL ORDER BY id').fetchall()
            stale = last is None or now - last["t"] > self._gap_limit(c)
            if last and stale:
                self._record_gap(db, last["t"], now, "Monitor parado (PC desligado/suspenso ou programa fechado)")
            for i, ev in enumerate(open_events):
                if stale or i < len(open_events) - 1:
                    end_t = max(ev["start_t"] or 0, last["t"] if last else 0) or now
                    self._close_event(db, ev["id"], end_t, "Encerrada sem confirmação: o monitor ficou sem medir.")
                else:
                    self.event = {"id": ev["id"], "start_t": ev["start_t"], "kind": ev["kind"],
                                  "worst_loss": ev["worst_loss"] or 0, "worst_latency": ev["worst_latency"] or 0}
        if self.event:
            logging.info("Retomando ocorrência aberta #%s", self.event["id"])

    def _check_gap(self, c, t0):
        last = self.state["last_cycle_t"]
        if last is None or t0 - last <= self._gap_limit(c):
            return
        with dbc() as db:
            self._record_gap(db, last, t0, "Sem medições (PC suspenso ou programa travado)")
            if self.event:
                self._close_event(db, self.event["id"], last, "Encerrada sem confirmação: o monitor ficou sem medir.")
                self.event = None
        self.window.clear()
        self.good_streak, self.first_good = 0, None

    # --- Ciclo de medição
    def measure(self, c) -> dict:
        n, timeout = c["burst_count"], c["probe_timeout_ms"] / 1000
        futs = [(t, _pool.submit(tcp_burst, t, n, timeout)) for t in c["targets"]]
        gw_cfg = c["gateway"].strip()
        gw_host = detect_gateway() if gw_cfg.lower() == "auto" else gw_cfg
        gw_fut = _pool.submit(ping_burst, gw_host, n, c["probe_timeout_ms"]) if gw_host else None
        dns_fut = _pool.submit(dns_check, c["dns_names"]) if c["dns_names"] else None
        wait = n * (timeout + 0.3) + 15
        targets = []
        for t, f in futs:
            try:
                targets.append(f.result(timeout=wait))
            except FutureTimeout:
                targets.append(_stats(t, [], n, "medição travou (DNS do destino?)"))
        gw, gw_trusted = None, False
        if gw_cfg.lower() == "auto" and not gw_host:
            gw = _stats("Roteador (sem rota padrão)", [], n, "computador desconectado da rede local")
            gw_trusted = True
        elif gw_fut:
            try:
                gw = gw_fut.result(timeout=wait)
            except FutureTimeout:
                gw = None
            if gw is not None:
                seen = self.state["gw_seen"]
                if gw["recv"] > 0:
                    seen[gw_host] = True
                gw_trusted = seen.get(gw_host, False)
        dns = None
        if dns_fut:
            try:
                dns = dns_fut.result(timeout=wait)
            except FutureTimeout:
                dns = [{"name": x, "ms": None, "error": "travou"} for x in c["dns_names"]]
        ev = evaluate(c, targets, gw, gw_trusted, dns)
        return {**ev, "targets": targets, "gw": gw, "gw_trusted": gw_trusted, "dns": dns,
                "label": kind_label(ev["kind"]), "blame": KINDS[ev["kind"]][1],
                "blame_text": blame_text(ev["kind"], gw_trusted)}

    def cycle(self, c, t0):
        self._check_gap(c, t0)
        sample = self.measure(c)
        t = time.time()
        stamp = iso(t)
        skipped = self.state["speed_running"] or t < self.speed_skip_until
        sample.update(t=t, ts=stamp, skipped=skipped)
        note = "; ".join(x for x in [sample["reason"], *sample["notes"]] if x)
        gw = sample["gw"]
        detail = {k: sample[k] for k in ("targets", "gw", "dns", "gw_trusted")}
        with dbc() as db:
            db.execute("INSERT INTO samples(ts, t, latency, loss, jitter, kind, gw_ms, gw_loss, dns_ok, ok, note, skipped, detail) "
                       "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                       (stamp, t, sample["latency"], sample["loss"], sample["jitter"], sample["kind"],
                        gw["avg"] if gw else None, gw["loss"] if gw else None, sample["dns_ok"],
                        int(sample["kind"] == "ok"), note, int(skipped), json.dumps(detail, ensure_ascii=False)))
        self.state["current"] = sample
        # Durante o speed test a latência sobe por causa do próprio teste: só queda total conta.
        if not skipped or sample["kind"] in ("queda", "local"):
            self.track(c, sample)

    def track(self, c, s):
        bad = s["kind"] != "ok"
        self.window.append((s["t"], bad, s["kind"]))
        if bad:
            self.good_streak, self.first_good = 0, None
        else:
            self.good_streak += 1
            if self.good_streak == 1:
                self.first_good = (s["t"], s["ts"])
        if self.event is None:
            win = list(self.window)[-c["alert_window"]:]
            bads = [w for w in win if w[1]]
            if bad and len(bads) >= c["loss_alert_count"]:
                start_t = bads[0][0]
                kind = max((w[2] for w in bads), key=rank)
                with dbc() as db:
                    cur = db.execute("INSERT INTO events(start, start_t, reason, kind, worst_loss, worst_latency) VALUES(?,?,?,?,?,?)",
                                     (iso(start_t), start_t, s["reason"], kind, s["loss"], s["latency"]))
                self.event = {"id": cur.lastrowid, "start_t": start_t, "kind": kind,
                              "worst_loss": s["loss"] or 0, "worst_latency": s["latency"] or 0}
                logging.warning("Ocorrência #%s aberta: %s", cur.lastrowid, s["reason"])
                self.alert_open(c, s)
        elif bad:
            ev = self.event
            ev["worst_loss"] = max(ev["worst_loss"] or 0, s["loss"] or 0)
            ev["worst_latency"] = max(ev["worst_latency"] or 0, s["latency"] or 0)
            escalated = rank(s["kind"]) > rank(ev["kind"])
            if escalated:
                ev["kind"] = s["kind"]
            with dbc() as db:
                db.execute("UPDATE events SET worst_loss=?, worst_latency=?, kind=?" + (", reason=?" if escalated else "") + " WHERE id=?",
                           (ev["worst_loss"], ev["worst_latency"], ev["kind"], *([s["reason"]] if escalated else []), ev["id"]))
        elif self.good_streak >= c["recovery_count"] and self.first_good:
            ev, (end_t, _) = self.event, self.first_good
            with dbc() as db:
                self._close_event(db, ev["id"], end_t)
            logging.info("Ocorrência #%s encerrada após %s", ev["id"], fmt_dur(end_t - ev["start_t"]))
            self.event = None
            self.window.clear()
            self.alert_close(c, ev, end_t)

    def alert_open(self, c, s):
        ev = self.event
        local = ev["kind"] == "local"
        subject = (f"[Monitor] Problema na REDE LOCAL ({c['isp']})" if local
                   else f"[Monitor] {kind_label(ev['kind'])}: {c['isp']}")
        lines = [f"Link: {c['isp']}", f"Tipo: {kind_label(ev['kind'])}",
                 f"Início: {fmt_dt(ev['start_t'])} (primeira medição com falha)",
                 f"Motivo: {s['reason']}", "", s["blame_text"], "",
                 "Medição que confirmou a ocorrência:", describe(s), "",
                 "Você receberá outro aviso quando o link normalizar.",
                 f"Painel e relatório mensal: http://127.0.0.1:{PORT}"]
        if not local:
            lines.append("Se as quedas forem frequentes, considere um segundo link de outra operadora com failover.")
        notify(subject, "\n".join(lines))

    def alert_close(self, c, ev, end_t):
        dur = end_t - ev["start_t"]
        subject = f"[Monitor] Link normalizado: {c['isp']} (durou {fmt_dur(dur)})"
        body = "\n".join([
            f"Link: {c['isp']}", f"Tipo: {kind_label(ev['kind'])}",
            f"Início: {fmt_dt(ev['start_t'])}", f"Fim: {fmt_dt(end_t)}", f"Duração: {fmt_dur(dur)}",
            f"Pior perda: {br(ev['worst_loss'])}%   Pior latência: {br(ev['worst_latency'])} ms", "",
            blame_text(ev["kind"], True) if ev["kind"] == "local" else
            "Ocorrência registrada para o relatório mensal da operadora."])
        notify(subject, body)

    def run(self):
        self.recover(config())
        while True:
            c, t0 = config(), time.time()
            try:
                self.cycle(c, t0)
            except Exception:
                logging.exception("Falha no ciclo de medição")
            self.state["last_cycle_t"] = t0
            nxt = t0 + c["interval_seconds"]
            self.state["next_check_t"] = nxt
            time.sleep(max(1.0, nxt - time.time()))

    # --- Speed test (thread própria para não travar as medições)
    def speed_loop(self):
        while True:
            try:
                c = config()
                if c["speed_method"] == "off":
                    self.state["next_speed_t"] = None
                    time.sleep(15)
                    continue
                if self.state["next_speed_t"] is None:
                    self.state["next_speed_t"] = time.time() + 60
                if time.time() < self.state["next_speed_t"]:
                    time.sleep(2)
                    continue
                cur = self.state["current"]
                if cur and cur["kind"] in ("queda", "local", "rota"):
                    self.state["next_speed_t"] = time.time() + 120
                    continue
                r = self.run_speedtest(c)
                wait_min = c["speedtest_minutes"]
                if "429" in (r.get("error") or ""):
                    wait_min = max(wait_min, 60)  # Cloudflare pediu para ir devagar
                    logging.warning("Speed test limitado pela Cloudflare (HTTP 429); próximo em %s min", wait_min)
                self.state["next_speed_t"] = time.time() + wait_min * 60
            except Exception:
                logging.exception("Falha no speed test")
                self.state["next_speed_t"] = time.time() + 300

    def run_speedtest(self, c):
        self.state["speed_running"] = True
        try:
            r = speed_test(c)
        finally:
            self.state["speed_running"] = False
            self.speed_skip_until = time.time() + 5
        t = time.time()
        d, u = r.get("download"), r.get("upload")
        pd, pu, lim = c["plan_download_mbps"], c["plan_upload_mbps"], c["speed_instant_pct"]
        below = (pd > 0 and d is not None and d < pd * lim / 100) or (pu > 0 and u is not None and u < pu * lim / 100)
        with dbc() as db:
            db.execute("INSERT INTO speedtests(ts, t, download, upload, latency, method, server, error, below_plan) VALUES(?,?,?,?,?,?,?,?,?)",
                       (iso(t), t, d, u, r.get("latency"), r.get("method"), r.get("server"), r.get("error"), int(bool(below))))
        if r.get("error"):
            logging.warning("Speed test (%s): %s", r.get("method"), r["error"])
        if d is None:
            return r
        self.speed_below = self.speed_below + 1 if below else 0
        if below and self.speed_below == c["speed_alert_count"]:
            notify(f"[Monitor] Velocidade abaixo do contratado: {c['isp']}",
                   f"Os últimos {self.speed_below} testes ficaram abaixo de {lim}% do plano.\n\n"
                   f"Último teste ({fmt_dt(t)}, {r.get('method')}): download {br(d)} Mbps de {br(pd, 0)} contratados"
                   + (f", upload {br(u)} Mbps de {br(pu, 0)} contratados" if pu else "")
                   + ".\n\nO histórico completo está no relatório mensal do painel.")
        return r

    def request_speedtest(self):
        if not self.state["speed_running"]:
            self.state["next_speed_t"] = time.time()


def maintenance_loop():
    while True:
        try:
            c = config()
            with dbc() as db:
                db.execute("DELETE FROM samples WHERE t < ?", (time.time() - c["retention_days"] * 86400,))
                db.execute("DELETE FROM outbox WHERE (sent_t IS NOT NULL OR given_up=1) AND created_t < ?",
                           (time.time() - 30 * 86400,))
        except Exception:
            logging.exception("Falha na limpeza do banco")
        time.sleep(6 * 3600)


# ---------------------------------------------------------------------------
# Equipamentos UniFi (APs, switches, gateway) pelo controlador
# ---------------------------------------------------------------------------
# Códigos de estado da API clássica (stat/device) e da API oficial (Integration API, UniFi Network 9+).
# Categoria: ok | busy (transitório) | warn (atenção, sem alerta) | bad (falha → alerta)
UNIFI_LEGACY_STATES = {
    0: ("bad", "Desconectado"), 1: ("ok", "Conectado"), 2: ("warn", "Aguardando adoção"),
    3: ("warn", "Firmware incompatível"), 4: ("busy", "Atualizando firmware"), 5: ("busy", "Provisionando"),
    6: ("bad", "Sem resposta (heartbeat perdido)"), 7: ("busy", "Adotando"), 8: ("busy", "Removendo"),
    9: ("bad", "Erro de comunicação (inform)"), 10: ("bad", "Falha na adoção"), 11: ("bad", "Isolado"),
}
UNIFI_API_STATES = {
    "ONLINE": ("ok", "Conectado"), "OFFLINE": ("bad", "Desconectado"), "PENDING_ADOPTION": ("warn", "Aguardando adoção"),
    "UPDATING": ("busy", "Atualizando firmware"), "GETTING_READY": ("busy", "Iniciando"), "ADOPTING": ("busy", "Adotando"),
    "DELETING": ("busy", "Removendo"), "CONNECTION_INTERRUPTED": ("bad", "Conexão interrompida"), "ISOLATED": ("bad", "Isolado"),
}
UNIFI_TYPES = {"uap": "Access point", "usw": "Switch", "ugw": "Gateway", "uxg": "Gateway", "udm": "Console/gateway",
               "ubb": "Ponte", "usp": "Tomada", "uph": "Telefone", "uck": "Cloud Key"}
UNIFI_HINTS = {
    "Isolado": "O equipamento perdeu o uplink (cabo/PoE ou mesh) e não alcança a rede. Verifique o cabo, a porta "
               "do switch/injetor PoE ou o AP mesh ao qual ele se conecta.",
    "Desconectado": "O controlador perdeu contato com o equipamento: pode estar sem energia/PoE, travado, "
                    "reiniciando ou com o cabo desconectado.",
    "Sem resposta (heartbeat perdido)": "O equipamento parou de responder ao controlador. Pode estar reiniciando, "
                                        "travado ou com a conexão instável.",
    "Conexão interrompida": "O equipamento parou de responder ao controlador. Pode estar reiniciando, travado ou "
                            "com a conexão instável.",
    "Erro de comunicação (inform)": "O equipamento não consegue se comunicar com o controlador (inform).",
    "Falha na adoção": "O controlador não conseguiu adotar o equipamento.",
}
UNIFI_STUCK_MIN = 20


class UniFiError(Exception):
    pass


class UniFiClient:
    """Lê os equipamentos do controlador. Detecta sozinho: API key (Integration API),
    UniFi OS (UDM/UDR/UCG/Cloud Key) ou controlador clássico (porta 8443)."""

    def __init__(self, c: dict):
        base = c["unifi_url"].strip().rstrip("/")
        if base and "://" not in base:
            base = "https://" + base
        self.base = base
        self.site = c["unifi_site"] or "default"
        self.user, self.pw = c["unifi_user"], secret(c, "unifi_password")
        self.key = secret(c, "unifi_api_key")
        ctx = ssl.create_default_context()
        if not c["unifi_verify_tls"]:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        self.opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx),
                                                  urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        self.mode: str | None = None
        self.prefix = ""
        self.site_id: str | None = None

    def _req(self, path, data=None):
        body = json.dumps(data).encode() if data is not None else None
        h = {**UA, "Accept": "application/json"}
        if body is not None:
            h["Content-Type"] = "application/json"
        if self.key:
            h["X-API-KEY"] = self.key
        req = urllib.request.Request(self.base + path, data=body, headers=h, method="POST" if body is not None else "GET")
        try:
            with self.opener.open(req, timeout=15) as r:
                raw = r.read()
        except urllib.error.HTTPError:
            raise
        except urllib.error.URLError as e:
            if isinstance(e.reason, ssl.SSLCertVerificationError):
                raise UniFiError("O certificado HTTPS do controlador não é confiável. Desmarque "
                                 "'Verificar certificado HTTPS' (normal em controladores locais).")
            raise UniFiError(f"Não consegui conectar ao controlador em {self.base} ({e.reason}).")
        except TimeoutError:
            raise UniFiError(f"O controlador em {self.base} não respondeu em 15 s.")
        try:
            return json.loads(raw) if raw else {}
        except ValueError:
            raise UniFiError("A resposta não parece ser de um controlador UniFi. Confira o endereço e a porta.")

    def login(self):
        if not self.base:
            raise UniFiError("Informe o endereço do controlador UniFi.")
        if self.key:
            self.mode = "integration"
            return
        if not (self.user and self.pw):
            raise UniFiError("Informe uma API key, ou usuário e senha de uma conta local do UniFi.")
        creds = {"username": self.user, "password": self.pw}
        # Porta 8443 = controlador clássico (Network instalado em PC/servidor): tenta esse login primeiro.
        order = ["classic", "unifios"] if urlparse(self.base).port == 8443 else ["unifios", "classic"]
        for mode in order:
            if self._try_login(mode, creds):
                self.mode = mode
                return
        raise UniFiError("Não encontrei a API do UniFi nesse endereço. Confira a URL e a porta "
                         "(UniFi OS: https://IP · controlador instalado em PC/servidor: https://IP:8443).")

    def _try_login(self, mode: str, creds: dict) -> bool:
        """True = logou; False = este endereço não é desse tipo de controlador; exceção = credencial recusada."""
        path, body = (("/api/auth/login", {**creds, "rememberMe": False}) if mode == "unifios"
                      else ("/api/login", {**creds, "remember": False}))
        try:
            self._req(path, body)
            return True
        except UniFiError:
            if mode == "unifios":
                return False  # resposta que não é JSON (página HTML etc.): não é UniFi OS
            raise
        except urllib.error.HTTPError as e:
            try:
                detail = e.read().decode(errors="replace")
            except Exception:
                detail = ""
            if e.code in (404, 405):
                return False
            if "LoginRequired" in detail:  # controlador clássico respondendo a /api/auth/login
                return False
            if e.code == 429:
                raise UniFiError("O UniFi bloqueou por excesso de tentativas de login. Aguarde alguns minutos.")
            if "2fa" in detail.lower() or "Ubic2fa" in detail:
                raise UniFiError("Essa conta tem verificação em duas etapas. Crie uma conta LOCAL só de "
                                 "visualização, sem 2FA, para o monitor.")
            if e.code in (400, 401, 403):
                if mode == "unifios" and e.code == 400 and "Invalid" not in detail:
                    return False
                raise UniFiError(("UniFi OS" if mode == "unifios" else "O controlador UniFi")
                                 + " recusou usuário/senha. Confira e use uma conta LOCAL, sem verificação em duas etapas.")
            raise

    def devices(self) -> list[dict]:
        if not self.mode:
            self.login()
        try:
            return self._devices()
        except urllib.error.HTTPError as e:
            if e.code == 401 and self.mode != "integration":  # sessão expirou
                self.mode = None
                self.login()
                return self._devices()
            if e.code in (401, 403) and self.mode == "integration":
                raise UniFiError("API key recusada pelo UniFi (confira a chave e as permissões).")
            if e.code == 404:
                raise UniFiError(f"Site '{self.site}' ou endpoint não encontrado no controlador (HTTP 404).")
            raise

    def _devices(self) -> list[dict]:
        if self.mode == "integration":
            if not self.prefix:
                for prefix in ("/proxy/network/integration/v1", "/integration/v1"):
                    try:
                        sites = self._req(prefix + "/sites?limit=200").get("data", [])
                        self.prefix = prefix
                        break
                    except urllib.error.HTTPError as e:
                        if e.code != 404:
                            raise
                else:
                    raise UniFiError("Este controlador não tem a API oficial (precisa do UniFi Network 9 ou mais "
                                     "recente). Use usuário e senha em vez da API key.")
                want = self.site.lower()
                match = next((s for s in sites if want in (str(s.get("internalReference", "")).lower(),
                                                           str(s.get("name", "")).lower(), str(s.get("id", "")).lower())), None)
                match = match or (sites[0] if sites else None)
                if not match:
                    raise UniFiError("Nenhum site encontrado no controlador.")
                self.site_id = match["id"]
            data = self._req(f"{self.prefix}/sites/{self.site_id}/devices?limit=200").get("data", [])
            return [self._norm_api(d) for d in data]
        prefix = "/proxy/network" if self.mode == "unifios" else ""
        data = self._req(f"{prefix}/api/s/{urllib.parse.quote(self.site)}/stat/device").get("data", [])
        return [self._norm_legacy(d) for d in data]

    @staticmethod
    def _norm_legacy(d: dict) -> dict:
        code = d.get("state")
        cat, label = UNIFI_LEGACY_STATES.get(code, ("warn", f"Estado desconhecido ({code})"))
        up = d.get("uplink") or {}
        uplink = {"wire": "cabo", "wireless": "mesh"}.get(up.get("type"), up.get("type") or "")
        if up.get("uplink_device_name"):
            uplink += f" → {up['uplink_device_name']}"
        return {"mac": d.get("mac", ""), "name": d.get("name") or d.get("mac", "?"), "model": d.get("model", ""),
                "type": UNIFI_TYPES.get(d.get("type"), d.get("type", "")), "ip": d.get("ip", ""),
                "cat": cat, "label": label, "uptime": d.get("uptime") if code == 1 else None,
                "version": d.get("version", ""), "upgradable": bool(d.get("upgradable")),
                "clients": d.get("num_sta"), "uplink": uplink, "last_seen": d.get("last_seen")}

    @staticmethod
    def _norm_api(d: dict) -> dict:
        st = str(d.get("state", "")).upper()
        cat, label = UNIFI_API_STATES.get(st, ("warn", f"Estado desconhecido ({st})"))
        feats = d.get("features") or []
        typ = ("Access point" if "accessPoint" in feats else "Switch" if "switching" in feats
               else "Gateway" if "gateway" in feats else "")
        return {"mac": d.get("macAddress", "") or d.get("id", ""), "name": d.get("name") or d.get("macAddress", "?"),
                "model": d.get("model", ""), "type": typ, "ip": d.get("ipAddress", ""), "cat": cat, "label": label,
                "uptime": None, "version": d.get("firmwareVersion", ""), "upgradable": bool(d.get("firmwareUpdatable")),
                "clients": None, "uplink": "", "last_seen": None}


class UniFiMonitor:
    CTRL = "controller"

    def __init__(self):
        self.client: UniFiClient | None = None
        self.sig = None
        self.state = {"ok": None, "error": "", "last_poll_t": None, "devices": [], "mode": None}
        self.bad: dict[str, tuple[int, float]] = {}
        self.busy_since: dict[str, float] = {}
        self.open: dict[str, dict] = {}
        self.ctrl_fail = 0
        self.first_poll = True

    def load_open(self):
        with dbc() as db:
            for r in db.execute("SELECT * FROM unifi_events WHERE end_t IS NULL"):
                self.open[r["mac"]] = dict(r)

    def _open_event(self, c, d, start_t, label, extra=""):
        with dbc() as db:
            cur = db.execute("INSERT INTO unifi_events(mac, name, model, dtype, state, label, start_t) VALUES(?,?,?,?,?,?,?)",
                             (d["mac"], d["name"], d.get("model", ""), d.get("type", ""), d.get("cat", "bad"), label, start_t))
        self.open[d["mac"]] = {"id": cur.lastrowid, "mac": d["mac"], "name": d["name"], "label": label, "start_t": start_t}
        logging.warning("UniFi: %s → %s", d["name"], label)
        hint = UNIFI_HINTS.get(label, "")
        lines = [f"Equipamento: {d['name']}" + (f" ({d.get('type')} {d.get('model')})".rstrip() if d.get("type") or d.get("model") else ""),
                 f"Estado: {label}{extra}", f"Desde: {fmt_dt(start_t)}"]
        if d.get("ip"):
            lines.append(f"IP: {d['ip']}   MAC: {d['mac']}")
        if d.get("uplink"):
            lines.append(f"Uplink: {d['uplink']}")
        if hint:
            lines += ["", hint]
        lines += ["", "Problema na rede local (UniFi): não conta contra a operadora.",
                  f"Painel: http://127.0.0.1:{PORT}"]
        notify(f"[Monitor] UniFi: {d['name']} {label.upper()}", "\n".join(lines))

    def _close_event(self, mac, name, now):
        ev = self.open.pop(mac)
        note = "Fim aproximado: o monitor estava parado." if self.first_poll else None
        with dbc() as db:
            db.execute("UPDATE unifi_events SET end_t=?, note=? WHERE id=?", (now, note, ev["id"]))
        dur = now - ev["start_t"]
        logging.info("UniFi: %s normalizado após %s", name, fmt_dur(dur))
        notify(f"[Monitor] UniFi: {name} normalizado (durou {fmt_dur(dur)})",
               f"Equipamento: {name}\nEstado anterior: {ev['label']}\nInício: {fmt_dt(ev['start_t'])}\n"
               f"Fim: {fmt_dt(now)}" + (" (aproximado)" if note else "") + f"\nDuração: {fmt_dur(dur)}")

    def _track(self, c, d, now):
        mac, cat = d["mac"], d["cat"]
        if cat == "ok":
            self.bad.pop(mac, None)
            self.busy_since.pop(mac, None)
            if mac in self.open:
                self._close_event(mac, d["name"], now)
            return
        if cat == "bad":
            self.busy_since.pop(mac, None)
            n, first = self.bad.get(mac, (0, now))
            self.bad[mac] = (n + 1, first)
            if mac not in self.open and n + 1 >= c["unifi_alert_polls"]:
                self._open_event(c, d, first, d["label"])
            elif mac in self.open and self.open[mac]["label"] != d["label"]:
                self.open[mac]["label"] = d["label"]
                with dbc() as db:
                    db.execute("UPDATE unifi_events SET label=?, state=? WHERE id=?", (d["label"], cat, self.open[mac]["id"]))
        elif cat == "busy":
            self.bad.pop(mac, None)
            since = self.busy_since.setdefault(mac, now)
            if mac not in self.open and now - since > UNIFI_STUCK_MIN * 60:
                self._open_event(c, d, since, f"Travado: {d['label']}",
                                 f" há mais de {UNIFI_STUCK_MIN} min (atualização/provisionamento travado?)")

    def poll(self, c):
        sig = (c["unifi_url"], c["unifi_site"], c["unifi_user"], secret(c, "unifi_password"),
               secret(c, "unifi_api_key"), c["unifi_verify_tls"])
        if sig != self.sig:
            self.client, self.sig = UniFiClient(c), sig
        now = time.time()
        try:
            devs = self.client.devices()
        except Exception as e:
            msg = str(e) if isinstance(e, UniFiError) else _short_err(e)
            self.ctrl_fail += 1
            self.state.update(ok=False, error=msg, last_poll_t=now)
            cur = MON.state.get("current") if MON else None
            pc_offline = cur and cur["kind"] == "local"
            if self.ctrl_fail >= 3 and self.CTRL not in self.open and not pc_offline:
                self._open_event(c, {"mac": self.CTRL, "name": "Controlador UniFi", "type": "", "model": "", "cat": "bad"},
                                 now, "Inacessível", f": {msg}")
            return
        self.ctrl_fail = 0
        if self.CTRL in self.open:
            self._close_event(self.CTRL, "Controlador UniFi", now)
        seen = set()
        for d in devs:
            seen.add(d["mac"])
            self._track(c, d, now)
        for mac in [m for m in self.open if m != self.CTRL and m not in seen]:  # removido do controlador
            ev = self.open.pop(mac)
            with dbc() as db:
                db.execute("UPDATE unifi_events SET end_t=?, note=? WHERE id=?", (now, "Removido do controlador.", ev["id"]))
        order = {"bad": 0, "busy": 1, "warn": 2, "ok": 3}
        devs.sort(key=lambda d: (order.get(d["cat"], 9), d["name"].lower()))
        self.state.update(ok=True, error="", last_poll_t=now, devices=devs, mode=self.client.mode)
        self.first_poll = False

    def loop(self):
        self.load_open()
        while True:
            c = config()
            if not (c["unifi_enabled"] and c["unifi_url"]):
                self.state.update(ok=None, error="", devices=[], last_poll_t=None)
                time.sleep(10)
                continue
            try:
                self.poll(c)
            except Exception:
                logging.exception("Falha ao consultar o UniFi")
            time.sleep(c["unifi_interval"])

    def snapshot(self, c) -> dict:
        if not c["unifi_enabled"]:
            return {"enabled": False}
        devs = self.state["devices"]
        counts: dict[str, int] = {}
        for d in devs:
            counts[d["cat"]] = counts.get(d["cat"], 0) + 1
        with dbc() as db:
            evs = [dict(r) for r in db.execute("SELECT name, label, start_t, end_t, note FROM unifi_events "
                                               "ORDER BY start_t DESC LIMIT 20")]
        return {"enabled": True, **{k: self.state[k] for k in ("ok", "error", "last_poll_t", "mode")},
                "devices": devs, "counts": counts, "total": len(devs), "events": evs}


UNIFI = UniFiMonitor()


# ---------------------------------------------------------------------------
# Relatórios
# ---------------------------------------------------------------------------
MONTHS = ["janeiro", "fevereiro", "março", "abril", "maio", "junho", "julho", "agosto",
          "setembro", "outubro", "novembro", "dezembro"]


def month_range(month: str):
    try:
        y, m = map(int, month.split("-"))
        start = datetime(y, m, 1)
    except Exception:
        now = datetime.now()
        start = datetime(now.year, now.month, 1)
    end = datetime(start.year + (start.month == 12), start.month % 12 + 1, 1)
    return start.timestamp(), end.timestamp(), (start.year, start.month)


def summarize(s: float, e: float) -> dict:
    c, now = config(), time.time()
    e_eff = min(e, now)
    with dbc() as db:
        samples = db.execute("SELECT t, latency, loss, jitter, kind, COALESCE(skipped,0) AS skipped FROM samples "
                             "WHERE t >= ? AND t < ? ORDER BY t", (s, e)).fetchall()
        events = [dict(r) for r in db.execute("SELECT * FROM events WHERE start_t < ? AND COALESCE(end_t, ?) > ? ORDER BY start_t",
                                              (e, now, s))]
        speeds = [dict(r) for r in db.execute("SELECT * FROM speedtests WHERE t >= ? AND t < ? ORDER BY t", (s, e))]
        gaps = [dict(r) for r in db.execute("SELECT * FROM gaps WHERE start_t < ? AND end_t > ? ORDER BY start_t", (e, s))]
    cap = max(90, 3 * c["interval_seconds"])
    ts = [r["t"] for r in samples]
    covered = sum(min(b - a, cap) for a, b in zip(ts, ts[1:]))
    period = max(0.0, e_eff - s)

    def ov(a, b):
        return max(0.0, min(b, e_eff) - max(a, s))

    for ev in events:
        ev["kind"] = ev["kind"] or "queda"
        ev["label"] = kind_label(ev["kind"])
        ev["dur"] = ov(ev["start_t"], ev["end_t"] or now)
        ev["full_dur"] = (ev["end_t"] or now) - ev["start_t"]
    isp = [ev for ev in events if ev["kind"] != "local"]
    local = [ev for ev in events if ev["kind"] == "local"]
    outage = sum(ev["dur"] for ev in isp if ev["kind"] in OUTAGE)
    degraded = sum(ev["dur"] for ev in isp if ev["kind"] in DEGRADED)
    by_kind = {}
    for ev in events:
        k = by_kind.setdefault(ev["kind"], {"label": ev["label"], "count": 0, "dur": 0.0})
        k["count"] += 1
        k["dur"] += ev["dur"]
    valid = [r for r in samples if not r["skipped"] and r["kind"] != "local"]
    sp = [x for x in speeds if x["download"] is not None]
    pd, pu = c["plan_download_mbps"], c["plan_upload_mbps"]
    avg_d = round(statistics.mean(x["download"] for x in sp), 2) if sp else None
    ups = [x["upload"] for x in sp if x["upload"] is not None]
    avg_u = round(statistics.mean(ups), 2) if ups else None
    return {
        "config": c, "start": s, "end": e, "end_eff": e_eff, "period": period, "covered": covered,
        "coverage_pct": round(100 * covered / period, 1) if period else None,
        "availability": round(100 * (1 - outage / covered), 3) if covered else None,
        "outage": outage, "degraded": degraded, "local_dur": sum(ev["dur"] for ev in local),
        "isp_events": isp, "local_events": local, "by_kind": by_kind, "gaps": gaps,
        "gap_dur": sum(ov(g["start_t"], g["end_t"]) for g in gaps),
        "longest": max(isp, key=lambda ev: ev["full_dur"], default=None),
        "lat_med": _median(r["latency"] for r in valid), "lat_p95": _pct([r["latency"] for r in valid], 0.95),
        "loss_avg": round(statistics.mean(r["loss"] for r in valid if r["loss"] is not None), 2)
        if any(r["loss"] is not None for r in valid) else None,
        "jit_med": _median(r["jitter"] for r in valid), "samples": len(samples),
        "speeds": speeds, "speed_ok": sp, "avg_down": avg_d, "avg_up": avg_u,
        "pct_down": round(100 * avg_d / pd, 1) if pd and avg_d is not None else None,
        "pct_up": round(100 * avg_u / pu, 1) if pu and avg_u is not None else None,
        "below": [x for x in sp if x["below_plan"]],
    }


REPORT_CSS = """
*{box-sizing:border-box}body{margin:0;background:#fff;color:#1d2228;font:14px/1.5 system-ui,'Segoe UI',sans-serif}
main{max-width:960px;margin:0 auto;padding:28px 20px 60px}h1{font-size:22px;margin:0 0 4px}
h2{font-size:16px;margin:28px 0 8px;padding-bottom:4px;border-bottom:2px solid #e3e7ec}
.muted{color:#5c6670}.kpis{display:grid;grid-template-columns:repeat(4,1fr);gap:10px;margin-top:16px}
.kpi{border:1px solid #dfe3e8;border-radius:8px;padding:10px 12px}.kpi b{display:block;font-size:20px}
table{width:100%;border-collapse:collapse;font-size:13px}th,td{text-align:left;padding:6px 8px;border-bottom:1px solid #e6e9ed;vertical-align:top}
th{background:#f4f6f8}.bad{color:#b42318;font-weight:600}.good{color:#067647;font-weight:600}
.bar{display:flex;gap:8px;margin:14px 0}button{background:#0e7c86;color:#fff;border:0;border-radius:6px;padding:8px 14px;font-weight:600;cursor:pointer}
@media(max-width:700px){.kpis{grid-template-columns:1fr 1fr}}
@media print{.bar{display:none}main{padding:0}h2{break-after:avoid}tr{break-inside:avoid}}
"""


def report_html(month: str) -> str:
    s, e, (y, m) = month_range(month)
    r = summarize(s, e)
    c = r["config"]
    E = html.escape

    def ev_rows(evs, empty):
        rows = "".join(
            f"<tr><td>{fmt_dt(ev['start_t'])}</td><td>{fmt_dt(ev['end_t']) if ev['end_t'] else 'em andamento'}</td>"
            f"<td>{fmt_dur(ev['full_dur'])}</td><td>{E(ev['label'])}</td>"
            f"<td>{E(ev['reason'] or '')}{(' <span class=muted>(' + E(ev['note']) + ')</span>') if ev.get('note') else ''}</td>"
            f"<td>{br(ev['worst_loss'], 0, '%')}</td><td>{br(ev['worst_latency'], 0, ' ms')}</td></tr>" for ev in evs)
        return rows or f'<tr><td colspan="7" class="muted">{empty}</td></tr>'

    head = "<tr><th>Início</th><th>Fim</th><th>Duração</th><th>Tipo</th><th>Motivo</th><th>Pior perda</th><th>Pior latência</th></tr>"
    pd, pu = c["plan_download_mbps"], c["plan_upload_mbps"]
    avg_ok = r["pct_down"] is not None and r["pct_down"] >= c["speed_average_pct"]
    speed_block = "<p class=muted>Nenhum teste de velocidade concluído no período.</p>"
    if r["speed_ok"]:
        speed_block = f"""<table><tr><th>Testes concluídos</th><td>{len(r['speed_ok'])} (de {len(r['speeds'])} tentativas)</td></tr>
<tr><th>Download médio</th><td>{br(r['avg_down'])} Mbps{f" de {br(pd, 0)} contratados ({br(r['pct_down'])}%)" if pd else ""}</td></tr>
<tr><th>Upload médio</th><td>{br(r['avg_up'])} Mbps{f" de {br(pu, 0)} contratados ({br(r['pct_up'])}%)" if pu else ""}</td></tr>"""
        if pd:
            speed_block += (f"<tr><th>Média mensal × referência de {c['speed_average_pct']}%</th><td class={'good' if avg_ok else 'bad'}>"
                            f"{'dentro' if avg_ok else 'ABAIXO'} da referência</td></tr>"
                            f"<tr><th>Testes abaixo de {c['speed_instant_pct']}% do plano</th><td class={'bad' if r['below'] else 'good'}>"
                            f"{len(r['below'])} de {len(r['speed_ok'])}</td></tr>")
        speed_block += "</table>"
        if r["below"]:
            speed_block += "<h3>Testes abaixo do mínimo</h3><table><tr><th>Data/hora</th><th>Download</th><th>Upload</th><th>Método</th></tr>" + "".join(
                f"<tr><td>{fmt_dt(x['t'])}</td><td>{br(x['download'])} Mbps</td><td>{br(x['upload'])} Mbps</td><td>{E(x['method'] or '')}</td></tr>"
                for x in r["below"]) + "</table>"
    kinds = "".join(f"<tr><td>{E(v['label'])}</td><td>{v['count']}</td><td>{fmt_dur(v['dur'])}</td></tr>"
                    for k, v in sorted(r["by_kind"].items(), key=lambda kv: -rank(kv[0]))) or '<tr><td colspan=3 class=muted>Nenhuma ocorrência.</td></tr>'
    gaps = "".join(f"<tr><td>{fmt_dt(g['start_t'])}</td><td>{fmt_dt(g['end_t'])}</td><td>{fmt_dur(g['end_t'] - g['start_t'])}</td><td>{E(g['reason'] or '')}</td></tr>"
                   for g in r["gaps"]) or '<tr><td colspan=4 class=muted>Monitoramento contínuo, sem interrupções.</td></tr>'
    lg = r["longest"]
    avail = r["availability"]
    with dbc() as db:
        uev = db.execute("SELECT * FROM unifi_events WHERE start_t < ? AND COALESCE(end_t, ?) > ? ORDER BY start_t",
                         (e, time.time(), s)).fetchall()
    unifi_block = ""
    if uev or c["unifi_enabled"]:
        rows = "".join(
            f"<tr><td>{fmt_dt(x['start_t'])}</td><td>{fmt_dt(x['end_t']) if x['end_t'] else 'em andamento'}</td>"
            f"<td>{fmt_dur((x['end_t'] or time.time()) - x['start_t'])}</td><td>{E(x['name'])}"
            f"{(' <span class=muted>' + E((x['dtype'] or '') + ' ' + (x['model'] or '')).strip() + '</span>') if (x['dtype'] or x['model']) else ''}</td>"
            f"<td>{E(x['label'])}{(' <span class=muted>(' + E(x['note']) + ')</span>') if x['note'] else ''}</td></tr>" for x in uev)
        unifi_block = ("<h2>Equipamentos UniFi da rede local (não contam contra a operadora)</h2>"
                       "<table><tr><th>Início</th><th>Fim</th><th>Duração</th><th>Equipamento</th><th>Estado</th></tr>"
                       + (rows or '<tr><td colspan=5 class=muted>Nenhum problema registrado nos equipamentos UniFi.</td></tr>')
                       + "</table>")
    return f"""<!doctype html><html lang="pt-br"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Relatório {MONTHS[m - 1]} {y}</title><style>{REPORT_CSS}</style></head><body><main>
<div class="bar"><button onclick="print()">Imprimir / salvar em PDF</button></div>
<h1>Relatório de qualidade do link: {E(c['isp'])}</h1>
<div class="muted">Período: {fmt_dt(s)[:10]} a {fmt_dt(r['end_eff'])[:16]} · {MONTHS[m - 1]} de {y} · gerado em {fmt_dt(time.time())}</div>
<div class="kpis">
<div class="kpi">Disponibilidade<b class="{'good' if (avail or 0) >= 99.5 else 'bad'}">{br(avail, 2, '%')}</b><span class=muted>sobre o tempo monitorado</span></div>
<div class="kpi">Tempo fora do ar<b>{fmt_dur(r['outage'])}</b><span class=muted>{sum(1 for ev in r['isp_events'] if ev['kind'] in OUTAGE)} ocorrência(s)</span></div>
<div class="kpi">Tempo degradado<b>{fmt_dur(r['degraded'])}</b><span class=muted>perda, latência ou jitter</span></div>
<div class="kpi">Cobertura<b>{br(r['coverage_pct'], 1, '%')}</b><span class=muted>{fmt_dur(r['covered'])} medidos</span></div>
</div>
<h2>Resumo</h2><table>
<tr><th>Latência mediana / p95</th><td>{br(r['lat_med'])} ms / {br(r['lat_p95'])} ms</td></tr>
<tr><th>Perda de pacotes média</th><td>{br(r['loss_avg'], 2)}%</td></tr>
<tr><th>Jitter mediano</th><td>{br(r['jit_med'])} ms</td></tr>
<tr><th>Maior ocorrência</th><td>{f"{fmt_dur(lg['full_dur'])} em {fmt_dt(lg['start_t'])} ({E(lg['label'])})" if lg else "—"}</td></tr>
<tr><th>Problemas da rede local (excluídos)</th><td>{len(r['local_events'])} ocorrência(s), {fmt_dur(r['local_dur'])}</td></tr>
<tr><th>Medições registradas</th><td>{br(r['samples'], 0)}</td></tr></table>
<h2>Ocorrências por tipo</h2><table><tr><th>Tipo</th><th>Quantidade</th><th>Duração total</th></tr>{kinds}</table>
<h2>Velocidade</h2>{speed_block}
<h2>Ocorrências atribuídas à operadora</h2><table>{head}{ev_rows(r['isp_events'], 'Nenhuma ocorrência atribuída à operadora no período.')}</table>
<h2>Problemas na rede local (não contam contra a operadora)</h2><table>{head}{ev_rows(r['local_events'], 'Nenhum.')}</table>
{unifi_block}
<h2>Períodos sem monitoramento</h2><table><tr><th>Início</th><th>Fim</th><th>Duração</th><th>Motivo</th></tr>{gaps}</table>
<h2>Metodologia</h2><p>Medições automáticas a cada {c['interval_seconds']} s. Em cada ciclo, {c['burst_count']} conexões TCP são abertas
simultaneamente para {len(c['targets'])} destinos independentes ({E(', '.join(c['targets']))}); o roteador local recebe ping
para separar falhas da rede interna; a resolução DNS é testada com {E(', '.join(c['dns_names']) or 'nenhum nome')}.
Uma ocorrência é aberta quando {c['loss_alert_count']} de {c['alert_window']} ciclos consecutivos falham e encerrada após
{c['recovery_count']} ciclos normais seguidos. Limites: perda ≥ {c['loss_limit_pct']}%, latência &gt; {c['latency_limit_ms']} ms,
jitter &gt; {c['jitter_limit_ms']} ms. Quando a maioria dos destinos não responde, considera-se queda ou falha de rota;
um destino isolado sem resposta é ignorado. Medições feitas durante testes de velocidade são desconsideradas para latência.
Falhas em que o próprio roteador local também falhava são classificadas como rede local e excluídas da conta da operadora.
A disponibilidade considera como indisponível o tempo de queda, falha de rota e falha de DNS, sobre o tempo efetivamente monitorado.</p>
<p class=muted>Use este relatório como apoio ao protocolo de reclamação na operadora. Os percentuais de referência de velocidade
({c['speed_instant_pct']}% instantâneo e {c['speed_average_pct']}% na média) são configuráveis; confira a regulamentação vigente da Anatel.</p>
</main></body></html>"""


def export_csv(kind: str, month: str) -> tuple[str, str]:
    s, e, (y, m) = month_range(month)
    buf = io.StringIO()
    w = csv.writer(buf, delimiter=";")

    def f(v, d=1):
        return "" if v is None else f"{v:.{d}f}".replace(".", ",")

    with dbc() as db:
        if kind == "events":
            w.writerow(["inicio", "fim", "duracao_min", "tipo", "causa_provavel", "motivo", "pior_perda_pct", "pior_latencia_ms", "observacao"])
            for r in db.execute("SELECT * FROM events WHERE start_t < ? AND COALESCE(end_t, ?) > ? ORDER BY start_t", (e, time.time(), s)):
                k = r["kind"] or "queda"
                w.writerow([fmt_dt(r["start_t"]), fmt_dt(r["end_t"]) if r["end_t"] else "em andamento",
                            f(((r["end_t"] or time.time()) - r["start_t"]) / 60), kind_label(k), KINDS.get(k, KINDS["queda"])[1],
                            r["reason"], f(r["worst_loss"]), f(r["worst_latency"]), r["note"] or ""])
        elif kind == "samples":
            w.writerow(["data_hora", "tipo", "latencia_ms", "perda_pct", "jitter_ms", "roteador_ms", "roteador_perda_pct", "dns_ok", "durante_speedtest", "observacao"])
            for r in db.execute("SELECT * FROM samples WHERE t >= ? AND t < ? ORDER BY t", (s, e)):
                w.writerow([fmt_dt(r["t"]), kind_label(r["kind"]) if r["kind"] != "ok" else "ok", f(r["latency"]), f(r["loss"]),
                            f(r["jitter"]), f(r["gw_ms"]), f(r["gw_loss"]), "" if r["dns_ok"] is None else ("sim" if r["dns_ok"] else "não"),
                            "sim" if r["skipped"] else "não", r["note"] or ""])
        elif kind == "unifi":
            w.writerow(["inicio", "fim", "duracao_min", "equipamento", "modelo", "tipo", "estado", "observacao"])
            for r in db.execute("SELECT * FROM unifi_events WHERE start_t < ? AND COALESCE(end_t, ?) > ? ORDER BY start_t",
                                (e, time.time(), s)):
                w.writerow([fmt_dt(r["start_t"]), fmt_dt(r["end_t"]) if r["end_t"] else "em andamento",
                            f(((r["end_t"] or time.time()) - r["start_t"]) / 60), r["name"], r["model"] or "",
                            r["dtype"] or "", r["label"], r["note"] or ""])
        else:
            w.writerow(["data_hora", "metodo", "servidor", "download_mbps", "upload_mbps", "abaixo_do_minimo", "erro"])
            for r in db.execute("SELECT * FROM speedtests WHERE t >= ? AND t < ? ORDER BY t", (s, e)):
                w.writerow([fmt_dt(r["t"]), r["method"], r["server"] or "", f(r["download"], 2), f(r["upload"], 2),
                            "sim" if r["below_plan"] else "não", r["error"] or ""])
    return f"monitor_{kind}_{y}-{m:02d}.csv", "﻿" + buf.getvalue()


def history(hours: float) -> dict:
    hours = min(max(hours, 5 / 60), 24 * 62)
    now = time.time()
    start = now - hours * 3600
    # Em janelas curtas cada ponto é uma medição; em longas, agrupa para ~400 pontos.
    bucket = max(config()["interval_seconds"], int(hours * 3600 / 400))
    with dbc() as db:
        pts = db.execute(
            "SELECT CAST(t / ? AS INTEGER) * ? AS bt, AVG(CASE WHEN COALESCE(skipped,0)=0 THEN latency END) AS lat, "
            "AVG(CASE WHEN COALESCE(skipped,0)=0 THEN loss END) AS loss FROM samples WHERE t >= ? "
            "GROUP BY CAST(t / ? AS INTEGER) ORDER BY bt", (bucket, bucket, start, bucket)).fetchall()
        evs = db.execute("SELECT start_t, end_t, kind, reason FROM events WHERE start_t < ? AND COALESCE(end_t, ?) > ?",
                         (now, now, start)).fetchall()
        gaps = db.execute("SELECT start_t, end_t, reason FROM gaps WHERE start_t < ? AND end_t > ?", (now, start)).fetchall()
    return {"start": start, "end": now, "bucket": bucket, "latency_limit": config()["latency_limit_ms"],
            "points": [{"t": p["bt"], "lat": None if p["lat"] is None else round(p["lat"], 1),
                        "loss": round(p["loss"] or 0, 1)} for p in pts],
            "events": [{**dict(r), "label": kind_label(r["kind"])} for r in evs],
            "gaps": [dict(r) for r in gaps]}


_stats24 = {"t": 0.0, "data": None}


PRIVATE_FOR_VIEWERS = ("smtp_host", "smtp_port", "smtp_user", "email_from", "email_to", "smtp_ssl",
                       "telegram_chat_id", "ntfy_url", "remote_hosts", "unifi_url", "unifi_user", "unifi_site")


def api_payload(mon: Monitor, remote: bool = False, admin: bool = True) -> dict:
    c, st, now = config(), mon.state, time.time()
    last = st["last_cycle_t"]
    running = mon.thread is not None and mon.thread.is_alive()
    alive = running and (now - last < max(3 * c["interval_seconds"], 120) if last else now - st["started_t"] < 120)
    if now - _stats24["t"] > 30:
        r = summarize(now - 86400, now)
        _stats24.update(t=now, data={"availability": r["availability"], "outage": r["outage"], "degraded": r["degraded"],
                                     "events": len(r["isp_events"]) + len(r["local_events"])})
    with dbc() as db:
        events = [dict(x) for x in db.execute("SELECT id, start_t, end_t, kind, reason, note, worst_loss, worst_latency "
                                              "FROM events ORDER BY start_t DESC LIMIT 30")]
        speed = db.execute("SELECT * FROM speedtests ORDER BY t DESC LIMIT 1").fetchone()
        down_ok = db.execute("SELECT t, download AS value FROM speedtests WHERE download IS NOT NULL ORDER BY t DESC LIMIT 1").fetchone()
        up_ok = db.execute("SELECT t, upload AS value FROM speedtests WHERE upload IS NOT NULL ORDER BY t DESC LIMIT 1").fetchone()
        pending = db.execute("SELECT COUNT(*) FROM outbox WHERE sent_t IS NULL AND given_up=0").fetchone()[0]
        last_err = db.execute("SELECT last_error, last_try_t FROM outbox WHERE last_error IS NOT NULL "
                              "ORDER BY last_try_t DESC LIMIT 1").fetchone()
    for ev in events:
        ev["label"] = kind_label(ev["kind"])
    safe = {k: ("" if k in SECRET_KEYS else v) for k, v in c.items() if k not in PROTECTED_KEYS}
    safe.update({f"has_{k}": bool(secret(c, k)) for k in SECRET_KEYS})
    safe["has_remote_password"] = bool(c["remote_password_hash"])
    if not admin:
        for k in PRIVATE_FOR_VIEWERS:
            safe.pop(k, None)
    ch = channels(c)
    return {
        "now": now, "port": PORT, "keyring": bool(KEYRING),
        "viewer": {"remote": remote, "admin": admin},
        "remote": {"enabled": c["remote_enabled"], "mode": c["remote_mode"], **TUNNEL.state,
                   "cloudflared": bool(TUNNEL.find()) if admin else None},
        "monitor": {"alive": alive, "running": running, "last_cycle_t": last, "next_check_t": st["next_check_t"],
                    "next_speed_t": st["next_speed_t"], "speed_running": st["speed_running"]},
        "current": st["current"],
        "open_event": mon.event,
        "last_speed": dict(speed) if speed else None,
        "last_down_ok": dict(down_ok) if down_ok else None,
        "last_up_ok": dict(up_ok) if up_ok else None,
        "stats24": _stats24["data"],
        "events": events,
        "outbox": {"pending": pending, "channels": ch,
                   "last_error": dict(last_err) if (last_err and admin) else None},
        "config": safe,
        "unifi": UNIFI.snapshot(c),
    }


# ---------------------------------------------------------------------------
# Acesso remoto: túnel gratuito da Cloudflare (cloudflared, sem conta)
# ---------------------------------------------------------------------------
class Tunnel:
    PID_FILE = DATA / "cloudflared.pid"
    URL_RE = re.compile(r"https://[a-z0-9-]+\.trycloudflare\.com")

    def __init__(self):
        self.proc: subprocess.Popen | None = None
        self.state = {"status": "desligado", "url": None, "error": "", "since": None}
        self.tail: deque = deque(maxlen=15)
        self._kill_orphan()

    @staticmethod
    def find() -> str | None:
        cands = [ROOT / "cloudflared.exe", ROOT / "cloudflared", shutil.which("cloudflared")]
        if IS_WIN:
            for base in (os.environ.get("ProgramFiles(x86)"), os.environ.get("ProgramFiles")):
                if base:
                    cands.append(Path(base) / "cloudflared" / "cloudflared.exe")
        return next((str(p) for p in cands if p and Path(p).is_file()), None)

    def _kill_orphan(self):
        """Encerra um cloudflared que tenha ficado de uma execução anterior do monitor."""
        try:
            pid = int(self.PID_FILE.read_text().strip())
        except Exception:
            return
        try:
            if IS_WIN:
                if "cloudflared" in _run(["tasklist", "/FI", f"PID eq {pid}", "/FO", "CSV", "/NH"], 10).lower():
                    _run(["taskkill", "/PID", str(pid), "/F"], 10)
            elif "cloudflared" in Path(f"/proc/{pid}/cmdline").read_bytes().decode(errors="replace"):
                os.kill(pid, 15)
        except Exception:
            pass
        self.PID_FILE.unlink(missing_ok=True)

    def _reader(self, proc):
        for raw in iter(proc.stdout.readline, b""):
            line = raw.decode(errors="replace").strip()
            self.tail.append(line)
            m = self.URL_RE.search(line)
            if m and m.group(0) != self.state["url"]:
                url = m.group(0)
                self.state.update(status="ativo", url=url, error="", since=time.time())
                logging.info("Acesso remoto ativo em %s", url)
                c = config()
                notify(f"[Monitor] Endereço de acesso remoto: {c['isp']}",
                       f"O painel do monitor pode ser acessado de qualquer lugar em:\n\n{url}\n\n"
                       "Entre com a senha de acesso remoto definida no painel.\n"
                       "Este endereço muda sempre que o computador ou o monitor reinicia; "
                       "um novo aviso será enviado quando isso acontecer.")

    def start(self, exe: str):
        kw = {"stdout": subprocess.PIPE, "stderr": subprocess.STDOUT, "stdin": subprocess.DEVNULL}
        if IS_WIN:
            kw["creationflags"] = 0x08000000
        self.proc = subprocess.Popen([exe, "tunnel", "--no-autoupdate", "--url", f"http://127.0.0.1:{PORT}"], **kw)
        self.PID_FILE.write_text(str(self.proc.pid))
        self.state.update(status="conectando", url=None, error="", since=time.time())
        threading.Thread(target=self._reader, args=(self.proc,), daemon=True, name="tunel-log").start()
        logging.info("cloudflared iniciado (pid %s)", self.proc.pid)

    def stop(self):
        p, self.proc = self.proc, None
        if p and p.poll() is None:
            p.terminate()
            try:
                p.wait(5)
            except subprocess.TimeoutExpired:
                p.kill()
            logging.info("cloudflared encerrado")
        self.PID_FILE.unlink(missing_ok=True)

    def loop(self):
        backoff = 10
        while True:
            try:
                c = config()
                if not (c["remote_enabled"] and c["remote_password_hash"]):
                    self.stop()
                    self.state.update(status="desligado", url=None, error="")
                elif c["remote_mode"] != "cloudflare":
                    self.stop()
                    self.state.update(status="endereço próprio", url=None, error="")
                elif self.proc and self.proc.poll() is None:
                    if self.state["status"] == "conectando" and time.time() - self.state["since"] > 60:
                        self.state["error"] = "O túnel ainda não respondeu: " + " | ".join(list(self.tail)[-3:])
                    backoff = 10
                elif self.proc is not None:  # caiu: reinicia com espera crescente
                    code = self.proc.poll()
                    self.proc = None
                    self.state.update(status="reiniciando", url=None,
                                      error=f"cloudflared saiu (código {code}): " + " | ".join(list(self.tail)[-3:]))
                    logging.warning("cloudflared saiu (código %s); nova tentativa em %ss", code, backoff)
                    time.sleep(backoff)
                    backoff = min(backoff * 2, 300)
                    continue
                else:
                    exe = self.find()
                    if not exe:
                        self.state.update(status="cloudflared não encontrado", url=None,
                                          error="Rode o 'Iniciar Monitor.bat' e aceite instalar o cloudflared, "
                                                "ou coloque o cloudflared.exe na pasta do programa.")
                        time.sleep(30)
                        continue
                    self.start(exe)
            except Exception as e:
                logging.exception("Falha no túnel de acesso remoto")
                self.state.update(status="erro", error=_short_err(e))
                time.sleep(30)
            time.sleep(3)


TUNNEL = Tunnel()
atexit.register(TUNNEL.stop)


def remote_hosts(c: dict) -> set[str]:
    hosts = set(c["remote_hosts"])
    if c["remote_mode"] == "cloudflare" and TUNNEL.state["url"]:
        hosts.add(urlparse(TUNNEL.state["url"]).netloc.lower())
    return hosts


# --- Sessões do acesso remoto (cookie assinado, válido por 30 dias)
SESSION_COOKIE = "lm_session"
SESSION_DAYS = 30
_login_fails: deque = deque(maxlen=50)


def _sign(exp: int, key: str) -> str:
    return hmac.new(key.encode(), f"v1.{exp}".encode(), hashlib.sha256).hexdigest()


def new_session(c: dict) -> str:
    exp = int(time.time()) + SESSION_DAYS * 86400
    return f"{exp}.{_sign(exp, c['remote_secret'])}"


def session_ok(cookie_header: str | None, c: dict) -> bool:
    if not cookie_header or not c["remote_secret"]:
        return False
    try:
        morsel = SimpleCookie(cookie_header).get(SESSION_COOKIE)
        exp, sig = morsel.value.split(".", 1)
        return int(exp) > time.time() and hmac.compare_digest(sig, _sign(int(exp), c["remote_secret"]))
    except Exception:
        return False


LOGIN_PAGE = r'''<!doctype html><html lang="pt-br"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Entrar · Monitor de Link</title><style>
:root{--bg:#0f1115;--card:#181b21;--line:#2a2f38;--fg:#e8eaed;--mut:#9aa1ab;--acc:#16b8c4;--bad:#ff6b6b}
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;background:var(--bg);color:var(--fg);font:15px/1.45 system-ui,'Segoe UI',sans-serif;padding:16px}
form{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:24px;width:100%;max-width:360px}
h1{font-size:20px;margin:0 0 4px}p{color:var(--mut);margin:0 0 16px;font-size:14px}
input{width:100%;background:var(--bg);border:1px solid #3a404b;color:var(--fg);padding:10px;border-radius:6px;font:inherit;margin-bottom:12px}
button{width:100%;background:var(--acc);color:#04191b;border:0;border-radius:8px;padding:10px;font-weight:700;cursor:pointer;font:inherit;font-weight:700}
#err{color:var(--bad);font-size:14px;min-height:20px;margin-top:10px}
</style></head><body><form id="f"><h1>Monitor de Internet</h1><p>Acesso remoto. Informe a senha definida no painel do computador.</p>
<input type="password" id="pw" placeholder="Senha de acesso remoto" autocomplete="current-password" autofocus required>
<button>Entrar</button><div id="err" role="alert"></div></form><script>
f.onsubmit=async e=>{e.preventDefault();err.textContent='';const r=await fetch('/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({password:pw.value})});
if(r.ok)location.href='/';else{err.textContent=await r.text();pw.select()}};
</script></body></html>'''


# ---------------------------------------------------------------------------
# Servidor HTTP local
# ---------------------------------------------------------------------------
TOKEN = secrets.token_urlsafe(24)
LOCAL_HOSTS = {f"127.0.0.1:{PORT}", f"localhost:{PORT}"}
ADMIN_PATHS = {"/config", "/test-notify", "/test-email", "/unifi-test"}
PROXY_HEADERS = ("X-Forwarded-For", "X-Forwarded-Host", "X-Real-Ip", "Forwarded", "Cf-Connecting-Ip",
                 "Cf-Ray", "Tailscale-User-Login", "Ngrok-Agent-Ips")
MON: Monitor | None = None


class Handler(BaseHTTPRequestHandler):
    server_version = "MonitorLink"

    def log_message(self, *args):
        pass

    def _send(self, status, body, typ="application/json", extra=None):
        b = body if isinstance(body, bytes) else body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", typ + "; charset=utf-8")
        self.send_header("Content-Length", str(len(b)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(b)

    def _redirect(self, location, cookie=None):
        self.send_response(303)
        self.send_header("Location", location)
        self.send_header("Cache-Control", "no-store")
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _cookie(self, value, max_age):
        secure = self.headers.get("X-Forwarded-Proto", "https").lower() != "http"
        return (f"{SESSION_COOKIE}={value}; Path=/; Max-Age={max_age}; HttpOnly; SameSite=Lax"
                + ("; Secure" if secure else ""))

    def _access(self):
        """'local' (este computador), 'remote' (túnel/endereço autorizado) ou None (bloqueado).
        Conferir o Host também bloqueia ataques de DNS rebinding."""
        host = (self.headers.get("Host") or "").lower()
        # Um navegador abrindo direto 127.0.0.1 nunca manda cabeçalhos de proxy. Se vierem, a requisição
        # chegou por túnel/proxy (mesmo que ele tenha reescrito o Host para 127.0.0.1) e exige senha.
        proxied = any(self.headers.get(h) for h in PROXY_HEADERS)
        if host in LOCAL_HOSTS and not proxied:
            return "local"
        c = config()
        if not (c["remote_enabled"] and c["remote_password_hash"]):
            return None
        allowed = remote_hosts(c)
        fwd = (self.headers.get("X-Forwarded-Host") or "").split(",")[0].strip().lower()
        if host.split(":")[0] in allowed or (fwd and fwd.split(":")[0] in allowed):
            return "remote"
        return None

    def do_GET(self):
        kind = self._access()
        if not kind:
            return self._send(403, "Host não permitido", "text/plain")
        u = urlparse(self.path)
        q = parse_qs(u.query)
        c = config()
        remote = kind == "remote"

        def arg(k, d=""):
            return (q.get(k) or [d])[0]

        if u.path == "/login":
            return self._send(200, LOGIN_PAGE, "text/html") if remote else self._redirect("/")
        if u.path == "/logout":
            return self._redirect("/login" if remote else "/", self._cookie("", 0))
        if remote and not session_ok(self.headers.get("Cookie"), c):
            if u.path.startswith("/api"):
                return self._send(401, '{"error":"login"}')
            return self._redirect("/login")
        admin = not remote or c["remote_allow_admin"]
        try:
            if u.path == "/":
                viewer = json.dumps({"remote": remote, "admin": admin})
                return self._send(200, PAGE.replace("__TOKEN__", TOKEN).replace("__VIEWER__", viewer), "text/html")
            if u.path == "/api":
                return self._send(200, json.dumps(api_payload(MON, remote, admin), ensure_ascii=False))
            if u.path == "/api/history":
                return self._send(200, json.dumps(history(float(arg("hours", "24")))))
            if u.path == "/report":
                return self._send(200, report_html(arg("month")), "text/html")
            m = re.fullmatch(r"/export/(events|samples|speed|unifi)\.csv", u.path)
            if m:
                name, data = export_csv(m.group(1), arg("month"))
                return self._send(200, data, "text/csv", {"Content-Disposition": f'attachment; filename="{name}"'})
        except Exception:
            logging.exception("Erro em GET %s", u.path)
            return self._send(500, '{"error":"erro interno, veja o log"}')
        self._send(404, "{}")

    def _read_json(self):
        if self.headers.get("Content-Type", "").split(";")[0].strip().lower() != "application/json":
            raise ValueError("Use application/json")
        n = int(self.headers.get("Content-Length") or 0)
        if n > 100_000:
            raise ValueError("Requisição grande demais")
        data = json.loads(self.rfile.read(n) or b"{}")
        if not isinstance(data, dict):
            raise ValueError("JSON inválido")
        return data

    def _login(self, c):
        now = time.time()
        if sum(1 for t in _login_fails if now - t < 300) >= 5:
            return self._send(429, "Muitas tentativas erradas. Aguarde 5 minutos.", "text/plain")
        try:
            data = self._read_json()
        except ValueError as e:
            return self._send(400, str(e), "text/plain")
        who = self.headers.get("Cf-Connecting-Ip") or self.headers.get("X-Forwarded-For") or "?"
        if check_password(str(data.get("password") or ""), c["remote_password_hash"]):
            logging.info("Login remoto aceito (%s)", who)
            return self._send(200, '{"ok":true}', extra={"Set-Cookie": self._cookie(new_session(c), SESSION_DAYS * 86400)})
        _login_fails.append(now)
        logging.warning("Senha de acesso remoto incorreta (%s)", who)
        time.sleep(1)
        return self._send(401, "Senha incorreta.", "text/plain")

    def do_POST(self):
        # Proteção contra sites maliciosos (CSRF): host, origem, token, tipo de conteúdo e sessão.
        kind = self._access()
        if not kind:
            return self._send(403, "Host não permitido", "text/plain")
        origin = self.headers.get("Origin")
        if origin and urlparse(origin).netloc.lower() != (self.headers.get("Host") or "").lower():
            return self._send(403, "Origem não permitida", "text/plain")
        c = config()
        remote = kind == "remote"
        if self.path == "/login" and remote:
            return self._login(c)
        if remote and not session_ok(self.headers.get("Cookie"), c):
            return self._send(401, "Sessão expirada: entre novamente.", "text/plain")
        if not secrets.compare_digest(self.headers.get("X-Token", ""), TOKEN):
            return self._send(403, "Sessão expirada: recarregue a página do painel.", "text/plain")
        if self.path in ADMIN_PATHS and remote and not c["remote_allow_admin"]:
            return self._send(403, "Pelo acesso remoto o painel é somente leitura. Altere no computador do monitor.",
                              "text/plain")
        try:
            data = self._read_json()
        except ValueError as e:
            return self._send(400, str(e), "text/plain")
        try:
            if self.path == "/config":
                err = save_config(data)
                return self._send(400, err, "text/plain") if err else self._send(200, '{"ok":true}')
            if self.path in ("/test-notify", "/test-email"):
                c = test_config(data.get("config"))
                ch = data.get("channel")
                if ch:
                    if ch not in SENDERS:
                        return self._send(400, "Canal desconhecido.", "text/plain")
                    if ch not in channels(c):
                        return self._send(400, f"{CHANNEL_NAMES[ch]}: {MISSING_HINT[ch]}.", "text/plain")
                    selected = [ch]
                else:
                    selected = channels(c)
                    if not selected:
                        return self._send(400, "Nenhum canal configurado (e-mail, Telegram ou ntfy).", "text/plain")
                body = (f"Aviso de teste do monitor ({c['isp']}), enviado em {fmt_dt(time.time())}.\n"
                        "Se você recebeu esta mensagem, os alertas de queda chegarão por este canal.")
                results = [(x, *SENDERS[x](c, "[Monitor] Teste de aviso", body)) for x in selected]
                ok = all(r[1] for r in results)
                text = "\n".join(f"{CHANNEL_NAMES[x]}: {'OK, ' if good else 'FALHOU, '}{msg}" for x, good, msg in results)
                return self._send(200 if ok else 502, text, "text/plain")
            if self.path == "/unifi-test":
                c = test_config(data.get("config"))
                try:
                    client = UniFiClient(c)
                    devs = client.devices()
                except UniFiError as e:
                    return self._send(502, f"UniFi: {e}", "text/plain")
                except Exception as e:
                    return self._send(502, f"UniFi: não consegui conectar ({_short_err(e)}).", "text/plain")
                modes = {"integration": "API key", "unifios": "UniFi OS", "classic": "controlador clássico"}
                n_ok = sum(1 for d in devs if d["cat"] == "ok")
                bad = [f"{d['name']} ({d['label']})" for d in devs if d["cat"] != "ok"]
                return self._send(200, f"UniFi conectado via {modes.get(client.mode, client.mode)}: {len(devs)} equipamento(s), "
                                       f"{n_ok} ok." + (" Com problema: " + "; ".join(bad) if bad else ""), "text/plain")
            if self.path == "/speedtest-now":
                MON.request_speedtest()
                return self._send(200, '{"ok":true}')
        except Exception:
            logging.exception("Erro em POST %s", self.path)
            return self._send(500, "Erro interno, veja o log.", "text/plain")
        self._send(404, "{}")


PAGE = r'''<!doctype html><html lang="pt-br"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Monitor de Link</title><style>
:root{color-scheme:dark;--bg:#0a1018;--card:#111b27;--line:#263547;--fg:#edf5fa;--mut:#91a4b7;--acc:#48d7c4;--ok:#4fdbad;--warn:#ffca70;--bad:#ff7185;--loc:#b5a0ff;--glow:rgba(72,215,196,.14)}
*{box-sizing:border-box}html{scroll-behavior:smooth}body{margin:0;background:radial-gradient(ellipse at 50% -15%,#183342 0,transparent 48%),linear-gradient(155deg,#0a1018,#0b121c 52%,#0b1018);color:var(--fg);font:15px/1.55 Inter,ui-sans-serif,system-ui,'Segoe UI',sans-serif;min-height:100vh}
main{max-width:1200px;margin:0 auto;padding:30px 22px 72px}h1{font-size:clamp(25px,3vw,34px);letter-spacing:-.04em;margin:0;font-weight:750}h2{font-size:16px;letter-spacing:-.01em;margin:0 0 14px;font-weight:680}
.card{background:linear-gradient(145deg,rgba(19,31,44,.96),rgba(15,25,37,.96));border:1px solid var(--line);border-radius:16px;padding:19px;margin-top:16px;box-shadow:0 12px 32px rgba(0,0,0,.16)}
.banner{display:flex;gap:20px;align-items:center;justify-content:space-between;flex-wrap:wrap;border-left:4px solid var(--mut);background:linear-gradient(115deg,rgba(21,43,55,.98),rgba(17,27,39,.98));padding:23px 24px}
.banner.ok{border-left-color:var(--ok)}.banner.bad{border-left-color:var(--bad)}.banner.local{border-left-color:var(--loc)}
.banner.warn{border-left-color:var(--warn)}.banner.dead{border-left-color:var(--bad);background:#2a1416}
#stTitle{font-size:24px;font-weight:750;letter-spacing:-.025em}.clocks{display:flex;gap:28px;text-align:right}
.clocks strong{font-size:18px;font-variant-numeric:tabular-nums}
.grid{display:grid;grid-template-columns:repeat(4,1fr);gap:13px;margin-top:16px}.grid .card{margin:0;min-height:124px;position:relative;overflow:hidden}.grid .card:after{content:'';position:absolute;width:90px;height:90px;border-radius:50%;right:-38px;bottom:-48px;background:var(--glow);filter:blur(2px);pointer-events:none}
.v{font-size:32px;font-weight:720;margin-top:7px;font-variant-numeric:tabular-nums;letter-spacing:-.04em}.muted{color:var(--mut)}.small{font-size:13px}
table{width:100%;border-collapse:collapse;font-size:14px}td,th{text-align:left;padding:7px 8px;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--mut);font-weight:500}.tw{overflow-x:auto}
.k-ok{color:var(--ok)}.k-local{color:var(--loc)}.k-bad{color:var(--bad)}.k-warn{color:var(--warn)}
button,.btn{background:var(--acc);color:#08201f;border:0;border-radius:9px;padding:10px 15px;font-weight:750;cursor:pointer;text-decoration:none;display:inline-block;font-size:14px;font-family:inherit;transition:transform .16s,filter .16s,box-shadow .16s}
button:hover,.btn:hover{filter:brightness(1.08);transform:translateY(-1px);box-shadow:0 5px 18px rgba(72,215,196,.16)}button.sec,.btn.sec{background:#142232;color:var(--fg);border:1px solid var(--line)}button.sec:hover,.btn.sec:hover{border-color:#4b6b7e;box-shadow:none}
.seg{display:flex;gap:4px}.seg button{background:transparent;color:var(--mut);border:1px solid var(--line);padding:5px 10px;font-weight:600}
.seg button.on{color:var(--fg);border-color:var(--acc)}
input,textarea,select{background:#0b1420;border:1px solid #304256;color:var(--fg);padding:10px 11px;border-radius:9px;width:100%;font:inherit;outline:none;transition:border-color .15s,box-shadow .15s}input:focus,textarea:focus,select:focus{border-color:var(--acc);box-shadow:0 0 0 3px var(--glow)}
textarea{min-height:96px;font-family:ui-monospace,Consolas,monospace;font-size:13px}
label{display:block;margin:10px 0 4px;font-size:13px;color:var(--mut)}label.chk{display:flex;gap:8px;align-items:center;color:var(--fg)}
label.chk input{width:auto}fieldset{border:1px solid var(--line);border-radius:10px;margin:14px 0 0;padding:4px 14px 14px}
legend{padding:0 6px;font-weight:600}.row{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:0 14px}
summary{cursor:pointer;font-weight:600}
.topright{display:flex;flex-direction:column;align-items:flex-end;gap:6px}
.icon-btn{display:inline-flex;align-items:center;gap:6px;background:transparent;color:var(--fg);border:1px solid var(--line);padding:7px 12px}
.icon-btn:hover,.icon-btn:focus-visible{border-color:var(--acc);color:var(--acc)}.icon-btn svg{transition:transform .4s}.icon-btn:hover svg{transform:rotate(60deg)}
#cfg{scroll-margin-top:12px}
.dev-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(210px,1fr));gap:10px}
.dev{background:#0e1925;border:1px solid var(--line);border-left:4px solid var(--ok);border-radius:12px;padding:12px 13px;min-width:0}
.dev.s-bad{border-left-color:var(--bad);background:#24151a}.dev.s-busy,.dev.s-warn{border-left-color:var(--warn)}
.dev-top{display:flex;align-items:center;gap:8px}.dev-ico{color:var(--mut);display:inline-flex;flex:none}
.dev-ico svg{width:18px;height:18px;fill:none;stroke:currentColor;stroke-width:2;stroke-linecap:round}
.dev-name{font-weight:600;flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.dot{width:9px;height:9px;border-radius:50%;background:var(--ok);flex:none}.s-bad .dot{background:var(--bad);animation:pulse 1.4s infinite}
.s-busy .dot,.s-warn .dot{background:var(--warn)}@keyframes pulse{50%{opacity:.25}}
.dev-state{font-size:13px;margin-top:4px;color:var(--ok)}.s-bad .dev-state{color:var(--bad);font-weight:700}
.s-busy .dev-state,.s-warn .dev-state{color:var(--warn)}
.dev-meta{font-size:12px;color:var(--mut);margin-top:2px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.dev-meta.wrap{white-space:normal}.dev-badge{display:inline-block;margin-top:6px;font-size:11px;color:var(--warn);border:1px solid #5a4a22;border-radius:99px;padding:1px 8px}
.pill{display:inline-block;padding:2px 9px;border-radius:99px;font-size:12px;font-weight:600;border:1px solid var(--line);margin-left:4px}
.pill.ok{color:var(--ok)}.pill.bad{color:var(--bad);border-color:#5a2a2e}.pill.warn{color:var(--warn)}
@media (prefers-reduced-motion:reduce){.s-bad .dot{animation:none}}.testrow{margin:12px 0 0}button:disabled{opacity:.6;cursor:wait}
@media(max-width:520px){.icon-btn span{display:none}.topright{flex-direction:row-reverse;align-items:center;justify-content:space-between;width:100%}}#chart svg{width:100%;height:auto;display:block}
.legend{display:flex;gap:14px;flex-wrap:wrap;font-size:12px;color:var(--mut);margin-top:6px}
.legend i{display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:4px;vertical-align:-1px}
.toast{position:fixed;bottom:18px;left:50%;transform:translateX(-50%);background:#172535;border:1px solid #3b5369;padding:12px 18px;border-radius:11px;display:none;max-width:90vw;white-space:pre-wrap;z-index:9;box-shadow:0 16px 45px rgba(0,0,0,.38)}
table{border-spacing:0}th{font-size:12px;text-transform:uppercase;letter-spacing:.07em}tbody tr:hover{background:rgba(72,215,196,.035)}td,th{padding:10px 9px}fieldset{border-color:#2d4053;border-radius:12px}legend{color:#c8d7e4}summary:hover{color:var(--acc)}
.dashnav{position:sticky;top:0;z-index:8;display:flex;gap:7px;overflow-x:auto;padding:10px 0;margin:14px 0 3px;background:linear-gradient(180deg,rgba(10,16,24,.97),rgba(10,16,24,.88));backdrop-filter:blur(14px);scrollbar-width:thin}
.dashnav a{flex:none;text-decoration:none;color:var(--mut);font-size:13px;font-weight:650;padding:8px 12px;border:1px solid transparent;border-radius:9px;transition:.15s}
.dashnav a:hover,.dashnav a:focus-visible,.dashnav a.active{color:var(--acc);border-color:#2b5b60;background:rgba(72,215,196,.07);outline:none}.dashnav .navbrand{color:var(--fg);font-weight:800;letter-spacing:-.02em;padding:8px 12px}.dashnav .navbrand:first-letter{color:var(--acc)}
section[id],details[id]{scroll-margin-top:70px}
.page-hidden{display:none!important}.page-enter{animation:pageIn .22s ease both}@keyframes pageIn{from{opacity:.55;transform:translateY(5px)}to{opacity:1;transform:none}}
@media(max-width:760px){main{padding:20px 14px 52px}.grid{grid-template-columns:1fr 1fr;gap:10px}.v{font-size:27px}.card{padding:15px}.clocks{gap:18px;text-align:left}}
/* Visão geral compacta: situação, números, gráfico e destinos na mesma tela, sem rolar */
.banner{padding:14px 20px;margin-top:12px}#stTitle{font-size:20px}.clocks strong{font-size:16px}
.grid{gap:10px;margin-top:12px}.grid .card{min-height:0;padding:12px 14px}.grid .card:after{width:56px;height:56px;right:-26px;bottom:-32px}
.v{font-size:24px;margin-top:2px}.grid .small{font-size:12px}
@media(min-width:1180px){.grid{grid-template-columns:repeat(8,minmax(0,1fr))}.grid .v{font-size:22px}}
.ov-split{display:grid;grid-template-columns:minmax(0,1.55fr) minmax(0,1fr);gap:12px;margin-top:12px;align-items:stretch}
.ov-split>.card{margin:0;padding:14px 16px}.ov-split h2{font-size:15px;margin-bottom:8px}
#historico .seg{flex-wrap:wrap}#historico .seg button{padding:3px 8px;font-size:12px}#historico .legend{gap:4px 10px;font-size:11px}
#destinos table{font-size:13px;table-layout:fixed}#destinos td,#destinos th{padding:6px 5px}#destinos th{font-size:10.5px;letter-spacing:.04em}
#destinos th:nth-child(1){width:35%}#destinos th:nth-child(2){width:16%}#destinos th:nth-child(3){width:13%}#destinos th:nth-child(4){width:15%}#destinos td{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}#destinos td:last-child{white-space:normal}
#destinos .tw{overflow-x:visible}#unifiCard{margin-top:12px}
main{padding-top:14px}h1{font-size:clamp(22px,2.4vw,28px)}.dashnav{margin:8px 0 0;padding:6px 0}.dashnav a{padding:6px 11px}
@media(max-width:980px){.ov-split{grid-template-columns:1fr}}
</style></head><body><main>
<div id="topo" style="display:flex;justify-content:space-between;align-items:end;gap:10px;flex-wrap:wrap">
<div><h1>Monitor de Internet</h1><div class="muted small" id="sub">Painel local</div></div>
<div class="topright"><button type="button" class="icon-btn" id="gear" title="Configurações e avisos" aria-label="Abrir configurações e avisos">
<svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06A1.65 1.65 0 0 0 4.68 15a1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06A1.65 1.65 0 0 0 9 4.68a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06A1.65 1.65 0 0 0 19.4 9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/></svg>
<span>Configurações</span></button><div id="viewerBar" class="small" style="display:none"></div><div class="muted small" id="updated"></div></div></div>

<nav class="dashnav" aria-label="Navegação do painel">
<a class="navbrand" href="#overview" data-page="overview">● Visão geral</a>
<a href="#events" data-page="events">Ocorrências</a><a href="#reports" data-page="reports">Relatórios</a><a href="#settings" data-page="settings">Configurações</a>
</nav>

<section class="card banner" id="banner" data-page-view="overview"><div><div id="stTitle">Iniciando…</div><div id="stReason" class="muted"></div>
<div id="stBlame" class="small" style="margin-top:4px"></div></div>
<div class="clocks"><div><div class="muted small">Próxima verificação</div><strong id="checkClock">--:--</strong></div>
<div><div class="muted small">Próximo speed test</div><strong id="speedClock">--:--</strong></div></div></section>

<div class="grid" id="visao-geral" data-page-view="overview">
<div class="card"><div class="muted small">Latência (mediana)</div><div id="lat" class="v">—</div><div class="muted small">ms</div></div>
<div class="card"><div class="muted small">Perda de pacotes</div><div id="loss" class="v">—</div><div class="muted small">%</div></div>
<div class="card"><div class="muted small">Jitter</div><div id="jit" class="v">—</div><div class="muted small">ms</div></div>
<div class="card"><div class="muted small">Roteador (rede local)</div><div id="gw" class="v">—</div><div class="muted small" id="gwSub">ms</div></div>
<div class="card"><div class="muted small">Download</div><div id="down" class="v">—</div><div class="muted small" id="downSub">Mbps</div></div>
<div class="card"><div class="muted small">Upload</div><div id="up" class="v">—</div><div class="muted small" id="upSub">Mbps</div></div>
<div class="card"><div class="muted small">Disponibilidade · 24h</div><div id="avail" class="v">—</div><div class="muted small" id="availSub">%</div></div>
<div class="card"><div class="muted small">Ocorrências · 24h</div><div id="ev24" class="v">—</div><div class="muted small" id="ev24Sub">registradas</div></div>
</div>

<div class="ov-split" data-page-view="overview">
<section class="card" id="historico"><div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:8px">
<h2 style="margin:0">Histórico</h2><div class="seg" id="range"><button data-h="0.0833334">5m</button><button data-h="0.25">15m</button>
<button data-h="0.5">30m</button><button data-h="1">1h</button><button data-h="6">6h</button>
<button data-h="24" class="on">24h</button><button data-h="168">7d</button><button data-h="720">30d</button></div></div>
<div id="chart" class="muted small">Carregando…</div>
<div class="legend"><span><i style="background:var(--acc)"></i>Latência</span><span title="barra cheia = 100%"><i style="background:var(--bad);opacity:.6"></i>Perda</span><span><i style="background:var(--warn)"></i>Limite</span><span><i style="background:var(--bad);opacity:.25"></i>Operadora</span><span><i style="background:var(--loc);opacity:.35"></i>Rede local</span><span><i style="background:#777;opacity:.4"></i>Sem medições</span></div></section>

<section class="card" id="destinos"><h2>Destinos testados agora <span class="muted small" style="font-weight:500">em paralelo</span></h2><div class="tw"><table><thead><tr><th>Destino</th><th title="latência média em milissegundos">Lat. ms</th>
<th>Perda</th><th title="milissegundos">Jitter ms</th><th>Situação</th></tr></thead><tbody id="targets"></tbody></table></div>
<div class="muted small" id="targetsNote" style="margin-top:6px"></div></section>
</div>

<section class="card" id="unifiCard" data-page-view="overview" style="display:none"><div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:12px">
<h2 style="margin:0">Equipamentos UniFi</h2><div class="small" id="unifiSum"></div></div>
<div class="dev-grid" id="unifiGrid"></div>
<details style="margin-top:12px"><summary class="small">Ocorrências UniFi recentes</summary><div class="tw"><table><thead><tr><th>Início</th><th>Fim</th><th>Duração</th><th>Equipamento</th><th>Estado</th></tr></thead>
<tbody id="unifiEv"></tbody></table></div></details></section>


<section class="card" id="ocorrencias" data-page-view="events"><h2>Ocorrências recentes</h2><div class="tw"><table><thead><tr><th>Início</th><th>Fim</th><th>Duração</th>
<th>Tipo</th><th>Motivo</th></tr></thead><tbody id="rows"></tbody></table></div></section>

<section class="card" id="relatorio" data-page-view="reports"><h2>Relatórios e exportações</h2>
<p class="muted small" style="margin-top:0">Relatório mensal com disponibilidade, quedas, velocidade × plano e metodologia. Abra e use “Imprimir / salvar em PDF” para anexar ao protocolo.</p>
<div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center"><input type="month" id="month" style="width:auto">
<a class="btn" id="repLink" target="_blank" rel="noopener">Abrir relatório</a><a class="btn sec" id="csvEv">CSV ocorrências</a>
<a class="btn sec" id="csvSm">CSV medições</a><a class="btn sec" id="csvSp">CSV velocidade</a><a class="btn sec" id="csvUf">CSV UniFi</a>
<button class="sec" id="speedNow" type="button">Rodar speed test agora</button></div>
<div class="small" id="outbox" style="margin-top:12px"></div></section>

<details class="card" id="cfg" data-page-view="settings"><summary>Configurações e avisos</summary><form id="form">
<fieldset><legend>Link</legend><div class="row">
<div><label>Nome do link / provedor</label><input name="isp"></div>
<div><label>Download contratado (Mbps)</label><input name="plan_download_mbps" type="number" min="0"></div>
<div><label>Upload contratado (Mbps)</label><input name="plan_upload_mbps" type="number" min="0"></div></div></fieldset>

<fieldset><legend>Destinos de teste (simultâneos)</legend><div class="row">
<div><label>Destinos TCP, um por linha (host:porta). Prefira IPs de redes diferentes.</label><textarea name="targets"></textarea></div>
<div><label>Nomes para testar DNS, um por linha</label><textarea name="dns_names"></textarea>
<label>Roteador (gateway): “auto”, um IP, ou vazio para não testar</label><input name="gateway"></div></div></fieldset>

<fieldset><legend>Critérios de oscilação</legend><div class="row">
<div><label>Intervalo entre ciclos (s)</label><input name="interval_seconds" type="number" min="10"></div>
<div><label>Medições por destino em cada ciclo</label><input name="burst_count" type="number" min="1" max="20"></div>
<div><label>Tempo limite por medição (ms)</label><input name="probe_timeout_ms" type="number"></div>
<div><label>Limite de latência (ms)</label><input name="latency_limit_ms" type="number"></div>
<div><label>Limite de perda de pacotes (%)</label><input name="loss_limit_pct" type="number"></div>
<div><label>Limite de jitter (ms, 0 = ignorar)</label><input name="jitter_limit_ms" type="number"></div>
<div><label>Latência máxima do roteador (ms)</label><input name="gateway_limit_ms" type="number"></div>
<div><label>Abrir ocorrência com N ciclos ruins…</label><input name="loss_alert_count" type="number" min="1"></div>
<div><label>…dentro de uma janela de M ciclos</label><input name="alert_window" type="number" min="1"></div>
<div><label>Encerrar após N ciclos bons seguidos</label><input name="recovery_count" type="number" min="1"></div></div></fieldset>

<fieldset><legend>Teste de velocidade</legend><div class="row">
<div><label>Método</label><select name="speed_method"><option value="auto">Automático (Ookla se instalado, senão Cloudflare)</option>
<option value="cloudflare">Cloudflare</option><option value="ookla">Ookla CLI (speedtest.exe)</option><option value="off">Desligado</option></select></div>
<div><label>Intervalo entre testes (min)</label><input name="speedtest_minutes" type="number" min="5"></div>
<div><label>Duração de cada sentido (s, Cloudflare)</label><input name="speedtest_seconds" type="number" min="3" max="30"></div>
<div><label>Mínimo instantâneo (% do plano)</label><input name="speed_instant_pct" type="number"></div>
<div><label>Referência da média mensal (% do plano)</label><input name="speed_average_pct" type="number"></div>
<div><label>Avisar após N testes abaixo do mínimo</label><input name="speed_alert_count" type="number" min="1"></div></div>
<p class="muted small">Cada teste consome dados (em links rápidos, centenas de MB). Durante o teste, a latência medida é desconsiderada.</p></fieldset>

<fieldset><legend>E-mail</legend><div class="row">
<div><label>Servidor SMTP</label><input name="smtp_host" placeholder="smtp.gmail.com"></div>
<div><label>Porta</label><input name="smtp_port" type="number"></div>
<div><label>Usuário SMTP</label><input name="smtp_user"></div>
<div><label>Senha SMTP</label><input name="smtp_password" type="password" autocomplete="new-password">
<label class="chk"><input type="checkbox" name="clear_smtp_password"> apagar senha salva</label></div>
<div><label>E-mail remetente</label><input name="email_from" type="email"></div>
<div><label>Destinatários, um por linha</label><textarea name="email_to" style="min-height:60px"></textarea></div></div>
<label class="chk"><input name="smtp_ssl" type="checkbox"> Usar SSL direto (porta 465)</label>
<p class="testrow"><button type="button" class="sec test" data-ch="email">Testar e-mail</button></p></fieldset>

<fieldset><legend>Telegram</legend><div class="row">
<div><label>Token do bot (criado no @BotFather)</label><input name="telegram_token" type="password" autocomplete="new-password">
<label class="chk"><input type="checkbox" name="clear_telegram_token"> apagar token salvo</label></div>
<div><label>Chat ID</label><input name="telegram_chat_id"></div></div>
<p class="muted small">Mande qualquer mensagem para o seu bot antes de testar; sem isso o Telegram não deixa o bot falar com você.</p>
<p class="testrow"><button type="button" class="sec test" data-ch="telegram">Testar Telegram</button></p></fieldset>

<fieldset><legend>ntfy (notificação no celular)</legend><div class="row">
<div><label>URL do tópico (ex.: https://ntfy.sh/meu-topico-secreto)</label><input name="ntfy_url"></div></div>
<p class="muted small">Instale o app ntfy, assine o mesmo tópico e use um nome difícil de adivinhar: qualquer pessoa que souber o nome lê os avisos.</p>
<p class="testrow"><button type="button" class="sec test" data-ch="ntfy">Testar ntfy</button></p></fieldset>

<fieldset><legend>UniFi (APs, switches e gateway da rede)</legend>
<p class="muted small" style="margin-top:6px">Consulta o controlador UniFi e avisa quando um equipamento fica desconectado, isolado, sem resposta ou travado.
Use uma <b>API key</b> (UniFi Network 9+: Configurações → Control Plane → Integrações) ou crie uma <b>conta local</b> só de visualização, sem verificação em duas etapas.</p>
<label class="chk"><input type="checkbox" name="unifi_enabled"> Monitorar equipamentos UniFi</label>
<div class="row">
<div><label>Endereço do controlador</label><input name="unifi_url" placeholder="https://192.168.1.1  ou  https://IP:8443"></div>
<div><label>Site</label><input name="unifi_site" placeholder="default"></div>
<div><label>API key (opcional)</label><input name="unifi_api_key" type="password" autocomplete="new-password">
<label class="chk"><input type="checkbox" name="clear_unifi_api_key"> apagar API key salva</label></div>
<div><label>Usuário (se não usar API key)</label><input name="unifi_user" autocomplete="off"></div>
<div><label>Senha</label><input name="unifi_password" type="password" autocomplete="new-password">
<label class="chk"><input type="checkbox" name="clear_unifi_password"> apagar senha salva</label></div>
<div><label>Consultar a cada (s)</label><input name="unifi_interval" type="number" min="20"></div>
<div><label>Avisar após N leituras com falha</label><input name="unifi_alert_polls" type="number" min="1"></div></div>
<label class="chk"><input type="checkbox" name="unifi_verify_tls"> Verificar certificado HTTPS (deixe desmarcado se o controlador usa certificado próprio)</label>
<p class="testrow"><button type="button" class="sec" id="unifiTest">Testar conexão UniFi</button></p></fieldset>

<fieldset id="remoteBox"><legend>Acesso remoto (de qualquer lugar)</legend>
<p class="muted small" style="margin-top:6px">Gera um endereço https para abrir este painel pelo celular ou outro computador. Sempre pede senha.
Só funciona enquanto o computador e a internet estiverem ligados: durante uma queda, os avisos (e-mail/Telegram/ntfy) é que chegam até você.</p>
<label class="chk"><input type="checkbox" name="remote_enabled"> Ligar acesso remoto</label>
<div class="row">
<div><label>Como expor o painel</label><select name="remote_mode">
<option value="cloudflare">Túnel grátis da Cloudflare (automático, sem conta)</option>
<option value="custom">Endereço próprio (Tailscale, ngrok, túnel nomeado)</option></select></div>
<div><label>Senha de acesso remoto (mín. 8 caracteres)</label><input name="remote_password" type="password" autocomplete="new-password" minlength="8"></div>
<div><label>Endereços próprios aceitos, um por linha (só no modo “endereço próprio”)</label>
<textarea name="remote_hosts" style="min-height:60px" placeholder="meu-pc.tail1234.ts.net"></textarea></div></div>
<label class="chk"><input type="checkbox" name="remote_allow_admin"> Permitir alterar configurações pelo acesso remoto (não recomendado)</label>
<div id="remoteStatus" class="small" style="margin-top:10px"></div></fieldset>

<fieldset><legend>Dados</legend><div class="row"><div><label>Guardar medições por (dias)</label><input name="retention_days" type="number" min="7"></div></div>
<p class="muted small" id="secretNote"></p></fieldset>
<p style="display:flex;gap:8px;flex-wrap:wrap"><button>Salvar configurações</button><button type="button" class="sec test" data-ch="">Testar todos os canais</button></p>
</form></details>
<div class="toast" id="toast" role="status"></div>
</main><script>
const TOKEN="__TOKEN__",VIEWER=__VIEWER__;const $=id=>document.getElementById(id);
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const num=(v,d=1)=>v==null?'—':Number(v).toLocaleString('pt-BR',{maximumFractionDigits:d});
const KCLS={ok:'k-ok',local:'k-local',latencia:'k-warn',jitter:'k-warn',perda:'k-bad',dns:'k-bad',rota:'k-bad',queda:'k-bad'};
const KCOL={local:'#a78bfa',latencia:'#f5b84a',jitter:'#f5b84a',perda:'#ff6b6b',dns:'#ff6b6b',rota:'#ff6b6b',queda:'#ff3b3b'};
let D=null,skew=0,hours=24;
function toast(m){const t=$('toast');t.textContent=m;t.style.display='block';clearTimeout(t._h);t._h=setTimeout(()=>t.style.display='none',7000)}
function dur(s){s=Math.max(0,Math.round(s));const h=Math.floor(s/3600),m=Math.floor(s%3600/60),x=s%60;if(h>=24)return `${Math.floor(h/24)}d ${h%24}h`;return h?`${h}h${String(m).padStart(2,'0')}min`:m?`${m}min${String(x).padStart(2,'0')}s`:`${x}s`}
function clk(t){if(!t)return '--:--';const n=Math.max(0,Math.round(t-(Date.now()/1000+skew)));return String(Math.floor(n/60)).padStart(2,'0')+':'+String(n%60).padStart(2,'0')}
function dt(t){return t?new Date(t*1000).toLocaleString('pt-BR'):'—'}
function post(u,b){return fetch(u,{method:'POST',headers:{'Content-Type':'application/json','X-Token':TOKEN},body:JSON.stringify(b||{})})}
function banner(cls,t,r,b){$('banner').className='card banner '+cls;$('stTitle').textContent=t;$('stReason').textContent=r||'';$('stBlame').textContent=b||''}
setInterval(()=>{if(!D)return;$('checkClock').textContent=D.monitor.alive&&D.monitor.next_check_t<=Date.now()/1000+skew?'medindo…':clk(D.monitor.next_check_t);$('speedClock').textContent=D.monitor.speed_running?'rodando…':clk(D.monitor.next_speed_t)},1000);

function tstatus(t){if(t.recv===0)return `<span class="k-bad">sem resposta</span>${t.error?' <span class="muted small">'+esc(t.error)+'</span>':''}`;
 if(t.loss>0)return `<span class="k-warn">perda parcial</span>`;return '<span class="k-ok">ok</span>'}
function trow(t,label){const n=label||t.name;return `<tr><td title="${esc(n)}">${esc(n)}</td><td title="mín ${num(t.min)} · máx ${num(t.max)} ms">${num(t.avg)}</td><td>${num(t.loss)}%</td><td>${num(t.jitter)}</td><td>${tstatus(t)}</td></tr>`}

async function refresh(){
 let x;try{const rr=await fetch('/api');if(rr.status===401){location.href='/login';return}x=await rr.json()}catch(e){banner('dead','Painel sem conexão com o monitor','O programa pode ter sido fechado.','');return}
 D=x;skew=x.now-Date.now()/1000;const c=x.config,cur=x.current,m=x.monitor;
 $('sub').textContent=`${c.isp} · ${c.targets.length} destinos a cada ${c.interval_seconds}s`;$('updated').textContent='Atualizado '+new Date().toLocaleTimeString('pt-BR');
 if(!m.alive)banner('dead','MONITOR PARADO',m.last_cycle_t?`Última medição em ${dt(m.last_cycle_t)}. Nada está sendo registrado.`:'Nenhuma medição ainda.','Verifique se o programa está em execução e veja o arquivo monitor.log.');
 else if(!cur)banner('','Aguardando a primeira medição…','','');
 else{let cls=cur.kind==='ok'?'ok':cur.kind==='local'?'local':['latencia','jitter'].includes(cur.kind)?'warn':'bad',title=cur.label,reason=cur.reason;
  if(cur.skipped&&!['queda','local'].includes(cur.kind)){cls='warn';title='Speed test em andamento';reason='A latência medida agora é desconsiderada.'}
  if(x.open_event){title+=` · ocorrência aberta há ${dur(x.now-x.open_event.start_t)}`;if(cur.kind==='ok')title='Recuperando'+title.slice(cur.label.length)}
  banner(cls,title,reason||`Medido às ${new Date(cur.t*1000).toLocaleTimeString('pt-BR')}`,cur.blame_text)}
 $('lat').textContent=num(cur?.latency);$('loss').textContent=num(cur?.loss);$('jit').textContent=num(cur?.jitter);
 const g=cur?.gw;$('gw').textContent=g?(g.recv?num(g.avg):'falha'):'—';$('gwSub').textContent=g?`ms · perda ${num(g.loss)}%`:'não testado';
 const s=x.last_speed;
 const speedCard=(id,key,ok,plan)=>{let v=s?.[key],when=s?.t,failed=s&&v==null;if(failed&&ok){v=ok.value;when=ok.t}
  const wd=when?new Date(when*1000):null,hoje=wd&&wd.toDateString()===new Date().toDateString();const hm=wd?wd.toLocaleString('pt-BR',hoje?{hour:'2-digit',minute:'2-digit'}:{day:'2-digit',month:'2-digit',hour:'2-digit',minute:'2-digit'}):'';
  const why=s?.error?(/429/.test(s.error)?'Cloudflare limitou o teste':'último teste falhou'):'';
  $(id).textContent=num(v);let t=v==null?(failed?why:'Mbps'):`Mbps${plan?` · ${num(v/plan*100,0)}% do plano`:''} · ${hm}`;
  if(failed&&v!=null)t+=` · ${why}`;$(id+'Sub').textContent=t;$(id+'Sub').title=s?.error||''};
 speedCard('down','download',x.last_down_ok,c.plan_download_mbps);speedCard('up','upload',x.last_up_ok,c.plan_upload_mbps);
 const st=x.stats24||{};$('avail').textContent=st.availability==null?'—':num(st.availability,2);
 $('availSub').textContent=`% · fora do ar ${dur(st.outage||0)}`;$('ev24').textContent=st.events??'—';$('ev24Sub').textContent=`degradado ${dur(st.degraded||0)}`;
 let tr='';if(cur){if(cur.gw)tr+=trow(cur.gw);for(const t of cur.targets)tr+=trow(t);
  if(cur.dns){const ok=cur.dns.filter(d=>d.ms!=null),bad=cur.dns.filter(d=>d.ms==null),ms=ok.map(d=>d.ms);const tip=cur.dns.map(d=>d.name+': '+(d.ms!=null?num(d.ms,0)+' ms':'falhou')).join(' · ');tr+=`<tr><td>DNS</td><td colspan="4" title="${esc(tip)}" style="white-space:normal">`+(bad.length?`<span class="k-bad">falhou: ${bad.map(d=>esc(d.name)).join(', ')}</span>`+(ok.length?` · ${ok.length} ok`:''):`<span class="k-ok">ok</span> <span class="muted">${ok.length} nomes · ${num(Math.min(...ms),0)}–${num(Math.max(...ms),0)} ms</span>`)+`</td></tr>`}}
 $('targets').innerHTML=tr||'<tr><td colspan="6" class="muted">Aguardando medições</td></tr>';
 $('targetsNote').textContent=cur?([...(cur.notes||[]),cur.gw&&!cur.gw_trusted?'O roteador ainda não respondeu a ping nesta sessão; falhas não poderão ser atribuídas à rede local.':''].filter(Boolean).join(' · ')):'';
 $('rows').innerHTML=x.events.map(e=>`<tr><td>${dt(e.start_t)}</td><td>${e.end_t?dt(e.end_t):'<b class="k-bad">em andamento</b>'}</td><td>${dur((e.end_t||x.now)-e.start_t)}</td><td class="${KCLS[e.kind]||'k-bad'}">${esc(e.label)}</td><td>${esc(e.reason)}${e.note?` <span class="muted small">(${esc(e.note)})</span>`:''}</td></tr>`).join('')||'<tr><td colspan="5" class="muted">Nenhuma ocorrência registrada</td></tr>';
 const o=x.outbox;$('outbox').innerHTML=(o.channels.length?`Canais de aviso ativos: <b>${o.channels.join(', ')}</b>.`:'<span class="k-warn">Nenhum canal de aviso configurado: abra “Configurações e avisos”.</span>')+
  (o.pending?` <span class="k-warn">${o.pending} aviso(s) na fila aguardando envio.</span>`:'')+(o.pending&&o.last_error?` <span class="muted">Último erro: ${esc(o.last_error.last_error)}</span>`:'');
 remoteUI(x);unifiUI(x);$('secretNote').textContent=x.keyring?'Senhas e tokens ficam guardados no cofre de credenciais do sistema (não no config.json).':'Senhas e tokens ficam no config.json desta pasta de dados: não compartilhe esse arquivo.';
 const form=$('form');if(!form.dataset.loaded&&!form.contains(document.activeElement)){for(const el of form.elements){if(!el.name)continue;const v=c[el.name];
   if(el.type==='checkbox')el.checked=!!v;else if(['targets','dns_names','remote_hosts'].includes(el.name))el.value=(v||[]).join('\n');
   else if(el.name==='email_to')el.value=String(v||'').split(/\s*,\s*/).filter(Boolean).join('\n');
   else if(el.type==='password'){el.value='';el.placeholder=c['has_'+el.name]?'•••••• salva (deixe vazio para manter)':''}else if(v!==undefined)el.value=v}
  form.dataset.loaded='1'}
}
async function loadChart(){try{drawChart(await(await fetch('/api/history?hours='+hours)).json())}catch(e){$('chart').textContent='Falha ao carregar histórico.'}}
let lastHist=null,rsz=null;addEventListener('resize',()=>{clearTimeout(rsz);rsz=setTimeout(()=>lastHist&&drawChart(lastHist),150)});
function drawChart(h){lastHist=h;const W=Math.max(320,Math.round($('chart').clientWidth||1000)),H=Math.max(170,Math.min(230,Math.round(W*.36))),L=40,R=10,T=10,B=26,pw=W-L-R,ph=H-T-B,t0=h.start,t1=h.end,x=t=>L+(t-t0)/(t1-t0)*pw;
 const lim=h.latency_limit;let mx=Math.max(lim*1.25,...h.points.map(p=>p.lat||0));mx=Math.min(mx,lim*4);const y=v=>T+ph-(Math.min(v,mx)/mx)*ph;
 let s=`<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="Gráfico de latência e perda de pacotes">`;
 for(let i=0;i<=4;i++){const v=mx*i/4,yy=y(v);s+=`<line x1="${L}" x2="${W-R}" y1="${yy}" y2="${yy}" stroke="#2a2f38"/><text x="${L-6}" y="${yy+4}" fill="#9aa1ab" font-size="11" text-anchor="end">${Math.round(v)}</text>`}
 for(const g of h.gaps){const a=x(Math.max(g.start_t,t0)),b=x(Math.min(g.end_t,t1));s+=`<rect x="${a}" y="${T}" width="${Math.max(1,b-a)}" height="${ph}" fill="#777" opacity=".3"><title>Sem medições: ${esc(g.reason)}</title></rect>`}
 for(const e of h.events){const a=x(Math.max(e.start_t,t0)),b=x(Math.min(e.end_t||t1,t1));s+=`<rect x="${a}" y="${T}" width="${Math.max(2,b-a)}" height="${ph}" fill="${KCOL[e.kind]||'#ff6b6b'}" opacity="${e.kind==='local'?.3:.2}"><title>${esc(e.label)} · ${dt(e.start_t)}: ${esc(e.reason)}</title></rect>`}
 const bw=Math.max(1.5,pw*h.bucket/(t1-t0));for(const p of h.points){if(p.loss>0){const hh=Math.max(2,p.loss/100*ph);s+=`<rect x="${x(p.t)}" y="${T+ph-hh}" width="${bw}" height="${hh}" fill="#ff6b6b" opacity=".6"><title>${dt(p.t)} · perda ${num(p.loss)}%</title></rect>`}}
 s+=`<line x1="${L}" x2="${W-R}" y1="${y(lim)}" y2="${y(lim)}" stroke="#f5b84a" stroke-dasharray="5 4"/>`;
 let d='',prev=null;for(const p of h.points){if(p.lat==null){prev=null;continue}d+=`${prev!=null&&p.t-prev<=h.bucket*2.5?'L':'M'}${x(p.t+h.bucket/2).toFixed(1)},${y(p.lat).toFixed(1)}`;prev=p.t}
 s+=`<path d="${d}" fill="none" stroke="#16b8c4" stroke-width="1.6" stroke-linejoin="round"/>`;
 if(h.points.length<=80)for(const p of h.points){if(p.lat==null)continue;s+=`<circle cx="${x(p.t+h.bucket/2).toFixed(1)}" cy="${y(p.lat).toFixed(1)}" r="3.5" fill="#16b8c4"><title>${dt(p.t)} · ${num(p.lat)} ms · perda ${num(p.loss)}%</title></circle>`}
 for(let i=0;i<=5;i++){const t=t0+(t1-t0)*i/5,dd=new Date(t*1000),lab=hours<=24?dd.toLocaleTimeString('pt-BR',{hour:'2-digit',minute:'2-digit'}):dd.toLocaleDateString('pt-BR',{day:'2-digit',month:'2-digit'})+(hours<=168?' '+dd.toLocaleTimeString('pt-BR',{hour:'2-digit'})+'h':'');
  s+=`<text x="${x(t)}" y="${H-8}" fill="#9aa1ab" font-size="11" text-anchor="${i==0?'start':i==5?'end':'middle'}">${lab}</text>`}
 if(!h.points.length)s+=`<text x="${W/2}" y="${H/2}" fill="#9aa1ab" font-size="13" text-anchor="middle">Sem medições neste período</text>`;
 $('chart').innerHTML=s+'</svg>'}
function setRange(b,save){hours=+b.dataset.h;document.querySelectorAll('#range button').forEach(z=>z.classList.toggle('on',z===b));
 if(save)try{localStorage.setItem('range',b.dataset.h)}catch(e){}loadChart()}
for(const b of document.querySelectorAll('#range button'))b.onclick=()=>setRange(b,true);
try{const sv=localStorage.getItem('range'),b=sv&&document.querySelector(`#range button[data-h="${sv}"]`);if(b){hours=+sv;document.querySelectorAll('#range button').forEach(z=>z.classList.toggle('on',z===b))}}catch(e){}
function links(){const mo=$('month').value;$('repLink').href='/report?month='+mo;$('csvEv').href='/export/events.csv?month='+mo;$('csvSm').href='/export/samples.csv?month='+mo;$('csvSp').href='/export/speed.csv?month='+mo;$('csvUf').href='/export/unifi.csv?month='+mo}
{const n=new Date();$('month').value=`${n.getFullYear()}-${String(n.getMonth()+1).padStart(2,'0')}`;$('month').onchange=links;links()}
function formData(){const o={};for(const el of $('form').elements){if(!el.name)continue;
  if(el.type==='checkbox')o[el.name]=el.checked;else if(el.type==='number'){if(el.value!=='')o[el.name]=Number(el.value)}
  else if(['targets','dns_names','remote_hosts'].includes(el.name))o[el.name]=el.value.split(/\n+/).map(s=>s.trim()).filter(Boolean);
  else if(el.name==='email_to')o[el.name]=el.value.split(/[\n,;]+/).map(s=>s.trim()).filter(Boolean).join(', ');else o[el.name]=el.value}return o}
$('form').onsubmit=async e=>{e.preventDefault();
 const r=await post('/config',formData());toast(r.ok?'Configurações salvas.':'Erro ao salvar: '+await r.text());if(r.ok){e.target.dataset.loaded='';document.activeElement.blur();refresh();loadChart()}};
for(const b of document.querySelectorAll('button.test'))b.onclick=async()=>{const old=b.textContent;b.disabled=true;b.textContent='Enviando…';
 try{const r=await post('/test-notify',{channel:b.dataset.ch,config:formData()});toast((r.ok?'':'⚠ ')+await r.text())}catch(e){toast('Falha ao falar com o monitor.')}
 finally{b.disabled=false;b.textContent=old}};
$('speedNow').onclick=async()=>{const r=await post('/speedtest-now');toast(r.ok?'Speed test agendado para agora.':await r.text())};
function setPage(page){if(page==='settings'&&VIEWER.remote&&!VIEWER.admin)page='overview';
 const jump={history:'historico',targets:'destinos'}[page];if(jump)page='overview';
 document.querySelectorAll('[data-page-view]').forEach(el=>{const active=el.dataset.pageView===page;el.classList.toggle('page-hidden',!active);if(active){el.classList.remove('page-enter');void el.offsetWidth;el.classList.add('page-enter')}});
 document.querySelectorAll('.dashnav a[data-page]').forEach(a=>{const active=a.dataset.page===page;a.classList.toggle('active',active);if(active)a.setAttribute('aria-current','page');else a.removeAttribute('aria-current')});
 if(page==='settings')$('cfg').open=true;history.replaceState(null,'','#'+page);
 if(jump)requestAnimationFrame(()=>$(jump).scrollIntoView({behavior:'smooth',block:'start'}));
 if(page==='overview'&&lastHist)requestAnimationFrame(()=>drawChart(lastHist))}
document.querySelectorAll('.dashnav a[data-page]').forEach(a=>a.onclick=e=>{e.preventDefault();setPage(a.dataset.page)});
function openConfig(){setPage('settings');const d=$('cfg');d.open=true;d.scrollIntoView({behavior:'smooth',block:'start'});setTimeout(()=>$('form').elements[0].focus({preventScroll:true}),400)}
$('gear').onclick=openConfig;
const DEVICO={'Access point':'<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="2.5"/></svg>',
 'Switch':'<svg viewBox="0 0 24 24"><rect x="2" y="7" width="20" height="10" rx="2"/><path d="M6 12h1M9.5 12h1M13 12h1M16.5 12h1"/></svg>',
 'Gateway':'<svg viewBox="0 0 24 24"><rect x="3" y="6" width="18" height="12" rx="2"/><path d="M7 12h.01M11 12h6"/></svg>'};
DEVICO['Console/gateway']=DEVICO.Gateway;
function unifiUI(x){const u=x.unifi||{},card=$('unifiCard');if(!u.enabled){card.style.display='none';return}card.style.display='';
 const devs=u.devices||[],groups={};for(const d of devs)if(d.cat!=='ok')groups[d.label]=(groups[d.label]||0)+1;
 let sum=u.ok===false?`<span class="pill bad">Controlador inacessível</span> <span class="muted">${esc(u.error)}</span>`:u.ok==null?'<span class="muted">Consultando o controlador…</span>':
  `<span class="pill ${Object.keys(groups).length?'warn':'ok'}">${(u.counts||{}).ok||0} de ${u.total} ok</span>`+
  Object.entries(groups).map(([l,n])=>`<span class="pill ${devs.find(d=>d.label===l).cat==='bad'?'bad':'warn'}">${n} ${esc(l.toLowerCase())}</span>`).join('');
 if(u.last_poll_t)sum+=` <span class="muted">· lido às ${new Date(u.last_poll_t*1000).toLocaleTimeString('pt-BR')}</span>`;$('unifiSum').innerHTML=sum;
 $('unifiGrid').innerHTML=devs.map(d=>{const meta2=[d.clients!=null?`${d.clients} cliente${d.clients==1?'':'s'}`:'',d.uplink?'uplink '+d.uplink:'',d.uptime?'ligado há '+dur(d.uptime):''].filter(Boolean).join(' · ');
  return `<div class="dev s-${esc(d.cat)}" title="${esc(d.name)}: ${esc(d.label)}${d.version?' · firmware '+esc(d.version):''}">
  <div class="dev-top"><span class="dev-ico">${DEVICO[d.type]||'<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="4"/></svg>'}</span><div class="dev-name">${esc(d.name)}</div><span class="dot"></span></div>
  <div class="dev-state">${esc(d.label)}</div><div class="dev-meta">${[d.model,d.ip].filter(Boolean).map(esc).join(' · ')||'&nbsp;'}</div>
  <div class="dev-meta wrap">${esc(meta2)||'&nbsp;'}</div>${d.upgradable?'<div class="dev-badge">atualização de firmware disponível</div>':''}</div>`}).join('')
  ||'<div class="muted small">Nenhum equipamento lido ainda.</div>';
 $('unifiEv').innerHTML=(u.events||[]).map(e=>`<tr><td>${dt(e.start_t)}</td><td>${e.end_t?dt(e.end_t):'<b class="k-bad">em andamento</b>'}</td><td>${dur((e.end_t||x.now)-e.start_t)}</td><td>${esc(e.name)}</td><td>${esc(e.label)}${e.note?` <span class="muted small">(${esc(e.note)})</span>`:''}</td></tr>`).join('')||'<tr><td colspan="5" class="muted">Nenhuma ocorrência</td></tr>'}
$('unifiTest').onclick=async()=>{const b=$('unifiTest'),old=b.textContent;b.disabled=true;b.textContent='Conectando…';
 try{const r=await post('/unifi-test',{config:formData()});let t=(r.ok?'':'⚠ ')+await r.text();const cb=document.querySelector('[name=unifi_enabled]');if(r.ok&&!cb.checked){cb.checked=true;const rs=await post('/config',formData());t+=rs.ok?'\nMonitoramento UniFi ativado e salvo: os equipamentos aparecem no painel em instantes.':'\n⚠ Não consegui salvar: '+await rs.text();if(rs.ok){$('form').dataset.loaded='';refresh()}}else if(r.ok&&!(D&&D.unifi&&D.unifi.enabled))t+='\nClique em “Salvar configurações” para começar a monitorar.';toast(t)}catch(e){toast('Falha ao falar com o monitor.')}finally{b.disabled=false;b.textContent=old}};
function remoteUI(x){const r=x.remote||{},el=$('remoteStatus');if(!el)return;let h='';
 if(!r.enabled)h='<span class="muted">Desligado.</span>';
 else if(r.mode==='custom')h='Aceitando acesso pelos endereços próprios configurados.';
 else if(r.status==='ativo'&&r.url)h=`<span class="k-ok">● Ativo:</span> <a href="${esc(r.url)}" target="_blank" rel="noopener" style="color:var(--acc)">${esc(r.url)}</a> <button type="button" class="sec" id="copyUrl" style="padding:3px 10px;margin-left:6px">Copiar</button><div class="muted">O endereço muda quando o computador reinicia; o novo é enviado pelos canais de aviso.</div>`;
 else if(r.status==='cloudflared não encontrado')h=`<span class="k-warn">● O cloudflared não está instalado.</span> <span class="muted">${esc(r.error)}</span>`;
 else h=`<span class="k-warn">● ${esc(r.status)}…</span> ${r.error?'<span class="muted">'+esc(r.error)+'</span>':''}`;
 if(r.enabled&&!x.config.has_remote_password)h+=' <span class="k-bad">Defina uma senha.</span>';
 el.innerHTML=h;const cb=$('copyUrl');if(cb)cb.onclick=()=>{navigator.clipboard.writeText(r.url).then(()=>toast('Endereço copiado.'),()=>toast(r.url))};
 const pw=document.querySelector('[name=remote_password]');if(pw&&document.activeElement!==pw)pw.placeholder=x.config.has_remote_password?'•••••• definida (deixe vazio para manter)':'defina uma senha'}
if(VIEWER.remote){const vb=$('viewerBar');vb.style.display='block';
 vb.innerHTML=`<span class="muted">Acesso remoto${VIEWER.admin?'':' · somente leitura'}</span> · <a href="/logout" style="color:var(--acc)">Sair</a>`;
 if(!VIEWER.admin){$('gear').style.display='none';$('cfg').style.display='none';document.querySelector('.dashnav a[data-page="settings"]').style.display='none'}}
if(location.hash==='#config'&&VIEWER.admin)openConfig();
const savedPage=location.hash.slice(1);const firstPage=savedPage==='config'?'settings':(['overview','history','targets','events','reports','settings'].includes(savedPage)?savedPage:'overview');setPage(firstPage);
let chartTick=0;refresh();loadChart();setInterval(refresh,5000);
setInterval(()=>{if(hours<=1||++chartTick%4===0)loadChart()},15000);
</script></body></html>'''


def _icon_png(size: int) -> bytes:
    """Ícone do programa (quadrado turquesa com barras de sinal brancas) como PNG, sem bibliotecas externas."""
    import struct
    import zlib
    ss = 4  # supersampling para bordas suaves
    bars = [(0.17, 0.60), (0.35, 0.47), (0.53, 0.33), (0.71, 0.19)]  # (x inicial, topo) em fração do lado

    def in_rr(x, y, r=0.22, m=0.03):
        if not (m <= x <= 1 - m and m <= y <= 1 - m):
            return False
        cx, cy = min(max(x, m + r), 1 - m - r), min(max(y, m + r), 1 - m - r)
        return (x - cx) ** 2 + (y - cy) ** 2 <= r * r

    raw = bytearray()
    for py in range(size):
        raw.append(0)
        for px in range(size):
            bg = fg = 0
            for sy in range(ss):
                y = (py + (sy + 0.5) / ss) / size
                for sx in range(ss):
                    x = (px + (sx + 0.5) / ss) / size
                    if in_rr(x, y):
                        if any(bx <= x <= bx + 0.12 and top <= y <= 0.80 for bx, top in bars):
                            fg += 1
                        else:
                            bg += 1
            n = bg + fg
            if not n:
                raw += b"\0\0\0\0"
                continue
            raw += bytes([(bg * 0x16 + fg * 255) // n, (bg * 0xB8 + fg * 255) // n,
                          (bg * 0xC4 + fg * 255) // n, n * 255 // (ss * ss)])

    def chunk(tag, data):
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(bytes(raw), 9)) + chunk(b"IEND", b""))


def write_icon(path: Path) -> Path:
    import struct
    images = [(s, _icon_png(s)) for s in (16, 24, 32, 48, 64, 256)]
    offset = 6 + 16 * len(images)
    header = struct.pack("<HHH", 0, 1, len(images))
    entries, blobs = b"", b""
    for s, png in images:
        entries += struct.pack("<BBBBHHII", s % 256, s % 256, 0, 0, 1, 32, len(png), offset)
        offset += len(png)
        blobs += png
    path.write_bytes(header + entries + blobs)
    return path


def main():
    global MON
    if "--write-icon" in sys.argv:  # usado pelo instalador para o atalho da área de trabalho
        print(write_icon(DATA / "monitor.ico"))
        return
    init_db()
    migrate_secrets()
    console = sys.stdout is not None and "--background" not in sys.argv
    try:
        server = ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
    except OSError as e:
        logging.error("Porta %s ocupada (o monitor já está em execução?): %s", PORT, e)
        if console:
            print(f"O monitor já parece estar em execução: abra http://127.0.0.1:{PORT}")
        sys.exit(1)
    server.daemon_threads = True
    MON = Monitor()
    MON.thread = threading.Thread(target=MON.run, daemon=True, name="monitor")
    MON.thread.start()
    threading.Thread(target=MON.speed_loop, daemon=True, name="speedtest").start()
    threading.Thread(target=outbox_loop, args=(MON,), daemon=True, name="avisos").start()
    threading.Thread(target=maintenance_loop, daemon=True, name="limpeza").start()
    threading.Thread(target=TUNNEL.loop, daemon=True, name="tunel").start()
    threading.Thread(target=UNIFI.loop, daemon=True, name="unifi").start()
    logging.info("Monitor iniciado na porta %s (dados em %s, keyring: %s)", PORT, DATA, "sim" if KEYRING else "não")
    if console:
        print(f"Monitor disponível em http://127.0.0.1:{PORT}  (Ctrl+C para sair)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
