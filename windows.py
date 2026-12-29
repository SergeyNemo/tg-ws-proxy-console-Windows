from __future__ import annotations

import asyncio
import ctypes
import json
import logging
import logging.handlers
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Dict, Any, Optional

import proxy.tg_ws_proxy as tg_ws_proxy
from proxy.event_loop import install_self_pipe_guard
from proxy.tg_ws_proxy import DomainCensorFilter

if getattr(sys, 'frozen', False):
    APP_DIR = Path(sys.executable).parent.parent
else:
    APP_DIR = Path(__file__).parent.resolve()

CONFIG_DIR = APP_DIR / "config"
LOGS_DIR = APP_DIR / "logs"
CONFIG_FILE = CONFIG_DIR / "config.json"
LOG_FILE = LOGS_DIR / "proxy.log"
ZAPRET_DIR = APP_DIR / "zapret"
ZAPRET_BIN = ZAPRET_DIR / "bin" / "winws2.exe"
WINWS_IMAGE = "winws2.exe"
ZAPRET_LOG = LOGS_DIR / "zapret.log"

SAFE_HOSTS = {'127.0.0.1', '::1', 'localhost'}

DEFAULT_CONFIG = {
    "port": 1080,
    "host": "127.0.0.1",
    "username": "username",
    "password": "mypassword",
    "dc_ip": [
        "2:149.154.167.220",
        "4:149.154.167.220",
        "203:149.154.167.220"
    ],
    "cfproxy_enabled": True,
    "cfproxy_priority": True,
    "cfproxy_auto_refresh": True,
    "cfproxy_domains": [],
    "cfproxy_sni": "auto",
    "h2_media": True,
    "buf_kb": 256,
    "pool_size": 4,
    "verbose": False,
}


def setup_logging(verbose: bool = False) -> None:
    LOGS_DIR.mkdir(parents=True, exist_ok=True)

    log_format = logging.Formatter(
        fmt='%(asctime)s [%(levelname)s] %(name)s: %(message)s',
        datefmt='%Y-%m-%d %H:%M:%S'
    )
    censor = DomainCensorFilter()

    proxy_logger = logging.getLogger('tg-ws-proxy')
    proxy_logger.setLevel(logging.DEBUG if verbose else logging.INFO)
    proxy_logger.propagate = False
    for handler in list(proxy_logger.handlers):
        proxy_logger.removeHandler(handler)

    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setFormatter(log_format)
    console_handler.addFilter(censor)
    proxy_logger.addHandler(console_handler)

    file_handler = logging.handlers.RotatingFileHandler(
        LOG_FILE,
        maxBytes=10 * 1024 * 1024,
        backupCount=3,
        encoding='utf-8',
    )
    file_handler.setFormatter(log_format)
    file_handler.addFilter(censor)
    proxy_logger.addHandler(file_handler)

    root_logger = logging.getLogger()
    root_logger.setLevel(logging.WARNING if not verbose else logging.INFO)
    for handler in list(root_logger.handlers):
        root_logger.removeHandler(handler)
    root_console = logging.StreamHandler(sys.stderr)
    root_console.setFormatter(log_format)
    root_console.addFilter(censor)
    root_logger.addHandler(root_console)


def load_config() -> Dict[str, Any]:
    if not CONFIG_FILE.exists():
        log = logging.getLogger("tg-ws-console")
        log.error(f"Config file not found: {CONFIG_FILE}")
        log.error(f"Please create {CONFIG_FILE} with the following template:")
        print(json.dumps(DEFAULT_CONFIG, indent=2))
        sys.exit(1)

    try:
        with open(CONFIG_FILE, 'r', encoding='utf-8') as f:
            config = json.load(f)

        required_keys = {"port", "host", "username", "password"}
        missing = required_keys - set(config.keys())
        if missing:
            log = logging.getLogger("tg-ws-console")
            log.error(f"Missing required config keys in {CONFIG_FILE}: {missing}")
            sys.exit(1)

        return config
    except json.JSONDecodeError as e:
        log = logging.getLogger("tg-ws-console")
        log.error(f"Invalid JSON in config: {e}")
        sys.exit(1)
    except Exception as e:
        log = logging.getLogger("tg-ws-console")
        log.error(f"Error loading config: {e}")
        sys.exit(1)


def _validate_host(host: str, log) -> str:
    if host in SAFE_HOSTS:
        return host
    log.warning("[!] Listening on %s - proxy is reachable from the local "
                "network; make sure SOCKS5 auth is enabled", host)
    return host


def _is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _relaunch_as_admin() -> None:
    if getattr(sys, 'frozen', False):
        exe = sys.executable
        args = ''
    else:
        exe = sys.executable
        args = f'"{Path(__file__).resolve()}"'
    print("Requesting Administrator rights...")
    rc = ctypes.windll.shell32.ShellExecuteW(
        None, "runas", exe, args, str(APP_DIR), 1)
    if rc <= 32:
        print("[!] Failed to elevate (UAC declined?)")
    sys.exit(0)


def _winws_pid() -> Optional[int]:
    try:
        out = subprocess.run(
            ['tasklist', '/FI', f'IMAGENAME eq {WINWS_IMAGE}', '/NH', '/FO', 'CSV'],
            capture_output=True, text=True, timeout=10,
            creationflags=subprocess.CREATE_NO_WINDOW,
        ).stdout
    except Exception:
        return None
    for line in out.splitlines():
        line = line.strip()
        if not line.startswith('"'):
            continue
        parts = [p.strip('"') for p in line.split('","')]
        if parts and parts[0].lower() == WINWS_IMAGE and len(parts) >= 2:
            try:
                return int(parts[1])
            except ValueError:
                continue
    return None


def start_zapret() -> Optional[int]:
    if not ZAPRET_BIN.exists():
        print("[!] zapret not found - starting proxy without it")
        return None
    pid = _winws_pid()
    if pid is not None:
        print("[i] zapret already running - leaving it as is")
        return None
    LOGS_DIR.mkdir(parents=True, exist_ok=True)
    print("[+] starting zapret...")
    try:
        with open(ZAPRET_LOG, 'wb') as logf:
            proc = subprocess.Popen(
                ['cmd', '/c', 'winws-core.bat'],
                cwd=str(ZAPRET_DIR),
                stdout=logf, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                creationflags=subprocess.CREATE_NO_WINDOW,
            )
    except Exception as e:
        print(f"[!] zapret failed to start: {e}")
        return None
    for _ in range(20):
        pid = _winws_pid()
        if pid is not None:
            print(f"[+] zapret started (PID {pid})")
            return pid
        if proc.poll() is not None:
            break
        time.sleep(1)
    print("[!] zapret did not start - continuing without it")
    print("    see logs\\zapret.log")
    return None


def stop_zapret(pid: Optional[int]) -> None:
    if not pid:
        return
    try:
        subprocess.run(['taskkill', '/PID', str(pid), '/F'],
                       capture_output=True, timeout=10,
                       creationflags=subprocess.CREATE_NO_WINDOW)
        print("[i] zapret stopped")
    except Exception:
        pass


async def run_proxy(config: Dict[str, Any]) -> None:
    log = logging.getLogger("tg-ws-console")

    port = config.get("port", 1080)
    host = config.get("host", "127.0.0.1")
    username = config.get("username", "telegram")
    password = config.get("password", "")
    dc_ip = config.get("dc_ip", [])
    cfproxy_enabled = bool(config.get("cfproxy_enabled", False))
    cfproxy_priority = bool(config.get("cfproxy_priority", False))
    cfproxy_auto_refresh = bool(config.get("cfproxy_auto_refresh", True))
    cfproxy_domains = config.get("cfproxy_domains", [])
    cfproxy_sni = config.get("cfproxy_sni", "auto")
    h2_media = bool(config.get("h2_media", True))
    buf_kb = config.get("buf_kb", 256)
    pool_size = config.get("pool_size", 4)
    verbose = config.get("verbose", False)

    if not isinstance(dc_ip, list):
        log.error("Invalid config: 'dc_ip' must be a list")
        sys.exit(1)
    if not isinstance(cfproxy_domains, list):
        log.error("Invalid config: 'cfproxy_domains' must be a list")
        sys.exit(1)
    if not isinstance(buf_kb, int) or isinstance(buf_kb, bool):
        log.error("Invalid config: 'buf_kb' must be an integer")
        sys.exit(1)
    if not isinstance(pool_size, int) or isinstance(pool_size, bool):
        log.error("Invalid config: 'pool_size' must be an integer")
        sys.exit(1)
    cfproxy_domains = [d.strip().lower() for d in cfproxy_domains
                       if isinstance(d, str) and d.strip()]
    if cfproxy_sni not in ('auto', 'apex', 'sub'):
        log.warning("Invalid cfproxy_sni=%r, falling back to 'auto'", cfproxy_sni)
        cfproxy_sni = 'auto'

    primary_ips = {entry.split(':', 1)[1] for entry in dc_ip
                   if isinstance(entry, str) and ':' in entry}
    if len(primary_ips) == 1:
        fill_ip = next(iter(primary_ips))
        present = {entry.split(':', 1)[0] for entry in dc_ip
                   if isinstance(entry, str) and ':' in entry}
        for needed_dc in ('1', '2', '3', '4', '5', '203'):
            if needed_dc not in present:
                dc_ip = list(dc_ip) + [f"{needed_dc}:{fill_ip}"]
                log.info("Auto-added DC%s -> %s (single reachable DC address)",
                         needed_dc, fill_ip)

    host = _validate_host(str(host), log)

    tg_ws_proxy.SOCKS5_USERNAME = username
    tg_ws_proxy.SOCKS5_PASSWORD = password
    tg_ws_proxy.CFPROXY_ENABLED = bool(cfproxy_enabled)
    tg_ws_proxy.CFPROXY_PRIORITY = bool(cfproxy_priority)
    tg_ws_proxy.CFPROXY_DOMAINS = cfproxy_domains
    tg_ws_proxy.CFPROXY_CUSTOM_DOMAINS = bool(cfproxy_domains)
    tg_ws_proxy.CFPROXY_AUTO_REFRESH = bool(cfproxy_auto_refresh)
    tg_ws_proxy.CFPROXY_SNI_MODE = cfproxy_sni
    tg_ws_proxy.H2_MEDIA_ENABLED = h2_media
    tg_ws_proxy.SOCKET_BUFFER_SIZE = max(4, int(buf_kb)) * 1024
    tg_ws_proxy.WS_POOL_SIZE = max(0, int(pool_size))

    try:
        dc_opt = tg_ws_proxy.parse_dc_ip_list(dc_ip)
    except ValueError as e:
        log.error(f"Invalid DC IP list: {e}")
        sys.exit(1)

    try:
        log.info(f"Starting TG WS Proxy on {host}:{port}")
        if username and password != DEFAULT_CONFIG.get("password"):
            log.info(f"Authentication enabled (username: {username})")
        else:
            log.warning("[!] Using default password - please change in config/config.json")

        log.info("Proxy is running. Press Ctrl+C to stop.\n")

        await tg_ws_proxy._run(port, dc_opt, host=host)

    except KeyboardInterrupt:
        log.info("\nShutting down...")
    except Exception as e:
        log.error(f"Fatal error: {e}", exc_info=verbose)
        sys.exit(1)


def main() -> None:
    if sys.platform == 'win32' and not _is_admin():
        _relaunch_as_admin()

    config = load_config()
    verbose = bool(config.get("verbose", False))

    setup_logging(verbose=verbose)

    log = logging.getLogger("tg-ws-console")
    log.info("=" * 70)
    log.info("TG WS Proxy")
    log.info("=" * 70)
    log.info(f"Config loaded: {CONFIG_FILE}")

    zapret_pid = start_zapret()

    def signal_handler(signum, frame):
        log.info("Signal received, shutting down...")
        sys.exit(0)

    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)

    loop = asyncio.new_event_loop()
    install_self_pipe_guard(loop)
    asyncio.set_event_loop(loop)

    try:
        loop.run_until_complete(run_proxy(config))
    except KeyboardInterrupt:
        pass
    finally:
        stop_zapret(zapret_pid)
        try:
            loop.close()
        except Exception:
            pass
        log.info("TG WS Proxy stopped.")
        print("[i] proxy stopped")
        input("Press Enter to close...")


if __name__ == "__main__":
    main()
