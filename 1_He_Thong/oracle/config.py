"""Centralized configuration loader and environment contracts for the Oracle SOC Bridge."""

from __future__ import annotations

import os
import re
import secrets
import tempfile
from dataclasses import dataclass, replace
from typing import Any

try:
    from dotenv import load_dotenv as _dotenv_load_dotenv
except ImportError:  # pragma: no cover - optional dependency fallback
    _dotenv_load_dotenv = None

DEFAULT_MONITORED_USERS: tuple[str, ...] = ("U1", "U2", "U3", "U4")
DEFAULT_SENSITIVE_COLUMNS: tuple[str, ...] = ("LUONG", "CMND")
_ORACLE_IDENT_RE = re.compile(r"\A[A-Z][A-Z0-9_#$]{0,127}\Z")
_AUTO_USER_TOKENS = frozenset({"AUTO", "*", "ALL"})


@dataclass(frozen=True)
class BridgeConfig:
    """Immutable runtime configuration for the Oracle SOC Bridge."""

    oracle_user: str
    oracle_password: str
    oracle_dsn: str
    oracle_auth_mode: str
    oracle_os_auth: bool
    oracle_client_mode: str
    oracle_lib_dir: str
    bridge_host: str
    bridge_port: int
    dashboard_url: str
    bridge_api_token: str
    poll_interval_sec: float
    monitored_users: tuple[str, ...]
    policy_path: str
    state_file: str
    max_request_body_bytes: int
    oracle_target_owner: str = ""
    oracle_target_table: str = "NV"
    oracle_honeytoken_column: str = "MANV"
    oracle_honeytoken_value: str = "NV_TRAP"
    oracle_sensitive_columns: tuple[str, ...] = DEFAULT_SENSITIVE_COLUMNS
    oracle_auto_provision_defense: bool = True
    oracle_restore_demo_data: bool = True
    auto_discover_users: bool = False
    repo_root: str = ""


def _parse_env_value(raw_value: str) -> str:
    """Parse an unquoted or single/double-quoted .env value."""
    value = raw_value.lstrip()
    if not value:
        return ""

    quote = value[0]
    if quote in ('"', "'"):
        escaped = False
        chars: list[str] = []
        for idx in range(1, len(value)):
            ch = value[idx]
            if quote == '"' and not escaped and ch == "\\":
                escaped = True
                continue
            if escaped:
                escape_map = {"n": "\n", "r": "\r", "t": "\t", '"': '"', "\\": "\\"}
                chars.append(escape_map.get(ch, "\\" + ch))
                escaped = False
                continue
            if ch == quote:
                return "".join(chars)
            chars.append(ch)
        return value.strip()

    if value.startswith("#"):
        return ""

    for sep in (" #", "\t#"):
        comment_idx = value.find(sep)
        if comment_idx != -1:
            value = value[:comment_idx]
    return value.strip()


def _load_env_file_fallback(env_path: str) -> None:
    """Pure-Python .env loader that never overwrites existing os.environ entries."""
    with open(env_path, "r", encoding="utf-8-sig") as fh:
        for raw_line in fh:
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("export ") and "=" in line[7:]:
                line = line[7:].lstrip()
            if "=" not in line:
                continue
            key, raw_value = line.split("=", 1)
            key = key.strip()
            if not key or any(ch.isspace() for ch in key):
                continue
            if key in os.environ:
                continue
            os.environ[key] = _parse_env_value(raw_value)


def _load_env_files(oracle_dir: str, repo_root: str) -> None:
    """Load .env files with precedence: process env > oracle/.env > root .env.local > root .env."""
    candidates = (
        os.path.join(oracle_dir, ".env"),
        os.path.join(repo_root, ".env.local"),
        os.path.join(repo_root, ".env"),
    )
    for path in candidates:
        if not os.path.isfile(path):
            continue
        if _dotenv_load_dotenv is not None:
            _dotenv_load_dotenv(dotenv_path=path, override=False)
        else:
            _load_env_file_fallback(path)


def _env_str(name: str, default: str, allow_empty: bool = False) -> str:
    """Read a string environment variable with optional empty-string fallback."""
    raw = os.environ.get(name)
    if raw is None:
        return default
    stripped = raw.strip()
    if not stripped and not allow_empty:
        return default
    return stripped


def _env_bool(name: str, default: bool) -> bool:
    """Read a boolean environment variable ('1'/'true' => True)."""
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in ("1", "true")


def _env_int(name: str, default: int) -> int:
    """Read and parse an integer environment variable."""
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        return int(raw.strip())
    except ValueError as exc:
        raise ValueError(f"Environment variable {name} must be an integer, got {raw!r}") from exc


def _env_float(name: str, default: float) -> float:
    """Read and parse a float environment variable."""
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        return float(raw.strip())
    except ValueError as exc:
        raise ValueError(f"Environment variable {name} must be a number, got {raw!r}") from exc


def _env_csv_upper(name: str, default: tuple[str, ...]) -> tuple[str, ...]:
    """Read a comma-separated uppercase tuple from an environment variable."""
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    items = tuple(part.strip().upper() for part in raw.split(",") if part.strip())
    return items if items else default


def get_or_create_bridge_token(repo_root: str) -> str:
    """Return BRIDGE_API_TOKEN from env or persist a generated secret in <repo_root>/.bridge_secret."""
    env_token = os.environ.get("BRIDGE_API_TOKEN", "").strip()
    if env_token:
        return env_token

    secret_path = os.path.join(repo_root, ".bridge_secret")
    if os.path.isfile(secret_path):
        try:
            with open(secret_path, "r", encoding="utf-8") as fh:
                existing = fh.read().strip()
            if existing:
                return existing
        except OSError:
            pass

    token = secrets.token_hex(32)
    os.makedirs(repo_root, exist_ok=True)
    tmp_path: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=repo_root,
            prefix=".bridge_secret.",
            suffix=".tmp",
            delete=False,
        ) as tmp_file:
            tmp_path = tmp_file.name
            tmp_file.write(token + "\n")
            tmp_file.flush()
            os.fsync(tmp_file.fileno())
        try:
            os.chmod(tmp_path, 0o600)
        except OSError:
            pass
        os.replace(tmp_path, secret_path)
        tmp_path = None
        try:
            os.chmod(secret_path, 0o600)
        except OSError:
            pass
    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass

    return token


def _parse_monitored_users(raw: str | None, default: tuple[str, ...]) -> tuple[tuple[str, ...], bool]:
    """Parse MONITORED_USERS; 'AUTO', '*', or 'ALL' enables dynamic DBA_USERS discovery."""
    if raw is None or not raw.strip():
        return default, False
    parts = [part.strip().upper() for part in raw.split(",") if part.strip()]
    if not parts:
        return default, False
    if len(parts) == 1 and parts[0] in _AUTO_USER_TOKENS:
        return (), True
    valid = tuple(dict.fromkeys(parts))
    return valid, False


def _validate_optional_ident(value: str, label: str, *, allow_empty: bool = False) -> str:
    cleaned = str(value or "").strip().upper()
    if not cleaned:
        if allow_empty:
            return ""
        raise ValueError(f"{label} must not be empty.")
    if not _ORACLE_IDENT_RE.fullmatch(cleaned):
        raise ValueError(
            f"Invalid {label}={value!r}: must match Oracle identifier ^[A-Z][A-Z0-9_#$]{{0,127}}$."
        )
    return cleaned


def _parse_identifier_csv(raw: str | list[str] | tuple[str, ...] | None, default: tuple[str, ...], label: str) -> tuple[str, ...]:
    if raw is None:
        return default
    if isinstance(raw, (list, tuple)):
        parts = [str(item).strip().upper() for item in raw if str(item).strip()]
    else:
        parts = [part.strip().upper() for part in str(raw).split(",") if part.strip()]
    if not parts:
        return default
    validated = tuple(dict.fromkeys(_validate_optional_ident(p, label) for p in parts))
    return validated


def _format_env_value(value: str) -> str:
    text = str(value).replace("\r", "").replace("\n", "")
    if not text:
        return ""
    if any(ch in text for ch in (" ", "\t", "#", '"', "'", "=")):
        escaped = text.replace("\\", "\\\\").replace('"', '\\"')
        return f'"{escaped}"'
    return text


def persist_db_config_to_env(env_path: str, config: BridgeConfig) -> None:
    """Atomically update Oracle DB connection settings inside an .env file while preserving other keys."""
    updates: dict[str, str] = {
        "ORACLE_USER": config.oracle_user,
        "ORACLE_DSN": config.oracle_dsn,
        "ORACLE_AUTH_MODE": config.oracle_auth_mode,
        "ORACLE_OS_AUTH": "1" if config.oracle_os_auth else "0",
        "ORACLE_CLIENT_MODE": config.oracle_client_mode,
        "ORACLE_LIB_DIR": config.oracle_lib_dir,
        "MONITORED_USERS": "AUTO" if config.auto_discover_users else ",".join(config.monitored_users),
        "ORACLE_TARGET_OWNER": config.oracle_target_owner,
        "ORACLE_TARGET_TABLE": config.oracle_target_table,
        "ORACLE_HONEYTOKEN_COLUMN": config.oracle_honeytoken_column,
        "ORACLE_HONEYTOKEN_VALUE": config.oracle_honeytoken_value,
        "ORACLE_SENSITIVE_COLUMNS": ",".join(config.oracle_sensitive_columns),
        "ORACLE_AUTO_PROVISION_DEFENSE": "1" if config.oracle_auto_provision_defense else "0",
        "ORACLE_RESTORE_DEMO_DATA": "1" if config.oracle_restore_demo_data else "0",
    }
    if not config.oracle_os_auth:
        updates["ORACLE_PASSWORD"] = config.oracle_password
    else:
        updates["ORACLE_PASSWORD"] = ""

    existing_lines: list[str] = []
    if os.path.isfile(env_path):
        with open(env_path, "r", encoding="utf-8-sig") as fh:
            existing_lines = fh.read().splitlines()

    seen_keys: set[str] = set()
    new_lines: list[str] = []
    for line in existing_lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            new_lines.append(line)
            continue
        key = stripped.split("=", 1)[0].strip()
        if key in updates:
            new_lines.append(f"{key}={_format_env_value(updates[key])}")
            seen_keys.add(key)
        else:
            new_lines.append(line)

    missing_keys = [k for k in updates if k not in seen_keys]
    if missing_keys:
        if new_lines and new_lines[-1].strip():
            new_lines.append("")
        for key in missing_keys:
            new_lines.append(f"{key}={_format_env_value(updates[key])}")

    parent_dir = os.path.dirname(os.path.abspath(env_path)) or "."
    os.makedirs(parent_dir, exist_ok=True)
    tmp_path: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=parent_dir,
            prefix=".env.",
            suffix=".tmp",
            delete=False,
        ) as tmp_file:
            tmp_path = tmp_file.name
            tmp_file.write("\n".join(new_lines) + "\n")
            tmp_file.flush()
            os.fsync(tmp_file.fileno())
        os.replace(tmp_path, env_path)
        tmp_path = None
    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass


def sanitize_db_config(config: BridgeConfig) -> dict[str, Any]:
    """Return a frontend-safe dictionary of active Oracle DB settings (never exposes passwords)."""
    target_owner = config.oracle_target_owner or ("SYS" if config.oracle_target_table == "NV" else "")
    target_object = f"{target_owner}.{config.oracle_target_table}" if target_owner else config.oracle_target_table
    return {
        "oracle_dsn": config.oracle_dsn,
        "oracle_user": config.oracle_user,
        "oracle_auth_mode": config.oracle_auth_mode,
        "oracle_os_auth": bool(config.oracle_os_auth),
        "oracle_client_mode": config.oracle_client_mode,
        "oracle_lib_dir": config.oracle_lib_dir,
        "has_password": bool(config.oracle_password),
        "monitored_users": list(config.monitored_users),
        "auto_discover_users": bool(config.auto_discover_users),
        "oracle_target_owner": config.oracle_target_owner,
        "oracle_target_table": config.oracle_target_table,
        "target_object": target_object,
        "oracle_honeytoken_column": config.oracle_honeytoken_column,
        "oracle_honeytoken_value": config.oracle_honeytoken_value,
        "oracle_sensitive_columns": list(config.oracle_sensitive_columns),
        "oracle_auto_provision_defense": bool(config.oracle_auto_provision_defense),
        "oracle_restore_demo_data": bool(config.oracle_restore_demo_data),
    }


def build_runtime_config(base: BridgeConfig, overrides: dict[str, Any]) -> BridgeConfig:
    """Validate and merge user-provided Oracle DB connection overrides onto an existing BridgeConfig."""
    if not isinstance(overrides, dict):
        raise ValueError("Database configuration payload must be a JSON object.")

    def _pick_str(key: str, current: str, *, allow_empty: bool = False) -> str:
        if key not in overrides or overrides[key] is None:
            return current
        val = str(overrides[key]).strip()
        if not val and not allow_empty:
            return current
        return val

    def _pick_bool(key: str, current: bool) -> bool:
        if key not in overrides or overrides[key] is None:
            return current
        raw = overrides[key]
        if isinstance(raw, bool):
            return raw
        if isinstance(raw, str):
            return raw.strip().lower() in ("1", "true", "yes", "on")
        return bool(raw)

    oracle_dsn = _pick_str("oracle_dsn", base.oracle_dsn)
    if not oracle_dsn or any(ch in oracle_dsn for ch in ("\r", "\n")):
        raise ValueError("ORACLE_DSN không hợp lệ hoặc đang để trống.")

    oracle_user = _pick_str("oracle_user", base.oracle_user)
    if not oracle_user or any(ch in oracle_user for ch in ("\r", "\n")):
        raise ValueError("ORACLE_USER không hợp lệ.")

    oracle_auth_mode = _pick_str("oracle_auth_mode", base.oracle_auth_mode).lower()
    if oracle_auth_mode not in ("sysdba", "normal"):
        raise ValueError(f"ORACLE_AUTH_MODE không hợp lệ: {oracle_auth_mode!r} (chỉ nhận 'sysdba' hoặc 'normal').")

    oracle_os_auth = _pick_bool("oracle_os_auth", base.oracle_os_auth)
    oracle_client_mode = _pick_str("oracle_client_mode", base.oracle_client_mode).lower()
    if oracle_client_mode not in ("thin", "thick"):
        raise ValueError(f"ORACLE_CLIENT_MODE không hợp lệ: {oracle_client_mode!r} (chỉ nhận 'thin' hoặc 'thick').")

    oracle_lib_dir = _pick_str("oracle_lib_dir", base.oracle_lib_dir, allow_empty=True)

    # Password handling: keep existing password if omitted/empty unless explicitly cleared
    raw_password = overrides.get("oracle_password")
    if raw_password is not None and str(raw_password) != "":
        oracle_password = str(raw_password)
    elif overrides.get("clear_password") is True:
        oracle_password = ""
    else:
        oracle_password = base.oracle_password

    if not oracle_os_auth and not oracle_password:
        raise ValueError("Thiếu mật khẩu ORACLE_PASSWORD (hoặc bật ORACLE_OS_AUTH để dùng xác thực HĐH).")

    # Monitored users: supports explicit CSV/list or auto_discover_users / 'AUTO'
    auto_discover = _pick_bool("auto_discover_users", base.auto_discover_users)
    monitored_users = base.monitored_users
    if "monitored_users" in overrides and overrides["monitored_users"] is not None:
        raw_mon = overrides["monitored_users"]
        if isinstance(raw_mon, str):
            monitored_users, auto_from_str = _parse_monitored_users(raw_mon, ())
            if auto_from_str:
                auto_discover = True
            elif monitored_users:
                auto_discover = _pick_bool("auto_discover_users", False)
        elif isinstance(raw_mon, list):
            cleaned = tuple(dict.fromkeys(str(u).strip().upper() for u in raw_mon if str(u).strip()))
            if len(cleaned) == 1 and cleaned[0] in _AUTO_USER_TOKENS:
                monitored_users = ()
                auto_discover = True
            else:
                monitored_users = cleaned
                if cleaned and "auto_discover_users" not in overrides:
                    auto_discover = False
    for uname in monitored_users:
        _validate_optional_ident(uname, "MONITORED_USERS")
    if auto_discover:
        monitored_users = ()

    oracle_target_owner = _validate_optional_ident(
        _pick_str("oracle_target_owner", base.oracle_target_owner, allow_empty=True),
        "ORACLE_TARGET_OWNER",
        allow_empty=True,
    )
    oracle_target_table = _validate_optional_ident(
        _pick_str("oracle_target_table", base.oracle_target_table),
        "ORACLE_TARGET_TABLE",
    )
    oracle_honeytoken_column = _validate_optional_ident(
        _pick_str("oracle_honeytoken_column", base.oracle_honeytoken_column),
        "ORACLE_HONEYTOKEN_COLUMN",
    )
    oracle_honeytoken_value = _pick_str("oracle_honeytoken_value", base.oracle_honeytoken_value, allow_empty=True)
    if any(ch in oracle_honeytoken_value for ch in ("'", '"', ";", "\r", "\n")):
        raise ValueError("ORACLE_HONEYTOKEN_VALUE không được chứa ký tự nháy hoặc dấu chấm phẩy.")

    oracle_sensitive_columns = _parse_identifier_csv(
        overrides.get("oracle_sensitive_columns", base.oracle_sensitive_columns),
        base.oracle_sensitive_columns,
        "ORACLE_SENSITIVE_COLUMNS",
    )
    oracle_auto_provision_defense = _pick_bool(
        "oracle_auto_provision_defense",
        base.oracle_auto_provision_defense,
    )
    default_restore = base.oracle_restore_demo_data if oracle_target_table == "NV" else False
    oracle_restore_demo_data = (
        _pick_bool("oracle_restore_demo_data", default_restore)
        if oracle_target_table == "NV"
        else False
    )

    return replace(
        base,
        oracle_user=oracle_user,
        oracle_password=oracle_password,
        oracle_dsn=oracle_dsn,
        oracle_auth_mode=oracle_auth_mode,
        oracle_os_auth=oracle_os_auth,
        oracle_client_mode=oracle_client_mode,
        oracle_lib_dir=oracle_lib_dir,
        monitored_users=monitored_users,
        auto_discover_users=auto_discover,
        oracle_target_owner=oracle_target_owner,
        oracle_target_table=oracle_target_table,
        oracle_honeytoken_column=oracle_honeytoken_column,
        oracle_honeytoken_value=oracle_honeytoken_value,
        oracle_sensitive_columns=oracle_sensitive_columns,
        oracle_auto_provision_defense=oracle_auto_provision_defense,
        oracle_restore_demo_data=oracle_restore_demo_data,
    )


def load_config(require_db_credentials: bool = False) -> BridgeConfig:
    """Load, validate, and return immutable BridgeConfig from environment and .env files."""
    oracle_dir = os.path.dirname(os.path.abspath(__file__))
    repo_root = os.path.dirname(oracle_dir)
    _load_env_files(oracle_dir=oracle_dir, repo_root=repo_root)

    oracle_user = _env_str("ORACLE_USER", "sys")
    oracle_password = os.environ.get("ORACLE_PASSWORD", "")
    oracle_dsn = _env_str("ORACLE_DSN", "localhost:1521/FREEPDB1")
    oracle_auth_mode = _env_str("ORACLE_AUTH_MODE", "sysdba").lower()
    oracle_os_auth = _env_bool("ORACLE_OS_AUTH", False)
    oracle_client_mode = _env_str("ORACLE_CLIENT_MODE", "thin").lower()
    oracle_lib_dir = _env_str("ORACLE_LIB_DIR", "", allow_empty=True)
    bridge_host = _env_str("BRIDGE_HOST", "127.0.0.1")
    bridge_port = _env_int("BRIDGE_PORT", 8050)
    dashboard_url = _env_str("DASHBOARD_URL", "http://localhost:3000")
    poll_interval_sec = _env_float("POLL_INTERVAL_SEC", 2.0)
    monitored_users, auto_discover_users = _parse_monitored_users(
        os.environ.get("MONITORED_USERS"),
        DEFAULT_MONITORED_USERS,
    )
    oracle_target_owner = _validate_optional_ident(
        _env_str("ORACLE_TARGET_OWNER", "", allow_empty=True),
        "ORACLE_TARGET_OWNER",
        allow_empty=True,
    )
    oracle_target_table = _validate_optional_ident(
        _env_str("ORACLE_TARGET_TABLE", "NV"),
        "ORACLE_TARGET_TABLE",
    )
    oracle_honeytoken_column = _validate_optional_ident(
        _env_str("ORACLE_HONEYTOKEN_COLUMN", "MANV"),
        "ORACLE_HONEYTOKEN_COLUMN",
    )
    oracle_honeytoken_value = _env_str("ORACLE_HONEYTOKEN_VALUE", "NV_TRAP", allow_empty=True)
    oracle_sensitive_columns = _parse_identifier_csv(
        os.environ.get("ORACLE_SENSITIVE_COLUMNS"),
        DEFAULT_SENSITIVE_COLUMNS,
        "ORACLE_SENSITIVE_COLUMNS",
    )
    oracle_auto_provision_defense = _env_bool("ORACLE_AUTO_PROVISION_DEFENSE", True)
    oracle_restore_demo_data = _env_bool(
        "ORACLE_RESTORE_DEMO_DATA",
        oracle_target_table == "NV",
    )
    policy_path = _env_str(
        "DETECTION_POLICY_PATH",
        os.path.join(repo_root, "shared", "detection_policy.json"),
    )
    state_file = _env_str(
        "IDS_STATE_FILE",
        os.path.join(oracle_dir, ".ids_state.json"),
    )
    max_request_body_bytes = _env_int("MAX_REQUEST_BODY_BYTES", 1048576)

    if oracle_auth_mode not in ("sysdba", "normal"):
        raise ValueError(
            f"Invalid ORACLE_AUTH_MODE={oracle_auth_mode!r}; expected 'sysdba' or 'normal'."
        )
    if oracle_client_mode not in ("thin", "thick"):
        raise ValueError(
            f"Invalid ORACLE_CLIENT_MODE={oracle_client_mode!r}; expected 'thin' or 'thick'."
        )
    if not (1 <= bridge_port <= 65535):
        raise ValueError(f"Invalid BRIDGE_PORT={bridge_port}; must be between 1 and 65535.")
    if poll_interval_sec < 0.5:
        raise ValueError(
            f"Invalid POLL_INTERVAL_SEC={poll_interval_sec}; must be >= 0.5 seconds."
        )
    if max_request_body_bytes < 1024:
        raise ValueError(
            f"Invalid MAX_REQUEST_BODY_BYTES={max_request_body_bytes}; must be >= 1024 bytes."
        )

    if require_db_credentials and not oracle_password and not oracle_os_auth:
        raise RuntimeError(
            "Thiếu mật khẩu Oracle (ORACLE_PASSWORD). Vui lòng cấu hình ORACLE_PASSWORD trong file .env "
            "hoặc bật ORACLE_OS_AUTH=1. / Missing Oracle DB credentials: set ORACLE_PASSWORD in .env "
            "(or set ORACLE_OS_AUTH=1)."
        )

    bridge_api_token = get_or_create_bridge_token(repo_root)

    return BridgeConfig(
        oracle_user=oracle_user,
        oracle_password=oracle_password,
        oracle_dsn=oracle_dsn,
        oracle_auth_mode=oracle_auth_mode,
        oracle_os_auth=oracle_os_auth,
        oracle_client_mode=oracle_client_mode,
        oracle_lib_dir=oracle_lib_dir,
        bridge_host=bridge_host,
        bridge_port=bridge_port,
        dashboard_url=dashboard_url,
        bridge_api_token=bridge_api_token,
        poll_interval_sec=poll_interval_sec,
        monitored_users=monitored_users,
        policy_path=policy_path,
        state_file=state_file,
        max_request_body_bytes=max_request_body_bytes,
        oracle_target_owner=oracle_target_owner,
        oracle_target_table=oracle_target_table,
        oracle_honeytoken_column=oracle_honeytoken_column,
        oracle_honeytoken_value=oracle_honeytoken_value,
        oracle_sensitive_columns=oracle_sensitive_columns,
        oracle_auto_provision_defense=oracle_auto_provision_defense,
        oracle_restore_demo_data=oracle_restore_demo_data,
        auto_discover_users=auto_discover_users,
        repo_root=repo_root,
    )
