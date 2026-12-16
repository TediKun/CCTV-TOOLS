"""Client ringan Gemini REST API dengan manajemen multi-key, .env, & auto-failover."""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from cctvtools.utils.session import (
    SessionState,
    apply_user_ownership,
    resolve_real_user_home,
)

DEFAULT_GEMINI_MODEL = "gemini-2.5-flash"
AVAILABLE_GEMINI_MODELS: tuple[str, ...] = (
    "gemini-2.5-flash",
    "gemini-2.5-flash-lite",
    "gemini-2.5-pro",
)
GEMINI_ENDPOINT_TEMPLATE = (
    "https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
)


class GeminiError(RuntimeError):
    """Error saat memanggil Gemini API atau tidak ada API key yang valid/aktif."""


@dataclass
class GeminiConfig:
    """Konfigurasi model & daftar key tersimpan di ~/.config/cctvtools/gemini.json."""

    model: str = DEFAULT_GEMINI_MODEL
    keys: list[str] = None  # type: ignore[assignment]

    def __post_init__(self) -> None:
        if self.keys is None:
            self.keys = []


def get_gemini_config_path() -> tuple[Path, Optional[tuple[int, int]]]:
    """Tentukan lokasi file konfigurasi ~/.config/cctvtools/gemini.json milik user asli."""
    home_dir, owner = resolve_real_user_home()
    return home_dir / ".config" / "cctvtools" / "gemini.json", owner


def load_gemini_config() -> GeminiConfig:
    """Baca konfigurasi Gemini dari ~/.config/cctvtools/gemini.json."""
    cfg_path, _ = get_gemini_config_path()
    if not cfg_path.is_file():
        return GeminiConfig()
    try:
        data = json.loads(cfg_path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return GeminiConfig()
        model = str(data.get("model") or DEFAULT_GEMINI_MODEL).strip()
        raw_keys = data.get("keys") or []
        keys = [str(k).strip() for k in raw_keys if isinstance(k, str) and str(k).strip()]
        return GeminiConfig(model=model, keys=list(dict.fromkeys(keys)))
    except (OSError, json.JSONDecodeError):
        return GeminiConfig()


def save_gemini_config(config: GeminiConfig) -> Path:
    """Simpan konfigurasi Gemini ke ~/.config/cctvtools/gemini.json dengan izin 0600."""
    cfg_path, owner = get_gemini_config_path()
    cfg_dir = cfg_path.parent
    cfg_dir.mkdir(parents=True, exist_ok=True)
    apply_user_ownership(cfg_dir, owner, mode=0o700)

    dedup_keys = list(dict.fromkeys(k.strip() for k in config.keys if k.strip()))
    payload = {"model": config.model or DEFAULT_GEMINI_MODEL, "keys": dedup_keys}
    cfg_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    apply_user_ownership(cfg_path, owner, mode=0o600)
    return cfg_path


def parse_dotenv_keys(env_path: Path) -> list[str]:
    """Ekstrak GEMINI_API_KEY / GEMINI_API_KEYS dari berkas .env bila ada."""
    if not env_path.is_file():
        return []
    found: list[str] = []
    try:
        content = env_path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return []

    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:].strip()
        if "=" not in line:
            continue
        k, v = line.split("=", 1)
        key_name = k.strip()
        if key_name not in ("GEMINI_API_KEY", "GEMINI_API_KEYS"):
            continue
        val = v.strip().strip('"').strip("'")
        for token in val.split(","):
            t = token.strip()
            if t:
                found.append(t)
    return found


def collect_gemini_keys() -> list[tuple[str, str]]:
    """Kumpulkan semua Gemini API key unik beserta label sumbernya.

    Urutan prioritas:
    1. Config tersimpan (~/.config/cctvtools/gemini.json)
    2. Environment variable (GEMINI_API_KEY / GEMINI_API_KEYS)
    3. File .env (./.env dan ~/.config/cctvtools/.env)
    """
    candidates: list[tuple[str, str]] = []

    cfg = load_gemini_config()
    for k in cfg.keys:
        candidates.append((k, "Config CLI"))

    for env_name in ("GEMINI_API_KEY", "GEMINI_API_KEYS"):
        raw = os.environ.get(env_name, "").strip()
        for token in raw.split(","):
            t = token.strip()
            if t:
                candidates.append((t, f"Env ${env_name}"))

    home_dir, _ = resolve_real_user_home()
    for env_file in (Path.cwd() / ".env", home_dir / ".config" / "cctvtools" / ".env"):
        for k in parse_dotenv_keys(env_file):
            candidates.append((k, f".env ({env_file.name})"))

    dedup: list[tuple[str, str]] = []
    seen: set[str] = set()
    for key, src in candidates:
        if key not in seen:
            seen.add(key)
            dedup.append((key, src))
    return dedup


def mask_api_key(key: str) -> str:
    """Samarkan API key agar aman ditampilkan di terminal (mis. AIzaSy...9xYz)."""
    s = key.strip()
    if len(s) <= 10:
        return "*" * len(s)
    return f"{s[:6]}...{s[-4:]}"


def _extract_gemini_text(resp_json: dict) -> str:
    """Ambil teks jawaban dari payload JSON respons Gemini generateContent."""
    candidates = resp_json.get("candidates") or []
    if not candidates:
        raise GeminiError("Gemini tidak mengembalikan kandidat jawaban (kemungkinan terfilter).")
    parts = ((candidates[0].get("content") or {}).get("parts")) or []
    texts = [str(p.get("text", "")) for p in parts if isinstance(p, dict) and p.get("text")]
    combined = "\n".join(texts).strip()
    if not combined:
        raise GeminiError("Respons teks dari Gemini kosong.")
    return combined


def _call_single_gemini_key(
    api_key: str,
    model: str,
    prompt: str,
    system_instruction: Optional[str] = None,
    timeout: float = 30.0,
) -> str:
    """Eksekusi satu panggilan HTTP POST ke Gemini REST API menggunakan header x-goog-api-key."""
    url = GEMINI_ENDPOINT_TEMPLATE.format(model=model)
    body: dict[str, object] = {
        "contents": [{"role": "user", "parts": [{"text": prompt}]}],
        "generationConfig": {"temperature": 0.3},
    }
    if system_instruction:
        body["systemInstruction"] = {"parts": [{"text": system_instruction}]}

    data = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={
            "Content-Type": "application/json",
            "x-goog-api-key": api_key,
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8", errors="ignore")
    parsed = json.loads(raw)
    return _extract_gemini_text(parsed)


def generate_gemini_text(
    prompt: str,
    session: Optional[SessionState] = None,
    system_instruction: Optional[str] = None,
    model: Optional[str] = None,
    timeout: float = 30.0,
) -> tuple[str, str, str]:
    """Kirim prompt ke Gemini dengan rotasi otomatis jika ada key yang terkena limit 429/quota.

    Mengembalikan (teks_jawaban, masked_key_yang_dipakai, model_yang_dipakai).
    """
    cfg = load_gemini_config()
    active_model = model or cfg.model or DEFAULT_GEMINI_MODEL
    key_entries = collect_gemini_keys()

    if not key_entries:
        raise GeminiError(
            "Belum ada Gemini API key. Tambahkan lewat Menu [22] -> Kelola API Key, "
            "atau atur di file .env (GEMINI_API_KEY / GEMINI_API_KEYS)."
        )

    total = len(key_entries)
    start_idx = (session.gemini_key_index % total) if session is not None else 0
    ordered_indices = [(start_idx + offset) % total for offset in range(total)]

    errors: list[str] = []
    for idx in ordered_indices:
        api_key, source = key_entries[idx]
        masked = mask_api_key(api_key)
        try:
            text = _call_single_gemini_key(
                api_key=api_key,
                model=active_model,
                prompt=prompt,
                system_instruction=system_instruction,
                timeout=timeout,
            )
            if session is not None:
                session.gemini_key_index = idx
            return text, f"{masked} ({source})", active_model
        except urllib.error.HTTPError as exc:
            try:
                err_body = ""
                try:
                    err_body = exc.read(4096).decode("utf-8", errors="ignore")
                except Exception:
                    pass
                if exc.code in (400, 401, 403, 429):
                    errors.append(f"{masked}: HTTP {exc.code} (limit/invalid)")
                    continue
                if exc.code >= 500:
                    errors.append(f"{masked}: Server Gemini error HTTP {exc.code}")
                    continue
                errors.append(f"{masked}: HTTP {exc.code} {err_body[:120]}")
            finally:
                exc.close()
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            # Kegagalan jaringan/offline: hentikan segera tanpa membuang percobaan ke key lain
            raise GeminiError(
                f"Gagal terhubung ke Gemini API (periksa koneksi internet / DNS laptop Anda): {exc}"
            ) from exc
        except (json.JSONDecodeError, GeminiError) as exc:
            errors.append(f"{masked}: {exc}")

    raise GeminiError(
        "Semua Gemini API key gagal atau mencapai batas kuota:\n- " + "\n- ".join(errors)
    )


def test_single_gemini_key(api_key: str, model: Optional[str] = None) -> tuple[bool, str]:
    """Uji 1 API key secara langsung ke Gemini API."""
    cfg = load_gemini_config()
    active_model = model or cfg.model or DEFAULT_GEMINI_MODEL
    try:
        reply = _call_single_gemini_key(
            api_key=api_key.strip(),
            model=active_model,
            prompt="Balas singkat satu kata: OK",
            timeout=15.0,
        )
        return True, f"Aktif ({active_model}: {reply[:30]})"
    except urllib.error.HTTPError as exc:
        try:
            return False, f"HTTP {exc.code} (key tidak valid atau limit habis)"
        finally:
            exc.close()
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return False, f"Koneksi gagal / offline ({exc})"
    except Exception as exc:  # noqa: BLE001
        return False, str(exc)
