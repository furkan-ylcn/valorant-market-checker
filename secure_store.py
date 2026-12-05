"""ssid çerezini Windows DPAPI ile şifreleyerek saklar.

DPAPI (CryptProtectData) veriyi o anki Windows kullanıcı hesabına bağlı bir
anahtarla şifreler: dosya başka bir kullanıcıya veya başka bir bilgisayara
kopyalansa bile çözülemez. Şifreli dosya proje klasöründe değil,
%LOCALAPPDATA% altında durur (OneDrive ile senkronize olmaz).
"""

import ctypes
import ctypes.wintypes as wt
import json
import os
from pathlib import Path

_APP_DIR = Path(os.environ.get("LOCALAPPDATA", Path.home())) / "ValorantMarketChecker"
_SSID_FILE = _APP_DIR / "ssid.bin"
# Ek entropi: yalnızca bu uygulamanın çözebilmesi için ikinci bir anahtar parçası.
_ENTROPY = b"valorant-market-checker/ssid/v1"


class _Blob(ctypes.Structure):
    _fields_ = [("cbData", wt.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]


_crypt32 = ctypes.windll.crypt32
_kernel32 = ctypes.windll.kernel32
_CRYPTPROTECT_UI_FORBIDDEN = 0x01


def _to_blob(data: bytes):
    buf = ctypes.create_string_buffer(data, len(data))
    return _Blob(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char))), buf


def _from_blob(blob: _Blob) -> bytes:
    try:
        return ctypes.string_at(blob.pbData, blob.cbData)
    finally:
        _kernel32.LocalFree(blob.pbData)


def _protect(data: bytes) -> bytes:
    inp, _keep1 = _to_blob(data)
    ent, _keep2 = _to_blob(_ENTROPY)
    out = _Blob()
    if not _crypt32.CryptProtectData(ctypes.byref(inp), "ssid", ctypes.byref(ent),
                                     None, None, _CRYPTPROTECT_UI_FORBIDDEN, ctypes.byref(out)):
        raise ctypes.WinError()
    return _from_blob(out)


def _unprotect(data: bytes) -> bytes:
    inp, _keep1 = _to_blob(data)
    ent, _keep2 = _to_blob(_ENTROPY)
    out = _Blob()
    if not _crypt32.CryptUnprotectData(ctypes.byref(inp), None, ctypes.byref(ent),
                                       None, None, _CRYPTPROTECT_UI_FORBIDDEN, ctypes.byref(out)):
        raise ctypes.WinError()
    return _from_blob(out)


def save_cookies(cookies: dict) -> None:
    """Riot oturum çerezlerini (ssid, tdid, clid, ...) şifreleyip kaydeder."""
    _APP_DIR.mkdir(parents=True, exist_ok=True)
    tmp = _SSID_FILE.with_suffix(".tmp")
    tmp.write_bytes(_protect(json.dumps(cookies).encode("utf-8")))
    os.replace(tmp, _SSID_FILE)


def load_cookies() -> dict | None:
    if not _SSID_FILE.exists():
        return None
    try:
        raw = _unprotect(_SSID_FILE.read_bytes()).decode("utf-8")
    except OSError:
        return None
    try:
        data = json.loads(raw)
        return data if isinstance(data, dict) else None
    except json.JSONDecodeError:
        return {"ssid": raw}  # eski sürümün kaydettiği düz ssid


def save_ssid(ssid: str) -> None:
    save_cookies({"ssid": ssid})


def load_ssid() -> str | None:
    c = load_cookies()
    return c.get("ssid") if c else None


def delete_ssid() -> None:
    try:
        _SSID_FILE.unlink()
    except FileNotFoundError:
        pass
