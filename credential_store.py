"""Encrypted credential storage for ProxyPilot using Windows DPAPI."""

from __future__ import annotations

import base64
import ctypes
from ctypes import wintypes

_DPAPI_PREFIX = "dpapi:"
_ENTROPY = b"ProxyPilot-DPAPI-v1"
_CRYPTPROTECT_UI_FORBIDDEN = 0x01


class _DataBlob(ctypes.Structure):
    _fields_ = [
        ("cbData", wintypes.DWORD),
        ("pbData", ctypes.POINTER(ctypes.c_ubyte)),
    ]


def _make_blob(data: bytes) -> tuple[_DataBlob, ctypes.Array[ctypes.c_ubyte] | None]:
    if not data:
        return _DataBlob(0, None), None
    buf = (ctypes.c_ubyte * len(data)).from_buffer_copy(data)
    return _DataBlob(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_ubyte))), buf


def _blob_bytes(blob: _DataBlob) -> bytes:
    if not blob.cbData or not blob.pbData:
        return b""
    return bytes(ctypes.cast(blob.pbData, ctypes.POINTER(ctypes.c_ubyte * blob.cbData)).contents)


def is_protected_secret(value: str) -> bool:
    return isinstance(value, str) and value.startswith(_DPAPI_PREFIX) and len(value) > len(_DPAPI_PREFIX)


def protect_secret(plaintext: str) -> str:
    """Encrypt a secret string for the current Windows user with DPAPI."""
    if not plaintext:
        return ""
    try:
        crypt32 = ctypes.windll.crypt32
        kernel32 = ctypes.windll.kernel32
    except AttributeError as exc:
        raise RuntimeError("Windows DPAPI is unavailable on this platform.") from exc

    raw = plaintext.encode("utf-8")
    in_blob, _in_buf = _make_blob(raw)
    entropy_blob, _entropy_buf = _make_blob(_ENTROPY)
    out_blob = _DataBlob()

    ok = crypt32.CryptProtectData(
        ctypes.byref(in_blob),
        "ProxyPilot",
        ctypes.byref(entropy_blob),
        None,
        None,
        _CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(out_blob),
    )
    if not ok:
        raise OSError(ctypes.GetLastError(), "CryptProtectData failed.")
    try:
        encrypted = _blob_bytes(out_blob)
    finally:
        if out_blob.pbData:
            kernel32.LocalFree(out_blob.pbData)
    return _DPAPI_PREFIX + base64.b64encode(encrypted).decode("ascii")


def unprotect_secret(token: str) -> str:
    """Decrypt a DPAPI-protected secret string created by protect_secret."""
    if not token:
        return ""
    if not is_protected_secret(token):
        raise ValueError("Secret is not DPAPI-encrypted.")
    try:
        raw = base64.b64decode(token[len(_DPAPI_PREFIX) :], validate=True)
    except (ValueError, TypeError) as exc:
        raise ValueError("Invalid DPAPI secret encoding.") from exc

    try:
        crypt32 = ctypes.windll.crypt32
        kernel32 = ctypes.windll.kernel32
    except AttributeError as exc:
        raise RuntimeError("Windows DPAPI is unavailable on this platform.") from exc

    in_blob, _in_buf = _make_blob(raw)
    entropy_blob, _entropy_buf = _make_blob(_ENTROPY)
    out_blob = _DataBlob()

    ok = crypt32.CryptUnprotectData(
        ctypes.byref(in_blob),
        None,
        ctypes.byref(entropy_blob),
        None,
        None,
        _CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(out_blob),
    )
    if not ok:
        raise ValueError("Could not decrypt saved password for the current Windows user.")
    try:
        decrypted = _blob_bytes(out_blob)
    finally:
        if out_blob.pbData:
            kernel32.LocalFree(out_blob.pbData)
    try:
        return decrypted.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("Decrypted secret is not valid UTF-8.") from exc
