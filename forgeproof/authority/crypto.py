"""RFC 8032 Ed25519 key generation, signing, and verification boundary.

Uses the reviewed ``cryptography`` library when installed (pinned Python 3.12 target)
and otherwise binds directly to the system OpenSSL 3 ``libcrypto`` EVP Ed25519 API
(no custom crypto, no hash stubs, no private keys written to disk).
"""
from __future__ import annotations

import ctypes
import ctypes.util
import os
from typing import Callable

VerifyFn = Callable[[bytes, bytes, bytes], None]


class CryptoError(ValueError):
    """Raised when Ed25519 key material or signature verification fails."""


_EVP_PKEY_ED25519 = 1087  # OpenSSL NID_ED25519
_LIBCRYPTO: ctypes.CDLL | None = None


def _has_cryptography() -> bool:
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey  # noqa: F401

        return True
    except ImportError:
        return False


def _load_libcrypto() -> ctypes.CDLL:
    global _LIBCRYPTO
    if _LIBCRYPTO is not None:
        return _LIBCRYPTO
    candidates = [ctypes.util.find_library("crypto"), "libcrypto.so.3", "libcrypto.so.1.1", "libcrypto.dylib"]
    last_err: Exception | None = None
    for name in candidates:
        if not name:
            continue
        try:
            lib = ctypes.CDLL(name)
            lib.EVP_PKEY_new_raw_private_key.argtypes = [
                ctypes.c_int,
                ctypes.c_void_p,
                ctypes.c_char_p,
                ctypes.c_size_t,
            ]
            lib.EVP_PKEY_new_raw_private_key.restype = ctypes.c_void_p

            lib.EVP_PKEY_new_raw_public_key.argtypes = [
                ctypes.c_int,
                ctypes.c_void_p,
                ctypes.c_char_p,
                ctypes.c_size_t,
            ]
            lib.EVP_PKEY_new_raw_public_key.restype = ctypes.c_void_p

            lib.EVP_PKEY_get_raw_public_key.argtypes = [
                ctypes.c_void_p,
                ctypes.c_char_p,
                ctypes.POINTER(ctypes.c_size_t),
            ]
            lib.EVP_PKEY_get_raw_public_key.restype = ctypes.c_int

            lib.EVP_PKEY_free.argtypes = [ctypes.c_void_p]
            lib.EVP_PKEY_free.restype = None

            lib.EVP_MD_CTX_new.argtypes = []
            lib.EVP_MD_CTX_new.restype = ctypes.c_void_p

            lib.EVP_MD_CTX_free.argtypes = [ctypes.c_void_p]
            lib.EVP_MD_CTX_free.restype = None

            lib.EVP_DigestSignInit.argtypes = [
                ctypes.c_void_p,
                ctypes.c_void_p,
                ctypes.c_void_p,
                ctypes.c_void_p,
                ctypes.c_void_p,
            ]
            lib.EVP_DigestSignInit.restype = ctypes.c_int

            lib.EVP_DigestSign.argtypes = [
                ctypes.c_void_p,
                ctypes.c_char_p,
                ctypes.POINTER(ctypes.c_size_t),
                ctypes.c_char_p,
                ctypes.c_size_t,
            ]
            lib.EVP_DigestSign.restype = ctypes.c_int

            lib.EVP_DigestVerifyInit.argtypes = [
                ctypes.c_void_p,
                ctypes.c_void_p,
                ctypes.c_void_p,
                ctypes.c_void_p,
                ctypes.c_void_p,
            ]
            lib.EVP_DigestVerifyInit.restype = ctypes.c_int

            lib.EVP_DigestVerify.argtypes = [
                ctypes.c_void_p,
                ctypes.c_char_p,
                ctypes.c_size_t,
                ctypes.c_char_p,
                ctypes.c_size_t,
            ]
            lib.EVP_DigestVerify.restype = ctypes.c_int

            _LIBCRYPTO = lib
            return lib
        except OSError as exc:
            last_err = exc
    raise RuntimeError(f"neither cryptography nor OpenSSL libcrypto is available: {last_err}")


def ed25519_backend_name() -> str:
    """Return active RFC 8032 Ed25519 backend identifier."""
    if _has_cryptography():
        return "cryptography"
    _load_libcrypto()
    return "openssl-libcrypto"


def ed25519_public_key_from_private(private_key: bytes) -> bytes:
    """Derive the 32-byte RFC 8032 Ed25519 public key from a 32-byte private seed."""
    if type(private_key) is not bytes or len(private_key) != 32:
        raise ValueError("invalid private key")
    if _has_cryptography():
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

        return Ed25519PrivateKey.from_private_bytes(private_key).public_key().public_bytes(
            Encoding.Raw, PublicFormat.Raw
        )
    lib = _load_libcrypto()
    pkey = lib.EVP_PKEY_new_raw_private_key(_EVP_PKEY_ED25519, None, private_key, 32)
    if not pkey:
        raise ValueError("failed to load Ed25519 private key")
    try:
        out_buf = ctypes.create_string_buffer(32)
        out_len = ctypes.c_size_t(32)
        if lib.EVP_PKEY_get_raw_public_key(pkey, out_buf, ctypes.byref(out_len)) != 1 or out_len.value != 32:
            raise ValueError("failed to derive Ed25519 public key")
        return bytes(out_buf.raw)
    finally:
        lib.EVP_PKEY_free(pkey)


def ed25519_generate_keypair() -> tuple[bytes, bytes]:
    """Generate a fresh cryptographically random (private_seed_32, public_key_32) Ed25519 keypair."""
    private_key = os.urandom(32)
    return private_key, ed25519_public_key_from_private(private_key)


def ed25519_sign(private_key: bytes, message: bytes) -> bytes:
    """Sign message bytes with a 32-byte Ed25519 private seed, returning a 64-byte signature."""
    if type(private_key) is not bytes or len(private_key) != 32:
        raise ValueError("invalid private key")
    if type(message) is not bytes:
        raise ValueError("invalid signed message")
    if _has_cryptography():
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        return Ed25519PrivateKey.from_private_bytes(private_key).sign(message)

    lib = _load_libcrypto()
    pkey = lib.EVP_PKEY_new_raw_private_key(_EVP_PKEY_ED25519, None, private_key, 32)
    if not pkey:
        raise ValueError("failed to load Ed25519 private key")
    ctx = lib.EVP_MD_CTX_new()
    if not ctx:
        lib.EVP_PKEY_free(pkey)
        raise RuntimeError("failed to allocate EVP_MD_CTX")
    try:
        if lib.EVP_DigestSignInit(ctx, None, None, None, pkey) != 1:
            raise ValueError("EVP_DigestSignInit failed")
        sig_buf = ctypes.create_string_buffer(64)
        sig_len = ctypes.c_size_t(64)
        if lib.EVP_DigestSign(ctx, sig_buf, ctypes.byref(sig_len), message, len(message)) != 1 or sig_len.value != 64:
            raise ValueError("EVP_DigestSign failed")
        return bytes(sig_buf.raw)
    finally:
        lib.EVP_MD_CTX_free(ctx)
        lib.EVP_PKEY_free(pkey)


def ed25519_verify(public_key: bytes, signature: bytes, message: bytes) -> None:
    """Verify an RFC 8032 Ed25519 signature using cryptography or OpenSSL libcrypto."""
    if type(public_key) is not bytes or len(public_key) != 32:
        raise ValueError("invalid public key")
    if type(signature) is not bytes or len(signature) != 64:
        raise ValueError("invalid signature")
    if type(message) is not bytes:
        raise ValueError("invalid signed message")

    if _has_cryptography():
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

        try:
            Ed25519PublicKey.from_public_bytes(public_key).verify(signature, message)
        except (InvalidSignature, TypeError, ValueError) as exc:
            raise ValueError("invalid signature") from exc
        return

    lib = _load_libcrypto()
    pkey = lib.EVP_PKEY_new_raw_public_key(_EVP_PKEY_ED25519, None, public_key, 32)
    if not pkey:
        raise ValueError("invalid public key")
    ctx = lib.EVP_MD_CTX_new()
    if not ctx:
        lib.EVP_PKEY_free(pkey)
        raise RuntimeError("failed to allocate EVP_MD_CTX")
    try:
        if lib.EVP_DigestVerifyInit(ctx, None, None, None, pkey) != 1:
            raise ValueError("invalid signature")
        rc = lib.EVP_DigestVerify(ctx, signature, 64, message, len(message))
        if rc != 1:
            raise ValueError("invalid signature")
    finally:
        lib.EVP_MD_CTX_free(ctx)
        lib.EVP_PKEY_free(pkey)
