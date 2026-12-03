"""Generacion y derivacion de flags personalizadas por campus_id.

Este modulo es la unica fuente de verdad para el formato de flag y la
derivacion HMAC. El plugin de CTFd y los modulos criptograficos lo importan,
de modo que la validacion existente no se duplica ni cambia.
"""

from __future__ import annotations

import hashlib
import hmac

FLAG_PREFIX = "SSI-CTF"

# Debe coincidir con el content de cada flag campus_hmac en CTFd.
CHALLENGE_SECRETS = {
    "aes_ecb_patrones": "aes-ecb-2026-secret",
    "aes_cbc_decrypt": "aes-cbc-2026-secret",
    "aes_modos_flujo_gcm": "aes-flow-2026-secret",
    "rsa_confidencialidad": "rsa-oaep-2026-secret",
    "rsa_firma_autenticidad": "rsa-sign-2026-secret",
    "rsa_cifrado_hibrido": "rsa-hybrid-2026-secret",
    "hash_integridad": "hash-integridad-2026-secret",
    "gpg_simetrico": "gpg-sym-2026-secret",
    "gpg_asimetrico": "gpg-asym-2026-secret",
    "x509_certificado": "x509-2026-secret",
}


# Tipo de artefacto que sirve el plugin para cada reto (flag.data).
CHALLENGE_KINDS = {
    "aes_ecb_patrones": "aes_ecb",
    "aes_cbc_decrypt": "aes_cbc_pass",
    "aes_modos_flujo_gcm": "aes_flow",
    "rsa_confidencialidad": "rsa_oaep",
    "rsa_firma_autenticidad": "rsa_sign",
    "rsa_cifrado_hibrido": "rsa_hybrid",
    "hash_integridad": "hash",
    "gpg_simetrico": "gpg_sym",
    "gpg_asimetrico": "gpg_asym",
    "x509_certificado": "x509",
}

KIND_BY_SECRET = {
    CHALLENGE_SECRETS[slug]: kind for slug, kind in CHALLENGE_KINDS.items()
}


def get_challenge_secret(challenge_slug: str) -> str:
    """Secret_key del reto; un slug desconocido es un error, no un default."""
    try:
        return CHALLENGE_SECRETS[challenge_slug]
    except KeyError:
        raise ValueError(f"Sin secret_key para {challenge_slug}") from None


def build_campus_flag(secret_key: str, campus_id: str) -> str:
    """Flag personalizada: SSI-CTF{HMAC-SHA256(secreto, campus_id)[:16]}."""
    digest = hmac.new(
        secret_key.strip().encode("utf-8"),
        str(campus_id).strip().encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()[:16]
    return f"{FLAG_PREFIX}{{{digest}}}"


def derive(secret: str, campus_id: str, label: str, length: int = 16) -> bytes:
    """Deriva clave/IV determinista por alumno y etiqueta."""
    return hmac.new(
        secret.encode("utf-8"),
        f"{campus_id}:{label}".encode("utf-8"),
        hashlib.sha256,
    ).digest()[:length]
