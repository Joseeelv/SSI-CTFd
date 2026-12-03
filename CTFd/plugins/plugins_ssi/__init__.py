import base64
import datetime
import hashlib
import hmac
import io
import os
import random
import struct
import subprocess
import tempfile
import threading
import zipfile
from functools import lru_cache

# Crypto
from cryptography.hazmat.primitives import hashes, padding, serialization
from cryptography.hazmat.primitives.asymmetric import padding as asym_padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from flask import Blueprint, Response, abort, jsonify, request, url_for
from werkzeug.http import dump_options_header, parse_options_header
from werkzeug.utils import secure_filename

from CTFd.models import Challenges, Flags
from CTFd.plugins import register_plugin_assets_directory
from CTFd.plugins.flags import FLAG_CLASSES, BaseFlag
from CTFd.utils.decorators import admins_only, authed_only
from CTFd.utils.helpers import markup
from CTFd.utils.user import get_current_user

FLAG_PREFIX = "SSI-CTF"


def get_campus_id(user):
    if user is None:
        return None
    value = getattr(user, "campus_id", None)
    if value is None:
        for field in user.get_fields():
            if field.name == "campus_id":
                value = field.value
                break
    if value is None:
        return None
    return str(value).strip() or None


def build_campus_flag(secret_key: str, campus_id: str) -> str:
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


# ---------- RSA ----------
def _is_probable_prime(n: int, rounds: int = 24) -> bool:
    if n < 2:
        return False
    for small in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % small == 0:
            return n == small

    d = n - 1
    r = 0
    while d % 2 == 0:
        d //= 2
        r += 1

    for _ in range(rounds):
        a = random.randrange(2, n - 1)
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _random_prime(bits: int, rng: random.Random) -> int:
    while True:
        candidate = rng.getrandbits(bits) | (1 << (bits - 1)) | 1
        if _is_probable_prime(candidate):
            return candidate


def _rsa_params(secret: str, campus_id: str):
    """Genera p, q, n, e deterministas por alumno.

    p y q son primos de 128 bits y q es el siguiente primo tras p,
    por lo que n es de 256 bits y factorizable por Fermat.
    """
    seed = int.from_bytes(
        hmac.new(
            secret.encode("utf-8"),
            f"{campus_id}:rsa-seed".encode("utf-8"),
            hashlib.sha256,
        ).digest(),
        "big",
    )
    rng = random.Random(seed)
    e = 65537

    while True:
        p = _random_prime(128, rng)
        q = p + 2
        while not _is_probable_prime(q):
            q += 2
        phi = (p - 1) * (q - 1)
        if phi % e != 0:
            return p, q, p * q, e


# ---------- AES ----------
def aes_cbc_encrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    padder = padding.PKCS7(128).padder()
    padded = padder.update(data) + padder.finalize()
    encryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return encryptor.update(padded) + encryptor.finalize()


def aes_cbc_decrypt(key: bytes, iv: bytes, ct: bytes) -> bytes:
    decryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    padded = decryptor.update(ct) + decryptor.finalize()
    unpadder = padding.PKCS7(128).unpadder()
    return unpadder.update(padded) + unpadder.finalize()


def aes_ctr_encrypt(key: bytes, nonce: bytes, data: bytes) -> bytes:
    encryptor = Cipher(algorithms.AES(key), modes.CTR(nonce)).encryptor()
    return encryptor.update(data) + encryptor.finalize()


def aes_stream_encrypt(mode, key: bytes, iv: bytes, data: bytes) -> bytes:
    """OFB/CFB/CTR: mismo cifrado y descifrado, sin padding."""
    encryptor = Cipher(algorithms.AES(key), mode(iv)).encryptor()
    return encryptor.update(data) + encryptor.finalize()


# ---------- Artefactos descargables ----------
AES_ARTIFACTS = [
    (
        "aes_challenge_bin",
        "challenge.bin",
        "flag cifrada con AES-CBC (16 bytes de IV + ciphertext)",
    ),
    (
        "aes_challenge_ctr_bin",
        "challenge-ctr.bin",
        "variante CTR con nonce reutilizado",
    ),
    (
        "aes_known_bin",
        "known.bin",
        "texto conocido cifrado con el mismo nonce (reto CTR)",
    ),
]

AES_ECB_ARTIFACTS = [
    ("aes_ecb_clave", "clave.hex", "clave AES-128 en hexadecimal"),
    ("aes_ecb_iv", "iv.hex", "IV de CBC en hexadecimal"),
    ("aes_ecb_mensaje_ecb", "mensaje_ecb.enc", "mensaje cifrado en AES-128-ECB"),
    ("aes_ecb_mensaje_cbc", "mensaje_cbc.enc", "el mismo mensaje en AES-128-CBC"),
]

AES_CBC_PASS_ARTIFACTS = [
    (
        "aes_cbc_pass_documento",
        "documento.enc",
        "documento cifrado con AES-256-CBC y PBKDF2",
    ),
]

AES_FLOW_ARTIFACTS = [
    ("aes_flow_etapa1", "etapa_1_ofb.enc", "etapa 1: AES-256-OFB"),
    ("aes_flow_etapa2", "etapa_2_cfb.enc", "etapa 2: AES-256-CFB"),
    ("aes_flow_etapa3", "etapa_3_ctr.enc", "etapa 3: AES-256-CTR"),
    ("aes_flow_etapa4", "etapa_4_gcm.bin", "etapa 4: AES-256-GCM (nonce||ct||tag)"),
]

RSA_ARTIFACTS = [
    ("rsa_pubkey", "pubkey.pem", "clave publica RSA (n de 256 bits)"),
    ("rsa_secret_bin", "secret.bin", "flag cifrada con RSA"),
]

RSA_OAEP_ARTIFACTS = [
    ("rsa_oaep_pubkey", "public_key.pem", "clave publica RSA-2048"),
    ("rsa_oaep_privkey", "private_key.pem", "clave privada RSA-2048"),
    ("rsa_oaep_mensaje", "mensaje_cifrado.bin", "flag cifrada con RSA-OAEP"),
]

RSA_SIGN_ARTIFACTS = [
    ("rsa_sign_pubkey", "public_key.pem", "clave publica RSA-2048 autentica"),
    ("rsa_sign_msg", "mensaje_1.txt", "candidato 1", {"index": 1}),
    ("rsa_sign_msg", "mensaje_2.txt", "candidato 2", {"index": 2}),
    ("rsa_sign_msg", "mensaje_3.txt", "candidato 3", {"index": 3}),
    ("rsa_sign_msg", "mensaje_4.txt", "candidato 4", {"index": 4}),
    ("rsa_sign_sig", "firma_1.bin", "firma del candidato 1", {"index": 1}),
    ("rsa_sign_sig", "firma_2.bin", "firma del candidato 2", {"index": 2}),
    ("rsa_sign_sig", "firma_3.bin", "firma del candidato 3", {"index": 3}),
    ("rsa_sign_sig", "firma_4.bin", "firma del candidato 4", {"index": 4}),
]

RSA_HYBRID_ARTIFACTS = [
    ("rsa_hybrid_keyenc", "key.bin.enc", "clave AES-256 cifrada con RSA-OAEP"),
    ("rsa_hybrid_file", "archivo_secreto.enc", "imagen BMP cifrada con AES-256-CBC"),
    ("rsa_hybrid_iv", "iv.hex", "IV de AES en hexadecimal"),
    ("rsa_hybrid_pubkey", "public_key.pem", "clave publica RSA-2048"),
    ("rsa_hybrid_privkey", "private_key.pem", "clave privada RSA-2048"),
]

HASH_ARTIFACTS = [
    ("hash_docs", "documentos.zip", "25 documentos candidatos"),
    ("hash_hashes", "hashes.txt", "SHA-256 y MD5 del documento autentico"),
    ("hash_verify", "verificar.sh", "script de comprobacion"),
]

GPG_SYM_ARTIFACTS = [
    ("gpg_sym_mensaje", "mensaje.gpg", "mensaje cifrado con GPG simetrico AES-256"),
]

GPG_ASYM_ARTIFACTS = [
    ("gpg_asym_pubkey", "clave_publica.asc", "clave publica GPG"),
    ("gpg_asym_privkey", "clave_privada.asc", "clave privada GPG"),
    ("gpg_asym_mensaje", "mensaje.txt", "mensaje firmado"),
    ("gpg_asym_firma", "firma.asc", "firma detached"),
    ("gpg_asym_enc", "mensaje_cifrado.gpg", "mensaje cifrado a la clave publica"),
]

X509_ARTIFACTS = [
    ("x509_cert", "certificado.pem", "certificado autofirmado"),
    ("x509_key", "clave_privada.pem", "clave privada del certificado"),
]

AES_WEAK_ARTIFACTS = [
    (
        "aes_weak_credenciales",
        "credenciales.enc",
        "AES-256 con contrasena de 4 digitos y modo desconocido",
    ),
]

AES_ECB_BMP_ARTIFACTS = [
    (
        "aes_ecb_bmp_file",
        "flag_ecb.bmp",
        "BMP con la flag dibujada y cifrada en AES-256-ECB",
    ),
]

RSA_COMMON_ARTIFACTS = [
    ("rsa_common_pub1", "pub1.pem", "clave publica RSA con e=65537"),
    ("rsa_common_pub2", "pub2.pem", "clave publica RSA con e=17"),
    ("rsa_common_c1", "cipher1.bin", "flag cifrada con e=65537"),
    ("rsa_common_c2", "cipher2.bin", "la misma flag cifrada con e=17"),
]

X509_SIGNED_ARTIFACTS = [
    ("x509_signed_cert", "servidor.crt", "certificado autofirmado"),
    ("x509_signed_zip", "mensajes.zip", "50 pares mensaje/firma"),
]

RSA_LOW_EXP_ARTIFACTS = [
    ("rsa_low_exp_cert", "admin.crt", "certificado con clave RSA e=3"),
    ("rsa_low_exp_key", "clave_sesion.enc", "clave AES cifrada con RSA sin padding"),
    ("rsa_low_exp_data", "datos_secretos.enc", "flag cifrada con AES-256-OFB"),
]


def build_download_block(challenge) -> str:
    """HTML con los enlaces de descarga personalizados del reto.

    El tipo de artefacto se lee de flag.data.
    """
    flag = Flags.query.filter_by(challenge_id=challenge.id, type="campus_hmac").first()
    if flag is None:
        return ""

    user = get_current_user()
    if user is not None and get_campus_id(user) is None:
        return (
            '<span class="campus-downloads"><strong>Descargas personalizadas:</strong><br>'
            "Tu cuenta no tiene <code>campus_id</code>; usa una cuenta de alumno para "
            "descargar los artefactos.</span>"
        )

    kind = (flag.data or "aes").strip().lower()
    if kind == "ninguno":
        return ""
    if kind == "rsa":
        artifacts = RSA_ARTIFACTS
    elif kind == "aes":
        artifacts = AES_ARTIFACTS
    elif kind == "aes_ecb":
        artifacts = AES_ECB_ARTIFACTS
    elif kind == "aes_cbc_pass":
        artifacts = AES_CBC_PASS_ARTIFACTS
    elif kind == "aes_flow":
        artifacts = AES_FLOW_ARTIFACTS
    elif kind == "rsa_oaep":
        artifacts = RSA_OAEP_ARTIFACTS
    elif kind == "rsa_sign":
        artifacts = RSA_SIGN_ARTIFACTS
    elif kind == "rsa_hybrid":
        artifacts = RSA_HYBRID_ARTIFACTS
    elif kind == "hash":
        artifacts = HASH_ARTIFACTS
    elif kind == "gpg_sym":
        artifacts = GPG_SYM_ARTIFACTS
    elif kind == "gpg_asym":
        artifacts = GPG_ASYM_ARTIFACTS
    elif kind == "x509":
        artifacts = X509_ARTIFACTS
    elif kind == "aes_weak_bruteforce":
        artifacts = AES_WEAK_ARTIFACTS
    elif kind == "aes_ecb_bmp":
        artifacts = AES_ECB_BMP_ARTIFACTS
    elif kind == "rsa_common_modulus":
        artifacts = RSA_COMMON_ARTIFACTS
    elif kind == "x509_signed_zip":
        artifacts = X509_SIGNED_ARTIFACTS
    elif kind == "rsa_low_exponent":
        artifacts = RSA_LOW_EXP_ARTIFACTS
    else:
        artifacts = AES_ARTIFACTS + RSA_ARTIFACTS

    lines = [
        '<span class="campus-downloads">',
        "<strong>Descargas personalizadas:</strong><br>",
    ]
    for artifact in artifacts:
        endpoint, filename, note = artifact[:3]
        values = {"challenge_id": challenge.id}
        if len(artifact) == 4:
            values.update(artifact[3])
        url = url_for(f"campus_docs.{endpoint}", **values)
        lines.append(f'<a href="{url}">{filename}</a> &mdash; {note}<br>')

    lines.append("</span>")
    return "".join(lines)


def patch_challenge_html():
    """Anade los enlaces de descarga al final de la descripcion del reto."""
    original = Challenges.html.fget
    if getattr(original, "_ssi_patched", False):
        return

    def html(self):
        rendered = original(self)
        block = build_download_block(self)
        if not block:
            return rendered
        return rendered + markup(block)

    html._ssi_patched = True
    Challenges.html = property(html)


# ---------- Blueprint ----------
campus_bp = Blueprint("campus_docs", __name__, url_prefix="/campus")


@campus_bp.after_request
def prefix_download_filename(response):
    content_disposition = response.headers.get("Content-Disposition")
    if not content_disposition:
        return response

    disposition, options = parse_options_header(content_disposition)
    filename = options.get("filename")
    user = get_current_user()
    if disposition.lower() != "attachment" or not filename or user is None:
        return response

    username = secure_filename(user.name) or f"user-{user.id}"
    stem, extension = os.path.splitext(filename)
    options["filename"] = f"{stem}-{username}{extension}"
    response.headers["Content-Disposition"] = dump_options_header(disposition, options)
    return response


# --- Flag document (solo admins) ---
@campus_bp.route("/documento/<int:challenge_id>")
@admins_only
def documento(challenge_id):
    user = get_current_user()
    campus_id = get_campus_id(user)
    if not campus_id:
        abort(403)

    challenge = Challenges.query.filter_by(
        id=challenge_id, state="visible"
    ).first_or_404()
    flag = Flags.query.filter_by(challenge_id=challenge.id, type="campus_hmac").first()
    if flag is None:
        abort(404)

    user_flag = build_campus_flag(flag.content, campus_id)
    body = (
        f"Reto: {challenge.name}\n"
        f"Participante: {campus_id}\n"
        f"Reto ID: {challenge.id}\n"
        f"\n{user_flag}\n"
    )
    return Response(
        body,
        mimetype="text/plain; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="reto-{challenge.id}.txt"'
        },
    )


# --- AES-CBC: challenge.bin (IV + ciphertext de la flag) ---
@campus_bp.route("/aes/<int:challenge_id>/challenge.bin")
@authed_only
def aes_challenge_bin(challenge_id):
    return _aes_cbc_artifact(challenge_id, "challenge.bin")


# --- AES-CBC: padding oracle ---
@campus_bp.route("/aes/<int:challenge_id>/oracle", methods=["POST"])
@authed_only
def aes_padding_oracle(challenge_id):
    """Responde si un ciphertext arbitrario tiene padding PKCS#7 valido."""
    user = get_current_user()
    campus_id = get_campus_id(user)
    if not campus_id:
        abort(403)

    flag = Flags.query.filter_by(
        challenge_id=challenge_id, type="campus_hmac"
    ).first_or_404()
    key = derive(flag.content, campus_id, "aes-key")

    data = request.get_json(silent=True) or {}
    try:
        iv = base64.b64decode(data["iv"], validate=True)
        ct = base64.b64decode(data["ct"], validate=True)
    except (KeyError, ValueError, TypeError):
        abort(400, description="Se espera JSON con 'iv' y 'ct' en base64")

    if len(iv) != 16 or len(ct) == 0 or len(ct) % 16 != 0:
        abort(400, description="IV de 16 bytes y ciphertext multiplo de 16")

    try:
        aes_cbc_decrypt(key, iv, ct)
        valid = True
    except ValueError:
        valid = False

    return jsonify({"valid": valid})


# --- AES-CTR (reto alternativo): challenge-ctr.bin + known.bin ---
@campus_bp.route("/aes/<int:challenge_id>/challenge-ctr.bin")
@authed_only
def aes_challenge_ctr_bin(challenge_id):
    return _aes_ctr_artifact(challenge_id, "challenge-ctr.bin", include_flag=True)


@campus_bp.route("/aes/<int:challenge_id>/known.bin")
@authed_only
def aes_known_bin(challenge_id):
    return _aes_ctr_artifact(challenge_id, "known.bin", include_flag=False)


def _aes_cbc_artifact(challenge_id: int, filename: str):
    user = get_current_user()
    campus_id = get_campus_id(user)
    if not campus_id:
        abort(403)

    flag = Flags.query.filter_by(
        challenge_id=challenge_id, type="campus_hmac"
    ).first_or_404()
    secret = flag.content

    user_flag = build_campus_flag(secret, campus_id).encode()
    key = derive(secret, campus_id, "aes-key")
    iv = derive(secret, campus_id, "aes-iv")

    # Formato: 16 bytes de IV + ciphertext AES-CBC con padding PKCS#7
    ct = iv + aes_cbc_encrypt(key, iv, user_flag)

    return Response(
        ct,
        mimetype="application/octet-stream",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Cache-Control": "no-store",
        },
    )


def _aes_ctr_artifact(challenge_id: int, filename: str, include_flag: bool):
    user = get_current_user()
    campus_id = get_campus_id(user)
    if not campus_id:
        abort(403)

    flag = Flags.query.filter_by(
        challenge_id=challenge_id, type="campus_hmac"
    ).first_or_404()
    secret = flag.content

    user_flag = build_campus_flag(secret, campus_id).encode()
    key = derive(secret, campus_id, "aes-key")
    nonce = derive(secret, campus_id, "aes-nonce")

    if include_flag:
        plaintext = user_flag
    else:
        # Mensaje conocido de la MISMA longitud exacta que la flag.
        # CTR reutiliza el mismo keystream, asi que el XOR recupera todo.
        known_prefix = b"FLAG{"
        known_suffix = b"}"
        filler_len = max(0, len(user_flag) - len(known_prefix) - len(known_suffix))
        plaintext = (known_prefix + b"A" * filler_len + known_suffix)[: len(user_flag)]

    ct = aes_ctr_encrypt(key, nonce, plaintext)

    return Response(
        ct,
        mimetype="application/octet-stream",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Cache-Control": "no-store",
        },
    )


# --- RSA: pubkey.pem ---
@campus_bp.route("/rsa/<int:challenge_id>/pubkey.pem")
@authed_only
def rsa_pubkey(challenge_id):
    user = get_current_user()
    campus_id = get_campus_id(user)
    if not campus_id:
        abort(403)

    flag = Flags.query.filter_by(
        challenge_id=challenge_id, type="campus_hmac"
    ).first_or_404()
    secret = flag.content

    # n de 256 bits con factores primos cercanos (Fermat)
    _p, _q, n, e = _rsa_params(secret, campus_id)

    from cryptography.hazmat.primitives.asymmetric import rsa as rsa_mod

    pub_numbers = rsa_mod.RSAPublicNumbers(e, n)
    pubkey = pub_numbers.public_key()

    pem = pubkey.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return Response(
        pem,
        mimetype="application/x-pem-file",
        headers={
            "Content-Disposition": 'attachment; filename="pubkey.pem"',
            "Cache-Control": "no-store",
        },
    )


# --- RSA: secret.bin (flag cifrada con RSA) ---
@campus_bp.route("/rsa/<int:challenge_id>/secret.bin")
@authed_only
def rsa_secret_bin(challenge_id):
    user = get_current_user()
    campus_id = get_campus_id(user)
    if not campus_id:
        abort(403)

    flag = Flags.query.filter_by(
        challenge_id=challenge_id, type="campus_hmac"
    ).first_or_404()
    secret = flag.content

    user_flag = build_campus_flag(secret, campus_id).encode()

    # Mismas p, q que en pubkey
    _p, _q, n, e = _rsa_params(secret, campus_id)

    # RSA "de libro": el alumno debe factorizar n y calcular d
    m = int.from_bytes(user_flag, "big")
    c = pow(m, e, n)
    ct = c.to_bytes((n.bit_length() + 7) // 8, "big")

    return Response(
        ct,
        mimetype="application/octet-stream",
        headers={
            "Content-Disposition": 'attachment; filename="secret.bin"',
            "Cache-Control": "no-store",
        },
    )


# ---------- AES ECB Patterns ----------
@campus_bp.route("/aes_ecb/<int:challenge_id>/clave.hex")
@authed_only
def aes_ecb_clave(challenge_id):
    user = get_current_user()
    campus_id = get_campus_id(user)
    if not campus_id:
        abort(403)
    flag = Flags.query.filter_by(
        challenge_id=challenge_id, type="campus_hmac"
    ).first_or_404()
    key = derive(flag.content, campus_id, "aes-key", 16)
    return Response(
        key.hex().encode() + b"\n",
        mimetype="text/plain",
        headers={
            "Content-Disposition": 'attachment; filename="clave.hex"',
            "Cache-Control": "no-store",
        },
    )


@campus_bp.route("/aes_ecb/<int:challenge_id>/iv.hex")
@authed_only
def aes_ecb_iv(challenge_id):
    user = get_current_user()
    campus_id = get_campus_id(user)
    if not campus_id:
        abort(403)
    flag = Flags.query.filter_by(
        challenge_id=challenge_id, type="campus_hmac"
    ).first_or_404()
    iv = derive(flag.content, campus_id, "aes-iv", 16)
    return Response(
        iv.hex().encode() + b"\n",
        mimetype="text/plain",
        headers={
            "Content-Disposition": 'attachment; filename="iv.hex"',
            "Cache-Control": "no-store",
        },
    )


@campus_bp.route("/aes_ecb/<int:challenge_id>/mensaje_ecb.enc")
@authed_only
def aes_ecb_mensaje_ecb(challenge_id):
    return _aes_ecb_artifact(challenge_id, "mensaje_ecb.enc", mode="ecb")


@campus_bp.route("/aes_ecb/<int:challenge_id>/mensaje_cbc.enc")
@authed_only
def aes_ecb_mensaje_cbc(challenge_id):
    return _aes_ecb_artifact(challenge_id, "mensaje_cbc.enc", mode="cbc")


def _aes_ecb_artifact(challenge_id: int, filename: str, mode: str):
    user = get_current_user()
    campus_id = get_campus_id(user)
    if not campus_id:
        abort(403)
    flag = Flags.query.filter_by(
        challenge_id=challenge_id, type="campus_hmac"
    ).first_or_404()
    secret = flag.content
    user_flag = build_campus_flag(secret, campus_id).encode()
    key = derive(secret, campus_id, "aes-key", 16)
    iv = derive(secret, campus_id, "aes-iv", 16)
    bloque = b"BLOQUE-REPETIDO!"
    plaintext = (
        bloque * 8
        + b"\n\nParticipante: "
        + campus_id.encode()
        + b"\nFlag: "
        + user_flag
        + b"\n"
    )
    if mode == "ecb":
        ct = aes_cbc_encrypt(key, b"\x00" * 16, plaintext)  # ECB via CBC with zero IV
        # Use pure ECB
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

        enc = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
        padder = padding.PKCS7(128).padder()
        padded = padder.update(plaintext) + padder.finalize()
        ct = enc.update(padded) + enc.finalize()
    else:
        ct = aes_cbc_encrypt(key, iv, plaintext)
    return Response(
        ct,
        mimetype="application/octet-stream",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Cache-Control": "no-store",
        },
    )


# ---------- AES CBC with Password ----------
@campus_bp.route("/aes_cbc_pass/<int:challenge_id>/documento.enc")
@authed_only
def aes_cbc_pass_documento(challenge_id):
    user = get_current_user()
    campus_id = get_campus_id(user)
    if not campus_id:
        abort(403)
    flag = Flags.query.filter_by(
        challenge_id=challenge_id, type="campus_hmac"
    ).first_or_404()
    secret = flag.content
    plaintext = (
        f"Acta de la sesion secreta del laboratorio.\n\n"
        f"Participante: {campus_id}\n"
        f"Flag: {build_campus_flag(secret, campus_id)}\n\n"
        "La contrasena es el unico secreto compartido; el IV no lo es.\n"
    ).encode()
    # Use openssl to encrypt with PBKDF2, matching the expected format
    import os
    import subprocess

    passphrase = "uca2026"
    proc = subprocess.run(
        [
            "openssl",
            "enc",
            "-aes-256-cbc",
            "-pbkdf2",
            "-iter",
            "200000",
            "-pass",
            f"pass:{passphrase}",
        ],
        input=plaintext,
        capture_output=True,
    )
    if proc.returncode != 0:
        abort(500, description="OpenSSL encryption failed")
    return Response(
        proc.stdout,
        mimetype="application/octet-stream",
        headers={
            "Content-Disposition": 'attachment; filename="documento.enc"',
            "Cache-Control": "no-store",
        },
    )


# ---------- AES Flow / GCM ----------
@campus_bp.route("/aes_flow/<int:challenge_id>/etapa_1_ofb.enc")
@authed_only
def aes_flow_etapa1(challenge_id):
    return _aes_flow_artifact(challenge_id, "etapa_1_ofb.enc", 1)


@campus_bp.route("/aes_flow/<int:challenge_id>/etapa_2_cfb.enc")
@authed_only
def aes_flow_etapa2(challenge_id):
    return _aes_flow_artifact(challenge_id, "etapa_2_cfb.enc", 2)


@campus_bp.route("/aes_flow/<int:challenge_id>/etapa_3_ctr.enc")
@authed_only
def aes_flow_etapa3(challenge_id):
    return _aes_flow_artifact(challenge_id, "etapa_3_ctr.enc", 3)


@campus_bp.route("/aes_flow/<int:challenge_id>/etapa_4_gcm.bin")
@authed_only
def aes_flow_etapa4(challenge_id):
    return _aes_flow_artifact(challenge_id, "etapa_4_gcm.bin", 4)


def _aes_flow_artifact(challenge_id: int, filename: str, etapa: int):
    user = get_current_user()
    campus_id = get_campus_id(user)
    if not campus_id:
        abort(403)
    flag = Flags.query.filter_by(
        challenge_id=challenge_id, type="campus_hmac"
    ).first_or_404()
    secret = flag.content
    user_flag = build_campus_flag(secret, campus_id).encode()

    if etapa == 1:
        key = derive(secret, campus_id, "key-ofb", 32)
        iv = derive(secret, campus_id, "iv-ofb", 16)
        next_key = derive(secret, campus_id, "key-cfb", 32)
        next_iv = derive(secret, campus_id, "iv-cfb", 16)
        plaintext = f"Etapa 2: AES-256-CFB\nclave={next_key.hex()}\niv={next_iv.hex()}\n".encode()
        ct = aes_stream_encrypt(modes.OFB, key, iv, plaintext)
    elif etapa == 2:
        key = derive(secret, campus_id, "key-cfb", 32)
        iv = derive(secret, campus_id, "iv-cfb", 16)
        next_key = derive(secret, campus_id, "key-ctr", 32)
        next_iv = derive(secret, campus_id, "iv-ctr", 16)
        plaintext = f"Etapa 3: AES-256-CTR\nclave={next_key.hex()}\niv={next_iv.hex()}\n".encode()
        ct = aes_stream_encrypt(modes.CFB, key, iv, plaintext)
    elif etapa == 3:
        key = derive(secret, campus_id, "key-ctr", 32)
        iv = derive(secret, campus_id, "iv-ctr", 16)
        next_key = derive(secret, campus_id, "key-gcm", 32)
        next_nonce = derive(secret, campus_id, "nonce-gcm", 12)
        plaintext = (
            f"Etapa 4: AES-256-GCM\n"
            f"clave={next_key.hex()}\n"
            f"nonce={next_nonce.hex()}\n"
            "formato=nonce||ciphertext||tag\n"
            f"aad=campus-{campus_id}\n"
        ).encode()
        ct = aes_stream_encrypt(modes.CTR, key, iv, plaintext)
    elif etapa == 4:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        key = derive(secret, campus_id, "key-gcm", 32)
        nonce = derive(secret, campus_id, "nonce-gcm", 12)
        aad = f"campus-{campus_id}".encode()
        plaintext = f"Participante: {campus_id}\nFlag: {user_flag.decode()}\n".encode()
        blob = AESGCM(key).encrypt(nonce, plaintext, aad)
        ct = nonce + blob
    else:
        abort(404)

    return Response(
        ct,
        mimetype="application/octet-stream",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Cache-Control": "no-store",
        },
    )


# ---------- RSA OAEP Confidencialidad ----------
@campus_bp.route("/rsa_oaep/<int:challenge_id>/public_key.pem")
@authed_only
def rsa_oaep_pubkey(challenge_id):
    user = get_current_user()
    campus_id = get_campus_id(user)
    if not campus_id:
        abort(403)
    flag = Flags.query.filter_by(
        challenge_id=challenge_id, type="campus_hmac"
    ).first_or_404()
    secret = flag.content
    # Generate deterministic RSA key for this student/challenge
    seed = int.from_bytes(
        hmac.new(
            secret.encode(), f"{campus_id}:rsa-oaep-seed".encode(), hashlib.sha256
        ).digest(),
        "big",
    )
    import random

    rng = random.Random(seed)
    e = 65537

    def is_probable_prime(n, rounds=24):
        if n < 2:
            return False
        for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
            if n % p == 0:
                return n == p
        d, r = n - 1, 0
        while d % 2 == 0:
            d //= 2
            r += 1
        for _ in range(rounds):
            a = rng.randrange(2, n - 1)
            x = pow(a, d, n)
            if x == 1 or x == n - 1:
                continue
            for _ in range(r - 1):
                x = pow(x, 2, n)
                if x == n - 1:
                    break
            else:
                return False
        return True

    def gen_prime(bits):
        while True:
            c = rng.getrandbits(bits) | (1 << (bits - 1)) | 1
            if is_probable_prime(c):
                return c

    while True:
        p = gen_prime(1024)
        q = gen_prime(1024)
        if (p - 1) * (q - 1) % e != 0:
            break
    n = p * q
    from cryptography.hazmat.primitives.asymmetric import rsa as rsa_mod

    pub = rsa_mod.RSAPublicNumbers(e, n).public_key()
    pem = pub.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return Response(
        pem,
        mimetype="application/x-pem-file",
        headers={
            "Content-Disposition": 'attachment; filename="public_key.pem"',
            "Cache-Control": "no-store",
        },
    )


@campus_bp.route("/rsa_oaep/<int:challenge_id>/private_key.pem")
@authed_only
def rsa_oaep_privkey(challenge_id):
    user = get_current_user()
    campus_id = get_campus_id(user)
    if not campus_id:
        abort(403)
    flag = Flags.query.filter_by(
        challenge_id=challenge_id, type="campus_hmac"
    ).first_or_404()
    secret = flag.content
    seed = int.from_bytes(
        hmac.new(
            secret.encode(), f"{campus_id}:rsa-oaep-seed".encode(), hashlib.sha256
        ).digest(),
        "big",
    )
    import random

    rng = random.Random(seed)
    e = 65537

    def is_probable_prime(n, rounds=24):
        if n < 2:
            return False
        for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
            if n % p == 0:
                return n == p
        d, r = n - 1, 0
        while d % 2 == 0:
            d //= 2
            r += 1
        for _ in range(rounds):
            a = rng.randrange(2, n - 1)
            x = pow(a, d, n)
            if x == 1 or x == n - 1:
                continue
            for _ in range(r - 1):
                x = pow(x, 2, n)
                if x == n - 1:
                    break
            else:
                return False
        return True

    def gen_prime(bits):
        while True:
            c = rng.getrandbits(bits) | (1 << (bits - 1)) | 1
            if is_probable_prime(c):
                return c

    while True:
        p = gen_prime(1024)
        q = gen_prime(1024)
        if (p - 1) * (q - 1) % e != 0:
            break
    n = p * q
    d = pow(e, -1, (p - 1) * (q - 1))
    from cryptography.hazmat.primitives.asymmetric import rsa as rsa_mod

    # q_inv = q^-1 mod p
    q_inv = pow(q, -1, p)
    pub_numbers = rsa_mod.RSAPublicNumbers(e, n)
    priv = rsa_mod.RSAPrivateNumbers(
        p, q, d, d % (p - 1), d % (q - 1), q_inv, pub_numbers
    ).private_key()
    pem = priv.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    return Response(
        pem,
        mimetype="application/x-pem-file",
        headers={
            "Content-Disposition": 'attachment; filename="private_key.pem"',
            "Cache-Control": "no-store",
        },
    )


@campus_bp.route("/rsa_oaep/<int:challenge_id>/mensaje_cifrado.bin")
@authed_only
def rsa_oaep_mensaje(challenge_id):
    user = get_current_user()
    campus_id = get_campus_id(user)
    if not campus_id:
        abort(403)
    flag = Flags.query.filter_by(
        challenge_id=challenge_id, type="campus_hmac"
    ).first_or_404()
    secret = flag.content
    # Same key as pubkey
    seed = int.from_bytes(
        hmac.new(
            secret.encode(), f"{campus_id}:rsa-oaep-seed".encode(), hashlib.sha256
        ).digest(),
        "big",
    )
    import random

    rng = random.Random(seed)
    e = 65537

    def is_probable_prime(n, rounds=24):
        if n < 2:
            return False
        for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
            if n % p == 0:
                return n == p
        d, r = n - 1, 0
        while d % 2 == 0:
            d //= 2
            r += 1
        for _ in range(rounds):
            a = rng.randrange(2, n - 1)
            x = pow(a, d, n)
            if x == 1 or x == n - 1:
                continue
            for _ in range(r - 1):
                x = pow(x, 2, n)
                if x == n - 1:
                    break
            else:
                return False
        return True

    def gen_prime(bits):
        while True:
            c = rng.getrandbits(bits) | (1 << (bits - 1)) | 1
            if is_probable_prime(c):
                return c

    while True:
        p = gen_prime(1024)
        q = gen_prime(1024)
        if (p - 1) * (q - 1) % e != 0:
            break
    n = p * q
    from cryptography.hazmat.primitives.asymmetric import rsa as rsa_mod

    pub = rsa_mod.RSAPublicNumbers(e, n).public_key()
    plaintext = f"Documento confidencial del participante {campus_id}.\n\nFlag: {build_campus_flag(secret, campus_id)}\n".encode()
    ct = pub.encrypt(
        plaintext,
        asym_padding.OAEP(
            mgf=asym_padding.MGF1(hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    return Response(
        ct,
        mimetype="application/octet-stream",
        headers={
            "Content-Disposition": 'attachment; filename="mensaje_cifrado.bin"',
            "Cache-Control": "no-store",
        },
    )


# ---------- RSA Firma ----------
@campus_bp.route("/rsa_sign/<int:challenge_id>/public_key.pem")
@authed_only
def rsa_sign_pubkey(challenge_id):
    user = get_current_user()
    campus_id = get_campus_id(user)
    if not campus_id:
        abort(403)
    flag = Flags.query.filter_by(
        challenge_id=challenge_id, type="campus_hmac"
    ).first_or_404()
    secret = flag.content
    seed = int.from_bytes(
        hmac.new(
            secret.encode(), f"{campus_id}:rsa-sign-seed".encode(), hashlib.sha256
        ).digest(),
        "big",
    )
    import random

    rng = random.Random(seed)
    e = 65537

    def is_probable_prime(n, rounds=24):
        if n < 2:
            return False
        for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
            if n % p == 0:
                return n == p
        d, r = n - 1, 0
        while d % 2 == 0:
            d //= 2
            r += 1
        for _ in range(rounds):
            a = rng.randrange(2, n - 1)
            x = pow(a, d, n)
            if x == 1 or x == n - 1:
                continue
            for _ in range(r - 1):
                x = pow(x, 2, n)
                if x == n - 1:
                    break
            else:
                return False
        return True

    def gen_prime(bits):
        while True:
            c = rng.getrandbits(bits) | (1 << (bits - 1)) | 1
            if is_probable_prime(c):
                return c

    while True:
        p = gen_prime(1024)
        q = gen_prime(1024)
        if (p - 1) * (q - 1) % e != 0:
            break
    n = p * q
    from cryptography.hazmat.primitives.asymmetric import rsa as rsa_mod

    pub = rsa_mod.RSAPublicNumbers(e, n).public_key()
    pem = pub.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return Response(
        pem,
        mimetype="application/x-pem-file",
        headers={
            "Content-Disposition": 'attachment; filename="public_key.pem"',
            "Cache-Control": "no-store",
        },
    )


def _rsa_sign_msg(challenge_id: int, index: int):
    user = get_current_user()
    campus_id = get_campus_id(user)
    if not campus_id:
        abort(403)
    flag = Flags.query.filter_by(
        challenge_id=challenge_id, type="campus_hmac"
    ).first_or_404()
    secret = flag.content
    seed = int.from_bytes(
        hmac.new(
            secret.encode(), f"{campus_id}:rsa-sign-seed".encode(), hashlib.sha256
        ).digest(),
        "big",
    )
    import random

    rng = random.Random(seed)
    e = 65537

    def is_probable_prime(n, rounds=24):
        if n < 2:
            return False
        for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
            if n % p == 0:
                return n == p
        d, r = n - 1, 0
        while d % 2 == 0:
            d //= 2
            r += 1
        for _ in range(rounds):
            a = rng.randrange(2, n - 1)
            x = pow(a, d, n)
            if x == 1 or x == n - 1:
                continue
            for _ in range(r - 1):
                x = pow(x, 2, n)
                if x == n - 1:
                    break
            else:
                return False
        return True

    def gen_prime(bits):
        while True:
            c = rng.getrandbits(bits) | (1 << (bits - 1)) | 1
            if is_probable_prime(c):
                return c

    while True:
        p = gen_prime(1024)
        q = gen_prime(1024)
        if (p - 1) * (q - 1) % e != 0:
            break
    n = p * q
    d = pow(e, -1, (p - 1) * (q - 1))
    # Real message at index 3
    if index == 3:
        flag_text = build_campus_flag(secret, campus_id)
    else:
        fake = hmac.new(
            secret.encode(), f"fake-flag-{index}-{campus_id}".encode(), hashlib.sha256
        ).hexdigest()[:16]
        flag_text = f"SSI-CTF{{{fake}}}"
    message = f"Entrega oficial {index}.\nParticipante: {campus_id}\nFlag: {flag_text}\nEstado: firmado por la direccion del laboratorio.\n".encode()
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import rsa as rsa_mod

    priv = rsa_mod.RSAPrivateNumbers(
        p,
        q,
        d,
        d % (p - 1),
        d % (q - 1),
        pow(q, -1, p),
        rsa_mod.RSAPublicNumbers(e, n),
    ).private_key()
    if index == 3:
        sig = priv.sign(message, asym_padding.PKCS1v15(), hashes.SHA256())
    else:
        # Sign with different key (decoy) - use a different seed
        seed2 = int.from_bytes(
            hmac.new(
                secret.encode(), f"{campus_id}:rsa-sign-decoy".encode(), hashlib.sha256
            ).digest(),
            "big",
        )
        rng2 = random.Random(seed2)
        while True:
            p2 = gen_prime(1024)
            q2 = gen_prime(1024)
            if (p2 - 1) * (q2 - 1) % e != 0:
                break
        n2 = p2 * q2
        d2 = pow(e, -1, (p2 - 1) * (q2 - 1))
        priv2 = rsa_mod.RSAPrivateNumbers(
            p2,
            q2,
            d2,
            d2 % (p2 - 1),
            d2 % (q2 - 1),
            pow(q2, -1, p2),
            rsa_mod.RSAPublicNumbers(e, n2),
        ).private_key()
        sig = priv2.sign(message, asym_padding.PKCS1v15(), hashes.SHA256())
    return Response(
        message,
        mimetype="text/plain",
        headers={
            "Content-Disposition": f'attachment; filename="mensaje_{index}.txt"',
            "Cache-Control": "no-store",
        },
    ), Response(
        sig,
        mimetype="application/octet-stream",
        headers={
            "Content-Disposition": f'attachment; filename="firma_{index}.bin"',
            "Cache-Control": "no-store",
        },
    )


@campus_bp.route("/rsa_sign/<int:challenge_id>/mensaje_<int:index>.txt")
@authed_only
def rsa_sign_msg(challenge_id, index):
    if 1 <= index <= 4:
        msg_resp, _ = _rsa_sign_msg(challenge_id, index)
        return msg_resp
    abort(404)


@campus_bp.route("/rsa_sign/<int:challenge_id>/firma_<int:index>.bin")
@authed_only
def rsa_sign_sig(challenge_id, index):
    if 1 <= index <= 4:
        _, sig_resp = _rsa_sign_msg(challenge_id, index)
        return sig_resp
    abort(404)


# ---------- RSA Hybrid ----------
@campus_bp.route("/rsa_hybrid/<int:challenge_id>/public_key.pem")
@authed_only
def rsa_hybrid_pubkey(challenge_id):
    user = get_current_user()
    campus_id = get_campus_id(user)
    if not campus_id:
        abort(403)
    flag = Flags.query.filter_by(
        challenge_id=challenge_id, type="campus_hmac"
    ).first_or_404()
    secret = flag.content
    seed = int.from_bytes(
        hmac.new(
            secret.encode(), f"{campus_id}:rsa-hybrid-seed".encode(), hashlib.sha256
        ).digest(),
        "big",
    )
    import random

    rng = random.Random(seed)
    e = 65537

    def is_probable_prime(n, rounds=24):
        if n < 2:
            return False
        for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
            if n % p == 0:
                return n == p
        d, r = n - 1, 0
        while d % 2 == 0:
            d //= 2
            r += 1
        for _ in range(rounds):
            a = rng.randrange(2, n - 1)
            x = pow(a, d, n)
            if x == 1 or x == n - 1:
                continue
            for _ in range(r - 1):
                x = pow(x, 2, n)
                if x == n - 1:
                    break
            else:
                return False
        return True

    def gen_prime(bits):
        while True:
            c = rng.getrandbits(bits) | (1 << (bits - 1)) | 1
            if is_probable_prime(c):
                return c

    while True:
        p = gen_prime(1024)
        q = gen_prime(1024)
        if (p - 1) * (q - 1) % e != 0:
            break
    n = p * q
    from cryptography.hazmat.primitives.asymmetric import rsa as rsa_mod

    pub = rsa_mod.RSAPublicNumbers(e, n).public_key()
    pem = pub.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return Response(
        pem,
        mimetype="application/x-pem-file",
        headers={
            "Content-Disposition": 'attachment; filename="public_key.pem"',
            "Cache-Control": "no-store",
        },
    )


@campus_bp.route("/rsa_hybrid/<int:challenge_id>/private_key.pem")
@authed_only
def rsa_hybrid_privkey(challenge_id):
    user = get_current_user()
    campus_id = get_campus_id(user)
    if not campus_id:
        abort(403)
    flag = Flags.query.filter_by(
        challenge_id=challenge_id, type="campus_hmac"
    ).first_or_404()
    secret = flag.content
    seed = int.from_bytes(
        hmac.new(
            secret.encode(), f"{campus_id}:rsa-hybrid-seed".encode(), hashlib.sha256
        ).digest(),
        "big",
    )
    import random

    rng = random.Random(seed)
    e = 65537

    def is_probable_prime(n, rounds=24):
        if n < 2:
            return False
        for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
            if n % p == 0:
                return n == p
        d, r = n - 1, 0
        while d % 2 == 0:
            d //= 2
            r += 1
        for _ in range(rounds):
            a = rng.randrange(2, n - 1)
            x = pow(a, d, n)
            if x == 1 or x == n - 1:
                continue
            for _ in range(r - 1):
                x = pow(x, 2, n)
                if x == n - 1:
                    break
            else:
                return False
        return True

    def gen_prime(bits):
        while True:
            c = rng.getrandbits(bits) | (1 << (bits - 1)) | 1
            if is_probable_prime(c):
                return c

    while True:
        p = gen_prime(1024)
        q = gen_prime(1024)
        if (p - 1) * (q - 1) % e != 0:
            break
    n = p * q
    d = pow(e, -1, (p - 1) * (q - 1))
    from cryptography.hazmat.primitives.asymmetric import rsa as rsa_mod

    # q_inv = q^-1 mod p
    q_inv = pow(q, -1, p)
    pub_numbers = rsa_mod.RSAPublicNumbers(e, n)
    priv = rsa_mod.RSAPrivateNumbers(
        p, q, d, d % (p - 1), d % (q - 1), q_inv, pub_numbers
    ).private_key()
    pem = priv.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    return Response(
        pem,
        mimetype="application/x-pem-file",
        headers={
            "Content-Disposition": 'attachment; filename="private_key.pem"',
            "Cache-Control": "no-store",
        },
    )


@campus_bp.route("/rsa_hybrid/<int:challenge_id>/key.bin.enc")
@authed_only
def rsa_hybrid_keyenc(challenge_id):
    user = get_current_user()
    campus_id = get_campus_id(user)
    if not campus_id:
        abort(403)
    flag = Flags.query.filter_by(
        challenge_id=challenge_id, type="campus_hmac"
    ).first_or_404()
    secret = flag.content
    seed = int.from_bytes(
        hmac.new(
            secret.encode(), f"{campus_id}:rsa-hybrid-seed".encode(), hashlib.sha256
        ).digest(),
        "big",
    )
    import random

    rng = random.Random(seed)
    e = 65537

    def is_probable_prime(n, rounds=24):
        if n < 2:
            return False
        for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
            if n % p == 0:
                return n == p
        d, r = n - 1, 0
        while d % 2 == 0:
            d //= 2
            r += 1
        for _ in range(rounds):
            a = rng.randrange(2, n - 1)
            x = pow(a, d, n)
            if x == 1 or x == n - 1:
                continue
            for _ in range(r - 1):
                x = pow(x, 2, n)
                if x == n - 1:
                    break
            else:
                return False
        return True

    def gen_prime(bits):
        while True:
            c = rng.getrandbits(bits) | (1 << (bits - 1)) | 1
            if is_probable_prime(c):
                return c

    while True:
        p = gen_prime(1024)
        q = gen_prime(1024)
        if (p - 1) * (q - 1) % e != 0:
            break
    n = p * q
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import rsa as rsa_mod

    pub = rsa_mod.RSAPublicNumbers(e, n).public_key()
    aes_key = derive(secret, campus_id, "aes-key", 32)
    ct = pub.encrypt(
        aes_key,
        asym_padding.OAEP(
            mgf=asym_padding.MGF1(hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    return Response(
        ct,
        mimetype="application/octet-stream",
        headers={
            "Content-Disposition": 'attachment; filename="key.bin.enc"',
            "Cache-Control": "no-store",
        },
    )


@campus_bp.route("/rsa_hybrid/<int:challenge_id>/archivo_secreto.enc")
@authed_only
def rsa_hybrid_file(challenge_id):
    user = get_current_user()
    campus_id = get_campus_id(user)
    if not campus_id:
        abort(403)
    flag = Flags.query.filter_by(
        challenge_id=challenge_id, type="campus_hmac"
    ).first_or_404()
    secret = flag.content
    aes_key = derive(secret, campus_id, "aes-key", 32)
    iv = derive(secret, campus_id, "aes-iv", 16)
    # Build BMP with flag
    import struct

    def build_bmp(flag_text, width=320, height=200):
        row_pad = (4 - (width * 3) % 4) % 4
        pixels = bytearray()
        for y in range(height - 1, -1, -1):
            for x in range(width):
                if x < width // 2 and y < height // 2:
                    color = (30, 30, 200)
                elif x >= width // 2 and y < height // 2:
                    color = (30, 200, 30)
                elif x < width // 2:
                    color = (200, 30, 30)
                else:
                    color = (30, 200, 200)
                pixels += bytes(color)
            pixels += b"\x00" * row_pad
        file_size = 54 + len(pixels)
        header = struct.pack("<2sIHHI", b"BM", file_size, 0, 0, 54)
        dib = struct.pack(
            "<IiiHHIIiiII", 40, width, height, 1, 24, 0, len(pixels), 2835, 2835, 0, 0
        )
        return header + dib + bytes(pixels) + b"\n\nFLAG: " + flag_text.encode() + b"\n"

    bmp = build_bmp(build_campus_flag(secret, campus_id))
    ct = aes_cbc_encrypt(aes_key, iv, bmp)
    return Response(
        ct,
        mimetype="application/octet-stream",
        headers={
            "Content-Disposition": 'attachment; filename="archivo_secreto.enc"',
            "Cache-Control": "no-store",
        },
    )


@campus_bp.route("/rsa_hybrid/<int:challenge_id>/iv.hex")
@authed_only
def rsa_hybrid_iv(challenge_id):
    user = get_current_user()
    campus_id = get_campus_id(user)
    if not campus_id:
        abort(403)
    flag = Flags.query.filter_by(
        challenge_id=challenge_id, type="campus_hmac"
    ).first_or_404()
    secret = flag.content
    iv = derive(secret, campus_id, "aes-iv", 16)
    return Response(
        iv.hex().encode() + b"\n",
        mimetype="text/plain",
        headers={
            "Content-Disposition": 'attachment; filename="iv.hex"',
            "Cache-Control": "no-store",
        },
    )


# ---------- Hash Integridad ----------
@campus_bp.route("/hash/<int:challenge_id>/documentos.zip")
@authed_only
def hash_docs(challenge_id):
    user = get_current_user()
    campus_id = get_campus_id(user)
    if not campus_id:
        abort(403)
    flag = Flags.query.filter_by(
        challenge_id=challenge_id, type="campus_hmac"
    ).first_or_404()
    secret = flag.content
    import hashlib
    import io
    import zipfile

    real_index = 1 + (
        int.from_bytes(derive(secret, campus_id, "real-index", 4), "big") % 25
    )
    zip_buffer = io.BytesIO()
    with zipfile.ZipFile(zip_buffer, "w", zipfile.ZIP_DEFLATED) as zf:
        for idx in range(1, 26):
            if idx == real_index:
                flag_text = build_campus_flag(secret, campus_id)
                estado = "autentico"
            else:
                fake = derive(secret, campus_id, f"fake-{idx}", 8).hex()
                flag_text = f"SSI-CTF{{{fake}}}"
                estado = "copia de trabajo"
            content = f"Documento oficial numero {idx:02d}.\nUniversidad de Cadiz - Practica 8 de Criptografia.\nParticipante: {campus_id}\nFlag: {flag_text}\nEstado: {estado}.\n"
            zf.writestr(f"documento_{idx:02d}.txt", content)
    return Response(
        zip_buffer.getvalue(),
        mimetype="application/zip",
        headers={
            "Content-Disposition": 'attachment; filename="documentos.zip"',
            "Cache-Control": "no-store",
        },
    )


@campus_bp.route("/hash/<int:challenge_id>/hashes.txt")
@authed_only
def hash_hashes(challenge_id):
    user = get_current_user()
    campus_id = get_campus_id(user)
    if not campus_id:
        abort(403)
    flag = Flags.query.filter_by(
        challenge_id=challenge_id, type="campus_hmac"
    ).first_or_404()
    secret = flag.content
    import hashlib

    real_index = 1 + (
        int.from_bytes(derive(secret, campus_id, "real-index", 4), "big") % 25
    )
    real_content = None
    for idx in range(1, 26):
        if idx == real_index:
            flag_text = build_campus_flag(secret, campus_id)
            estado = "autentico"
        else:
            fake = derive(secret, campus_id, f"fake-{idx}", 8).hex()
            flag_text = f"SSI-CTF{{{fake}}}"
            estado = "copia de trabajo"
        content = f"Documento oficial numero {idx:02d}.\nUniversidad de Cadiz - Practica 8 de Criptografia.\nParticipante: {campus_id}\nFlag: {flag_text}\nEstado: {estado}.\n".encode()
        if idx == real_index:
            real_content = content
    sha256 = hashlib.sha256(real_content).hexdigest()
    md5 = hashlib.md5(real_content).hexdigest()
    return Response(
        f"Documento autentico: uno de los 25\nSHA-256: {sha256}\nMD5:     {md5}\n".encode(),
        mimetype="text/plain",
        headers={
            "Content-Disposition": 'attachment; filename="hashes.txt"',
            "Cache-Control": "no-store",
        },
    )


@campus_bp.route("/hash/<int:challenge_id>/verificar.sh")
@authed_only
def hash_verify(challenge_id):
    return Response(
        b"""#!/usr/bin/env bash
esperado=$(grep '^SHA-256:' hashes.txt | awk '{print $2}')
for f in documento_*.txt; do
  suma=$(sha256sum "$f" | awk '{print $1}')
  if [ "$suma" = "$esperado" ]; then
    echo "[MATCH] $f -> $suma"
  fi
done
""",
        mimetype="text/plain",
        headers={
            "Content-Disposition": 'attachment; filename="verificar.sh"',
            "Cache-Control": "no-store",
        },
    )


# ---------- GPG Symmetric ----------
@campus_bp.route("/gpg_sym/<int:challenge_id>/mensaje.gpg")
@authed_only
def gpg_sym_mensaje(challenge_id):
    user = get_current_user()
    campus_id = get_campus_id(user)
    if not campus_id:
        abort(403)
    flag = Flags.query.filter_by(
        challenge_id=challenge_id, type="campus_hmac"
    ).first_or_404()
    secret = flag.content
    # GPG symmetric encryption requires gpg binary
    import os
    import subprocess
    import tempfile

    passphrase = "uca2026"
    plaintext = f"Mensaje simetrico para {campus_id}.\nFlag: {build_campus_flag(secret, campus_id)}\n".encode()
    with tempfile.TemporaryDirectory() as tmpdir:
        env = os.environ.copy()
        env["GNUPGHOME"] = tmpdir
        env["LC_ALL"] = "C"
        env["LANG"] = "C"
        proc = subprocess.run(
            [
                "gpg",
                "--batch",
                "--yes",
                "--pinentry-mode",
                "loopback",
                "--passphrase",
                passphrase,
                "--symmetric",
                "--cipher-algo",
                "AES256",
                "--output",
                "-",
            ],
            input=plaintext,
            capture_output=True,
            env=env,
        )
        if proc.returncode != 0:
            abort(500, description="GPG encryption failed")
        return Response(
            proc.stdout,
            mimetype="application/octet-stream",
            headers={
                "Content-Disposition": 'attachment; filename="mensaje.gpg"',
                "Cache-Control": "no-store",
            },
        )


# ---------- GPG Asymmetric ----------
_GPG_LOCK = (
    threading.Lock()
)  # shortcut: lock por proceso, usar flock si hay varios workers


def _gpg_keyring(secret: str, campus_id: str) -> tuple[dict, str]:
    """Keyring persistente por alumno: clave, firma y cifrado comparten la misma clave.

    Si cada ruta generase su propio keyring (como antes) la firma no validaria
    contra la clave publica descargada ni el cifrado se podria descifrar.
    """
    digest = hashlib.sha256(f"{secret}:{campus_id}".encode()).hexdigest()[:16]
    uid = f"Campus {campus_id} <campus-{digest}@uca.local>"
    home = os.path.join(tempfile.gettempdir(), f"ssi-gpg-{digest}")
    env = os.environ.copy()
    env["GNUPGHOME"] = home
    env["LC_ALL"] = "C"
    env["LANG"] = "C"

    with _GPG_LOCK:
        os.makedirs(home, mode=0o700, exist_ok=True)
        exists = (
            subprocess.run(
                ["gpg", "--batch", "--list-secret-keys", uid],
                capture_output=True,
                env=env,
            ).returncode
            == 0
        )
        if exists:
            return env, uid

        params = f"""%no-protection
Key-Type: RSA
Key-Length: 2048
Key-Usage: sign
Subkey-Type: RSA
Subkey-Length: 2048
Subkey-Usage: encrypt
Name-Real: Campus {campus_id}
Name-Email: campus-{digest}@uca.local
Expire-Date: 0
%commit
"""
        proc = subprocess.run(
            [
                "gpg",
                "--batch",
                "--yes",
                "--pinentry-mode",
                "loopback",
                "--generate-key",
                "-",
            ],
            input=params.encode(),
            capture_output=True,
            env=env,
        )
        if proc.returncode != 0:
            abort(500, description="GPG key gen failed")
    return env, uid


def _gpg_asym_mensaje(secret: str, campus_id: str) -> bytes:
    return (
        f"Mensaje oficial para {campus_id}.\n"
        f"Flag: {build_campus_flag(secret, campus_id)}\n"
        "Firmado y cifrado con la clave del laboratorio.\n"
    ).encode()


@campus_bp.route("/gpg_asym/<int:challenge_id>/clave_publica.asc")
@authed_only
def gpg_asym_pubkey(challenge_id):
    user = get_current_user()
    campus_id = get_campus_id(user)
    if not campus_id:
        abort(403)
    flag = Flags.query.filter_by(
        challenge_id=challenge_id, type="campus_hmac"
    ).first_or_404()
    secret = flag.content
    env, uid = _gpg_keyring(secret, campus_id)
    proc = subprocess.run(
        ["gpg", "--batch", "--yes", "--armor", "--export", uid],
        capture_output=True,
        env=env,
    )
    return Response(
        proc.stdout,
        mimetype="application/pgp-keys",
        headers={
            "Content-Disposition": 'attachment; filename="clave_publica.asc"',
            "Cache-Control": "no-store",
        },
    )


@campus_bp.route("/gpg_asym/<int:challenge_id>/clave_privada.asc")
@authed_only
def gpg_asym_privkey(challenge_id):
    user = get_current_user()
    campus_id = get_campus_id(user)
    if not campus_id:
        abort(403)
    flag = Flags.query.filter_by(
        challenge_id=challenge_id, type="campus_hmac"
    ).first_or_404()
    secret = flag.content
    env, uid = _gpg_keyring(secret, campus_id)
    proc = subprocess.run(
        ["gpg", "--batch", "--yes", "--armor", "--export-secret-keys", uid],
        capture_output=True,
        env=env,
    )
    return Response(
        proc.stdout,
        mimetype="application/pgp-keys",
        headers={
            "Content-Disposition": 'attachment; filename="clave_privada.asc"',
            "Cache-Control": "no-store",
        },
    )


@campus_bp.route("/gpg_asym/<int:challenge_id>/mensaje.txt")
@authed_only
def gpg_asym_mensaje(challenge_id):
    user = get_current_user()
    campus_id = get_campus_id(user)
    if not campus_id:
        abort(403)
    flag = Flags.query.filter_by(
        challenge_id=challenge_id, type="campus_hmac"
    ).first_or_404()
    secret = flag.content
    return Response(
        _gpg_asym_mensaje(secret, campus_id),
        mimetype="text/plain",
        headers={
            "Content-Disposition": 'attachment; filename="mensaje.txt"',
            "Cache-Control": "no-store",
        },
    )


@campus_bp.route("/gpg_asym/<int:challenge_id>/firma.asc")
@authed_only
def gpg_asym_firma(challenge_id):
    user = get_current_user()
    campus_id = get_campus_id(user)
    if not campus_id:
        abort(403)
    flag = Flags.query.filter_by(
        challenge_id=challenge_id, type="campus_hmac"
    ).first_or_404()
    secret = flag.content
    env, uid = _gpg_keyring(secret, campus_id)
    proc = subprocess.run(
        [
            "gpg",
            "--batch",
            "--yes",
            "--armor",
            "--detach-sign",
            "--local-user",
            uid,
            "--output",
            "-",
        ],
        input=_gpg_asym_mensaje(secret, campus_id),
        capture_output=True,
        env=env,
    )
    return Response(
        proc.stdout,
        mimetype="application/pgp-signature",
        headers={
            "Content-Disposition": 'attachment; filename="firma.asc"',
            "Cache-Control": "no-store",
        },
    )


@campus_bp.route("/gpg_asym/<int:challenge_id>/mensaje_cifrado.gpg")
@authed_only
def gpg_asym_enc(challenge_id):
    user = get_current_user()
    campus_id = get_campus_id(user)
    if not campus_id:
        abort(403)
    flag = Flags.query.filter_by(
        challenge_id=challenge_id, type="campus_hmac"
    ).first_or_404()
    secret = flag.content
    env, uid = _gpg_keyring(secret, campus_id)
    proc = subprocess.run(
        [
            "gpg",
            "--batch",
            "--yes",
            "--trust-model",
            "always",
            "--output",
            "-",
            "--encrypt",
            "--recipient",
            uid,
        ],
        input=_gpg_asym_mensaje(secret, campus_id),
        capture_output=True,
        env=env,
    )
    return Response(
        proc.stdout,
        mimetype="application/octet-stream",
        headers={
            "Content-Disposition": 'attachment; filename="mensaje_cifrado.gpg"',
            "Cache-Control": "no-store",
        },
    )


# ---------- X.509 ----------
@campus_bp.route("/x509/<int:challenge_id>/certificado.pem")
@authed_only
def x509_cert(challenge_id):
    user = get_current_user()
    campus_id = get_campus_id(user)
    if not campus_id:
        abort(403)
    flag = Flags.query.filter_by(
        challenge_id=challenge_id, type="campus_hmac"
    ).first_or_404()
    secret = flag.content
    import subprocess
    import tempfile

    flag_text = build_campus_flag(secret, campus_id)
    san = f"DNS:lab.uca.local,URI:https://lab.uca.local/{flag_text}"
    with tempfile.TemporaryDirectory() as tmpdir:
        key_path = os.path.join(tmpdir, "key.pem")
        cert_path = os.path.join(tmpdir, "cert.pem")
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-keyout",
                key_path,
                "-out",
                cert_path,
                "-days",
                "825",
                "-nodes",
                "-subj",
                f"/C=ES/ST=Andalucia/L=Sevilla/O=Universidad de Cadiz/OU=Practica 8/CN={flag_text}",
                "-addext",
                f"subjectAltName={san}",
                "-addext",
                "keyUsage=digitalSignature,keyEncipherment",
                "-addext",
                "extendedKeyUsage=serverAuth",
            ],
            check=True,
            capture_output=True,
        )
        with open(cert_path, "rb") as f:
            cert = f.read()
    return Response(
        cert,
        mimetype="application/x-pem-file",
        headers={
            "Content-Disposition": 'attachment; filename="certificado.pem"',
            "Cache-Control": "no-store",
        },
    )


@campus_bp.route("/x509/<int:challenge_id>/clave_privada.pem")
@authed_only
def x509_key(challenge_id):
    user = get_current_user()
    campus_id = get_campus_id(user)
    if not campus_id:
        abort(403)
    flag = Flags.query.filter_by(
        challenge_id=challenge_id, type="campus_hmac"
    ).first_or_404()
    secret = flag.content
    import subprocess
    import tempfile

    flag_text = build_campus_flag(secret, campus_id)
    san = f"DNS:lab.uca.local,URI:https://lab.uca.local/{flag_text}"
    with tempfile.TemporaryDirectory() as tmpdir:
        key_path = os.path.join(tmpdir, "key.pem")
        cert_path = os.path.join(tmpdir, "cert.pem")
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-keyout",
                key_path,
                "-out",
                cert_path,
                "-days",
                "825",
                "-nodes",
                "-subj",
                f"/C=ES/ST=Andalucia/L=Sevilla/O=Universidad de Cadiz/OU=Practica 8/CN={flag_text}",
                "-addext",
                f"subjectAltName={san}",
                "-addext",
                "keyUsage=digitalSignature,keyEncipherment",
                "-addext",
                "extendedKeyUsage=serverAuth",
            ],
            check=True,
            capture_output=True,
        )
        with open(key_path, "rb") as f:
            key = f.read()
    return Response(
        key,
        mimetype="application/x-pem-file",
        headers={
            "Content-Disposition": 'attachment; filename="clave_privada.pem"',
            "Cache-Control": "no-store",
        },
    )


# ---------- Retos adicionales (practica 8) ----------
def _challenge_secret(challenge_id: int):
    user = get_current_user()
    campus_id = get_campus_id(user)
    if not campus_id:
        abort(403)
    flag = Flags.query.filter_by(
        challenge_id=challenge_id, type="campus_hmac"
    ).first_or_404()
    return campus_id, flag.content


@lru_cache(maxsize=128)
def _rsa_private_key(
    secret: str,
    campus_id: str,
    label: str,
    bits: int = 2048,
    public_exponent: int = 65537,
):
    from cryptography.hazmat.primitives.asymmetric import rsa as rsa_mod

    seed = int.from_bytes(
        hmac.new(
            secret.encode(), f"{campus_id}:{label}".encode(), hashlib.sha256
        ).digest(),
        "big",
    )
    rng = random.Random(seed)
    prime_bits = bits // 2
    while True:
        p = _random_prime(prime_bits, rng)
        q = _random_prime(prime_bits, rng)
        if p == q:
            continue
        phi = (p - 1) * (q - 1)
        if phi % public_exponent == 0:
            continue
        d = pow(public_exponent, -1, phi)
        return rsa_mod.RSAPrivateNumbers(
            p,
            q,
            d,
            d % (p - 1),
            d % (q - 1),
            pow(q, -1, p),
            rsa_mod.RSAPublicNumbers(public_exponent, p * q),
        ).private_key()


def _self_signed_cert(private_key, common_name: str) -> bytes:
    from cryptography import x509
    from cryptography.x509.oid import NameOID

    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=365))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(common_name)]),
            critical=False,
        )
        .sign(private_key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM)


def _rsa_public_pem(public_exponent: int, modulus: int) -> bytes:
    from cryptography.hazmat.primitives.asymmetric import rsa as rsa_mod

    public_key = rsa_mod.RSAPublicNumbers(public_exponent, modulus).public_key()
    return public_key.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )


# --- 1.3 AES debil: modo desconocido + contrasena de 4 digitos ---
def _aes_weak_params(secret: str, campus_id: str):
    modes = ("ecb", "cbc", "ofb")
    mode = modes[derive(secret, campus_id, "aes-weak-mode", 1)[0] % len(modes)]
    number = (
        int.from_bytes(derive(secret, campus_id, "aes-weak-pass", 2), "big") % 10000
    )
    return mode, f"{number:04d}"


@campus_bp.route("/aes_weak/<int:challenge_id>/credenciales.enc")
@authed_only
def aes_weak_credenciales(challenge_id):
    campus_id, secret = _challenge_secret(challenge_id)
    mode, password = _aes_weak_params(secret, campus_id)
    plaintext = (
        "Credenciales de produccion\n"
        "Usuario: admin\n"
        f"Flag: {build_campus_flag(secret, campus_id)}\n"
    ).encode()
    proc = subprocess.run(
        [
            "openssl",
            "enc",
            f"-aes-256-{mode}",
            "-pbkdf2",
            "-salt",
            "-pass",
            f"pass:{password}",
        ],
        input=plaintext,
        capture_output=True,
    )
    if proc.returncode != 0:
        abort(500, description="OpenSSL encryption failed")
    return Response(
        proc.stdout,
        mimetype="application/octet-stream",
        headers={
            "Content-Disposition": 'attachment; filename="credenciales.enc"',
            "Cache-Control": "no-store",
        },
    )


# --- 1.4 AES-ECB sobre BMP ---
# Fuente 5x7 sin antialias: cada pixel se escala a un bloque de 16x16, que es
# exactamente un bloque AES. Asi el texto sigue siendo legible tras ECB.
_ECB_FONT = {
    "S": ("01110", "10001", "10000", "01110", "00001", "10001", "01110"),
    "I": ("11111", "00100", "00100", "00100", "00100", "00100", "11111"),
    "C": ("01110", "10001", "10000", "10000", "10000", "10001", "01110"),
    "T": ("11111", "00100", "00100", "00100", "00100", "00100", "00100"),
    "F": ("11111", "10000", "10000", "11110", "10000", "10000", "10000"),
    "0": ("01110", "10001", "10011", "10101", "11001", "10001", "01110"),
    "1": ("00100", "01100", "00100", "00100", "00100", "00100", "01110"),
    "2": ("01110", "10001", "00001", "00010", "00100", "01000", "11111"),
    "3": ("11111", "00010", "00100", "00010", "00001", "10001", "01110"),
    "4": ("00010", "00110", "01010", "10010", "11111", "00010", "00010"),
    "5": ("11111", "10000", "11110", "00001", "00001", "10001", "01110"),
    "6": ("00110", "01000", "10000", "11110", "10001", "10001", "01110"),
    "7": ("11111", "00001", "00010", "00100", "01000", "01000", "01000"),
    "8": ("01110", "10001", "10001", "01110", "10001", "10001", "01110"),
    "9": ("01110", "10001", "10001", "01111", "00001", "00010", "01100"),
    "a": ("00000", "00000", "01110", "00001", "01111", "10001", "01111"),
    "b": ("10000", "10000", "10110", "11001", "10001", "10001", "11110"),
    "c": ("00000", "00000", "01110", "10000", "10000", "10001", "01110"),
    "d": ("00001", "00001", "01101", "10011", "10001", "10001", "01111"),
    "e": ("00000", "00000", "01110", "10001", "11111", "10000", "01110"),
    "f": ("00110", "01001", "01000", "11100", "01000", "01000", "01000"),
    "{": ("00010", "00100", "00100", "01000", "00100", "00100", "00010"),
    "}": ("01000", "00100", "00100", "00010", "00100", "00100", "01000"),
    "-": ("00000", "00000", "00000", "11111", "00000", "00000", "00000"),
}


def _aes_ecb_bmp_bytes(secret: str, campus_id: str) -> bytes:
    flag = build_campus_flag(secret, campus_id)
    scale = 16
    margin = 16
    glyph_width = 5
    glyph_spacing = 1
    width = len(flag) * (glyph_width + glyph_spacing) * scale + 2 * margin
    width += (-width) % 16
    height = 7 * scale + 2 * margin
    height += (-height) % 16

    pixels = bytearray(b"\xff" * (width * height * 3))
    for index, char in enumerate(flag):
        glyph = _ECB_FONT.get(char, _ECB_FONT["-"])
        origin_x = margin + index * (glyph_width + glyph_spacing) * scale
        origin_y = margin
        for row, bits in enumerate(glyph):
            for col, bit in enumerate(bits):
                if bit != "1":
                    continue
                x0 = origin_x + col * scale
                y0 = origin_y + row * scale
                for y in range(y0, y0 + scale):
                    start = (y * width + x0) * 3
                    pixels[start : start + scale * 3] = b"\x00" * (scale * 3)

    row_size = width * 3
    body = bytearray()
    for y in range(height - 1, -1, -1):
        start = y * row_size
        body.extend(pixels[start : start + row_size])

    header = bytearray(54)
    struct.pack_into("<2sIHHI", header, 0, b"BM", 54 + len(body), 0, 0, 54)
    struct.pack_into(
        "<IiiHHIIiiII",
        header,
        14,
        40,
        width,
        height,
        1,
        24,
        0,
        len(body),
        2835,
        2835,
        0,
        0,
    )

    key = derive(secret, campus_id, "aes-ecb-bmp-key", 32)
    encryptor = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    encrypted = encryptor.update(bytes(body)) + encryptor.finalize()
    struct.pack_into("<I", header, 2, 54 + len(encrypted))
    struct.pack_into("<I", header, 34, len(encrypted))
    return bytes(header) + encrypted


@campus_bp.route("/aes_ecb_bmp/<int:challenge_id>/flag_ecb.bmp")
@authed_only
def aes_ecb_bmp_file(challenge_id):
    campus_id, secret = _challenge_secret(challenge_id)
    return Response(
        _aes_ecb_bmp_bytes(secret, campus_id),
        mimetype="image/bmp",
        headers={
            "Content-Disposition": 'attachment; filename="flag_ecb.bmp"',
            "Cache-Control": "no-store",
        },
    )


# --- 2.4 RSA con modulo comun ---
@lru_cache(maxsize=128)
def _rsa_common_params(secret: str, campus_id: str):
    seed = int.from_bytes(
        hmac.new(
            secret.encode(), f"{campus_id}:rsa-common-seed".encode(), hashlib.sha256
        ).digest(),
        "big",
    )
    rng = random.Random(seed)
    e1, e2 = 65537, 17
    while True:
        p = _random_prime(512, rng)
        q = _random_prime(512, rng)
        if p == q:
            continue
        phi = (p - 1) * (q - 1)
        if phi % e1 == 0 or phi % e2 == 0:
            continue
        return p, q, p * q, e1, e2


def _rsa_raw_encrypt(modulus: int, public_exponent: int, data: bytes) -> bytes:
    message = int.from_bytes(data, "big")
    ciphertext = pow(message, public_exponent, modulus)
    return ciphertext.to_bytes((modulus.bit_length() + 7) // 8, "big")


@campus_bp.route("/rsa_common/<int:challenge_id>/pub1.pem")
@authed_only
def rsa_common_pub1(challenge_id):
    campus_id, secret = _challenge_secret(challenge_id)
    _p, _q, modulus, e1, _e2 = _rsa_common_params(secret, campus_id)
    return Response(
        _rsa_public_pem(e1, modulus),
        mimetype="application/x-pem-file",
        headers={
            "Content-Disposition": 'attachment; filename="pub1.pem"',
            "Cache-Control": "no-store",
        },
    )


@campus_bp.route("/rsa_common/<int:challenge_id>/pub2.pem")
@authed_only
def rsa_common_pub2(challenge_id):
    campus_id, secret = _challenge_secret(challenge_id)
    _p, _q, modulus, _e1, e2 = _rsa_common_params(secret, campus_id)
    return Response(
        _rsa_public_pem(e2, modulus),
        mimetype="application/x-pem-file",
        headers={
            "Content-Disposition": 'attachment; filename="pub2.pem"',
            "Cache-Control": "no-store",
        },
    )


@campus_bp.route("/rsa_common/<int:challenge_id>/cipher1.bin")
@authed_only
def rsa_common_c1(challenge_id):
    campus_id, secret = _challenge_secret(challenge_id)
    _p, _q, modulus, e1, _e2 = _rsa_common_params(secret, campus_id)
    flag = build_campus_flag(secret, campus_id).encode()
    return Response(
        _rsa_raw_encrypt(modulus, e1, flag),
        mimetype="application/octet-stream",
        headers={
            "Content-Disposition": 'attachment; filename="cipher1.bin"',
            "Cache-Control": "no-store",
        },
    )


@campus_bp.route("/rsa_common/<int:challenge_id>/cipher2.bin")
@authed_only
def rsa_common_c2(challenge_id):
    campus_id, secret = _challenge_secret(challenge_id)
    _p, _q, modulus, _e1, e2 = _rsa_common_params(secret, campus_id)
    flag = build_campus_flag(secret, campus_id).encode()
    return Response(
        _rsa_raw_encrypt(modulus, e2, flag),
        mimetype="application/octet-stream",
        headers={
            "Content-Disposition": 'attachment; filename="cipher2.bin"',
            "Cache-Control": "no-store",
        },
    )


# --- 3.3 X.509 + 50 mensajes firmados ---
@lru_cache(maxsize=128)
def _x509_signing_material(secret: str, campus_id: str):
    valid_key = _rsa_private_key(secret, campus_id, "x509-signing", 2048)
    decoy_key = _rsa_private_key(secret, campus_id, "x509-decoy", 2048)
    cert = _self_signed_cert(valid_key, "ctf.uca.es")
    return valid_key, decoy_key, cert


def _x509_signed_zip(secret: str, campus_id: str, valid_key, decoy_key) -> bytes:
    flag = build_campus_flag(secret, campus_id)
    valid_index = derive(secret, campus_id, "x509-valid-index", 1)[0] % 50 + 1
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for index in range(1, 51):
            if index == valid_index:
                text = (
                    f"Comunicado oficial {index}.\n"
                    f"Participante: {campus_id}\n"
                    f"Flag: {flag}\n"
                )
                signer = valid_key
            else:
                fake = hmac.new(
                    secret.encode(),
                    f"x509-fake-{index}-{campus_id}".encode(),
                    hashlib.sha256,
                ).hexdigest()[:16]
                text = (
                    f"Comunicado oficial {index}.\n"
                    f"Participante: {campus_id}\n"
                    f"Flag: SSI-CTF{{{fake}}}\n"
                )
                signer = decoy_key
            message = text.encode()
            signature = signer.sign(message, asym_padding.PKCS1v15(), hashes.SHA256())
            archive.writestr(f"msg_{index:02d}.txt", message)
            archive.writestr(f"msg_{index:02d}.sig", signature)
        archive.writestr(
            "LEEME.txt",
            "Solo uno de los 50 mensajes esta firmado por la clave del "
            "certificado servidor.crt.\n"
            "Extrae la clave publica y verifica:\n"
            "  openssl x509 -pubkey -noout -in servidor.crt > pub.pem\n"
            "  for i in $(seq -w 1 50); do\n"
            "    openssl dgst -sha256 -verify pub.pem \\\n"
            '      -signature msg_$i.sig msg_$i.txt && echo "valido: msg_$i"\n'
            "  done\n",
        )
    return buffer.getvalue()


@campus_bp.route("/x509_signed/<int:challenge_id>/servidor.crt")
@authed_only
def x509_signed_cert(challenge_id):
    campus_id, secret = _challenge_secret(challenge_id)
    _valid_key, _decoy_key, cert = _x509_signing_material(secret, campus_id)
    return Response(
        cert,
        mimetype="application/x-pem-file",
        headers={
            "Content-Disposition": 'attachment; filename="servidor.crt"',
            "Cache-Control": "no-store",
        },
    )


@campus_bp.route("/x509_signed/<int:challenge_id>/mensajes.zip")
@authed_only
def x509_signed_zip(challenge_id):
    campus_id, secret = _challenge_secret(challenge_id)
    valid_key, decoy_key, _cert = _x509_signing_material(secret, campus_id)
    return Response(
        _x509_signed_zip(secret, campus_id, valid_key, decoy_key),
        mimetype="application/zip",
        headers={
            "Content-Disposition": 'attachment; filename="mensajes.zip"',
            "Cache-Control": "no-store",
        },
    )


# --- 3.4 RSA con exponente bajo e=3 ---
@lru_cache(maxsize=128)
def _rsa_low_exponent_material(secret: str, campus_id: str):
    private_key = _rsa_private_key(secret, campus_id, "low-exponent", 2048, 3)
    cert = _self_signed_cert(private_key, "admin.uca.es")
    aes_key = derive(secret, campus_id, "low-exponent-aes-key", 16)
    modulus = private_key.public_key().public_numbers().n
    message = int.from_bytes(aes_key, "big")
    ciphertext = pow(message, 3, modulus).to_bytes(
        (modulus.bit_length() + 7) // 8, "big"
    )
    plaintext = f"Flag: {build_campus_flag(secret, campus_id)}\n".encode()
    with tempfile.TemporaryDirectory() as tmpdir:
        key_path = os.path.join(tmpdir, "key.bin")
        with open(key_path, "wb") as handle:
            handle.write(aes_key)
        proc = subprocess.run(
            [
                "openssl",
                "enc",
                "-aes-256-ofb",
                "-salt",
                "-pass",
                f"file:{key_path}",
            ],
            input=plaintext,
            capture_output=True,
        )
    if proc.returncode != 0:
        abort(500, description="OpenSSL encryption failed")
    return cert, ciphertext, proc.stdout


@campus_bp.route("/rsa_low_exp/<int:challenge_id>/admin.crt")
@authed_only
def rsa_low_exp_cert(challenge_id):
    campus_id, secret = _challenge_secret(challenge_id)
    cert, _ciphertext, _encrypted = _rsa_low_exponent_material(secret, campus_id)
    return Response(
        cert,
        mimetype="application/x-pem-file",
        headers={
            "Content-Disposition": 'attachment; filename="admin.crt"',
            "Cache-Control": "no-store",
        },
    )


@campus_bp.route("/rsa_low_exp/<int:challenge_id>/clave_sesion.enc")
@authed_only
def rsa_low_exp_key(challenge_id):
    campus_id, secret = _challenge_secret(challenge_id)
    _cert, ciphertext, _encrypted = _rsa_low_exponent_material(secret, campus_id)
    return Response(
        ciphertext,
        mimetype="application/octet-stream",
        headers={
            "Content-Disposition": 'attachment; filename="clave_sesion.enc"',
            "Cache-Control": "no-store",
        },
    )


@campus_bp.route("/rsa_low_exp/<int:challenge_id>/datos_secretos.enc")
@authed_only
def rsa_low_exp_data(challenge_id):
    campus_id, secret = _challenge_secret(challenge_id)
    _cert, _ciphertext, encrypted = _rsa_low_exponent_material(secret, campus_id)
    return Response(
        encrypted,
        mimetype="application/octet-stream",
        headers={
            "Content-Disposition": 'attachment; filename="datos_secretos.enc"',
            "Cache-Control": "no-store",
        },
    )


class CampusHMACFlag(BaseFlag):
    name = "campus_hmac"
    templates = {
        "create": "/plugins/plugins_ssi/assets/create.html",
        "update": "/plugins/plugins_ssi/assets/edit.html",
    }

    @staticmethod
    def compare(chal_key_obj, provided):
        campus_id = get_campus_id(get_current_user())
        if not campus_id:
            return False
        expected = build_campus_flag(chal_key_obj.content, campus_id)
        return hmac.compare_digest(expected, (provided or "").strip())


def load(app):
    register_plugin_assets_directory(app, base_path="/plugins/plugins_ssi/assets/")
    FLAG_CLASSES["campus_hmac"] = CampusHMACFlag
    app.register_blueprint(campus_bp)
    patch_challenge_html()
