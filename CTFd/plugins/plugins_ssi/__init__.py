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
from contextlib import contextmanager
from functools import lru_cache

try:
    import fcntl
except ImportError:  # Windows: solo para desarrollo
    fcntl = None

from cryptography import x509
from cryptography.hazmat.primitives import hashes, padding, serialization
from cryptography.hazmat.primitives.asymmetric import padding as asym_padding
from cryptography.hazmat.primitives.asymmetric import rsa as rsa_mod
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

try:  # cryptography >= 43 mueve OFB/CFB a "decrepit" (se eliminan de primitives en 49)
    from cryptography.hazmat.decrepit.ciphers.modes import CFB, OFB
except ImportError:
    from cryptography.hazmat.primitives.ciphers.modes import CFB, OFB
from flask import Blueprint, Response, abort, current_app, jsonify, request, url_for
from werkzeug.http import dump_options_header, parse_options_header
from werkzeug.utils import secure_filename

from CTFd.models import Challenges, Flags
from CTFd.plugins import register_plugin_assets_directory
from CTFd.plugins.flags import FLAG_CLASSES, BaseFlag
from CTFd.utils.decorators import admins_only, authed_only
from CTFd.utils.helpers import markup
from CTFd.utils.user import get_current_user, is_admin

FLAG_PREFIX = "SSI-CTF"

# Contrasenas "de enunciado" (los alumnos las conocen o las deben atacar).
# Se pueden sobreescribir por variable de entorno.
# Reto 1.1 (aes_cbc_pass) y 1.2 (gpg_sym): contrasenas publicadas en el enunciado.
AES_CBC_PASSPHRASE = os.environ.get("SSI_AES_CBC_PASSPHRASE", "SistemasSeguros2026!")
AES_CBC_PBKDF2_ITER = 10000  # iteraciones por defecto de `openssl enc -pbkdf2`
GPG_SYM_PASSPHRASE = os.environ.get("SSI_GPG_SYM_PASSPHRASE", "ClaveSimetricaGPG#26")
# Directorio persistente para los keyrings GPG (si es /tmp se pierden al reiniciar
# el contenedor y las claves cambian respecto a lo que ya descargaron los alumnos).
GPG_BASE_DIR = os.environ.get(
    "SSI_GPG_HOME", os.path.join(tempfile.gettempdir(), "ssi-gpg")
)

_CERT_NOT_BEFORE = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)


# =====================================================================
# Utilidades generales
# =====================================================================
def get_campus_id(user):
    if user is None:
        return None
    value = getattr(user, "campus_id", None)
    if value is None:
        try:
            fields = user.get_fields(admin=True)  # incluye campos solo-admin
        except TypeError:
            fields = user.get_fields()
        for field in fields:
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
    """Deriva clave/IV determinista por alumno y etiqueta (length <= 32)."""
    return hmac.new(
        secret.strip().encode("utf-8"),
        f"{campus_id}:{label}".encode("utf-8"),
        hashlib.sha256,
    ).digest()[:length]


def _send(data, filename, mimetype="application/octet-stream"):
    return Response(
        data,
        mimetype=mimetype,
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Cache-Control": "no-store",
        },
    )


def _challenge_secret(challenge_id: int):
    """Devuelve (campus_id, secreto) del reto. validando permisos.

    - Exige campus_id (los admins pueden probar con ?campus_id=XXXX).
    - No sirve artefactos de retos ocultos a los alumnos.
    """
    campus_id = get_campus_id(get_current_user())
    if is_admin() and request.args.get("campus_id"):
        campus_id = request.args["campus_id"].strip()
    if not campus_id:
        abort(403)
    challenge = Challenges.query.filter_by(id=challenge_id).first_or_404()
    if challenge.state != "visible" and not is_admin():
        abort(404)
    flag = Flags.query.filter_by(
        challenge_id=challenge_id, type="campus_hmac"
    ).first_or_404()
    return campus_id, flag.content.strip()


# =====================================================================
# Primitivas AES
# =====================================================================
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


def aes_ecb_encrypt(key: bytes, data: bytes) -> bytes:
    padder = padding.PKCS7(128).padder()
    padded = padder.update(data) + padder.finalize()
    encryptor = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return encryptor.update(padded) + encryptor.finalize()


def aes_stream_encrypt(mode, key: bytes, iv: bytes, data: bytes) -> bytes:
    """OFB/CFB/CTR: mismo cifrado y descifrado, sin padding."""
    encryptor = Cipher(algorithms.AES(key), mode(iv)).encryptor()
    return encryptor.update(data) + encryptor.finalize()


def _enc_by_mode(mode: str, key: bytes, iv: bytes, plaintext: bytes) -> bytes:
    if mode == "cbc":
        return aes_cbc_encrypt(key, iv, plaintext)
    if mode == "ecb":
        return aes_ecb_encrypt(key, plaintext)
    if mode == "ofb":
        return aes_stream_encrypt(OFB, key, iv, plaintext)
    raise ValueError(mode)


def openssl_enc_compat(
    mode: str, password: str, plaintext: bytes, salt: bytes, iterations: int
) -> bytes:
    """Equivale a: openssl enc -aes-256-<mode> -pbkdf2 [-iter N] -pass pass:...

    Formato: b"Salted__" + salt(8) + ciphertext. Se hace en Python para no
    depender del binario openssl, no pasar la contrasena por argv y poder fijar
    la sal (salida determinista por alumno).
    """
    iv_len = 0 if mode == "ecb" else 16
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations, 32 + iv_len)
    return b"Salted__" + salt + _enc_by_mode(mode, dk[:32], dk[32:], plaintext)


def _evp_bytes_to_key(password: bytes, salt: bytes, length: int) -> bytes:
    """EVP_BytesToKey con SHA-256, 1 iteracion (KDF por defecto de OpenSSL >= 1.1
    cuando no se usa -pbkdf2)."""
    out, prev = b"", b""
    while len(out) < length:
        prev = hashlib.sha256(prev + password + salt).digest()
        out += prev
    return out[:length]


def openssl_enc_legacy(
    mode: str, password: bytes, plaintext: bytes, salt: bytes
) -> bytes:
    """Equivale a: openssl enc -aes-256-<mode> -salt -pass file:./key.bin
    (sin -pbkdf2). `password` es la primera linea de key.bin, sin el salto."""
    iv_len = 0 if mode == "ecb" else 16
    dk = _evp_bytes_to_key(password, salt, 32 + iv_len)
    return b"Salted__" + salt + _enc_by_mode(mode, dk[:32], dk[32:], plaintext)


# =====================================================================
# Primitivas RSA (generacion determinista por alumno)
# =====================================================================
_SMALL_PRIMES = (
    2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71,
    73, 79, 83, 89, 97,
)  # fmt: skip


def _is_probable_prime(n: int, rng: random.Random, rounds: int = 24) -> bool:
    if n < 2:
        return False
    for small in _SMALL_PRIMES:
        if n % small == 0:
            return n == small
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


def _random_prime(bits: int, rng: random.Random) -> int:
    # Dos bits altos a 1: garantiza que p*q tenga exactamente 2*bits bits.
    while True:
        candidate = rng.getrandbits(bits) | (3 << (bits - 2)) | 1
        if _is_probable_prime(candidate, rng):
            return candidate


def _seeded_rng(secret: str, campus_id: str, label: str) -> random.Random:
    return random.Random(int.from_bytes(derive(secret, campus_id, label, 32), "big"))


def _rsa_params(secret: str, campus_id: str):
    """p, q, n, e deterministas. q es el siguiente primo tras p (n factorizable
    por Fermat). p, q de 128 bits => n de 256 bits."""
    rng = _seeded_rng(secret, campus_id, "rsa-seed")
    e = 65537
    while True:
        p = _random_prime(128, rng)
        q = p + 2
        while not _is_probable_prime(q, rng):
            q += 2
        if ((p - 1) * (q - 1)) % e != 0:
            return p, q, p * q, e


@lru_cache(maxsize=256)
def _rsa_private_key(
    secret: str,
    campus_id: str,
    label: str,
    bits: int = 2048,
    public_exponent: int = 65537,
):
    """Clave RSA determinista por (secreto, alumno, etiqueta). Cacheada porque
    generar primos de 1024 bits en Python puro tarda ~1 s."""
    rng = _seeded_rng(secret, campus_id, label)
    while True:
        p = _random_prime(bits // 2, rng)
        q = _random_prime(bits // 2, rng)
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


def _rsa_public_pem(public_exponent: int, modulus: int) -> bytes:
    public_key = rsa_mod.RSAPublicNumbers(public_exponent, modulus).public_key()
    return public_key.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def _public_pem(private_key) -> bytes:
    return private_key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def _private_pem(private_key) -> bytes:
    return private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def _oaep():
    # `openssl pkeyutl ... -pkeyopt rsa_padding_mode:oaep` usa SHA-1 por defecto.
    return asym_padding.OAEP(
        mgf=asym_padding.MGF1(hashes.SHA1()), algorithm=hashes.SHA1(), label=None
    )


def _rsa_raw_encrypt(modulus: int, public_exponent: int, data: bytes) -> bytes:
    """RSA "de libro" (sin padding)."""
    message = int.from_bytes(data, "big")
    ciphertext = pow(message, public_exponent, modulus)
    return ciphertext.to_bytes((modulus.bit_length() + 7) // 8, "big")


def _serial(secret: str, campus_id: str, label: str) -> int:
    return int.from_bytes(derive(secret, campus_id, label, 16), "big") >> 1 or 1


def _self_signed_cert(private_key, name_attrs, sans, serial: int, days=3650) -> bytes:
    """Certificado autofirmado determinista (fechas y serie fijas)."""
    name = x509.Name(name_attrs)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(private_key.public_key())
        .serial_number(serial)
        .not_valid_before(_CERT_NOT_BEFORE)
        .not_valid_after(_CERT_NOT_BEFORE + datetime.timedelta(days=days))
        .add_extension(x509.SubjectAlternativeName(sans), critical=False)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=False,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
        )
        .sign(private_key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM)


# =====================================================================
# Catalogo de artefactos por tipo de reto (flag.data)
# =====================================================================
AES_ARTIFACTS = [
    (
        "aes_challenge_bin",
        "challenge.bin",
        "flag cifrada con AES-CBC (16 bytes de IV + ciphertext)",
    ),
]

AES_CTR_ARTIFACTS = [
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
        "secreto.aes",
        "mensaje cifrado con AES-256-CBC y PBKDF2",
    ),
]

AES_FLOW_ARTIFACTS = [
    ("aes_flow_inicio", "inicio.txt", "clave e IV de la etapa 1"),
    ("aes_flow_etapa1", "etapa_1_ofb.enc", "etapa 1: AES-256-OFB"),
    ("aes_flow_etapa2", "etapa_2_cfb.enc", "etapa 2: AES-256-CFB"),
    ("aes_flow_etapa3", "etapa_3_ctr.enc", "etapa 3: AES-256-CTR"),
    ("aes_flow_etapa4", "etapa_4_gcm.bin", "etapa 4: AES-256-GCM (nonce||ct||tag)"),
]

RSA_ARTIFACTS = [
    ("rsa_pubkey", "public_key.pem", "clave publica RSA (n de 256 bits)"),
    ("rsa_secret_bin", "flag.enc", "flag cifrada con RSA"),
]

RSA_OAEP_ARTIFACTS = [
    ("rsa_oaep_mensaje", "mensaje.enc", "flag cifrada con RSA-OAEP"),
    ("rsa_oaep_privkey", "private_key.pem", "clave privada RSA-2048"),
]

RSA_SIGN_ARTIFACTS = [
    *[
        ("rsa_sign_msg", f"msg{i}.txt", f"comunicado {i}", {"index": i})
        for i in range(1, 4)
    ],
    ("rsa_sign_sig", "firma.bin", "firma digital"),
    ("rsa_sign_pubkey", "director_pub.pem", "clave publica del director"),
]

RSA_HYBRID_ARTIFACTS = [
    ("rsa_hybrid_file", "foto.enc", "imagen BMP cifrada con AES-256-CBC"),
    ("rsa_hybrid_keyenc", "key.bin.enc", "clave de sesion cifrada con RSA"),
    ("rsa_hybrid_privkey", "private_key.pem", "clave privada RSA-2048"),
]

HASH_ARTIFACTS = [
    ("hash_docs", "documentos.zip", "25 documentos candidatos"),
    ("hash_hashes", "hashes.txt", "SHA-256 y MD5 del documento autentico"),
    ("hash_verify", "verificar.sh", "script de comprobacion"),
]

GPG_SYM_ARTIFACTS = [
    (
        "gpg_sym_mensaje",
        "backup_flag.txt.gpg",
        "copia de seguridad cifrada con GPG simetrico",
    ),
]

GPG_ASYM_ARTIFACTS = [
    ("gpg_asym_privkey", "clave_privada.asc", "clave privada GPG (sin passphrase)"),
    ("gpg_asym_enc", "informe.gpg", "documento cifrado asimetricamente"),
]

X509_ARTIFACTS = [
    ("x509_cert", "certificado.pem", "certificado autofirmado"),
    ("x509_key", "clave_privada.pem", "clave privada del certificado"),
]

AES_WEAK_ARTIFACTS = [
    (
        "aes_weak_credenciales",
        "credenciales.enc",
        "AES-256 con contraseña de 4 digitos y modo desconocido",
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
    ("rsa_low_exp_key", "clave_sesion.enc", "key.bin cifrada con RSA sin padding"),
    ("rsa_low_exp_data", "datos_secretos.enc", "flag cifrada con AES-256-OFB"),
]

ARTIFACTS_BY_KIND = {
    "aes": AES_ARTIFACTS,
    "aes_ctr": AES_CTR_ARTIFACTS,
    "aes_ecb": AES_ECB_ARTIFACTS,
    "aes_cbc_pass": AES_CBC_PASS_ARTIFACTS,
    "aes_flow": AES_FLOW_ARTIFACTS,
    "rsa": RSA_ARTIFACTS,
    "rsa_oaep": RSA_OAEP_ARTIFACTS,
    "rsa_sign": RSA_SIGN_ARTIFACTS,
    "rsa_hybrid": RSA_HYBRID_ARTIFACTS,
    "hash": HASH_ARTIFACTS,
    "gpg_sym": GPG_SYM_ARTIFACTS,
    "gpg_asym": GPG_ASYM_ARTIFACTS,
    "x509": X509_ARTIFACTS,
    "aes_weak_bruteforce": AES_WEAK_ARTIFACTS,
    "aes_ecb_bmp": AES_ECB_BMP_ARTIFACTS,
    "rsa_common_modulus": RSA_COMMON_ARTIFACTS,
    "x509_signed_zip": X509_SIGNED_ARTIFACTS,
    "rsa_low_exponent": RSA_LOW_EXP_ARTIFACTS,
}


def build_download_block(challenge) -> str:
    """HTML con los enlaces de descarga personalizados del reto.

    El tipo de artefacto se lee de flag.data (por defecto "aes").
    """
    try:
        flag = Flags.query.filter_by(
            challenge_id=challenge.id, type="campus_hmac"
        ).first()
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
        artifacts = ARTIFACTS_BY_KIND.get(kind, AES_ARTIFACTS + RSA_ARTIFACTS)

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
    except RuntimeError:
        # Fuera de contexto de peticion (exportaciones, CLI...): sin enlaces.
        return ""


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


# =====================================================================
# Blueprint
# =====================================================================
campus_bp = Blueprint("campus_docs", __name__, url_prefix="/campus")


@campus_bp.after_request
def prefix_download_filename(response):
    """Anade el campusID de usuario al fichero descargado (trazabilidad)."""
    content_disposition = response.headers.get("Content-Disposition")
    if not content_disposition:
        return response

    disposition, options = parse_options_header(content_disposition)
    filename = options.get("filename")
    user = get_current_user()
    if disposition.lower() != "attachment" or not filename or user is None:
        return response

    userId = secure_filename(user.campus_id)
    stem, extension = os.path.splitext(filename)
    options["filename"] = f"{stem}-{userId}{extension}"
    response.headers["Content-Disposition"] = dump_options_header(disposition, options)
    return response


# --- Documento con la flag (solo admins) ---
@campus_bp.route("/documento/<int:challenge_id>")
@admins_only
def documento(challenge_id):
    campus_id, secret = _challenge_secret(challenge_id)
    challenge = Challenges.query.filter_by(id=challenge_id).first_or_404()
    flag_value = build_campus_flag(secret, campus_id)
    body = f"Enhorabuena, has resuelto el reto.\nFlag: {flag_value}\n"
    return _send(body, f"reto-{challenge.id}.txt", "text/plain; charset=utf-8")


# =====================================================================
# AES-CBC + padding oracle
# =====================================================================
@campus_bp.route("/aes/<int:challenge_id>/challenge.bin")
@authed_only
def aes_challenge_bin(challenge_id):
    campus_id, secret = _challenge_secret(challenge_id)
    user_flag = build_campus_flag(secret, campus_id).encode()
    key = derive(secret, campus_id, "aes-key")
    iv = derive(secret, campus_id, "aes-iv")
    # Formato: 16 bytes de IV + ciphertext AES-CBC con padding PKCS#7
    return _send(iv + aes_cbc_encrypt(key, iv, user_flag), "challenge.bin")


@campus_bp.route("/aes/<int:challenge_id>/oracle", methods=["POST"])
@authed_only
def aes_padding_oracle(challenge_id):
    """Responde si un ciphertext arbitrario tiene padding PKCS#7 valido.

    Nota CTFd: al ser un POST con sesion hace falta la cabecera CSRF-Token, o
    bien usar un token de API ("Authorization: Token ctfd_...").
    """
    campus_id, secret = _challenge_secret(challenge_id)
    key = derive(secret, campus_id, "aes-key")

    data = request.get_json(silent=True) or {}
    try:
        iv = base64.b64decode(data["iv"], validate=True)
        ct = base64.b64decode(data["ct"], validate=True)
    except (KeyError, ValueError, TypeError):
        abort(400, description="Se espera JSON con 'iv' y 'ct' en base64")

    if len(iv) != 16 or not ct or len(ct) % 16 != 0 or len(ct) > 1024:
        abort(400, description="IV de 16 bytes y ciphertext multiplo de 16 (max 1 KiB)")

    try:
        aes_cbc_decrypt(key, iv, ct)
        valid = True
    except ValueError:
        valid = False
    return jsonify({"valid": valid})


# =====================================================================
# AES-CTR con nonce reutilizado
# =====================================================================
def _aes_ctr_artifact(challenge_id: int, filename: str, include_flag: bool):
    campus_id, secret = _challenge_secret(challenge_id)
    user_flag = build_campus_flag(secret, campus_id).encode()
    key = derive(secret, campus_id, "aes-key")
    nonce = derive(secret, campus_id, "aes-nonce")

    if include_flag:
        plaintext = user_flag
    else:
        # Texto conocido de la MISMA longitud que la flag: con el mismo keystream,
        # c1 XOR c2 = flag XOR conocido.
        prefix, suffix = b"FLAG{", b"}"
        filler = max(0, len(user_flag) - len(prefix) - len(suffix))
        plaintext = (prefix + b"A" * filler + suffix)[: len(user_flag)]

    return _send(aes_stream_encrypt(modes.CTR, key, nonce, plaintext), filename)


@campus_bp.route("/aes/<int:challenge_id>/challenge-ctr.bin")
@authed_only
def aes_challenge_ctr_bin(challenge_id):
    return _aes_ctr_artifact(challenge_id, "challenge-ctr.bin", include_flag=True)


@campus_bp.route("/aes/<int:challenge_id>/known.bin")
@authed_only
def aes_known_bin(challenge_id):
    return _aes_ctr_artifact(challenge_id, "known.bin", include_flag=False)


# =====================================================================
# RSA debil (n de 256 bits, Fermat)
# =====================================================================
@campus_bp.route("/rsa/<int:challenge_id>/public_key.pem")
@authed_only
def rsa_pubkey(challenge_id):
    campus_id, secret = _challenge_secret(challenge_id)
    _p, _q, n, e = _rsa_params(secret, campus_id)
    return _send(_rsa_public_pem(e, n), "public_key.pem", "application/x-pem-file")


@campus_bp.route("/rsa/<int:challenge_id>/flag.enc")
@authed_only
def rsa_secret_bin(challenge_id):
    campus_id, secret = _challenge_secret(challenge_id)
    _p, _q, n, e = _rsa_params(secret, campus_id)
    user_flag = build_campus_flag(secret, campus_id).encode()
    return _send(_rsa_raw_encrypt(n, e, user_flag), "flag.enc")


# =====================================================================
# AES ECB: patrones
# =====================================================================
@campus_bp.route("/aes_ecb/<int:challenge_id>/clave.hex")
@authed_only
def aes_ecb_clave(challenge_id):
    campus_id, secret = _challenge_secret(challenge_id)
    key = derive(secret, campus_id, "aes-key", 16)
    return _send(key.hex().encode() + b"\n", "clave.hex", "text/plain")


@campus_bp.route("/aes_ecb/<int:challenge_id>/iv.hex")
@authed_only
def aes_ecb_iv(challenge_id):
    campus_id, secret = _challenge_secret(challenge_id)
    iv = derive(secret, campus_id, "aes-iv", 16)
    return _send(iv.hex().encode() + b"\n", "iv.hex", "text/plain")


def _aes_ecb_artifact(challenge_id: int, filename: str, mode: str):
    campus_id, secret = _challenge_secret(challenge_id)
    user_flag = build_campus_flag(secret, campus_id).encode()
    key = derive(secret, campus_id, "aes-key", 16)
    iv = derive(secret, campus_id, "aes-iv", 16)
    plaintext = (
        b"BLOQUE-REPETIDO!" * 8  # 8 bloques identicos: delatan ECB
        + b"\n\nParticipante: "
        + campus_id.encode()
        + b"\nFlag: "
        + user_flag
        + b"\n"
    )
    ct = (
        aes_ecb_encrypt(key, plaintext)
        if mode == "ecb"
        else aes_cbc_encrypt(key, iv, plaintext)
    )
    return _send(ct, filename)


@campus_bp.route("/aes_ecb/<int:challenge_id>/mensaje_ecb.enc")
@authed_only
def aes_ecb_mensaje_ecb(challenge_id):
    return _aes_ecb_artifact(challenge_id, "mensaje_ecb.enc", "ecb")


@campus_bp.route("/aes_ecb/<int:challenge_id>/mensaje_cbc.enc")
@authed_only
def aes_ecb_mensaje_cbc(challenge_id):
    return _aes_ecb_artifact(challenge_id, "mensaje_cbc.enc", "cbc")


# =====================================================================
# 1.1 AES-256-CBC con contrasena (PBKDF2, formato openssl enc)
# =====================================================================
@campus_bp.route("/aes_cbc_pass/<int:challenge_id>/secreto.aes")
@authed_only
def aes_cbc_pass_documento(challenge_id):
    campus_id, secret = _challenge_secret(challenge_id)
    flag = build_campus_flag(secret, campus_id)
    mensaje = f"Enhorabuena, has resuelto el reto.\nFlag: {flag}\n"
    plaintext = mensaje.encode("utf-8")
    salt = derive(secret, campus_id, "cbc-pass-salt", 8)
    data = openssl_enc_compat(
        "cbc", AES_CBC_PASSPHRASE, plaintext, salt, AES_CBC_PBKDF2_ITER
    )
    return _send(data, "secreto.aes")


# =====================================================================
# AES flow: OFB -> CFB -> CTR -> GCM
# =====================================================================
def _flow_stage_params(secret, campus_id, name, key_len=32, iv_len=16, iv_label="iv"):
    return (
        derive(secret, campus_id, f"key-{name}", key_len),
        derive(secret, campus_id, f"{iv_label}-{name}", iv_len),
    )


@campus_bp.route("/aes_flow/<int:challenge_id>/inicio.txt")
@authed_only
def aes_flow_inicio(challenge_id):
    campus_id, secret = _challenge_secret(challenge_id)
    key, iv = _flow_stage_params(secret, campus_id, "ofb")
    text = f"Etapa 1: AES-256-OFB\nclave={key.hex()}\niv={iv.hex()}\n"
    return _send(text.encode(), "inicio.txt", "text/plain")


def _aes_flow_artifact(challenge_id: int, filename: str, etapa: int):
    campus_id, secret = _challenge_secret(challenge_id)
    user_flag = build_campus_flag(secret, campus_id)

    if etapa == 1:
        key, iv = _flow_stage_params(secret, campus_id, "ofb")
        nkey, niv = _flow_stage_params(secret, campus_id, "cfb")
        plaintext = (
            f"Etapa 2: AES-256-CFB\nclave={nkey.hex()}\niv={niv.hex()}\n".encode()
        )
        ct = aes_stream_encrypt(OFB, key, iv, plaintext)
    elif etapa == 2:
        key, iv = _flow_stage_params(secret, campus_id, "cfb")
        nkey, niv = _flow_stage_params(secret, campus_id, "ctr")
        plaintext = (
            f"Etapa 3: AES-256-CTR\nclave={nkey.hex()}\niv={niv.hex()}\n".encode()
        )
        ct = aes_stream_encrypt(CFB, key, iv, plaintext)
    elif etapa == 3:
        key, iv = _flow_stage_params(secret, campus_id, "ctr")
        nkey, nnonce = _flow_stage_params(
            secret, campus_id, "gcm", iv_len=12, iv_label="nonce"
        )
        plaintext = (
            "Etapa 4: AES-256-GCM\n"
            f"clave={nkey.hex()}\n"
            f"nonce={nnonce.hex()}\n"
            "formato=nonce||ciphertext||tag\n"
            f"aad=campus-{campus_id}\n"
        ).encode()
        ct = aes_stream_encrypt(modes.CTR, key, iv, plaintext)
    elif etapa == 4:
        key, nonce = _flow_stage_params(
            secret, campus_id, "gcm", iv_len=12, iv_label="nonce"
        )
        aad = f"campus-{campus_id}".encode()
        flag = build_campus_flag(secret, campus_id)
        mensaje = f"Enhorabuena, has resuelto el reto.\nFlag: {flag}\n"
        plaintext = mensaje.encode("utf-8")
        ct = nonce + AESGCM(key).encrypt(nonce, plaintext, aad)
    else:
        abort(404)
    return _send(ct, filename)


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


# =====================================================================
# 2.1 RSA-OAEP (confidencialidad)
# =====================================================================
@campus_bp.route("/rsa_oaep/<int:challenge_id>/private_key.pem")
@authed_only
def rsa_oaep_privkey(challenge_id):
    campus_id, secret = _challenge_secret(challenge_id)
    key = _rsa_private_key(secret, campus_id, "rsa-oaep")
    return _send(_private_pem(key), "private_key.pem", "application/x-pem-file")


@campus_bp.route("/rsa_oaep/<int:challenge_id>/mensaje.enc")
@authed_only
def rsa_oaep_mensaje(challenge_id):
    campus_id, secret = _challenge_secret(challenge_id)
    key = _rsa_private_key(secret, campus_id, "rsa-oaep")
    flag = build_campus_flag(secret, campus_id)
    mensaje = f"Enhorabuena, has resuelto el reto.\nFlag: {flag}\n"
    plaintext = mensaje.encode("utf-8")
    return _send(key.public_key().encrypt(plaintext, _oaep()), "mensaje.enc")


# =====================================================================
# 3.2 Firma digital: 3 comunicados, 1 firma, solo uno autentico
# =====================================================================
def _rsa_sign_material(secret: str, campus_id: str):
    """({1..3: mensaje}, firma). La unica firma (firma.bin) corresponde a un solo
    comunicado (aleatorio por alumno); los otros son copias alteradas."""
    valid = derive(secret, campus_id, "rsa-sign-index", 1)[0] % 3 + 1
    messages = {}
    for i in range(1, 4):
        if i == valid:
            flag_text = build_campus_flag(secret, campus_id)
        else:
            flag_text = f"{FLAG_PREFIX}{{{derive(secret, campus_id, f'fake-flag-{i}', 8).hex()}}}"
        messages[i] = (
            f"Comunicado oficial {i}.\nParticipante: {campus_id}\nFlag: {flag_text}\n"
        ).encode()
    key = _rsa_private_key(secret, campus_id, "rsa-sign")
    # Equivale a: openssl dgst -sha256 -sign director_priv.pem
    signature = key.sign(messages[valid], asym_padding.PKCS1v15(), hashes.SHA256())
    return messages, signature


@campus_bp.route("/rsa_sign/<int:challenge_id>/director_pub.pem")
@authed_only
def rsa_sign_pubkey(challenge_id):
    campus_id, secret = _challenge_secret(challenge_id)
    key = _rsa_private_key(secret, campus_id, "rsa-sign")
    return _send(_public_pem(key), "director_pub.pem", "application/x-pem-file")


@campus_bp.route("/rsa_sign/<int:challenge_id>/msg<int:index>.txt")
@authed_only
def rsa_sign_msg(challenge_id, index):
    if not 1 <= index <= 3:
        abort(404)
    campus_id, secret = _challenge_secret(challenge_id)
    messages, _sig = _rsa_sign_material(secret, campus_id)
    return _send(messages[index], f"msg{index}.txt", "text/plain")


@campus_bp.route("/rsa_sign/<int:challenge_id>/firma.bin")
@authed_only
def rsa_sign_sig(challenge_id):
    campus_id, secret = _challenge_secret(challenge_id)
    _msgs, signature = _rsa_sign_material(secret, campus_id)
    return _send(signature, "firma.bin")


# =====================================================================
# 3.1 Hibrido: key.bin (base64) cifrada con RSA; foto con AES-256-CBC
# =====================================================================
def _flag_bmp(flag_text: str, scale: int = 6, margin: int = 12) -> bytes:
    """BMP 24 bits con la flag dibujada en negro sobre fondo blanco."""
    width = len(flag_text) * 6 * scale + 2 * margin
    width += (-width) % 4  # filas multiplo de 4 bytes => sin padding de fila
    height = 7 * scale + 2 * margin
    pixels = bytearray(b"\xff" * (width * height * 3))
    for index, char in enumerate(flag_text):
        glyph = _ECB_FONT.get(char, _ECB_FONT["-"])
        for row, bits in enumerate(glyph):
            for col, bit in enumerate(bits):
                if bit != "1":
                    continue
                x0 = margin + (index * 6 + col) * scale
                y0 = margin + row * scale
                for y in range(y0, y0 + scale):
                    start = (y * width + x0) * 3
                    pixels[start : start + scale * 3] = b"\x00" * (scale * 3)
    row_size = width * 3
    body = b"".join(
        bytes(pixels[y * row_size : (y + 1) * row_size])
        for y in range(height - 1, -1, -1)
    )
    header = struct.pack("<2sIHHI", b"BM", 54 + len(body), 0, 0, 54)
    header += struct.pack(
        "<IiiHHIIiiII", 40, width, height, 1, 24, 0, len(body), 2835, 2835, 0, 0
    )
    return header + body


def _hybrid_key_line(secret: str, campus_id: str) -> bytes:
    """Contenido de key.bin sin el salto de linea: equivale a `openssl rand -base64 32`."""
    return base64.b64encode(derive(secret, campus_id, "hybrid-key", 32))


@campus_bp.route("/rsa_hybrid/<int:challenge_id>/private_key.pem")
@authed_only
def rsa_hybrid_privkey(challenge_id):
    campus_id, secret = _challenge_secret(challenge_id)
    key = _rsa_private_key(secret, campus_id, "rsa-hybrid")
    return _send(_private_pem(key), "private_key.pem", "application/x-pem-file")


@campus_bp.route("/rsa_hybrid/<int:challenge_id>/key.bin.enc")
@authed_only
def rsa_hybrid_keyenc(challenge_id):
    campus_id, secret = _challenge_secret(challenge_id)
    key = _rsa_private_key(secret, campus_id, "rsa-hybrid")
    key_bin = _hybrid_key_line(secret, campus_id) + b"\n"
    # `openssl pkeyutl -encrypt -pubin -inkey ...` sin opciones => PKCS#1 v1.5
    return _send(
        key.public_key().encrypt(key_bin, asym_padding.PKCS1v15()), "key.bin.enc"
    )


@campus_bp.route("/rsa_hybrid/<int:challenge_id>/foto.enc")
@authed_only
def rsa_hybrid_file(challenge_id):
    campus_id, secret = _challenge_secret(challenge_id)
    bmp = _flag_bmp(build_campus_flag(secret, campus_id))
    salt = derive(secret, campus_id, "hybrid-salt", 8)
    # openssl enc -aes-256-cbc -salt -pass file:./key.bin (sin -pbkdf2)
    data = openssl_enc_legacy("cbc", _hybrid_key_line(secret, campus_id), bmp, salt)
    return _send(data, "foto.enc")


# =====================================================================
# Hash / integridad (1 documento autentico entre 25)
# =====================================================================
def _hash_documents(secret: str, campus_id: str):
    real_index = (
        1 + int.from_bytes(derive(secret, campus_id, "real-index", 4), "big") % 25
    )
    docs = []
    for idx in range(1, 26):
        if idx == real_index:
            flag_text = build_campus_flag(secret, campus_id)
        else:
            fake = derive(secret, campus_id, f"fake-{idx}", 8).hex()
            flag_text = f"{FLAG_PREFIX}{{{fake}}}"
        # Mismo "Estado" en todos: si no, el propio texto delataria el autentico.
        content = (
            f"Documento oficial numero {idx:02d}.\n"
            "Universidad de Cadiz - Practica 8 de Criptografia.\n"
            f"Participante: {campus_id}\n"
            f"Flag: {flag_text}\n"
            "Estado: pendiente de verificacion.\n"
        ).encode()
        docs.append((f"documento_{idx:02d}.txt", content))
    return real_index, docs


@campus_bp.route("/hash/<int:challenge_id>/documentos.zip")
@authed_only
def hash_docs(challenge_id):
    campus_id, secret = _challenge_secret(challenge_id)
    _real, docs = _hash_documents(secret, campus_id)
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, content in docs:
            info = zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            zf.writestr(info, content)
    return _send(buffer.getvalue(), "documentos.zip", "application/zip")


@campus_bp.route("/hash/<int:challenge_id>/hashes.txt")
@authed_only
def hash_hashes(challenge_id):
    campus_id, secret = _challenge_secret(challenge_id)
    real_index, docs = _hash_documents(secret, campus_id)
    real_content = docs[real_index - 1][1]
    text = (
        "Documento autentico: uno de los 25\n"
        f"SHA-256: {hashlib.sha256(real_content).hexdigest()}\n"
        f"MD5:     {hashlib.md5(real_content).hexdigest()}\n"
    )
    return _send(text.encode(), "hashes.txt", "text/plain")


@campus_bp.route("/hash/<int:challenge_id>/verificar.sh")
@authed_only
def hash_verify(challenge_id):
    # Las descargas se renombran a "<nombre>-<usuario>.<ext>", por eso hashes*.txt
    script = b"""#!/usr/bin/env bash
# Ejecutar en la carpeta con documento_*.txt y el fichero hashes*.txt
hashes=$(ls hashes*.txt 2>/dev/null | head -n1)
esperado=$(grep '^SHA-256:' "$hashes" | awk '{print $2}')
for f in documento_*.txt; do
  suma=$(sha256sum "$f" | awk '{print $1}')
  if [ "$suma" = "$esperado" ]; then
    echo "[MATCH] $f -> $suma"
  fi
done
"""
    _campus_id, _secret = _challenge_secret(challenge_id)
    return _send(script, "verificar.sh", "text/plain")


# =====================================================================
# GPG (requiere el paquete gnupg en el contenedor de CTFd)
# =====================================================================
_GPG_LOCK = threading.Lock()


def _gpg_env(home: str) -> dict:
    env = os.environ.copy()
    env.update({"GNUPGHOME": home, "LC_ALL": "C", "LANG": "C"})
    return env


def _gpg(args, env, data=None, check=True):
    try:
        proc = subprocess.run(
            ["gpg", "--batch", "--yes", "--pinentry-mode", "loopback", *args],
            input=data,
            capture_output=True,
            env=env,
            timeout=120,
        )
    except FileNotFoundError:
        current_app.logger.error("ssi plugin: el binario 'gpg' no esta instalado")
        abort(500, description="GPG no disponible en el servidor")
    if check and proc.returncode != 0:
        current_app.logger.error(
            "ssi plugin: gpg fallo: %s", proc.stderr.decode(errors="replace")
        )
        abort(500, description="Error de GPG")
    return proc


def _gpg_kill_agent(env):
    # Cada GNUPGHOME arranca su propio gpg-agent; sin esto se acumulan demonios.
    try:
        subprocess.run(
            ["gpgconf", "--kill", "gpg-agent"], env=env, capture_output=True, timeout=20
        )
    except (FileNotFoundError, subprocess.TimeoutExpired):
        pass


@contextmanager
def _file_lock(path):
    if fcntl is None:
        yield
        return
    with open(path, "w") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(handle, fcntl.LOCK_UN)


@contextmanager
def _gpg_session(secret: str, campus_id: str):
    """Keyring persistente por alumno (clave, firma y cifrado comparten la misma
    clave). Bloquea entre hilos y procesos y mata el agente al terminar."""
    digest = hashlib.sha256(f"{secret}:{campus_id}".encode()).hexdigest()[:16]
    email = f"campus-{digest}@uca.local"
    home = os.path.join(GPG_BASE_DIR, digest)
    env = _gpg_env(home)
    with _GPG_LOCK:
        os.makedirs(home, mode=0o700, exist_ok=True)
        os.chmod(home, 0o700)
        with _file_lock(home + ".lock"):
            try:
                exists = (
                    _gpg(["--list-secret-keys", email], env, check=False).returncode
                    == 0
                )
                if not exists:
                    params = (
                        "%no-protection\n"
                        "Key-Type: RSA\nKey-Length: 2048\nKey-Usage: sign\n"
                        "Subkey-Type: RSA\nSubkey-Length: 2048\nSubkey-Usage: encrypt\n"
                        f"Name-Real: Campus {campus_id}\n"
                        f"Name-Email: {email}\n"
                        "Expire-Date: 0\n%commit\n"
                    )
                    _gpg(["--generate-key", "-"], env, data=params.encode())
                yield env, email
            finally:
                _gpg_kill_agent(env)


@campus_bp.route("/gpg_sym/<int:challenge_id>/backup_flag.txt.gpg")
@authed_only
def gpg_sym_mensaje(challenge_id):
    campus_id, secret = _challenge_secret(challenge_id)
    plaintext = (build_campus_flag(secret, campus_id) + "\n").encode()
    with tempfile.TemporaryDirectory() as tmpdir:
        env = _gpg_env(tmpdir)
        try:
            proc = _gpg(
                [
                    "--passphrase", GPG_SYM_PASSPHRASE,
                    "--symmetric", "--cipher-algo", "AES256",
                    "--output", "-",
                ],
                env,
                data=plaintext,
            )  # fmt: skip
        finally:
            _gpg_kill_agent(env)
    return _send(proc.stdout, "backup_flag.txt.gpg")


@campus_bp.route("/gpg_asym/<int:challenge_id>/clave_privada.asc")
@authed_only
def gpg_asym_privkey(challenge_id):
    campus_id, secret = _challenge_secret(challenge_id)
    with _gpg_session(secret, campus_id) as (env, uid):
        out = _gpg(["--armor", "--export-secret-keys", uid], env).stdout
    return _send(out, "clave_privada.asc", "application/pgp-keys")


@campus_bp.route("/gpg_asym/<int:challenge_id>/informe.gpg")
@authed_only
def gpg_asym_enc(challenge_id):
    campus_id, secret = _challenge_secret(challenge_id)
    plaintext = (build_campus_flag(secret, campus_id) + "\n").encode()
    with _gpg_session(secret, campus_id) as (env, uid):
        out = _gpg(
            [
                "--armor",
                "--trust-model",
                "always",
                "--output",
                "-",
                "--encrypt",
                "--recipient",
                uid,
            ],
            env,
            data=plaintext,
        ).stdout
    return _send(out, "informe.gpg")


# =====================================================================
# X.509 con la flag en el certificado
# =====================================================================
def _x509_flag_material(secret: str, campus_id: str):
    """Clave y certificado coherentes entre si (antes cada ruta generaba una
    clave distinta con openssl y el certificado no correspondia a la clave)."""
    key = _rsa_private_key(secret, campus_id, "x509-flag")
    flag_text = build_campus_flag(secret, campus_id)
    name = [
        x509.NameAttribute(NameOID.COUNTRY_NAME, "ES"),
        x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, "Andalucia"),
        x509.NameAttribute(NameOID.LOCALITY_NAME, "Sevilla"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Universidad de Cadiz"),
        x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "Practica 8"),
        x509.NameAttribute(NameOID.COMMON_NAME, flag_text),
    ]
    sans = [
        x509.DNSName("lab.uca.local"),
        x509.UniformResourceIdentifier(f"https://lab.uca.local/{flag_text}"),
    ]
    cert = _self_signed_cert(
        key, name, sans, _serial(secret, campus_id, "x509-flag"), 825
    )
    return key, cert


@campus_bp.route("/x509/<int:challenge_id>/certificado.pem")
@authed_only
def x509_cert(challenge_id):
    campus_id, secret = _challenge_secret(challenge_id)
    _key, cert = _x509_flag_material(secret, campus_id)
    return _send(cert, "certificado.pem", "application/x-pem-file")


@campus_bp.route("/x509/<int:challenge_id>/clave_privada.pem")
@authed_only
def x509_key(challenge_id):
    campus_id, secret = _challenge_secret(challenge_id)
    key, _cert = _x509_flag_material(secret, campus_id)
    return _send(_private_pem(key), "clave_privada.pem", "application/x-pem-file")


# =====================================================================
# AES debil: modo desconocido + contrasena de 4 digitos
# =====================================================================
def _aes_weak_params(secret: str, campus_id: str):
    options = ("ecb", "cbc", "ofb")
    mode = options[derive(secret, campus_id, "aes-weak-mode", 1)[0] % len(options)]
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
        f"Enhorabuena, has resuelto el reto.n"
        f"Flag: {build_campus_flag(secret, campus_id)}\n"
    ).encode()
    salt = derive(secret, campus_id, "aes-weak-salt", 8)
    # openssl enc -aes-256-<modo> -pbkdf2 (10000 iteraciones por defecto, sha256)
    data = openssl_enc_compat(mode, password, plaintext, salt, 10000)
    return _send(data, "credenciales.enc")


# =====================================================================
# AES-ECB sobre BMP
# =====================================================================
# Fuente 5x7 sin antialias. Cada "pixel de fuente" se pinta como un cuadrado de
# 16x16 pixeles reales (= 48 bytes por fila). Como el margen y el ancho de fila
# son multiplos de 16 bytes, cada fila de un cuadrado son 3 bloques AES
# alineados e identicos, asi ECB conserva la silueta del texto.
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
}  # fmt: skip


def _aes_ecb_bmp_bytes(secret: str, campus_id: str) -> bytes:
    flag = build_campus_flag(secret, campus_id)
    scale, margin, glyph_width, glyph_spacing = 16, 16, 5, 1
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

    row_size = width * 3  # multiplo de 16 => sin padding de fila (BMP exige 4)
    body = bytearray()
    for y in range(height - 1, -1, -1):  # BMP almacena de abajo a arriba
        body.extend(pixels[y * row_size : (y + 1) * row_size])

    key = derive(secret, campus_id, "aes-ecb-bmp-key", 32)
    encryptor = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    encrypted = encryptor.update(bytes(body)) + encryptor.finalize()

    header = bytearray(54)
    struct.pack_into("<2sIHHI", header, 0, b"BM", 54 + len(encrypted), 0, 0, 54)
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
        len(encrypted),
        2835,
        2835,
        0,
        0,
    )
    return bytes(header) + encrypted


@campus_bp.route("/aes_ecb_bmp/<int:challenge_id>/flag_ecb.bmp")
@authed_only
def aes_ecb_bmp_file(challenge_id):
    campus_id, secret = _challenge_secret(challenge_id)
    return _send(_aes_ecb_bmp_bytes(secret, campus_id), "flag_ecb.bmp", "image/bmp")


# =====================================================================
# RSA con modulo comun
# =====================================================================
@lru_cache(maxsize=128)
def _rsa_common_params(secret: str, campus_id: str):
    rng = _seeded_rng(secret, campus_id, "rsa-common-seed")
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


@campus_bp.route("/rsa_common/<int:challenge_id>/pub1.pem")
@authed_only
def rsa_common_pub1(challenge_id):
    campus_id, secret = _challenge_secret(challenge_id)
    _p, _q, modulus, e1, _e2 = _rsa_common_params(secret, campus_id)
    return _send(_rsa_public_pem(e1, modulus), "pub1.pem", "application/x-pem-file")


@campus_bp.route("/rsa_common/<int:challenge_id>/pub2.pem")
@authed_only
def rsa_common_pub2(challenge_id):
    campus_id, secret = _challenge_secret(challenge_id)
    _p, _q, modulus, _e1, e2 = _rsa_common_params(secret, campus_id)
    return _send(_rsa_public_pem(e2, modulus), "pub2.pem", "application/x-pem-file")


@campus_bp.route("/rsa_common/<int:challenge_id>/cipher1.bin")
@authed_only
def rsa_common_c1(challenge_id):
    campus_id, secret = _challenge_secret(challenge_id)
    _p, _q, modulus, e1, _e2 = _rsa_common_params(secret, campus_id)
    flag = build_campus_flag(secret, campus_id).encode()
    return _send(_rsa_raw_encrypt(modulus, e1, flag), "cipher1.bin")


@campus_bp.route("/rsa_common/<int:challenge_id>/cipher2.bin")
@authed_only
def rsa_common_c2(challenge_id):
    campus_id, secret = _challenge_secret(challenge_id)
    _p, _q, modulus, _e1, e2 = _rsa_common_params(secret, campus_id)
    flag = build_campus_flag(secret, campus_id).encode()
    return _send(_rsa_raw_encrypt(modulus, e2, flag), "cipher2.bin")


# =====================================================================
# X.509 + 50 mensajes firmados (solo uno con la clave del certificado)
# =====================================================================
@lru_cache(maxsize=128)
def _x509_signing_material(secret: str, campus_id: str):
    valid_key = _rsa_private_key(secret, campus_id, "x509-signing", 2048)
    decoy_key = _rsa_private_key(secret, campus_id, "x509-decoy", 2048)
    cert = _self_signed_cert(
        valid_key,
        [x509.NameAttribute(NameOID.COMMON_NAME, "ctf.uca.es")],
        [x509.DNSName("ctf.uca.es")],
        _serial(secret, campus_id, "x509-signing-serial"),
    )
    return valid_key, decoy_key, cert


def _x509_signed_zip(secret: str, campus_id: str, valid_key, decoy_key) -> bytes:
    flag = build_campus_flag(secret, campus_id)
    valid_index = derive(secret, campus_id, "x509-valid-index", 1)[0] % 50 + 1
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:

        def add(name, data):
            info = zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(info, data)

        for index in range(1, 51):
            if index == valid_index:
                flag_text, signer = flag, valid_key
            else:
                fake = hmac.new(
                    secret.encode(),
                    f"x509-fake-{index}-{campus_id}".encode(),
                    hashlib.sha256,
                ).hexdigest()[:16]
                flag_text, signer = f"{FLAG_PREFIX}{{{fake}}}", decoy_key
            message = (
                f"Comunicado oficial {index}.\n"
                f"Participante: {campus_id}\n"
                f"Flag: {flag_text}\n"
            ).encode()
            signature = signer.sign(message, asym_padding.PKCS1v15(), hashes.SHA256())
            add(f"msg_{index:02d}.txt", message)
            add(f"msg_{index:02d}.sig", signature)
        add(
            "LEEME.txt",
            "Solo uno de los 50 mensajes esta firmado por la clave del "
            "certificado descargado (servidor*.crt).\n"
            "Extrae la clave publica y verifica:\n"
            "  openssl x509 -pubkey -noout -in servidor*.crt > pub.pem\n"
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
    _valid, _decoy, cert = _x509_signing_material(secret, campus_id)
    return _send(cert, "servidor.crt", "application/x-pem-file")


@campus_bp.route("/x509_signed/<int:challenge_id>/mensajes.zip")
@authed_only
def x509_signed_zip(challenge_id):
    campus_id, secret = _challenge_secret(challenge_id)
    valid_key, decoy_key, _cert = _x509_signing_material(secret, campus_id)
    return _send(
        _x509_signed_zip(secret, campus_id, valid_key, decoy_key),
        "mensajes.zip",
        "application/zip",
    )


# =====================================================================
# 3.4 RSA con exponente bajo (e=3) y clave de sesion sin padding
# =====================================================================
@lru_cache(maxsize=128)
def _rsa_low_exponent_material(secret: str, campus_id: str):
    """key.bin = 16 caracteres hex + "\\n" (17 bytes, como `openssl rand -hex 8 > key.bin`).
    m^3 (408 bits) < n (2048 bits): no hay reduccion modular y basta la raiz
    cubica entera. datos_secretos.enc = openssl enc -aes-256-ofb -pass file:key.bin."""
    private_key = _rsa_private_key(secret, campus_id, "low-exponent", 2048, 3)
    cert = _self_signed_cert(
        private_key,
        [x509.NameAttribute(NameOID.COMMON_NAME, "admin.uca.es")],
        [x509.DNSName("admin.uca.es")],
        _serial(secret, campus_id, "low-exponent-serial"),
    )
    key_line = derive(secret, campus_id, "low-exponent-key", 8).hex().encode()
    modulus = private_key.public_key().public_numbers().n
    wrapped_key = _rsa_raw_encrypt(modulus, 3, key_line + b"\n")
    plaintext = (
        f"Enhorabuena, has resuelto el reto.\nFlag: {build_campus_flag(secret, campus_id)}\n"
    ).encode()
    salt = derive(secret, campus_id, "low-exponent-salt", 8)
    encrypted = openssl_enc_legacy("ofb", key_line, plaintext, salt)
    return cert, wrapped_key, encrypted


@campus_bp.route("/rsa_low_exp/<int:challenge_id>/admin.crt")
@authed_only
def rsa_low_exp_cert(challenge_id):
    campus_id, secret = _challenge_secret(challenge_id)
    cert, _key, _data = _rsa_low_exponent_material(secret, campus_id)
    return _send(cert, "admin.crt", "application/x-pem-file")


@campus_bp.route("/rsa_low_exp/<int:challenge_id>/clave_sesion.enc")
@authed_only
def rsa_low_exp_key(challenge_id):
    campus_id, secret = _challenge_secret(challenge_id)
    _cert, wrapped_key, _data = _rsa_low_exponent_material(secret, campus_id)
    return _send(wrapped_key, "clave_sesion.enc")


@campus_bp.route("/rsa_low_exp/<int:challenge_id>/datos_secretos.enc")
@authed_only
def rsa_low_exp_data(challenge_id):
    campus_id, secret = _challenge_secret(challenge_id)
    _cert, _key, encrypted = _rsa_low_exponent_material(secret, campus_id)
    return _send(encrypted, "datos_secretos.enc")


# =====================================================================
# Tipo de flag de CTFd + carga del plugin
# =====================================================================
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
        # bytes: compare_digest lanza TypeError con str no ASCII
        return hmac.compare_digest(
            expected.encode("utf-8"), (provided or "").strip().encode("utf-8")
        )


def load(app):
    register_plugin_assets_directory(app, base_path="/plugins/plugins_ssi/assets/")
    FLAG_CLASSES["campus_hmac"] = CampusHMACFlag
    app.register_blueprint(campus_bp)
    patch_challenge_html()
