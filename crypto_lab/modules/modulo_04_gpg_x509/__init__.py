"""Retos de GPG y certificados X.509 personalizados."""

from __future__ import annotations

import hashlib
import os
import shutil
import tempfile
from pathlib import Path

from ..base_module import ArtifactSpec, BaseModule, ModuleError, run

TEXT = "text/plain; charset=utf-8"
BIN = "application/octet-stream"
ARMOR = "application/pgp-keys"


def _require_gpg() -> str:
    binary = shutil.which("gpg")
    if not binary:
        raise ModuleError(
            "gpg no esta instalado en el servidor. "
            "Anade el paquete gnupg a la imagen de CTFd."
        )
    return binary


def _gpg_env(home: Path) -> dict[str, str]:
    home.mkdir(parents=True, exist_ok=True)
    os.chmod(home, 0o700)
    env = os.environ.copy()
    env["GNUPGHOME"] = str(home)
    env["LC_ALL"] = "C"
    env["LANG"] = "C"
    return env


def _gpg(
    env: dict[str, str],
    *args: str | Path,
    input_bytes: bytes | None = None,
    check: bool = True,
    passphrase: str = "",
):
    return run(
        [
            "gpg",
            "--batch",
            "--yes",
            "--no-tty",
            "--pinentry-mode",
            "loopback",
            "--passphrase",
            passphrase,
            *args,
        ],
        env=env,
        input_bytes=input_bytes,
        check=check,
    )


class GpgSymmetricModule(BaseModule):
    slug = "gpg_simetrico"
    module = "modulo_04_gpg_x509"
    name = "GPG simetrico: la contrasena oculta"
    category = "Cripto - GPG y X.509"
    value = 100
    PASSWORD = "uca2026"
    SPECS = (
        ArtifactSpec("mensaje.gpg", "Mensaje cifrado con GPG simetrico AES-256", BIN),
        ArtifactSpec("LEEME.txt", "Pista de la contrasena", TEXT),
    )
    description = """
`mensaje.gpg` fue cifrado con GPG en modo simetrico (AES-256).

Pista de la contrasena: **nombre del campus en minusculas + ano actual**. El
campus es la Universidad de Cadiz: `uca`.

```bash
gpg --batch --pinentry-mode loopback --passphrase uca2026 \\
  -d mensaje.gpg
# o interactivo:
gpg -d mensaje.gpg
```
"""
    hints = (("La contrasena es uca2026.", 20),)

    def build(self) -> None:
        _require_gpg()
        home = Path(
            tempfile.mkdtemp(prefix="gpg-sym-", dir=str(self.output_dir.parent))
        )
        env: dict[str, str] | None = None
        try:
            env = _gpg_env(home)
            plaintext = (
                f"Mensaje simetrico para {self.campus_id}.\nFlag: {self.flag}\n"
            ).encode()
            _gpg(
                env,
                "--symmetric",
                "--cipher-algo",
                "AES256",
                "--output",
                self.path("mensaje.gpg"),
                input_bytes=plaintext,
                passphrase=self.PASSWORD,
            )
        finally:
            if env is not None:
                run(["gpgconf", "--kill", "gpg-agent"], env=env, check=False)
            shutil.rmtree(home, ignore_errors=True)

        self.write_text(
            "LEEME.txt",
            "Mensaje cifrado con GPG simetrico AES-256.\n"
            "Pista: campus 'uca' + ano actual (uca2026).\n"
            "  gpg -d mensaje.gpg\n",
        )


class GpgAsymmetricModule(BaseModule):
    slug = "gpg_asimetrico"
    module = "modulo_04_gpg_x509"
    name = "GPG asimetrico: firma y cifrado"
    category = "Cripto - GPG y X.509"
    value = 150
    SPECS = (
        ArtifactSpec("clave_publica.asc", "Clave publica GPG del laboratorio", ARMOR),
        ArtifactSpec("clave_privada.asc", "Clave privada GPG del escenario", ARMOR),
        ArtifactSpec("mensaje.txt", "Mensaje firmado", TEXT),
        ArtifactSpec(
            "firma.asc", "Firma detached del mensaje", "application/pgp-signature"
        ),
        ArtifactSpec("mensaje_cifrado.gpg", "Mensaje cifrado a la clave publica", BIN),
        ArtifactSpec("LEEME.txt", "Importacion, verificacion y descifrado", TEXT),
    )
    description = """
Tienes la clave publica del laboratorio, un mensaje, su firma detached y una
version cifrada. Tambien se incluye la clave privada (sin passphrase) para el
escenario de descifrado.

```bash
export GNUPGHOME=$(mktemp -d)

gpg --import clave_publica.asc
gpg --verify firma.asc mensaje.txt

gpg --import clave_privada.asc
gpg --decrypt mensaje_cifrado.gpg
```

Debe aparecer `Good signature` y el mensaje con tu flag personalizada.
"""
    hints = (("gpg --verify necesita la clave publica importada en el llavero.", 15),)

    def build(self) -> None:
        _require_gpg()
        home = Path(
            tempfile.mkdtemp(prefix="gpg-asym-", dir=str(self.output_dir.parent))
        )
        env: dict[str, str] | None = None
        try:
            env = _gpg_env(home)
            digest = hashlib.sha256(self.campus_id.encode()).hexdigest()[:10]
            uid = f"Campus {self.campus_id} <campus-{digest}@uca.local>"
            params = home / "key.params"
            params.write_text(
                "%no-protection\n"
                "Key-Type: RSA\n"
                "Key-Length: 2048\n"
                "Key-Usage: sign\n"
                "Subkey-Type: RSA\n"
                "Subkey-Length: 2048\n"
                "Subkey-Usage: encrypt\n"
                f"Name-Real: Campus {self.campus_id}\n"
                f"Name-Email: campus-{digest}@uca.local\n"
                "Expire-Date: 0\n"
                "%commit\n"
            )
            _gpg(env, "--generate-key", params)

            public = _gpg(env, "--armor", "--export", uid).stdout
            private = _gpg(env, "--armor", "--export-secret-keys", uid).stdout
            self.write("clave_publica.asc", public)
            self.write("clave_privada.asc", private)

            mensaje = (
                f"Mensaje oficial para {self.campus_id}.\n"
                f"Flag: {self.flag}\n"
                "Firmado y cifrado con la clave del laboratorio.\n"
            ).encode()
            self.write("mensaje.txt", mensaje)

            _gpg(
                env,
                "--armor",
                "--detach-sign",
                "--local-user",
                uid,
                "--output",
                self.path("firma.asc"),
                self.path("mensaje.txt"),
            )
            _gpg(
                env,
                "--trust-model",
                "always",
                "--output",
                self.path("mensaje_cifrado.gpg"),
                "--encrypt",
                "--recipient",
                uid,
                self.path("mensaje.txt"),
            )

            verified = _gpg(
                env,
                "--verify",
                self.path("firma.asc"),
                self.path("mensaje.txt"),
                check=False,
            )
            if b"Good signature" not in verified.stderr + verified.stdout:
                raise ModuleError("GPG no pudo verificar la firma generada")
            clear = _gpg(env, "--decrypt", self.path("mensaje_cifrado.gpg"))
            if self.flag.encode() not in clear.stdout:
                raise ModuleError("GPG no pudo descifrar el mensaje generado")
        finally:
            if env is not None:
                run(["gpgconf", "--kill", "gpg-agent"], env=env, check=False)
            shutil.rmtree(home, ignore_errors=True)

        self.write_text(
            "LEEME.txt",
            "1. Importa clave_publica.asc y verifica firma.asc con mensaje.txt.\n"
            "2. Importa clave_privada.asc y descifra mensaje_cifrado.gpg.\n"
            "La clave privada no tiene passphrase (escenario de laboratorio).\n",
        )


class X509Module(BaseModule):
    slug = "x509_certificado"
    module = "modulo_04_gpg_x509"
    name = "X.509: la flag en el certificado"
    category = "Cripto - GPG y X.509"
    value = 125
    SPECS = (
        ArtifactSpec(
            "certificado.pem", "Certificado autofirmado", "application/x-pem-file"
        ),
        ArtifactSpec(
            "clave_privada.pem",
            "Clave privada del certificado",
            "application/x-pem-file",
        ),
        ArtifactSpec("LEEME.txt", "Como inspeccionar el certificado", TEXT),
    )
    description = """
`certificado.pem` es un certificado autofirmado emitido para tu `campus_id`.
La flag esta en el sujeto (`CN`) y repetida en las extensiones
**subjectAltName**.

```bash
openssl x509 -in certificado.pem -text -noout
# Solo sujeto y SAN:
openssl x509 -in certificado.pem -noout -subject -ext subjectAltName
```
"""
    hints = (("La flag aparece en CN y en la URI del subjectAltName.", 10),)

    def build(self) -> None:
        flag = self.flag
        san = f"DNS:lab.uca.local,URI:https://lab.uca.local/{flag}"
        run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-keyout",
                self.path("clave_privada.pem"),
                "-out",
                self.path("certificado.pem"),
                "-days",
                "825",
                "-nodes",
                "-subj",
                (
                    "/C=ES/ST=Andalucia/L=Sevilla/O=Universidad de Cadiz"
                    f"/OU=Practica 8/CN={flag}"
                ),
                "-addext",
                f"subjectAltName={san}",
                "-addext",
                "keyUsage=digitalSignature,keyEncipherment",
                "-addext",
                "extendedKeyUsage=serverAuth",
            ]
        )
        os.chmod(self.path("clave_privada.pem"), 0o600)
        self.write_text(
            "LEEME.txt",
            "Certificado autofirmado. Inspecciona sujeto y SAN:\n"
            "  openssl x509 -in certificado.pem -noout -subject -ext subjectAltName\n",
        )
