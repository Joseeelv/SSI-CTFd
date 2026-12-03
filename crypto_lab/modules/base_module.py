"""Interfaz comun de los modulos criptograficos personalizados.

Contrato:
    module = MiModulo(campus_id, flag, output_dir)
    artefactos = module.generate()

- `campus_id`: identificador del alumno.
- `flag`: flag personalizada ya calculada con build_campus_flag().
- `output_dir`: directorio dedicado donde se escriben los artefactos.

La clase base se encarga de:
  * derivar material deterministico a partir de (flag, campus_id, modulo);
  * cachear los artefactos con un manifiesto SHA-256;
  * no repetir generaciones costosas (RSA/GPG) en cada peticion.

Los modulos solo implementan `build()` y declaran `SPECS`.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import shutil
import subprocess
import tempfile
import threading
from abc import ABC, abstractmethod
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import ClassVar, Iterable


class ModuleError(RuntimeError):
    """Error controlado de generacion de un modulo."""


@dataclass(frozen=True)
class ArtifactSpec:
    filename: str
    description: str
    mimetype: str = "application/octet-stream"


@dataclass(frozen=True)
class Artifact:
    spec: ArtifactSpec
    path: Path

    @property
    def filename(self) -> str:
        return self.spec.filename

    @property
    def description(self) -> str:
        return self.spec.description

    @property
    def mimetype(self) -> str:
        return self.spec.mimetype


_LOCKS: dict[str, threading.Lock] = {}
_LOCKS_GUARD = threading.Lock()


def _lock_for(path: Path) -> threading.Lock:
    key = str(path.resolve())
    with _LOCKS_GUARD:
        return _LOCKS.setdefault(key, threading.Lock())


def run(
    cmd: Iterable[str | Path],
    *,
    env: dict[str, str] | None = None,
    input_bytes: bytes | None = None,
    check: bool = True,
) -> subprocess.CompletedProcess:
    """Ejecuta un binario sin shell y devuelve el resultado."""
    args = [str(part) for part in cmd]
    proc = subprocess.run(
        args,
        input=input_bytes,
        capture_output=True,
        env=env,
    )
    if check and proc.returncode != 0:
        raise ModuleError(
            f"Fallo al ejecutar {' '.join(args)}\n"
            f"stdout: {proc.stdout.decode(errors='replace')}\n"
            f"stderr: {proc.stderr.decode(errors='replace')}"
        )
    return proc


def openssl_encrypt(
    cipher: str,
    data: bytes,
    *,
    key: bytes | None = None,
    iv: bytes | None = None,
    passphrase: str | None = None,
    iterations: int = 200000,
) -> bytes:
    """Cifra con openssl enc. Usa -K/-iv o -pbkdf2 con contrasena."""
    cmd: list[str | Path] = ["openssl", "enc", f"-{cipher}"]
    if passphrase is not None:
        cmd += [
            "-pbkdf2",
            "-iter",
            str(iterations),
            "-salt",
            "-pass",
            f"pass:{passphrase}",
        ]
    else:
        if key is None:
            raise ModuleError("openssl_encrypt necesita key o passphrase")
        cmd += ["-K", key.hex()]
        if iv is not None:
            cmd += ["-iv", iv.hex()]
    proc = run(cmd, input_bytes=data)
    return proc.stdout


def generate_rsa_keypair(
    private_path: Path,
    public_path: Path,
    bits: int = 2048,
) -> None:
    run(
        [
            "openssl",
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            f"rsa_keygen_bits:{bits}",
            "-out",
            private_path,
        ]
    )
    run(
        [
            "openssl",
            "pkey",
            "-in",
            private_path,
            "-pubout",
            "-out",
            public_path,
        ]
    )
    os.chmod(private_path, 0o600)
    os.chmod(public_path, 0o644)


def rsa_oaep_encrypt(public_path: Path, data: bytes) -> bytes:
    proc = run(
        [
            "openssl",
            "pkeyutl",
            "-encrypt",
            "-pubin",
            "-inkey",
            public_path,
            "-pkeyopt",
            "rsa_padding_mode:oaep",
            "-pkeyopt",
            "rsa_oaep_md:sha256",
            "-pkeyopt",
            "rsa_mgf1_md:sha256",
        ],
        input_bytes=data,
    )
    return proc.stdout


def rsa_sign(private_path: Path, data: bytes) -> bytes:
    return run(
        ["openssl", "dgst", "-sha256", "-sign", private_path],
        input_bytes=data,
    ).stdout


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def build_bmp(flag: str, width: int = 320, height: int = 200) -> bytes:
    """BMP 24 bits con cuatro cuadrantes y la flag anexada al final."""
    import struct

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
        "<IiiHHIIiiII",
        40,
        width,
        height,
        1,
        24,
        0,
        len(pixels),
        2835,
        2835,
        0,
        0,
    )
    return header + dib + bytes(pixels) + b"\n\nFLAG: " + flag.encode() + b"\n"


class BaseModule(ABC):
    """Clase base de todos los modulos personalizados."""

    slug: ClassVar[str] = ""
    module: ClassVar[str] = ""
    name: ClassVar[str] = ""
    category: ClassVar[str] = ""
    value: ClassVar[int] = 100
    description: ClassVar[str] = ""
    hints: ClassVar[tuple[tuple[str, int], ...]] = ()
    version: ClassVar[int] = 1
    SPECS: ClassVar[tuple[ArtifactSpec, ...]] = ()

    def __init__(self, campus_id: str, flag: str, output_dir: str | Path):
        self.campus_id = str(campus_id).strip()
        self.flag = str(flag).strip()
        if not self.campus_id:
            raise ModuleError("campus_id vacio")
        if not self.flag:
            raise ModuleError("flag vacia")
        if not self.slug:
            raise ModuleError(f"{type(self).__name__} no define slug")

        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.output_dir, 0o700)
        except OSError:
            pass

    # ------------------------------------------------------------------
    # Material deterministico
    # ------------------------------------------------------------------
    def derive(self, label: str, length: int = 32) -> bytes:
        """Deriva bytes de (flag personalizada, campus_id, modulo, etiqueta)."""
        message = f"{self.campus_id}:{self.slug}:{label}".encode("utf-8")
        return hmac.new(
            self.flag.encode("utf-8"),
            message,
            hashlib.sha256,
        ).digest()[:length]

    def derive_hex(self, label: str, length: int = 32) -> str:
        return self.derive(label, length).hex()

    # ------------------------------------------------------------------
    # Contrato publico
    # ------------------------------------------------------------------
    def generate(self) -> list[Artifact]:
        """Genera (o reutiliza de cache) los artefactos del alumno."""
        with _lock_for(self.output_dir):
            if not self._cache_valid():
                self._reset_output()
                self.build()
                self._check_specs()
                self._write_manifest()
            return self._artifacts()

    @abstractmethod
    def build(self) -> None:
        """Escribe los ficheros. Debe ser determinista o usar cache."""

    @classmethod
    def artifact_specs(cls) -> tuple[ArtifactSpec, ...]:
        return cls.SPECS

    # ------------------------------------------------------------------
    # Utilidades para subclases
    # ------------------------------------------------------------------
    def path(self, filename: str) -> Path:
        rel = PurePosixPath(filename)
        if rel.is_absolute() or ".." in rel.parts:
            raise ModuleError(f"Ruta de artefacto no valida: {filename}")
        return self.output_dir / rel

    def write(self, filename: str, data: bytes) -> Path:
        path = self.path(filename)
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "wb") as fh:
            fh.write(data)
        os.chmod(path, 0o600)
        return path

    def write_text(self, filename: str, text: str) -> Path:
        return self.write(filename, text.encode("utf-8"))

    def tempdir(self) -> tempfile.TemporaryDirectory:
        return tempfile.TemporaryDirectory(
            prefix=f"campus-{self.slug}-",
            dir=str(self.output_dir.parent),
        )

    # ------------------------------------------------------------------
    # Cache / manifiesto
    # ------------------------------------------------------------------
    def _manifest_path(self) -> Path:
        return self.output_dir / ".manifest.json"

    def _artifact_map(self) -> dict[str, ArtifactSpec]:
        return {spec.filename: spec for spec in self.artifact_specs()}

    def _artifacts(self) -> list[Artifact]:
        return [
            Artifact(spec=spec, path=self.path(spec.filename))
            for spec in self.artifact_specs()
        ]

    def _check_specs(self) -> None:
        missing = [
            spec.filename
            for spec in self.artifact_specs()
            if not self.path(spec.filename).is_file()
        ]
        if missing:
            raise ModuleError(
                f"El modulo {self.slug} no genero: {', '.join(missing)}"
            )

    def _cache_valid(self) -> bool:
        manifest_path = self._manifest_path()
        if not manifest_path.is_file():
            return False
        try:
            manifest = json.loads(manifest_path.read_text())
        except (OSError, ValueError):
            return False

        expected = {
            "version": self.version,
            "module": self.slug,
            "campus_id": self.campus_id,
            "flag_sha256": hashlib.sha256(self.flag.encode()).hexdigest(),
        }
        for key, value in expected.items():
            if manifest.get(key) != value:
                return False

        files = manifest.get("files")
        if not isinstance(files, dict) or not files:
            return False
        for relative, digest in files.items():
            path = self.path(relative)
            if not path.is_file() or sha256_file(path) != digest:
                return False
        return True

    def _write_manifest(self) -> None:
        files: dict[str, str] = {}
        for path in sorted(self.output_dir.rglob("*")):
            if not path.is_file() or path.name == ".manifest.json":
                continue
            files[path.relative_to(self.output_dir).as_posix()] = sha256_file(path)

        payload = {
            "version": self.version,
            "module": self.slug,
            "campus_id": self.campus_id,
            "flag_sha256": hashlib.sha256(self.flag.encode()).hexdigest(),
            "files": files,
        }
        self._manifest_path().write_text(
            json.dumps(payload, indent=2, sort_keys=True) + "\n"
        )

    def _reset_output(self) -> None:
        for child in self.output_dir.iterdir():
            if child.is_dir() and not child.is_symlink():
                shutil.rmtree(child)
            else:
                child.unlink()
