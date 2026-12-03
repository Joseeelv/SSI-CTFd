#!/usr/bin/env python3
"""
Exporta los retos a formato CTFd (ctfcli compatible).

Genera un directorio por reto con:
  challenge.yml
  files/artefactos (plantilla sin campus_id - se rellenan on-demand)

Los artefactos personalizados por alumno NO se incluyen aqui; se sirven
via endpoints /campus/... usando el plugin campus_hmac existente.
Este export solo crea la definicion del reto para importar en CTFd.
"""

from __future__ import annotations

import argparse
import shutil
import sys
from pathlib import Path

if __package__ in (None, ""):
    # Permite ejecutar el fichero directamente: python crypto_lab/export_ctfd.py
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

# Import modules to register them
from crypto_lab.flags import CHALLENGE_KINDS, get_challenge_secret
from crypto_lab.modules import (
    modulo_01_aes,
    modulo_02_rsa,
    modulo_03_hashing,
    modulo_04_gpg_x509,
)
from crypto_lab.modules.base_module import BaseModule

MODULES: dict[str, type[BaseModule]] = {}


def _discover() -> None:
    for mod in (modulo_01_aes, modulo_02_rsa, modulo_03_hashing, modulo_04_gpg_x509):
        for name in dir(mod):
            obj = getattr(mod, name)
            if (
                isinstance(obj, type)
                and issubclass(obj, BaseModule)
                and obj is not BaseModule
            ):
                if obj.slug in MODULES:
                    raise RuntimeError(f"Slug duplicado: {obj.slug}")
                MODULES[obj.slug] = obj


_discover()


def build_challenge_yml(module_cls: type[BaseModule]) -> str:
    """Genera el contenido de challenge.yml para ctfcli."""
    lines = [
        f'name: "{module_cls.name}"',
        f'category: "{module_cls.category}"',
        "description: |",
    ]
    for line in module_cls.description.strip().splitlines():
        lines.append(f"  {line}".rstrip())
    lines += [
        f"value: {module_cls.value}",
        "type: standard",
        "state: visible",
        "flags:",
        '  - type: "campus_hmac"',
        f'    content: "{get_challenge_secret(module_cls.slug)}"',
        f'    data: "{CHALLENGE_KINDS[module_cls.slug]}"',
    ]
    if module_cls.hints:
        lines.append("hints:")
        for content, cost in module_cls.hints:
            lines.append(f'  - content: "{content}"')
            lines.append(f"    cost: {cost}")
    lines.append("files: []")  # Los archivos se sirven on-demand
    lines.append("tags:")
    lines.append(f"  - {module_cls.module}")
    lines.append(f"  - {module_cls.slug}")
    return "\n".join(lines) + "\n"


def export_ctfd(output_root: Path, force: bool = False) -> None:
    """Exporta los retos a ctfd_import/ sin pisar los ya existentes."""
    output_root.mkdir(parents=True, exist_ok=True)

    for slug, mod_cls in sorted(MODULES.items()):
        if "/" in slug:
            continue  # skip module/slug keys
        target = output_root / mod_cls.module / mod_cls.slug
        if target.exists():
            if not force:
                print(f"Skip (ya existe): {target}  [usa --force para sobrescribir]")
                continue
            shutil.rmtree(target)
        target.mkdir(parents=True)

        (target / "challenge.yml").write_text(build_challenge_yml(mod_cls))

        # Files dir vacio - los artefactos se sirven on-demand
        (target / "files").mkdir(exist_ok=True)

        print(f"Exported: {mod_cls.module}/{mod_cls.slug} -> {target}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Exporta los retos a formato CTFd")
    parser.add_argument("--output", default="ctfd_import", help="Directorio de salida")
    parser.add_argument(
        "--force", action="store_true", help="Sobrescribe retos ya exportados"
    )
    args = parser.parse_args()

    export_ctfd(Path(args.output), force=args.force)
    print("\nListo. Importar con:")
    print("  ctfcli challenge install ctfd_import/modulo_01_aes/aes_ecb_patrones")
    print("  # o todos:")
    print('  for d in ctfd_import/modulo_*/*/; do ctfcli challenge install "$d"; done')
    return 0


if __name__ == "__main__":
    exit(main())
