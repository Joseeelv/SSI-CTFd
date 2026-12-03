#!/usr/bin/env python3
"""
Generador de artefactos por campus_id para CTFd.

Uso:
    python3 crypto_lab/generate_for_student.py --campus-id 1001 --challenge aes_ecb_patrones --output dist/
    python3 crypto_lab/generate_for_student.py --campus-id 1001 --module modulo_01_aes --output dist/
    python3 crypto_lab/generate_for_student.py --all-campus --output dist/

Los desafios ya existentes en CTFd usan flags campus_hmac con secret_key.
Este script replica la misma logica para pre-generar artefactos o servir
como referencia para endpoints on-demand.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import sys
from pathlib import Path

if __package__ in (None, ""):
    # Permite ejecutar el fichero directamente: python crypto_lab/generate_for_student.py
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from crypto_lab.flags import build_campus_flag, get_challenge_secret

# Import all modules to register them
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
                MODULES[f"{obj.module}/{obj.slug}"] = obj


_discover()


def list_modules(module_filter: str | None = None) -> list[type[BaseModule]]:
    modules = set(MODULES.values())
    if module_filter:
        modules = {m for m in modules if m.module == module_filter}
    return sorted(modules, key=lambda m: m.slug)


def generate_one(
    campus_id: str, module_cls: type[BaseModule], output_root: Path
) -> list[Path]:
    secret = get_challenge_secret(module_cls.slug)
    flag = build_campus_flag(secret, campus_id)

    output_dir = output_root / module_cls.module / module_cls.slug / campus_id
    output_dir.mkdir(parents=True, exist_ok=True)

    module = module_cls(campus_id, flag, output_dir)
    artifacts = module.generate()

    manifest = {
        "campus_id": campus_id,
        "module": module_cls.module,
        "slug": module_cls.slug,
        "name": module_cls.name,
        "category": module_cls.category,
        "value": module_cls.value,
        "flag": flag,
        "flag_sha256": hashlib.sha256(flag.encode()).hexdigest(),
        "files": [
            {
                "filename": a.filename,
                "description": a.description,
                "mimetype": a.mimetype,
            }
            for a in artifacts
        ],
    }
    (output_dir / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")

    print(
        f"  [{campus_id}] {module_cls.slug} -> {len(artifacts)} archivos en {output_dir.relative_to(output_root)}"
    )
    return [a.path for a in artifacts]


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Genera artefactos personalizados por campus_id"
    )
    parser.add_argument("--campus-id", help="Un campus_id (ej. 1001)")
    parser.add_argument(
        "--all-campus", action="store_true", help="Todos los campus_id de users.csv"
    )
    parser.add_argument("--module", help="Filtrar por modulo (ej. modulo_01_aes)")
    parser.add_argument(
        "--challenge", help="Un slug de reto concreto (ej. aes_ecb_patrones)"
    )
    parser.add_argument("--output", default="dist", help="Directorio raiz de salida")
    args = parser.parse_args()

    if not args.campus_id and not args.all_campus:
        parser.error("Se requiere --campus-id o --all-campus")

    output_root = Path(args.output).resolve()

    campus_ids: list[str]
    if args.all_campus:
        users_csv = Path("users.csv")
        if not users_csv.is_file():
            users_csv = Path("users-ssi.csv")
        if not users_csv.is_file():
            print("No se encontro users.csv ni users-ssi.csv", file=sys.stderr)
            return 1
        with users_csv.open(newline="", encoding="utf-8") as fh:
            rows = csv.reader(fh)
            header = next(rows)
            index = header.index("campus_id") if "campus_id" in header else 2
            campus_ids = [
                row[index].strip()
                for row in rows
                if len(row) > index and row[index].strip()
            ]
        if not campus_ids:
            print(f"Sin campus_id en {users_csv}", file=sys.stderr)
            return 1
        print(f"Campus IDs desde {users_csv}: {campus_ids}")
    else:
        campus_ids = [args.campus_id]

    if args.challenge:
        if args.challenge not in MODULES:
            print(f"Reto no encontrado: {args.challenge}")
            print("Disponibles:", ", ".join(sorted(k for k in MODULES if "/" not in k)))
            return 1
        modules = [MODULES[args.challenge]]
    elif args.module:
        modules = list_modules(args.module)
        if not modules:
            print(f"Modulo no encontrado: {args.module}")
            return 1
    else:
        modules = list_modules()

    total = 0
    for campus_id in campus_ids:
        for mod_cls in modules:
            try:
                generate_one(campus_id, mod_cls, output_root)
                total += 1
            except Exception as e:
                print(f"  [{campus_id}] {mod_cls.slug} ERROR: {e}", file=sys.stderr)

    print(f"\nTotal generados: {total} (campus x retos)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
