#!/usr/bin/env python3
"""
Import challenges from challenge.yml files in ctfd_import directory.
Run inside the CTFd container so the importer uses the same database as the app:
docker compose exec -T ctfd /opt/venv/bin/python /opt/CTFd/import_challenges.py
"""

from pathlib import Path
import warnings

import yaml
from sqlalchemy.exc import SAWarning

from CTFd import create_app
from CTFd.models import ChallengeFiles, Challenges, Flags, Hints
from CTFd.plugins.flags import FLAG_CLASSES
from crypto_lab.flags import KIND_BY_SECRET


def normalize_text(text):
    """Normalize text by removing markdown line breaks that were created from wrapping."""
    if isinstance(text, str):
        return text.replace("\\\n", " ").replace("\\\r\n", " ")
    return text


def create_challenge_from_yml(app, yml_path):
    """Create a challenge from a challenge.yml file."""

    with open(yml_path, "r") as f:
        data = yaml.safe_load(f)

    with app.app_context():
        changed = False
        created = False

        with app.db.session.begin():
            secrets = [
                f.get("content", "")
                for f in data.get("flags", [])
                if f.get("content")
            ]

            def match_challenge(visible_only: bool):
                query = Challenges.query.filter_by(name=data["name"])
                if visible_only:
                    query = query.filter_by(state="visible")
                found = query.first()
                if found or not secrets:
                    return found
                # El nombre puede haber cambiado: identifica por el secreto de la flag.
                query = Challenges.query.join(Flags).filter(
                    Flags.type == "campus_hmac",
                    Flags.content.in_(secrets),
                )
                if visible_only:
                    query = query.filter(Challenges.state == "visible")
                return query.first()

            # Los retos visibles son los que ve el alumno: priorizalos sobre duplicados ocultos.
            challenge = match_challenge(True) or match_challenge(False)
            if challenge is None:
                challenge = Challenges(
                    name=data.get("name", ""),
                    description=normalize_text(data.get("description", "")),
                    value=data.get("value", 100),
                    category=data.get("category", "General"),
                    attribution=normalize_text(data.get("attribution", "")),
                    state=data.get("state", "visible"),
                    type=data.get("type", "standard"),
                )
                app.db.session.add(challenge)
                app.db.session.flush()
                created = True
                changed = True

            challenge_id = challenge.id

            for flag_data in data.get("flags", []):
                flag_type = flag_data.get("type", "static")
                if flag_type not in FLAG_CLASSES:
                    raise ValueError(f"Flag type {flag_type!r} is not registered")

                flag_content = flag_data.get("content", "")
                # flag.data elige los artefactos que sirve el plugin.
                flag_data_field = (
                    flag_data.get("data") or KIND_BY_SECRET.get(flag_content) or ""
                )
                existing_flag = Flags.query.filter_by(
                    challenge_id=challenge_id,
                    type=flag_type,
                ).first()
                if existing_flag is None:
                    app.db.session.add(
                        Flags(
                            challenge_id=challenge_id,
                            content=flag_content,
                            type=flag_type,
                            data=flag_data_field,
                        )
                    )
                    changed = True
                elif (
                    existing_flag.content != flag_content
                    or (existing_flag.data or "") != flag_data_field
                ):
                    existing_flag.content = flag_content
                    existing_flag.data = flag_data_field
                    changed = True

            for hint_data in data.get("hints", []):
                title = hint_data.get("title", "Hint")
                content = normalize_text(hint_data.get("content", ""))
                cost = hint_data.get("cost", 0)
                existing_hint = Hints.query.filter_by(
                    challenge_id=challenge_id,
                    title=title,
                    content=content,
                    cost=cost,
                ).first()
                if existing_hint:
                    continue

                app.db.session.add(
                    Hints(
                        challenge_id=challenge_id,
                        title=title,
                        content=content,
                        cost=cost,
                    )
                )
                changed = True

            for file_item in data.get("files", []):
                file_path = (
                    file_item
                    if isinstance(file_item, str)
                    else file_item.get("path", "")
                )
                if not file_path:
                    continue
                existing_file = ChallengeFiles.query.filter_by(
                    challenge_id=challenge_id,
                    location=file_path,
                ).first()
                if existing_file:
                    continue

                app.db.session.add(
                    ChallengeFiles(
                        challenge_id=challenge_id,
                        location=file_path,
                    )
                )
                changed = True

        if not changed:
            print(
                f"  Challenge '{challenge.name}' is already fully imported, skipping..."
            )
            return None

        action = "Created" if created else "Repaired"
        print(f"  {action} challenge: {challenge.name} (ID: {challenge_id})")
        return challenge_id


def backfill_flag_data(app):
    """Repara flag.data de flags antiguas usando el secreto de su content."""
    with app.app_context():
        updated = 0
        for flag in Flags.query.filter_by(type="campus_hmac").all():
            kind = KIND_BY_SECRET.get((flag.content or "").strip())
            if kind and (flag.data or "") != kind:
                flag.data = kind
                updated += 1
        if updated:
            app.db.session.commit()
        print(f"flag.data reparado en {updated} flags")


def main():
    app = create_app()

    # Flags campus_hmac no tienen mapper propio; el aviso de SQLAlchemy es inofensivo.
    warnings.filterwarnings(
        "ignore",
        message=".*incompatible polymorphic identity.*",
        category=SAWarning,
    )

    # Find all challenge.yml files
    ctfd_import_dir = Path(__file__).parent / "ctfd_import"
    if not ctfd_import_dir.exists():
        print(f"Error: {ctfd_import_dir} not found")
        return

    yml_files = list(ctfd_import_dir.rglob("challenge.yml"))
    if not yml_files:
        print("No challenge.yml files found")
        return

    print(f"Found {len(yml_files)} challenge.yml files")
    print()

    changed_count = 0
    for yml_file in yml_files:
        print(f"Processing: {yml_file.relative_to(ctfd_import_dir)}")
        result = create_challenge_from_yml(app, yml_file)
        if result:
            changed_count += 1

    print()
    print(f"Done! Created or repaired {changed_count} challenges")
    backfill_flag_data(app)


if __name__ == "__main__":
    main()
