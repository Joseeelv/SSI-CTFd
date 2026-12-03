#!/usr/bin/env python
# -*- coding: utf-8 -*-

import os
import shutil

import pytest
from flask import render_template, render_template_string, request
from jinja2.exceptions import TemplateNotFound
from jinja2.sandbox import SecurityError
from werkzeug.test import Client

from CTFd.config import TestingConfig
from CTFd.utils import get_config, set_config
from tests.helpers import (
    create_ctfd,
    destroy_ctfd,
    gen_challenge,
    gen_user,
    login_as_user,
)


def test_themes_run_in_sandbox():
    """Does get_config and set_config work properly"""
    app = create_ctfd()
    with app.app_context():
        try:
            app.jinja_env.from_string(
                "{{ ().__class__.__bases__[0].__subclasses__()[40]('./test_utils.py').read() }}"
            ).render()
        except SecurityError:
            pass
        except Exception as e:
            raise e
    destroy_ctfd(app)


def test_themes_cant_access_configpy_attributes():
    """Themes should not be able to access config.py attributes"""
    app = create_ctfd()
    with app.app_context():
        assert app.config["SECRET_KEY"] == "AAAAAAAAAAAAAAAAAAAA"
        assert (
            app.jinja_env.from_string("{{ get_config('SECRET_KEY') }}").render()
            != app.config["SECRET_KEY"]
        )
    destroy_ctfd(app)


def test_themes_escape_html():
    """Themes should escape XSS properly"""
    app = create_ctfd()
    with app.app_context():
        user = gen_user(app.db, name="<script>alert(1)</script>")
        user.affiliation = "<script>alert(1)</script>"
        user.website = "<script>alert(1)</script>"
        user.country = "<script>alert(1)</script>"

        with app.test_client() as client:
            r = client.get("/users")
            assert r.status_code == 200
            assert "<script>alert(1)</script>" not in r.get_data(as_text=True)
    destroy_ctfd(app)


def test_theme_header():
    """Config should be able to properly set CSS in theme header"""
    app = create_ctfd()
    with app.app_context():
        with login_as_user(app, "admin") as admin:
            css_value = """.test{}"""
            css_value2 = """.test2{}"""
            r = admin.patch("/api/v1/configs", json={"theme_header": css_value})
            assert r.status_code == 200
            assert get_config("theme_header") == css_value

            r = admin.get("/")
            assert css_value in r.get_data(as_text=True)

            r = admin.patch("/api/v1/configs", json={"theme_header": css_value2})
            r = admin.get("/")
            assert css_value2 in r.get_data(as_text=True)
    destroy_ctfd(app)


def test_that_ctfd_can_be_deployed_in_subdir():
    """Test that CTFd can be deployed in a subdirectory"""
    # This test is quite complicated. I do not suggest modifying it haphazardly.
    # Flask is automatically inserting the APPLICATION_ROOT into the
    # test urls which means when we hit /setup we hit /ctf/setup.
    # You can use the raw Werkzeug client to bypass this as we do below.
    app = create_ctfd(setup=False, application_root="/ctf")
    with app.app_context():
        with app.test_client() as client:
            r = client.get("/")
            assert r.status_code == 302
            assert r.location == "/ctf/setup"

            r = client.get("/setup")
            with client.session_transaction() as sess:
                data = {
                    "ctf_name": "CTFd",
                    "ctf_description": "CTF description",
                    "name": "admin",
                    "email": "admin@examplectf.com",
                    "password": "password",
                    "user_mode": "users",
                    "nonce": sess.get("nonce"),
                }
            r = client.post("/setup", data=data)
            assert r.status_code == 302
            assert r.location == "/ctf/"

            c = Client(app)
            response = c.get("/")
            headers = dict(response.headers)
            assert response.status == "302 FOUND"
            assert headers["Location"] == "/ctf/?"

            r = client.get("/challenges")
            assert r.status_code == 200
            assert "Challenges" in r.get_data(as_text=True)

            r = client.get("/scoreboard")
            assert r.status_code == 200
            assert "Scoreboard" in r.get_data(as_text=True)
    destroy_ctfd(app)


def test_that_ctfd_subdir_redirects_work():
    """Test that subdirectory deployments don't break when a regular path is accessed"""

    class ApplicationRootConfig(TestingConfig):
        APPLICATION_ROOT = "/ctf"

    app = create_ctfd(config=ApplicationRootConfig, application_root="/ctf")
    with app.app_context():
        with app.test_client():
            remote = {"environ_base": {"REMOTE_ADDR": "127.0.0.1"}}
            c = Client(app)
            # Test that we are in a subdir deployment
            response = c.get("/random", **remote)
            headers = dict(response.headers)
            assert response.status == "302 FOUND"
            assert headers["Location"] == "/ctf/random?"

            # A session cookie should be set on the first request
            response = c.get("/ctf/login", **remote)
            headers = dict(response.headers)
            assert headers["Set-Cookie"]

            # The session cookie should not be regenerated on non subdir requests
            response = c.get("/random", **remote)
            headers = dict(response.headers)
            assert headers.get("Set-Cookie") is None

            # The session cookie should not be regenerated on subdir requests
            response = c.get("/ctf/login", **remote)
            headers = dict(response.headers)
            assert headers.get("Set-Cookie") is None
    destroy_ctfd(app)


def test_that_request_path_hijacking_works_properly():
    """Test that the CTFdRequest subclass correctly mimics the Flask Request when it should"""
    app = create_ctfd(setup=False, application_root="/ctf")
    assert app.request_class.__name__ == "CTFdRequest"
    with app.app_context():
        # Despite loading /challenges request.path should actually be /ctf/challenges because we are
        # preprending script_root and the test context already accounts for the application_root
        with app.test_request_context("/challenges"):
            assert request.path == "/ctf/challenges"
    destroy_ctfd(app)

    app = create_ctfd()
    assert app.request_class.__name__ == "CTFdRequest"
    with app.app_context():
        # Under normal circumstances we should be an exact clone of BaseRequest
        with app.test_request_context("/challenges"):
            assert request.path == "/challenges"

        from flask import Flask

        test_app = Flask("test")
        assert test_app.request_class.__name__ == "Request"
        with test_app.test_request_context("/challenges"):
            assert request.path == "/challenges"
    destroy_ctfd(app)


def test_theme_fallback_config():
    """Test that the `THEME_FALLBACK` config properly falls themes back to the core theme"""

    class ThemeFallbackConfig(TestingConfig):
        THEME_FALLBACK = False

    app = create_ctfd(config=ThemeFallbackConfig)
    # Make an empty theme
    try:
        os.mkdir(os.path.join(app.root_path, "themes", "foo_fallback"))
    except OSError:
        pass

    # Without theme fallback, missing themes should disappear
    with app.app_context():
        app.config["THEME_FALLBACK"] = False
        set_config("ctf_theme", "foo_fallback")
        assert app.config["THEME_FALLBACK"] == False
        with app.test_client() as client:
            try:
                r = client.get("/")
            except TemplateNotFound:
                pass
            try:
                r = client.get("/themes/foo_fallback/static/manifest.json")
            except TemplateNotFound:
                pass
    destroy_ctfd(app)

    app = create_ctfd()
    with app.app_context():
        set_config("ctf_theme", "foo_fallback")
        assert app.config["THEME_FALLBACK"] == True
        with app.test_client() as client:
            r = client.get("/")
            assert r.status_code == 200
            r = client.get("/themes/foo_fallback/static/manifest.json")
            assert r.status_code == 200
    destroy_ctfd(app)

    # Remove empty theme
    os.rmdir(os.path.join(app.root_path, "themes", "foo_fallback"))


def test_theme_template_loading_by_prefix():
    """Test that we can load theme files by their folder prefix"""
    app = create_ctfd()
    with app.test_request_context():
        tpl1 = render_template_string("{% extends 'core/page.html' %}", content="test")
        tpl2 = render_template("page.html", content="test")
        assert tpl1 == tpl2


def test_theme_template_disallow_loading_admin_templates():
    """Test that admin files in a theme will not be loaded"""
    app = create_ctfd()
    with app.app_context():
        try:
            # Make an empty malicious theme
            filename = os.path.join(
                app.root_path, "themes", "foo_disallow", "admin", "malicious.html"
            )
            os.makedirs(os.path.dirname(filename), exist_ok=True)
            set_config("ctf_theme", "foo_disallow")
            with open(filename, "w") as f:
                f.write("malicious")

            with pytest.raises(TemplateNotFound):
                render_template_string("{% include 'admin/malicious.html' %}")
        finally:
            # Remove empty theme
            shutil.rmtree(
                os.path.join(app.root_path, "themes", "foo_disallow"),
                ignore_errors=True,
            )


def test_ssi_theme_pages_render():
    app = create_ctfd(ctf_theme="ssi_ctf")
    with app.app_context():
        with app.test_client() as client:
            for path in ("/login", "/register"):
                response = client.get(path)
                assert response.status_code == 200, (
                    f"{path} redirected to {response.location}"
                )
                assert b"/themes/ssi_ctf/static/style.css" in response.data
                assert b'data-bs-theme="dark"' in response.data

        with login_as_user(app, "admin") as client:
            for path in ("/challenges", "/scoreboard"):
                response = client.get(path)
                assert response.status_code == 200, (
                    f"{path} redirected to {response.location}"
                )

            favicon = client.get("/themes/ssi_ctf/static/favicon.svg")
            assert favicon.status_code == 200
            stylesheet = client.get("/themes/ssi_ctf/static/style.css")
            assert stylesheet.status_code == 200
            assert b"--color-background" in stylesheet.data
            assert b".hero-seal svg" in stylesheet.data
            assert b"#challenge-window .modal-content" in stylesheet.data
    destroy_ctfd(app)


def test_ssi_theme_login_submits_session_nonce():
    app = create_ctfd(ctf_theme="ssi_ctf")
    with app.app_context():
        with app.test_client() as client:
            response = client.get("/login")
            with client.session_transaction() as sess:
                nonce = sess["nonce"]

            assert f'name="nonce" value="{nonce}"'.encode() in response.data

            response = client.post(
                "/login",
                data={"name": "admin", "password": "password", "nonce": nonce},
            )
            assert response.status_code == 302
            assert response.location.startswith("/challenges")
    destroy_ctfd(app)


def test_ssi_theme_logout_link_logs_out_user():
    app = create_ctfd(ctf_theme="ssi_ctf")
    with app.app_context():
        with login_as_user(app, "admin") as client:
            response = client.get("/challenges")
            assert response.status_code == 200
            assert b'href="/logout"' in response.data

            response = client.get("/logout")
            assert response.status_code == 302

            response = client.get("/challenges")
            assert response.status_code == 302
            assert response.location.startswith("/login")
    destroy_ctfd(app)


def test_ssi_theme_settings_page_renders_user_context():
    app = create_ctfd(ctf_theme="ssi_ctf")
    with app.app_context():
        with login_as_user(app, "admin") as client:
            response = client.get("/settings")

        assert response.status_code == 200
        assert b'value="admin"' in response.data
        assert b'value="admin@examplectf.com"' in response.data
    destroy_ctfd(app)


def test_challenge_importer_repairs_partial_import_without_duplicates(tmp_path):
    from CTFd.models import ChallengeFiles, Challenges, Flags, Hints
    from import_challenges import create_challenge_from_yml

    class ImportTestingConfig(TestingConfig):
        SQLALCHEMY_ENGINE_OPTIONS = {}

    app = create_ctfd(config=ImportTestingConfig, enable_plugins=True)
    with app.app_context():
        challenge = Challenges(
            name="Importer recovery test",
            description="",
            value=100,
            category="Testing",
            type="standard",
            state="visible",
        )
        app.db.session.add(challenge)
        app.db.session.commit()
        challenge_id = challenge.id

    challenge_yml = tmp_path / "challenge.yml"
    challenge_yml.write_text(
        """
name: "Importer recovery test"
category: "Testing"
description: "A challenge with missing imported data"
value: 100
type: standard
state: visible
flags:
  - type: campus_hmac
    content: "importer-secret"
    data: "importer-key"
hints:
  - content: "Import recovery hint"
    cost: 5
files:
  - test.txt
""".strip()
    )

    assert create_challenge_from_yml(app, challenge_yml) == challenge_id
    assert create_challenge_from_yml(app, challenge_yml) is None

    with app.app_context():
        assert Flags.query.filter_by(challenge_id=challenge_id).count() == 1
        assert Hints.query.filter_by(challenge_id=challenge_id).count() == 1
        assert ChallengeFiles.query.filter_by(challenge_id=challenge_id).count() == 1
    destroy_ctfd(app)


def test_ssi_download_links_resolve_registered_routes():
    from CTFd.models import Flags

    class PluginTestingConfig(TestingConfig):
        SQLALCHEMY_ENGINE_OPTIONS = {}

    app = create_ctfd(config=PluginTestingConfig, enable_plugins=True)
    with app.app_context():
        challenge = gen_challenge(app.db)
        challenge_id = challenge.id
        gen_user(
            app.db,
            name="links-user",
            email="links@example.com",
            password="password",
            campus_id="12345",
        )
        flag = Flags(
            challenge_id=challenge_id,
            type="campus_hmac",
            content="download-link-test",
            data="rsa_sign",
        )
        app.db.session.add(flag)
        app.db.session.commit()

        with login_as_user(app, "links-user") as client:
            for kind, expected_urls in (
                (
                    "rsa_sign",
                    (
                        f"/campus/rsa_sign/{challenge_id}/mensaje_1.txt",
                        f"/campus/rsa_sign/{challenge_id}/firma_4.bin",
                    ),
                ),
                (
                    "gpg_asym",
                    (
                        f"/campus/gpg_asym/{challenge_id}/clave_publica.asc",
                        f"/campus/gpg_asym/{challenge_id}/mensaje_cifrado.gpg",
                    ),
                ),
            ):
                stored_flag = Flags.query.filter_by(
                    challenge_id=challenge_id, content="download-link-test"
                ).first()
                stored_flag.data = kind
                app.db.session.commit()
                response = client.get(f"/api/v1/challenges/{challenge_id}")
                assert response.status_code == 200
                view = response.get_json()["data"]["view"]
                for url in expected_urls:
                    assert url in view
    destroy_ctfd(app)


def test_ssi_practice8_kinds_serve_artifacts():
    from CTFd.models import Flags

    class PluginTestingConfig(TestingConfig):
        SQLALCHEMY_ENGINE_OPTIONS = {}

    app = create_ctfd(config=PluginTestingConfig, enable_plugins=True)
    with app.app_context():
        challenge = gen_challenge(app.db)
        challenge_id = challenge.id
        gen_user(
            app.db,
            name="campus-user",
            email="campus@example.com",
            password="password",
            campus_id="12345",
        )
        flag = Flags(
            challenge_id=challenge_id,
            type="campus_hmac",
            content="practice8-secret",
            data="aes_weak_bruteforce",
        )
        app.db.session.add(flag)
        app.db.session.commit()

        expected = {
            "aes_weak_bruteforce": [
                f"/campus/aes_weak/{challenge_id}/credenciales.enc"
            ],
            "aes_ecb_bmp": [f"/campus/aes_ecb_bmp/{challenge_id}/flag_ecb.bmp"],
            "rsa_common_modulus": [
                f"/campus/rsa_common/{challenge_id}/pub1.pem",
                f"/campus/rsa_common/{challenge_id}/pub2.pem",
                f"/campus/rsa_common/{challenge_id}/cipher1.bin",
                f"/campus/rsa_common/{challenge_id}/cipher2.bin",
            ],
            "x509_signed_zip": [
                f"/campus/x509_signed/{challenge_id}/servidor.crt",
                f"/campus/x509_signed/{challenge_id}/mensajes.zip",
            ],
            "rsa_low_exponent": [
                f"/campus/rsa_low_exp/{challenge_id}/admin.crt",
                f"/campus/rsa_low_exp/{challenge_id}/clave_sesion.enc",
                f"/campus/rsa_low_exp/{challenge_id}/datos_secretos.enc",
            ],
        }

        with login_as_user(app, "campus-user") as client:
            for kind, urls in expected.items():
                stored_flag = Flags.query.filter_by(challenge_id=challenge_id).first()
                stored_flag.data = kind
                app.db.session.commit()

                response = client.get(f"/api/v1/challenges/{challenge_id}")
                assert response.status_code == 200
                view = response.get_json()["data"]["view"]
                for url in urls:
                    assert url in view

                for url in urls:
                    response = client.get(url)
                    assert response.status_code == 200, (kind, url)
                    assert response.data
    destroy_ctfd(app)


def test_ssi_download_filename_includes_requesting_username():
    from types import SimpleNamespace
    from unittest.mock import patch

    from flask import Flask, Response
    from werkzeug.http import parse_options_header

    from CTFd.plugins.plugins_ssi import prefix_download_filename

    app = Flask("ssi-download-filename-test")
    with app.test_request_context():
        response = Response()
        response.headers["Content-Disposition"] = 'attachment; filename="documento.enc"'
        user = SimpleNamespace(name="jose", id=17)
        with patch("CTFd.plugins.plugins_ssi.get_current_user", return_value=user):
            response = prefix_download_filename(response)

        _, options = parse_options_header(response.headers["Content-Disposition"])
        assert options["filename"] == "documento-jose.enc"


def test_ssi_theme_challenge_api_returns_modal_view():
    app = create_ctfd(ctf_theme="ssi_ctf")
    with app.app_context():
        challenge = gen_challenge(app.db)
        challenge_id = challenge.id
        with login_as_user(app, "admin") as client:
            response = client.get(f"/api/v1/challenges/{challenge_id}")

        assert response.status_code == 200
        view = response.get_json()["data"]["view"]
        assert 'x-data="Challenge"' in view
        assert "<!DOCTYPE html>" not in view
    destroy_ctfd(app)
