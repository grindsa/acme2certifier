#!/usr/bin/python
# -*- coding: utf-8 -*-
"""Tests for a2c_django_deploy_env."""

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from acme2certifier.tools.a2c_django_deploy_env import (
    _parse_apache_export,
    _read_uwsgi_env,
    _unquote_uwsgi_value,
    load_deploy_env,
)


class TestA2cDjangoDeployEnv(unittest.TestCase):
    """Parse deployment env files and load into os.environ."""

    def test_001_uwsgi_unquote_secret_with_plugin_like_chars(self) -> None:
        raw = '"&r-wg_iyo$$umoyn5@(lu9h)te%7r*&&8yr0sr1z$$h38df4g8j"'
        self.assertEqual(
            "&r-wg_iyo$umoyn5@(lu9h)te%7r*&&8yr0sr1z$h38df4g8j",
            _unquote_uwsgi_value(raw),
        )

    def test_002_read_uwsgi_env_from_ini(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ini = Path(tmp) / "acme2certifier.ini"
            ini.write_text(
                'env = ACME2CERTIFIER_SECRET_KEY="sek$$ret"\n'
                "env = ACME2CERTIFIER_ALLOWED_HOSTS=127.0.0.1,localhost,acme-srv\n"
                "env = ACME2CERTIFIER_DATABASE_URL=mysql://acme2certifier:p@db/acme2certifier\n",
                encoding="utf-8",
            )
            env = _read_uwsgi_env(ini)
            self.assertEqual("sek$ret", env["ACME2CERTIFIER_SECRET_KEY"])
            self.assertEqual(
                "127.0.0.1,localhost,acme-srv",
                env["ACME2CERTIFIER_ALLOWED_HOSTS"],
            )
            self.assertEqual(
                "mysql://acme2certifier:p@db/acme2certifier",
                env["ACME2CERTIFIER_DATABASE_URL"],
            )

    def test_003_parse_apache_export(self) -> None:
        parsed = _parse_apache_export("export ACME2CERTIFIER_SECRET_KEY='a$b(c)d'")
        self.assertEqual(
            ("ACME2CERTIFIER_SECRET_KEY", "a$b(c)d"),
            parsed,
        )

    def test_004_load_deploy_env_prefers_uwsgi_ini(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            (base / "acme2certifier.ini").write_text(
                'env = ACME2CERTIFIER_SECRET_KEY="from-ini"\n'
                "env = ACME2CERTIFIER_ALLOWED_HOSTS=127.0.0.1,localhost,acme-srv\n"
                "env = ACME2CERTIFIER_DATABASE_URL=postgres://u:p@db/acme2certifier\n",
                encoding="utf-8",
            )
            env = dict(os.environ)
            for key in (
                "ACME2CERTIFIER_SECRET_KEY",
                "ACME2CERTIFIER_ALLOWED_HOSTS",
                "ACME2CERTIFIER_DEBUG",
                "ACME2CERTIFIER_DATABASE_URL",
            ):
                env.pop(key, None)
            with patch.dict(os.environ, env, clear=True):
                load_deploy_env(str(base))
                self.assertEqual("from-ini", os.environ["ACME2CERTIFIER_SECRET_KEY"])
                self.assertEqual(
                    "127.0.0.1,localhost,acme-srv",
                    os.environ["ACME2CERTIFIER_ALLOWED_HOSTS"],
                )
                self.assertEqual(
                    "postgres://u:p@db/acme2certifier",
                    os.environ["ACME2CERTIFIER_DATABASE_URL"],
                )

    def test_005_read_uwsgi_env_missing_file(self) -> None:
        """_read_uwsgi_env returns empty dict when ini is missing"""
        self.assertEqual({}, _read_uwsgi_env(Path("/no/such/acme2certifier.ini")))

    def test_006_unquote_uwsgi_value_unquoted(self) -> None:
        """_unquote_uwsgi_value leaves plain values unchanged and expands $$"""
        self.assertEqual("plain", _unquote_uwsgi_value("plain"))
        self.assertEqual("sek$ret", _unquote_uwsgi_value("sek$$ret"))

    def test_007_unquote_uwsgi_value_percent_escape(self) -> None:
        """_unquote_uwsgi_value expands %% so MSSQL extra_params stay percent-encoded"""
        escaped = (
            "mssql://u:p@ms-sql.acme:1433/acme2certifier"
            "?driver=ODBC+Driver+18+for+SQL+Server"
            "&extra_params=Encrypt%%3Dyes%%3BTrustServerCertificate%%3Dyes"
        )
        expected = (
            "mssql://u:p@ms-sql.acme:1433/acme2certifier"
            "?driver=ODBC+Driver+18+for+SQL+Server"
            "&extra_params=Encrypt%3Dyes%3BTrustServerCertificate%3Dyes"
        )
        self.assertEqual(expected, _unquote_uwsgi_value(escaped))

    def test_008_parse_apache_export_invalid_lines(self) -> None:
        """_parse_apache_export returns None for non-export and malformed lines"""
        self.assertIsNone(_parse_apache_export("ACME2CERTIFIER_DEBUG=1"))
        self.assertIsNone(_parse_apache_export('export ACME2CERTIFIER_DEBUG="unclosed'))
        self.assertIsNone(_parse_apache_export("export ACME2CERTIFIER_DEBUG"))
        self.assertIsNone(
            _parse_apache_export("export ACME2CERTIFIER_DEBUG extra=tokens")
        )
        with patch(
            "acme2certifier.tools.a2c_django_deploy_env.shlex.split",
            return_value=["export", "OTHER_KEY=1"],
        ):
            self.assertIsNone(_parse_apache_export("export ACME2CERTIFIER_DEBUG=1"))

    def test_009_read_apache_envvars(self) -> None:
        """_read_apache_envvars parses export lines and skips missing files"""
        from acme2certifier.tools.a2c_django_deploy_env import _read_apache_envvars

        self.assertEqual({}, _read_apache_envvars(Path("/no/such/envvars")))
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "envvars"
            path.write_text(
                "export ACME2CERTIFIER_DEBUG=1\n"
                "# comment\n"
                "export OTHER_VAR=x\n"
                "export ACME2CERTIFIER_ALLOWED_HOSTS='a,b'\n",
                encoding="utf-8",
            )
            env = _read_apache_envvars(path)
            self.assertEqual("1", env["ACME2CERTIFIER_DEBUG"])
            self.assertEqual("a,b", env["ACME2CERTIFIER_ALLOWED_HOSTS"])
            self.assertNotIn("OTHER_VAR", env)

    def test_010_load_deploy_env_generates_secret_and_main(self) -> None:
        """load_deploy_env generates SECRET_KEY; main prints set keys"""
        from acme2certifier.tools.a2c_django_deploy_env import main

        with tempfile.TemporaryDirectory() as tmp:
            env = dict(os.environ)
            for key in (
                "ACME2CERTIFIER_SECRET_KEY",
                "ACME2CERTIFIER_ALLOWED_HOSTS",
                "ACME2CERTIFIER_DEBUG",
                "ACME2CERTIFIER_BASE_DIR",
            ):
                env.pop(key, None)
            env["ACME2CERTIFIER_BASE_DIR"] = tmp
            with patch.dict(os.environ, env, clear=True):
                with patch(
                    "acme2certifier.tools.a2c_django_secret_keygen.generate_secret_key",
                    return_value="generated-secret",
                ):
                    load_deploy_env()
                self.assertEqual(
                    "generated-secret", os.environ["ACME2CERTIFIER_SECRET_KEY"]
                )
                with patch("builtins.print") as mock_print:
                    main()
                printed = " ".join(str(c) for c in mock_print.call_args_list)
                self.assertIn("ACME2CERTIFIER_SECRET_KEY is set", printed)

    def test_011_load_deploy_env_reads_opt_ini(self) -> None:
        """Unset BASE_DIR loads ACME2CERTIFIER_* from the /opt uWSGI ini."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            www = root / "var" / "www" / "acme2certifier"
            opt = root / "opt" / "acme2certifier"
            opt.mkdir(parents=True)
            (opt / "acme2certifier.ini").write_text(
                "env = ACME2CERTIFIER_DATABASE_URL="
                "mysql://acme2certifier:p@db/acme2certifier\n"
                "env = ACME2CERTIFIER_ALLOWED_HOSTS=127.0.0.1,*\n",
                encoding="utf-8",
            )
            env = dict(os.environ)
            for key in (
                "ACME2CERTIFIER_SECRET_KEY",
                "ACME2CERTIFIER_ALLOWED_HOSTS",
                "ACME2CERTIFIER_DEBUG",
                "ACME2CERTIFIER_DATABASE_URL",
                "ACME2CERTIFIER_BASE_DIR",
            ):
                env.pop(key, None)
            with patch.dict(os.environ, env, clear=True):
                with patch(
                    "acme2certifier.tools.a2c_django_deploy_env._INSTALL_ROOTS",
                    (www, opt),
                ):
                    with patch(
                        "acme2certifier.tools.a2c_django_secret_keygen.generate_secret_key",
                        return_value="generated-secret",
                    ):
                        load_deploy_env()
                self.assertEqual(
                    "mysql://acme2certifier:p@db/acme2certifier",
                    os.environ["ACME2CERTIFIER_DATABASE_URL"],
                )
                self.assertEqual(
                    "127.0.0.1,*",
                    os.environ["ACME2CERTIFIER_ALLOWED_HOSTS"],
                )
                self.assertEqual(str(opt), os.environ["ACME2CERTIFIER_BASE_DIR"])

    def test_012_load_deploy_env_prefers_www_ini_over_opt(self) -> None:
        """When both install roots have an ini, /var/www wins."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            www = root / "www"
            opt = root / "opt"
            www.mkdir()
            opt.mkdir()
            (www / "acme2certifier.ini").write_text(
                "env = ACME2CERTIFIER_DATABASE_URL=mysql://from-www/db\n",
                encoding="utf-8",
            )
            (opt / "acme2certifier.ini").write_text(
                "env = ACME2CERTIFIER_DATABASE_URL=mysql://from-opt/db\n",
                encoding="utf-8",
            )
            env = dict(os.environ)
            for key in (
                "ACME2CERTIFIER_SECRET_KEY",
                "ACME2CERTIFIER_ALLOWED_HOSTS",
                "ACME2CERTIFIER_DEBUG",
                "ACME2CERTIFIER_DATABASE_URL",
                "ACME2CERTIFIER_BASE_DIR",
            ):
                env.pop(key, None)
            with patch.dict(os.environ, env, clear=True):
                with patch(
                    "acme2certifier.tools.a2c_django_deploy_env._INSTALL_ROOTS",
                    (www, opt),
                ):
                    with patch(
                        "acme2certifier.tools.a2c_django_secret_keygen.generate_secret_key",
                        return_value="generated-secret",
                    ):
                        load_deploy_env()
                self.assertEqual(
                    "mysql://from-www/db",
                    os.environ["ACME2CERTIFIER_DATABASE_URL"],
                )
                self.assertEqual(str(www), os.environ["ACME2CERTIFIER_BASE_DIR"])

    def test_013_module_main_guard(self) -> None:
        """Running the module as __main__ invokes main()"""
        import runpy
        from acme2certifier.tools.a2c_django_deploy_env import __file__ as mod_file

        env = dict(os.environ)
        env["ACME2CERTIFIER_SECRET_KEY"] = "already-set"
        with patch.dict(os.environ, env, clear=True):
            with patch("builtins.print"):
                runpy.run_path(mod_file, run_name="__main__")

    def _load_deploy_env(self, roots, apache_env, **extra_env) -> dict:
        """Call load_deploy_env() with no inherited ACME2CERTIFIER_*; return the env."""
        env = {
            key: val
            for key, val in os.environ.items()
            if not key.startswith("ACME2CERTIFIER_")
        }
        env.update(extra_env)
        mod = "acme2certifier.tools.a2c_django_deploy_env"
        with patch.dict(os.environ, env, clear=True):
            with patch(f"{mod}._INSTALL_ROOTS", roots):
                with patch(f"{mod}._read_apache_envvars", return_value=apache_env):
                    with patch(
                        "acme2certifier.tools.a2c_django_secret_keygen.generate_secret_key",
                        return_value="generated-secret",
                    ):
                        load_deploy_env()
            return dict(os.environ)

    def test_014_load_deploy_env_base_dir_from_apache_envvars(self) -> None:
        """Without an ini, BASE_DIR is taken over from Apache envvars."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            env = self._load_deploy_env(
                (root / "www", root / "opt"),
                {
                    "ACME2CERTIFIER_BASE_DIR": "/srv/acme2certifier",
                    "ACME2CERTIFIER_ALLOWED_HOSTS": "acme.example.com",
                },
            )
        self.assertEqual("/srv/acme2certifier", env["ACME2CERTIFIER_BASE_DIR"])
        self.assertEqual("acme.example.com", env["ACME2CERTIFIER_ALLOWED_HOSTS"])

    def test_015_load_deploy_env_base_dir_from_uwsgi_ini(self) -> None:
        """A BASE_DIR line in the discovered ini beats its directory and Apache."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            opt = root / "opt"
            opt.mkdir()
            (opt / "acme2certifier.ini").write_text(
                "env = ACME2CERTIFIER_BASE_DIR=/srv/acme2certifier\n",
                encoding="utf-8",
            )
            env = self._load_deploy_env(
                (root / "www", opt),
                {"ACME2CERTIFIER_BASE_DIR": "/from/apache"},
            )
            self.assertEqual("/srv/acme2certifier", env["ACME2CERTIFIER_BASE_DIR"])

            # An empty value counts as absent: fall back to where the ini lives.
            (opt / "acme2certifier.ini").write_text(
                "env = ACME2CERTIFIER_BASE_DIR=\n", encoding="utf-8"
            )
            env = self._load_deploy_env(
                (root / "www", opt),
                {"ACME2CERTIFIER_BASE_DIR": "/from/apache"},
            )
            self.assertEqual(str(opt), env["ACME2CERTIFIER_BASE_DIR"])

    def test_016_load_deploy_env_keeps_base_dir_from_environment(self) -> None:
        """Deployment files never replace a BASE_DIR that is already exported."""
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            (base / "acme2certifier.ini").write_text(
                "env = ACME2CERTIFIER_BASE_DIR=/from/ini\n", encoding="utf-8"
            )
            env = self._load_deploy_env(
                (base,),
                {"ACME2CERTIFIER_BASE_DIR": "/from/apache"},
                ACME2CERTIFIER_BASE_DIR=tmp,
            )
        self.assertEqual(tmp, env["ACME2CERTIFIER_BASE_DIR"])


if __name__ == "__main__":
    unittest.main()
