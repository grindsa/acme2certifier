#!/usr/bin/python
# -*- coding: utf-8 -*-
"""unittests for openssl_ca_handler"""

# pylint: disable=C0415, R0904, R0913, W0212
import sys
import os
import unittest
from unittest.mock import patch, mock_open, Mock

# from OpenSSL import crypto
import shutil
import configparser

sys.path.insert(0, ".")
sys.path.insert(1, "..")


class TestACMEHandler(unittest.TestCase):
    """test class for generica cmp_handler"""

    def setUp(self):
        """setup unittest"""
        import logging
        from acme2certifier.cahandlers.cmp_ca_handler import CAhandler

        logging.basicConfig(level=logging.CRITICAL)
        self.logger = logging.getLogger("test_a2c")
        self.cahandler = CAhandler(False, self.logger)

    def tearDown(self):
        """teardown"""
        pass

    def test_001_default(self):
        """default test which always passes"""
        self.assertEqual("foo", "foo")

    @patch("acme2certifier.cahandlers.cmp_ca_handler.load_config")
    def test_002_config_load(self, mock_load_cfg):
        """test _config_load no cahandler section"""
        parser = configparser.ConfigParser()
        mock_load_cfg.return_value = parser
        self.cahandler._config_load()
        odict = {"cmd": "ir", "popo": 0}
        self.assertEqual(odict, self.cahandler.config_dic)

    @patch("acme2certifier.cahandlers.cmp_ca_handler.load_config")
    def test_003_config_load(self, mock_load_cfg):
        """test _config_load wrong cahandler section"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"foo": "bar"}
        mock_load_cfg.return_value = parser
        self.cahandler._config_load()
        odict = {"cmd": "ir", "popo": 0}
        self.assertEqual(odict, self.cahandler.config_dic)

    @patch("acme2certifier.cahandlers.cmp_ca_handler.load_config")
    def test_004_config_load(self, mock_load_cfg):
        """test _config_load cmd predefined in cahandler"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"cmp_cmd": "foo"}
        mock_load_cfg.return_value = parser
        self.cahandler._config_load()
        odict = {"cmd": "foo", "popo": 0}
        self.assertEqual(odict, self.cahandler.config_dic)

    @patch("acme2certifier.cahandlers.cmp_ca_handler.load_config")
    def test_005_config_load(self, mock_load_cfg):
        """test _config_load popo predefined in cahandler"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"cmp_popo": "pop"}
        mock_load_cfg.return_value = parser
        self.cahandler._config_load()
        odict = {"cmd": "ir", "popo": "pop"}
        self.assertEqual(odict, self.cahandler.config_dic)

    @patch("acme2certifier.cahandlers.cmp_ca_handler.load_config")
    def test_006_config_load(self, mock_load_cfg):
        """test _config_load cmd and popo predefined in cahandler"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"cmp_cmd": "foo", "cmp_popo": "popo"}
        mock_load_cfg.return_value = parser
        self.cahandler._config_load()
        odict = {"cmd": "foo", "popo": "popo"}
        self.assertEqual(odict, self.cahandler.config_dic)

    @patch("acme2certifier.cahandlers.cmp_ca_handler.load_config")
    def test_007_config_load(self, mock_load_cfg):
        """test _config_load - cmp_openssl_bin parameter"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"cmp_openssl_bin": "foo"}
        mock_load_cfg.return_value = parser
        self.cahandler._config_load()
        odict = {"cmd": "ir", "popo": 0}
        self.assertEqual(odict, self.cahandler.config_dic)
        self.assertEqual("foo", self.cahandler.openssl_bin)

    @patch("acme2certifier.cahandlers.cmp_ca_handler.load_config")
    def test_008_config_load(self, mock_load_cfg):
        """test _config_load - cmp_recipient-dir parameter"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"cmp_recipient": "foo"}
        mock_load_cfg.return_value = parser
        self.cahandler._config_load()
        odict = {"cmd": "ir", "popo": 0, "recipient": "/foo"}
        self.assertEqual(odict, self.cahandler.config_dic)

    @patch("acme2certifier.cahandlers.cmp_ca_handler.load_config")
    def test_009_config_load(self, mock_load_cfg):
        """test _config_load - cmd_tmp-cmp_recipient startwith '/'"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"cmp_recipient": "/foo"}
        mock_load_cfg.return_value = parser
        self.cahandler._config_load()
        odict = {"cmd": "ir", "popo": 0, "recipient": "/foo"}
        self.assertEqual(odict, self.cahandler.config_dic)

    @patch("acme2certifier.cahandlers.cmp_ca_handler.load_config")
    def test_010_config_load(self, mock_load_cfg):
        """test _config_load - cmd_tmp-cmp_recipient contains ,"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"cmp_recipient": "fo,o"}
        mock_load_cfg.return_value = parser
        self.cahandler._config_load()
        odict = {"cmd": "ir", "popo": 0, "recipient": "/fo/o"}
        self.assertEqual(odict, self.cahandler.config_dic)

    @patch("acme2certifier.cahandlers.cmp_ca_handler.load_config")
    def test_011_config_load(self, mock_load_cfg):
        """test _config_load - cmd_tmp-cmp_recipient contains ,blank"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"cmp_recipient": "fo, o"}
        mock_load_cfg.return_value = parser
        self.cahandler._config_load()
        odict = {"cmd": "ir", "popo": 0, "recipient": "/fo/o"}
        self.assertEqual(odict, self.cahandler.config_dic)

    @patch("acme2certifier.cahandlers.cmp_ca_handler.load_config")
    def test_012_config_load(self, mock_load_cfg):
        """test _config_load - cmd_tmp-cmp_recipient contains ,blank and ,"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"cmp_recipient": "foo, bar,doo"}
        mock_load_cfg.return_value = parser
        self.cahandler._config_load()
        odict = {"cmd": "ir", "popo": 0, "recipient": "/foo/bar/doo"}
        self.assertEqual(odict, self.cahandler.config_dic)

    @patch("acme2certifier.cahandlers.cmp_ca_handler.load_config")
    def test_013_config_load(self, mock_load_cfg):
        """test _config_load - cmd_tmp-cmp_recipient contains ,blank and ,"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"cmp_recipient": "foo, bar, doo,bar,doo"}
        mock_load_cfg.return_value = parser
        self.cahandler._config_load()
        odict = {"cmd": "ir", "popo": 0, "recipient": "/foo/bar/doo/bar/doo"}
        self.assertEqual(odict, self.cahandler.config_dic)

    @patch("acme2certifier.cahandlers.cmp_ca_handler.load_config")
    def test_014_config_load(self, mock_load_cfg):
        """test _config_load - any parameter string"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"cmp_foo": "bar"}
        mock_load_cfg.return_value = parser
        self.cahandler._config_load()
        odict = {"cmd": "ir", "foo": "bar", "popo": 0}
        self.assertEqual(odict, self.cahandler.config_dic)

    @patch("acme2certifier.cahandlers.cmp_ca_handler.load_config")
    def test_015_config_load(self, mock_load_cfg):
        """test _config_load - any parameter int"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"cmp_foo": "1"}
        mock_load_cfg.return_value = parser
        self.cahandler._config_load()
        odict = {"cmd": "ir", "foo": "1", "popo": 0}
        self.assertEqual(odict, self.cahandler.config_dic)

    @patch("acme2certifier.cahandlers.cmp_ca_handler.load_config")
    def test_016_config_load(self, mock_load_cfg):
        """test _config_load - any parameter float"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"cmp_foo": 0.1}
        mock_load_cfg.return_value = parser
        self.cahandler._config_load()
        odict = {"cmd": "ir", "foo": "0.1", "popo": 0}
        self.assertEqual(odict, self.cahandler.config_dic)

    @patch("acme2certifier.cahandlers.cmp_ca_handler.load_config")
    def test_017_config_load(self, mock_load_cfg):
        """test _config_load - cmp_openssl_bin not configured"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"foo": "bar"}
        mock_load_cfg.return_value = parser
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertIn(
            "WARNING:test_a2c:cmp_openssl_bin parameter missing in configuration. Using default: /usr/bin/openssl",
            lcm.output,
        )

    @patch("acme2certifier.cahandlers.cmp_ca_handler.load_config")
    def test_018_config_load(self, mock_load_cfg):
        """test _config_load - cmp_recipient not configured"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"foo": "bar"}
        mock_load_cfg.return_value = parser
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertIn(
            "ERROR:test_a2c:cmp_recipient parameter missing in configuration.",
            lcm.output,
        )

    @patch.dict("os.environ", {"cmp_ref": "cmp_ref"})
    @patch("acme2certifier.cahandlers.cmp_ca_handler.load_config")
    def test_019_config_load(self, mock_load_cfg):
        """test _config_load - load template with ref variable"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"cmp_ref_variable": "cmp_ref"}
        mock_load_cfg.return_value = parser
        self.cahandler._config_load()
        self.assertEqual("cmp_ref", self.cahandler.ref)

    @patch.dict("os.environ", {"cmp_ref": "user_var"})
    @patch("acme2certifier.cahandlers.cmp_ca_handler.load_config")
    def test_020_config_load(self, mock_load_cfg):
        """test _config_load - load template with not existing ref variable"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"cmp_ref_variable": "does_not_exist"}
        mock_load_cfg.return_value = parser
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertFalse(self.cahandler.ref)
        self.assertIn(
            "ERROR:test_a2c:Could not load cmp_ref_variable:'does_not_exist'",
            lcm.output,
        )

    @patch.dict("os.environ", {"cmp_ref": "cmp_ref"})
    @patch("acme2certifier.cahandlers.cmp_ca_handler.load_config")
    def test_021_config_load(self, mock_load_cfg):
        """test _config_load - load template overwrite ref variable"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {
            "cmp_ref_variable": "cmp_ref",
            "cmp_ref": "cmp_ref_local",
        }
        mock_load_cfg.return_value = parser
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertEqual("cmp_ref_local", self.cahandler.ref)
        self.assertIn(
            "INFO:test_a2c:Overwrite cmp_ref",
            lcm.output,
        )

    @patch.dict("os.environ", {"cmp_secret": "cmp_secret"})
    @patch("acme2certifier.cahandlers.cmp_ca_handler.load_config")
    def test_022_config_load(self, mock_load_cfg):
        """test _config_load - load template with secret variable"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"cmp_secret_variable": "cmp_secret"}
        mock_load_cfg.return_value = parser
        self.cahandler._config_load()
        self.assertEqual("cmp_secret", self.cahandler.secret)

    @patch.dict("os.environ", {"cmp_secret": "cmp_secret"})
    @patch("acme2certifier.cahandlers.cmp_ca_handler.load_config")
    def test_023_config_load(self, mock_load_cfg):
        """test _config_load - load template with not existing secret variable"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"cmp_secret_variable": "does_not_exist"}
        mock_load_cfg.return_value = parser
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertFalse(self.cahandler.secret)
        self.assertIn(
            "ERROR:test_a2c:Could not load cmp_secret_variable:'does_not_exist'",
            lcm.output,
        )

    @patch.dict("os.environ", {"cmp_secret": "cmp_secret"})
    @patch("acme2certifier.cahandlers.cmp_ca_handler.load_config")
    def test_024_config_load(self, mock_load_cfg):
        """test _config_load - load template overwrite ref variable"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {
            "cmp_secret_variable": "cmp_secret",
            "cmp_secret": "cmp_secret_local",
        }
        mock_load_cfg.return_value = parser
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertEqual("cmp_secret_local", self.cahandler.secret)
        self.assertIn(
            "INFO:test_a2c:Overwrite cmp_secret",
            lcm.output,
        )

    @patch("acme2certifier.cahandlers.cmp_ca_handler.load_config")
    def test_025__config_load(self, mock_load_cfg):
        """config load enforce cmp_boolean True"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"cmp_bool": "True"}
        mock_load_cfg.return_value = parser
        self.cahandler._config_load()
        self.assertEqual(
            {"bool": True, "cmd": "ir", "popo": 0}, self.cahandler.config_dic
        )

    @patch("acme2certifier.cahandlers.cmp_ca_handler.load_config")
    def test_026__config_load(self, mock_load_cfg):
        """config load enforce cmp_boolean False"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"cmp_bool": "False"}
        mock_load_cfg.return_value = parser
        self.cahandler._config_load()
        self.assertEqual(
            {"bool": False, "cmd": "ir", "popo": 0}, self.cahandler.config_dic
        )

    def test_027_poll(self):
        """test trigger"""
        self.assertEqual(
            ("Method not implemented.", None, None, "poll_identifier", False),
            self.cahandler.poll("cert_name", "poll_identifier", "csr"),
        )

    def test_028_trigger(self):
        """test trigger"""
        self.assertEqual(
            ("Method not implemented.", None, None), self.cahandler.trigger("payload")
        )

    def test_029_revoke(self):
        """test revoke"""
        self.assertEqual(
            (
                500,
                "urn:ietf:params:acme:error:serverInternal",
                "Revocation is not supported.",
            ),
            self.cahandler.revoke("cert", "rev_reason", "rev_date"),
        )

    @patch("acme2certifier.cahandlers.cmp_ca_handler.CAhandler._config_load")
    def test_030__enter__(self, mock_load):
        """test enter"""
        self.cahandler.__enter__()
        self.assertTrue(mock_load.called)

    @patch("acme2certifier.cahandlers.cmp_ca_handler.CAhandler._config_load")
    def test_031__enter__(self, mock_load):
        """test enter"""
        self.cahandler.openssl_bin = "openssl_bin"
        self.cahandler.__enter__()
        self.assertFalse(mock_load.called)

    @patch("shutil.rmtree")
    @patch("os.path.exists")
    def test_032_tmp_dir_delete(self, mock_exists, mock_remove):
        """test files_delete if file exists"""
        self.cahandler.tmp_dir = "/tmp/foo"
        mock_exists.return_value = True
        self.cahandler._tmp_dir_delete()
        self.assertTrue(mock_remove.called)

    @patch("shutil.rmtree")
    @patch("os.path.exists")
    def test_033_tmp_dir_delete(self, mock_exists, mock_remove):
        """test files_delete if file exists"""
        self.cahandler.tmp_dir = "/tmp/foo"
        mock_exists.return_value = False
        self.cahandler._tmp_dir_delete()
        self.assertFalse(mock_remove.called)

    @patch("builtins.open", mock_open(read_data="foo"), create=True)
    @patch("os.path.isfile")
    def test_034_certs_bundle(self, mock_exists):
        """certs bundle if no file exists"""
        mock_exists.return_value = False
        self.assertEqual((None, None), self.cahandler._certs_bundle())

    @patch("builtins.open", mock_open(read_data="foo"), create=True)
    @patch("os.path.isfile")
    def test_035_certs_bundle(self, mock_exists):
        """certs bundle if no file exists"""
        mock_exists.return_value = False
        self.assertEqual((None, None), self.cahandler._certs_bundle())

    @patch("builtins.open", mock_open(read_data="foo"), create=True)
    @patch("os.path.isfile")
    def test_036_certs_bundle(self, mock_exists):
        """certs bundle if only capubs exists"""
        mock_exists.side_effect = (True, False)
        self.assertEqual((None, None), self.cahandler._certs_bundle())

    @patch("builtins.open", mock_open(read_data="foo"), create=True)
    @patch("os.path.isfile")
    def test_037_certs_bundle(self, mock_exists):
        """certs bundle if only cert exists"""
        mock_exists.side_effect = (False, True)
        self.assertEqual(("foo", "foo"), self.cahandler._certs_bundle())

    @patch("builtins.open", mock_open(read_data="foo"), create=True)
    @patch("os.path.isfile")
    def test_038_certs_bundle(self, mock_exists):
        """certs bundle if all exists"""
        mock_exists.side_effect = (True, True)
        self.assertEqual(("foofoo", "foo"), self.cahandler._certs_bundle())

    @patch(
        "builtins.open",
        mock_open(read_data="-----BEGIN CERTIFICATE-----\nfoo"),
        create=True,
    )
    @patch("os.path.isfile")
    def test_039_certs_bundle(self, mock_exists):
        """certs bundle if cert exists replace begin tag"""
        mock_exists.side_effect = (False, True)
        self.assertEqual(
            ("-----BEGIN CERTIFICATE-----\nfoo", "foo"), self.cahandler._certs_bundle()
        )

    @patch(
        "builtins.open",
        mock_open(
            read_data="-----BEGIN CERTIFICATE-----\nfoo-----END CERTIFICATE-----\n"
        ),
        create=True,
    )
    @patch("os.path.isfile")
    def test_040_certs_bundle(self, mock_exists):
        """certs bundle if cert exists replace end tag"""
        mock_exists.side_effect = (False, True)
        self.assertEqual(
            ("-----BEGIN CERTIFICATE-----\nfoo-----END CERTIFICATE-----\n", "foo"),
            self.cahandler._certs_bundle(),
        )

    @patch("builtins.open", mock_open(read_data="foo\n"), create=True)
    @patch("os.path.isfile")
    def test_041_certs_bundle(self, mock_exists):
        """certs bundle if cert exists replace end tag"""
        mock_exists.side_effect = (False, True)
        self.assertEqual(("foo\n", "foo"), self.cahandler._certs_bundle())

    def test_042_opensslcmd_build(self):
        """test _openssl_cmd_build()"""
        self.cahandler.openssl_bin = "openssl_bin"
        self.cahandler.tmp_dir = "/tmp"
        self.cahandler.ca_pubs_file = "/tmp/capubs.pem"
        self.cahandler.cert_file = "/tmp/cert.pem"
        result = [
            "openssl_bin",
            "cmp",
            "-csr",
            "/tmp/csr.pem",
            "-extracertsout",
            "/tmp/capubs.pem",
            "-certout",
            "/tmp/cert.pem",
            "-san_nodefault",
            "-msg_timeout",
            "5",
            "-total_timeout",
            "10",
        ]
        self.assertEqual(result, self.cahandler._opensslcmd_build())

    def test_043_opensslcmd_build(self):
        """test _openssl_cmd_build() with option including in config dic"""
        self.cahandler.openssl_bin = "openssl_bin"
        self.cahandler.tmp_dir = "/tmp"
        self.cahandler.ca_pubs_file = "/tmp/capubs.pem"
        self.cahandler.cert_file = "/tmp/cert.pem"
        self.cahandler.config_dic = {"foo1": "bar1", "foo2": "bar2"}
        result = [
            "openssl_bin",
            "cmp",
            "-foo1",
            "bar1",
            "-foo2",
            "bar2",
            "-csr",
            "/tmp/csr.pem",
            "-extracertsout",
            "/tmp/capubs.pem",
            "-certout",
            "/tmp/cert.pem",
            "-san_nodefault",
            "-msg_timeout",
            "5",
            "-total_timeout",
            "10",
        ]
        self.assertEqual(result, self.cahandler._opensslcmd_build())

    def test_044_opensslcmd_build(self):
        """test _openssl_cmd_build() - customized msg_timeout"""
        self.cahandler.openssl_bin = "openssl_bin"
        self.cahandler.tmp_dir = "/tmp"
        self.cahandler.ca_pubs_file = "/tmp/capubs.pem"
        self.cahandler.cert_file = "/tmp/cert.pem"
        self.cahandler.config_dic = {"msg_timeout": 10}
        result = [
            "openssl_bin",
            "cmp",
            "-msg_timeout",
            "10",
            "-csr",
            "/tmp/csr.pem",
            "-extracertsout",
            "/tmp/capubs.pem",
            "-certout",
            "/tmp/cert.pem",
            "-san_nodefault",
            "-total_timeout",
            "10",
        ]
        self.assertEqual(result, self.cahandler._opensslcmd_build())

    def test_045_opensslcmd_build(self):
        """test _openssl_cmd_build()"""
        self.cahandler.openssl_bin = "openssl_bin"
        self.cahandler.tmp_dir = "/tmp"
        self.cahandler.config_dic = {"total_timeout": 20}
        self.cahandler.ca_pubs_file = "/tmp/capubs.pem"
        self.cahandler.cert_file = "/tmp/cert.pem"
        result = [
            "openssl_bin",
            "cmp",
            "-total_timeout",
            "20",
            "-csr",
            "/tmp/csr.pem",
            "-extracertsout",
            "/tmp/capubs.pem",
            "-certout",
            "/tmp/cert.pem",
            "-san_nodefault",
            "-msg_timeout",
            "5",
        ]
        self.assertEqual(result, self.cahandler._opensslcmd_build())

    def test_046_opensslcmd_build(self):
        """test _openssl_cmd_build() with secret"""
        self.cahandler.openssl_bin = "openssl_bin"
        self.cahandler.secret = "secret"
        self.cahandler.tmp_dir = "/tmp"
        self.cahandler.ca_pubs_file = "/tmp/capubs.pem"
        self.cahandler.cert_file = "/tmp/cert.pem"
        self.cahandler.config_dic = {"total_timeout": 20}
        result = [
            "openssl_bin",
            "cmp",
            "-total_timeout",
            "20",
            "-csr",
            "/tmp/csr.pem",
            "-extracertsout",
            "/tmp/capubs.pem",
            "-certout",
            "/tmp/cert.pem",
            "-san_nodefault",
            "-msg_timeout",
            "5",
        ]
        self.assertEqual(result, self.cahandler._opensslcmd_build())

    def test_047_opensslcmd_build(self):
        """test _openssl_cmd_build() with ref"""
        self.cahandler.openssl_bin = "openssl_bin"
        self.cahandler.ref = "ref"
        self.cahandler.tmp_dir = "/tmp"
        self.cahandler.ca_pubs_file = "/tmp/capubs.pem"
        self.cahandler.cert_file = "/tmp/cert.pem"
        self.cahandler.config_dic = {"total_timeout": 20}
        result = [
            "openssl_bin",
            "cmp",
            "-total_timeout",
            "20",
            "-csr",
            "/tmp/csr.pem",
            "-extracertsout",
            "/tmp/capubs.pem",
            "-certout",
            "/tmp/cert.pem",
            "-san_nodefault",
            "-msg_timeout",
            "5",
        ]
        self.assertEqual(result, self.cahandler._opensslcmd_build())

    def test_048_opensslcmd_build(self):
        """test _openssl_cmd_build() with ref and secret"""
        self.cahandler.openssl_bin = "openssl_bin"
        self.cahandler.ref = "ref"
        self.cahandler.secret = "secret"
        self.cahandler.tmp_dir = "/tmp"
        self.cahandler.ca_pubs_file = "/tmp/capubs.pem"
        self.cahandler.cert_file = "/tmp/cert.pem"
        self.cahandler.config_dic = {"total_timeout": 20}
        result = [
            "openssl_bin",
            "cmp",
            "-total_timeout",
            "20",
            "-csr",
            "/tmp/csr.pem",
            "-extracertsout",
            "/tmp/capubs.pem",
            "-certout",
            "/tmp/cert.pem",
            "-san_nodefault",
            "-msg_timeout",
            "5",
            "-ref",
            "ref",
            "-secret",
            "env:A2C_CMP_SECRET",
        ]
        self.assertEqual(result, self.cahandler._opensslcmd_build())
        self.assertEqual({"A2C_CMP_SECRET": "secret"}, self.cahandler.openssl_env)

    def test_049_opensslcmd_log_repr(self):
        """test _opensslcmd_log_repr() redacts -secret and -ref values"""
        cmd = [
            "openssl",
            "cmp",
            "-ref",
            "1234",
            "-secret",
            "pass:sekrit",
            "-server",
            "ca.example:8080",
        ]
        self.assertEqual(
            "openssl cmp -ref *** -secret *** -server ca.example:8080",
            self.cahandler._opensslcmd_log_repr(cmd),
        )

    def test_050_opensslcmd_build_debug_log_redacted(self):
        """test _opensslcmd_build() debug log omits raw secret and ref"""
        import logging

        self.cahandler.logger.setLevel(logging.DEBUG)
        self.cahandler.openssl_bin = "openssl_bin"
        self.cahandler.ref = "cmp_ref_value"
        self.cahandler.secret = "cmp_secret_value"
        self.cahandler.tmp_dir = "/tmp"
        self.cahandler.ca_pubs_file = "/tmp/capubs.pem"
        self.cahandler.cert_file = "/tmp/cert.pem"
        with self.assertLogs("test_a2c", level="DEBUG") as log_ctx:
            cmd = self.cahandler._opensslcmd_build()
        log_output = "\n".join(log_ctx.output)
        self.assertIn("-ref ***", log_output)
        self.assertIn("-secret ***", log_output)
        self.assertNotIn("cmp_ref_value", log_output)
        self.assertNotIn("cmp_secret_value", log_output)
        self.assertNotIn("cmp_secret_value", " ".join(cmd))
        self.assertEqual("env:A2C_CMP_SECRET", cmd[cmd.index("-secret") + 1])
        self.assertEqual(
            {"A2C_CMP_SECRET": "cmp_secret_value"}, self.cahandler.openssl_env
        )

    def test_051_enroll(self):
        """test enroll without openssl_bin"""
        self.assertEqual(
            ("Configuration error", None, None, None), self.cahandler.enroll("csr")
        )

    @patch("acme2certifier.cahandlers.cmp_ca_handler.CAhandler._tmp_dir_create")
    @patch("acme2certifier.cahandlers.cmp_ca_handler.CAhandler._certs_bundle")
    @patch("acme2certifier.cahandlers.cmp_ca_handler.CAhandler._tmp_dir_delete")
    @patch("os.path.isfile")
    @patch("subprocess.call")
    @patch("acme2certifier.cahandlers.cmp_ca_handler.CAhandler._opensslcmd_build")
    @patch("acme2certifier.cahandlers.cmp_ca_handler.CAhandler._file_save")
    def test_052_enroll(
        self,
        mock_save,
        mock_build,
        mock_call,
        mock_exists,
        mock_del,
        mock_bundle,
        mock_create,
    ):
        """test enroll subprocess.call returns 0"""
        self.cahandler.openssl_bin = "openssl_bin"
        mock_save.return_value = True
        mock_build.return_value = "opensslcmd"
        mock_call.return_value = 0
        mock_exists.return_value = True
        mock_bundle.return_value = ("cert_bundle", "cert_raw")
        mock_del.return_value = True
        self.cahandler.openssl_env = {"A2C_CMP_SECRET": "secret"}
        self.assertEqual(
            (None, "cert_bundle", "cert_raw", None), self.cahandler.enroll("csr")
        )
        self.assertTrue(mock_save.called)
        self.assertTrue(mock_build.called)
        self.assertTrue(mock_call.called)
        self.assertEqual("opensslcmd", mock_call.call_args[0][0])
        self.assertEqual(
            {**os.environ, "A2C_CMP_SECRET": "secret"}, mock_call.call_args[1]["env"]
        )
        self.assertTrue(mock_exists.called)
        self.assertTrue(mock_create.called)
        self.assertTrue(mock_del.called)
        self.assertTrue(mock_bundle.called)

    @patch("acme2certifier.cahandlers.cmp_ca_handler.CAhandler._tmp_dir_create")
    @patch("acme2certifier.cahandlers.cmp_ca_handler.CAhandler._certs_bundle")
    @patch("acme2certifier.cahandlers.cmp_ca_handler.CAhandler._tmp_dir_delete")
    @patch("os.path.isfile")
    @patch("subprocess.call")
    @patch("acme2certifier.cahandlers.cmp_ca_handler.CAhandler._opensslcmd_build")
    @patch("acme2certifier.cahandlers.cmp_ca_handler.CAhandler._file_save")
    def test_053_enroll(
        self,
        mock_save,
        mock_build,
        mock_call,
        mock_exists,
        mock_del,
        mock_bundle,
        mock_create,
    ):
        """test enroll subprocess.call returns other than 0"""
        self.cahandler.openssl_bin = "openssl_bin"
        mock_save.return_value = True
        mock_build.return_value = "opensslcmd"
        mock_call.return_value = 25
        mock_exists.return_value = True
        mock_bundle.return_value = ("cert_bundle", "cert_raw")
        mock_del.return_value = True
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(
                ("rc from enrollment not 0", "cert_bundle", "cert_raw", None),
                self.cahandler.enroll("csr"),
            )
        self.assertIn("ERROR:test_a2c:Enrollment failed with rcode: 25", lcm.output)
        self.assertTrue(mock_save.called)
        self.assertTrue(mock_build.called)
        self.assertTrue(mock_call.called)
        self.assertTrue(mock_exists.called)
        self.assertTrue(mock_create.called)
        self.assertTrue(mock_del.called)
        self.assertTrue(mock_bundle.called)

    @patch("acme2certifier.cahandlers.cmp_ca_handler.CAhandler._tmp_dir_create")
    @patch("acme2certifier.cahandlers.cmp_ca_handler.CAhandler._certs_bundle")
    @patch("acme2certifier.cahandlers.cmp_ca_handler.CAhandler._tmp_dir_delete")
    @patch("os.path.isfile")
    @patch("subprocess.call")
    @patch("acme2certifier.cahandlers.cmp_ca_handler.CAhandler._opensslcmd_build")
    @patch("acme2certifier.cahandlers.cmp_ca_handler.CAhandler._file_save")
    def test_054_enroll(
        self,
        mock_save,
        mock_build,
        mock_call,
        mock_exists,
        mock_del,
        mock_bundle,
        mock_create,
    ):
        """test enroll tmp_dir does not exists"""
        self.cahandler.openssl_bin = "openssl_bin"
        mock_save.return_value = True
        mock_build.return_value = "opensslcmd"
        mock_call.return_value = 25
        mock_exists.return_value = False
        mock_bundle.return_value = ("cert_bundle", "cert_raw")
        mock_del.return_value = True
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(
                ("Enrollment failed", None, None, None), self.cahandler.enroll("csr")
            )
        self.assertIn("ERROR:test_a2c:Enrollment failed with rcode: 25", lcm.output)
        self.assertTrue(mock_save.called)
        self.assertTrue(mock_build.called)
        self.assertTrue(mock_call.called)
        self.assertTrue(mock_exists.called)
        self.assertTrue(mock_create.called)
        self.assertTrue(mock_del.called)
        self.assertFalse(mock_bundle.called)

    @patch("builtins.open")
    def test_055__file_save(self, mock_op):
        """test file save"""
        self.assertFalse(self.cahandler._file_save("filename", "content"))
        self.assertTrue(mock_op.called)

    def test_056_passphrase_hide(self):
        """test _passphrase_hide() moves plain passphrases to the environment"""
        self.assertEqual(
            "env:A2C_CMP_SECRET", self.cahandler._passphrase_hide("secret", "pass:foo")
        )
        self.assertEqual(
            "env:A2C_CMP_KEYPASS", self.cahandler._passphrase_hide("keypass", "bar")
        )
        self.assertEqual(
            {"A2C_CMP_SECRET": "foo", "A2C_CMP_KEYPASS": "bar"},
            self.cahandler.openssl_env,
        )

    def test_057_passphrase_hide(self):
        """test _passphrase_hide() keeps references to a passphrase source"""
        for value in ("env:foo", "file:/foo/bar", "fd:3", "stdin", ""):
            self.assertEqual(value, self.cahandler._passphrase_hide("secret", value))
        self.assertFalse(self.cahandler.openssl_env)

    def test_058_opensslcmd_build(self):
        """test _openssl_cmd_build() with passphrase options in config dic"""
        self.cahandler.openssl_bin = "openssl_bin"
        self.cahandler.tmp_dir = "/tmp"
        self.cahandler.ca_pubs_file = "/tmp/capubs.pem"
        self.cahandler.cert_file = "/tmp/cert.pem"
        self.cahandler.config_dic = {
            "keypass": "pass:keypass",
            "tls_keypass": "file:/foo/bar",
        }
        self.cahandler.openssl_env = {"A2C_CMP_SECRET": "stale"}
        result = [
            "openssl_bin",
            "cmp",
            "-keypass",
            "env:A2C_CMP_KEYPASS",
            "-tls_keypass",
            "file:/foo/bar",
            "-csr",
            "/tmp/csr.pem",
            "-extracertsout",
            "/tmp/capubs.pem",
            "-certout",
            "/tmp/cert.pem",
            "-san_nodefault",
            "-msg_timeout",
            "5",
            "-total_timeout",
            "10",
        ]
        self.assertEqual(result, self.cahandler._opensslcmd_build())
        self.assertEqual({"A2C_CMP_KEYPASS": "keypass"}, self.cahandler.openssl_env)

    def test_059_opensslcmd_build_debug_log_redacted(self):
        """test _opensslcmd_build() debug log omits passphrases from config dic"""
        import logging

        self.cahandler.logger.setLevel(logging.DEBUG)
        self.cahandler.openssl_bin = "openssl_bin"
        self.cahandler.tmp_dir = "/tmp"
        self.cahandler.ca_pubs_file = "/tmp/capubs.pem"
        self.cahandler.cert_file = "/tmp/cert.pem"
        self.cahandler.config_dic = {"keypass": "pass:keypass_value"}
        with self.assertLogs("test_a2c", level="DEBUG") as log_ctx:
            cmd = self.cahandler._opensslcmd_build()
        self.assertNotIn("keypass_value", "\n".join(log_ctx.output))
        self.assertNotIn("keypass_value", " ".join(cmd))

    def test_060_opensslcmd_build(self):
        """test _openssl_cmd_build() san_nodefault from config is not added twice"""
        self.cahandler.openssl_bin = "openssl_bin"
        self.cahandler.tmp_dir = "/tmp"
        self.cahandler.ca_pubs_file = "/tmp/capubs.pem"
        self.cahandler.cert_file = "/tmp/cert.pem"
        self.cahandler.config_dic = {"cert": "ra_cert.pem", "san_nodefault": True}
        result = [
            "openssl_bin",
            "cmp",
            "-cert",
            "ra_cert.pem",
            "-san_nodefault",
            "-csr",
            "/tmp/csr.pem",
            "-extracertsout",
            "/tmp/capubs.pem",
            "-certout",
            "/tmp/cert.pem",
            "-msg_timeout",
            "5",
            "-total_timeout",
            "10",
        ]
        self.assertEqual(result, self.cahandler._opensslcmd_build())

    @patch("tempfile.mkdtemp")
    @patch("acme2certifier.cahandlers.cmp_ca_handler.load_config")
    def test_061_config_load(self, mock_load_cfg, mock_mkdtemp):
        """test _config_load does not create a temporary directory"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"cmp_recipient": "foo"}
        mock_load_cfg.return_value = parser
        self.cahandler._config_load()
        self.assertFalse(mock_mkdtemp.called)
        self.assertFalse(self.cahandler.tmp_dir)
        self.assertFalse(self.cahandler.ca_pubs_file)
        self.assertFalse(self.cahandler.cert_file)

    @patch("tempfile.mkdtemp")
    @patch("acme2certifier.cahandlers.cmp_ca_handler.load_config")
    def test_062__enter__(self, mock_load_cfg, mock_mkdtemp):
        """test context without enrollment does not create a temporary directory"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"cmp_recipient": "foo"}
        mock_load_cfg.return_value = parser
        with self.cahandler as cahandler:
            cahandler.revoke("cert", "rev_reason", "rev_date")
        self.assertFalse(mock_mkdtemp.called)
        self.assertFalse(self.cahandler.tmp_dir)

    @patch("tempfile.mkdtemp")
    def test_063_tmp_dir_create(self, mock_mkdtemp):
        """test tmp_dir_create"""
        mock_mkdtemp.return_value = "/tmp/foo"
        self.cahandler._tmp_dir_create()
        self.assertEqual("/tmp/foo", self.cahandler.tmp_dir)
        self.assertEqual("/tmp/foo/capubs.pem", self.cahandler.ca_pubs_file)
        self.assertEqual("/tmp/foo/cert.pem", self.cahandler.cert_file)

    @patch("acme2certifier.cahandlers.cmp_ca_handler.CAhandler._tmp_dir_create")
    @patch("acme2certifier.cahandlers.cmp_ca_handler.CAhandler._certs_bundle")
    @patch("acme2certifier.cahandlers.cmp_ca_handler.CAhandler._tmp_dir_delete")
    @patch("subprocess.call")
    @patch("acme2certifier.cahandlers.cmp_ca_handler.CAhandler._opensslcmd_build")
    @patch("acme2certifier.cahandlers.cmp_ca_handler.CAhandler._file_save")
    def test_064_enroll(
        self, mock_save, mock_build, mock_call, mock_del, mock_bundle, mock_create
    ):
        """test enroll deletes tmp_dir if subprocess.call raises an exception"""
        self.cahandler.openssl_bin = "openssl_bin"
        mock_build.return_value = "opensslcmd"
        mock_call.side_effect = FileNotFoundError("openssl_bin")
        with self.assertRaises(FileNotFoundError):
            self.cahandler.enroll("csr")
        self.assertTrue(mock_create.called)
        self.assertTrue(mock_save.called)
        self.assertTrue(mock_call.called)
        self.assertTrue(mock_del.called)
        self.assertFalse(mock_bundle.called)

    @patch("subprocess.call")
    def test_065_enroll(self, mock_call):
        """test enroll removes the temporary directory it created"""
        self.cahandler.openssl_bin = "openssl_bin"
        mock_call.return_value = 25
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(
                ("Enrollment failed", None, None, None), self.cahandler.enroll("csr")
            )
        self.assertIn("ERROR:test_a2c:Enrollment failed with rcode: 25", lcm.output)
        self.assertTrue(self.cahandler.tmp_dir)
        self.assertFalse(os.path.exists(self.cahandler.tmp_dir))
        # the next enrollment must get a fresh directory, not the deleted one
        tmp_dir = self.cahandler.tmp_dir
        with self.assertLogs("test_a2c", level="INFO"):
            self.assertEqual(
                ("Enrollment failed", None, None, None), self.cahandler.enroll("csr")
            )
        self.assertNotEqual(tmp_dir, self.cahandler.tmp_dir)
        self.assertFalse(os.path.exists(self.cahandler.tmp_dir))

    @patch("shutil.rmtree")
    @patch("os.path.exists")
    def test_066_tmp_dir_delete(self, mock_exists, mock_remove):
        """test files_delete is a no-op when tmp_dir is unset"""
        self.cahandler._tmp_dir_delete()
        self.assertFalse(mock_exists.called)
        self.assertFalse(mock_remove.called)


if __name__ == "__main__":

    unittest.main()
