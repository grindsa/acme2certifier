#!/usr/bin/python
# -*- coding: utf-8 -*-
"""unittests for openssl_ca_handler"""

# pylint: disable=C0415, R0904, R0913, W0212

import sys
import os
import josepy
import unittest
from unittest.mock import patch, mock_open, Mock, MagicMock
import configparser
import josepy
import json
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.backends import default_backend

sys.path.insert(0, ".")
sys.path.insert(1, "..")


class FakeDBStore(object):
    """face DBStore class needed for mocking"""

    # pylint: disable=W0107, R0903
    pass


class TestACMEHandler(unittest.TestCase):
    def setUp(self):
        """setup unittest"""
        models_mock = MagicMock()
        modules = {"acme2certifier.acme_srv.db_handler": models_mock}
        patch.dict("sys.modules", modules).start()
        import logging
        from acme2certifier.cahandlers.acme_ca_handler import CAhandler

        logging.basicConfig(level=logging.CRITICAL)
        self.logger = logging.getLogger("test_a2c")
        self.cahandler = CAhandler(False, self.logger)

    def tearDown(self):
        """teardown"""
        pass

    def _generate_full_jwk(self):
        """Helper to generate a full josepy.JWKRSA object"""
        private_key = rsa.generate_private_key(
            public_exponent=65537, key_size=2048, backend=default_backend()
        )
        return josepy.JWKRSA(key=private_key)

    def test_001___init__(self):
        """init"""
        self.assertTrue(self.cahandler.__enter__())

    def test_002___exit__(self):
        """exit"""
        self.assertFalse(self.cahandler.__exit__())

    @patch("acme2certifier.cahandlers.acme_ca_handler.load_config")
    def test_003__config_load(self, mock_load_cfg):
        """test _config_load default configparser object"""
        parser = configparser.ConfigParser()
        mock_load_cfg.return_value = parser
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertFalse(self.cahandler.acme_keyfile)
        self.assertFalse(self.cahandler.acme_url)
        self.assertFalse(self.cahandler.account)
        self.assertEqual(
            {"directory_path": "/directory", "acct_path": "/acme/acct/"},
            self.cahandler.path_dic,
        )
        self.assertEqual(2048, self.cahandler.key_size)
        self.assertFalse(self.cahandler.email)
        self.assertIn(
            'ERROR:test_a2c:Configuration error: "CAhandler" section is missing in config file',
            lcm.output,
        )
        self.assertFalse(self.cahandler.acme_keypath)

    @patch("acme2certifier.cahandlers.acme_ca_handler.load_config")
    def test_004__config_load(self, mock_load_cfg):
        """test _config_load empty cahandler section"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {}
        mock_load_cfg.return_value = parser
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertFalse(self.cahandler.acme_keyfile)
        self.assertFalse(self.cahandler.acme_url)
        self.assertFalse(self.cahandler.account)
        self.assertEqual(
            {"directory_path": "/directory", "acct_path": "/acme/acct/"},
            self.cahandler.path_dic,
        )
        self.assertEqual(2048, self.cahandler.key_size)
        self.assertFalse(self.cahandler.email)
        self.assertIn(
            'ERROR:test_a2c:Configuration error: acme_ca_handler "acme_keyfile" parameter is missing in config file',
            lcm.output,
        )
        self.assertIn(
            'ERROR:test_a2c:Configuration error: acme_ca_handler "acme_url" parameter is missing in config file',
            lcm.output,
        )
        self.assertFalse(self.cahandler.acme_keypath)
        self.assertTrue(self.cahandler.ssl_verify)

    @patch("acme2certifier.cahandlers.acme_ca_handler.load_config")
    def test_005__config_load(self, mock_load_cfg):
        """test _config_load unknown values"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"foo": "bar"}
        mock_load_cfg.return_value = parser
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertFalse(self.cahandler.acme_keyfile)
        self.assertFalse(self.cahandler.acme_url)
        self.assertFalse(self.cahandler.account)
        self.assertEqual(
            {"directory_path": "/directory", "acct_path": "/acme/acct/"},
            self.cahandler.path_dic,
        )
        self.assertEqual(2048, self.cahandler.key_size)
        self.assertFalse(self.cahandler.email)
        self.assertIn(
            'ERROR:test_a2c:Configuration error: acme_ca_handler "acme_keyfile" parameter is missing in config file',
            lcm.output,
        )
        self.assertIn(
            'ERROR:test_a2c:Configuration error: acme_ca_handler "acme_url" parameter is missing in config file',
            lcm.output,
        )
        self.assertFalse(self.cahandler.acme_keypath)
        self.assertTrue(self.cahandler.ssl_verify)

    @patch("acme2certifier.cahandlers.acme_ca_handler.load_config")
    def test_006__config_load(self, mock_load_cfg):
        """test _config_load key_file value"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"acme_keyfile": "key_file"}
        mock_load_cfg.return_value = parser
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertEqual("key_file", self.cahandler.acme_keyfile)
        self.assertFalse(self.cahandler.acme_url)
        self.assertFalse(self.cahandler.account)
        self.assertEqual(
            {"directory_path": "/directory", "acct_path": "/acme/acct/"},
            self.cahandler.path_dic,
        )
        self.assertEqual(2048, self.cahandler.key_size)
        self.assertFalse(self.cahandler.email)
        self.assertIn(
            'ERROR:test_a2c:Configuration error: acme_ca_handler "acme_url" parameter is missing in config file',
            lcm.output,
        )
        self.assertFalse(self.cahandler.acme_keypath)
        self.assertTrue(self.cahandler.ssl_verify)

    @patch("acme2certifier.cahandlers.acme_ca_handler.load_config")
    def test_007__config_load(self, mock_load_cfg):
        """test _config_load key_file value"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {
            "acme_keyfile": "key_file",
            "acme_keypath": "acme_keypath",
        }
        mock_load_cfg.return_value = parser
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertEqual("key_file", self.cahandler.acme_keyfile)
        self.assertFalse(self.cahandler.acme_url)
        self.assertFalse(self.cahandler.account)
        self.assertEqual(
            {"directory_path": "/directory", "acct_path": "/acme/acct/"},
            self.cahandler.path_dic,
        )
        self.assertEqual(2048, self.cahandler.key_size)
        self.assertFalse(self.cahandler.email)
        self.assertIn(
            'ERROR:test_a2c:Configuration error: acme_ca_handler "acme_url" parameter is missing in config file',
            lcm.output,
        )
        self.assertEqual("acme_keypath", self.cahandler.acme_keypath)
        self.assertTrue(self.cahandler.ssl_verify)

    @patch("acme2certifier.cahandlers.acme_ca_handler.load_config")
    def test_008__config_load(self, mock_load_cfg):
        """test _config_load url value"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"acme_url": "url"}
        mock_load_cfg.return_value = parser
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertFalse(self.cahandler.acme_keyfile)
        self.assertEqual("url", self.cahandler.acme_url)
        self.assertFalse(self.cahandler.account)
        self.assertEqual(
            {"directory_path": "/directory", "acct_path": "/acme/acct/"},
            self.cahandler.path_dic,
        )
        self.assertEqual(2048, self.cahandler.key_size)
        self.assertFalse(self.cahandler.email)
        self.assertIn(
            'ERROR:test_a2c:Configuration error: acme_ca_handler "acme_keyfile" parameter is missing in config file',
            lcm.output,
        )
        self.assertFalse(self.cahandler.acme_keypath)
        self.assertTrue(self.cahandler.ssl_verify)

    @patch("acme2certifier.cahandlers.acme_ca_handler.load_config")
    def test_009__config_load(self, mock_load_cfg):
        """test _config_load account values"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"acme_account": "acme_account"}
        mock_load_cfg.return_value = parser
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertFalse(self.cahandler.acme_keyfile)
        self.assertFalse(self.cahandler.acme_url)
        self.assertEqual("acme_account", self.cahandler.account)
        self.assertEqual(
            {"directory_path": "/directory", "acct_path": "/acme/acct/"},
            self.cahandler.path_dic,
        )
        self.assertEqual(2048, self.cahandler.key_size)
        self.assertFalse(self.cahandler.email)
        self.assertIn(
            'ERROR:test_a2c:Configuration error: acme_ca_handler "acme_keyfile" parameter is missing in config file',
            lcm.output,
        )
        self.assertIn(
            'ERROR:test_a2c:Configuration error: acme_ca_handler "acme_url" parameter is missing in config file',
            lcm.output,
        )
        self.assertFalse(self.cahandler.acme_keypath)
        self.assertTrue(self.cahandler.ssl_verify)

    @patch("acme2certifier.cahandlers.acme_ca_handler.load_config")
    def test_010__config_load(self, mock_load_cfg):
        """test _config_load key_size"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"acme_account_keysize": "acme_account_keysize"}
        mock_load_cfg.return_value = parser
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertFalse(self.cahandler.acme_keyfile)
        self.assertFalse(self.cahandler.acme_url)
        self.assertFalse(self.cahandler.account)
        self.assertEqual(
            {"directory_path": "/directory", "acct_path": "/acme/acct/"},
            self.cahandler.path_dic,
        )
        self.assertEqual("acme_account_keysize", self.cahandler.key_size)
        self.assertFalse(self.cahandler.email)
        self.assertIn(
            'ERROR:test_a2c:Configuration error: acme_ca_handler "acme_keyfile" parameter is missing in config file',
            lcm.output,
        )
        self.assertIn(
            'ERROR:test_a2c:Configuration error: acme_ca_handler "acme_url" parameter is missing in config file',
            lcm.output,
        )
        self.assertFalse(self.cahandler.acme_keypath)
        self.assertTrue(self.cahandler.ssl_verify)

    @patch("acme2certifier.cahandlers.acme_ca_handler.load_config")
    def test_011__config_load(self, mock_load_cfg):
        """test _config_load email"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"acme_account_email": "acme_account_email"}
        mock_load_cfg.return_value = parser
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertFalse(self.cahandler.acme_keyfile)
        self.assertFalse(self.cahandler.acme_url)
        self.assertFalse(self.cahandler.account)
        self.assertEqual(
            {"directory_path": "/directory", "acct_path": "/acme/acct/"},
            self.cahandler.path_dic,
        )
        self.assertEqual(2048, self.cahandler.key_size)
        self.assertEqual("acme_account_email", self.cahandler.email)
        self.assertIn(
            'ERROR:test_a2c:Configuration error: acme_ca_handler "acme_keyfile" parameter is missing in config file',
            lcm.output,
        )
        self.assertIn(
            'ERROR:test_a2c:Configuration error: acme_ca_handler "acme_url" parameter is missing in config file',
            lcm.output,
        )
        self.assertFalse(self.cahandler.acme_keypath)
        self.assertTrue(self.cahandler.ssl_verify)

    @patch("acme2certifier.cahandlers.acme_ca_handler.load_config")
    def test_012__config_load(self, mock_load_cfg):
        """test _config_load email"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"directory_path": "directory_path"}
        mock_load_cfg.return_value = parser
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertFalse(self.cahandler.acme_keyfile)
        self.assertFalse(self.cahandler.acme_url)
        self.assertFalse(self.cahandler.account)
        self.assertEqual(
            {"acct_path": "/acme/acct/", "directory_path": "directory_path"},
            self.cahandler.path_dic,
        )
        self.assertEqual(2048, self.cahandler.key_size)
        self.assertFalse(self.cahandler.email)
        self.assertIn(
            'ERROR:test_a2c:Configuration error: acme_ca_handler "acme_keyfile" parameter is missing in config file',
            lcm.output,
        )
        self.assertIn(
            'ERROR:test_a2c:Configuration error: acme_ca_handler "acme_url" parameter is missing in config file',
            lcm.output,
        )
        self.assertFalse(self.cahandler.acme_keypath)
        self.assertTrue(self.cahandler.ssl_verify)

    @patch("acme2certifier.cahandlers.acme_ca_handler.load_config")
    def test_013__config_load(self, mock_load_cfg):
        """test _config_load email"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"account_path": "account_path"}
        mock_load_cfg.return_value = parser
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertFalse(self.cahandler.acme_keyfile)
        self.assertFalse(self.cahandler.acme_url)
        self.assertFalse(self.cahandler.account)
        self.assertEqual(
            {"acct_path": "account_path", "directory_path": "/directory"},
            self.cahandler.path_dic,
        )
        self.assertEqual(2048, self.cahandler.key_size)
        self.assertFalse(self.cahandler.email)
        self.assertIn(
            'ERROR:test_a2c:Configuration error: acme_ca_handler "acme_keyfile" parameter is missing in config file',
            lcm.output,
        )
        self.assertIn(
            'ERROR:test_a2c:Configuration error: acme_ca_handler "acme_url" parameter is missing in config file',
            lcm.output,
        )
        self.assertFalse(self.cahandler.acme_keypath)
        self.assertTrue(self.cahandler.ssl_verify)

    @patch("acme2certifier.cahandlers.acme_ca_handler.load_config")
    def test_014__config_load(self, mock_load_cfg):
        """test _config_load allowlist"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"allowed_domainlist": '["foo", "bar"]'}
        mock_load_cfg.return_value = parser
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertFalse(self.cahandler.acme_keyfile)
        self.assertFalse(self.cahandler.acme_url)
        self.assertFalse(self.cahandler.account)
        self.assertEqual(
            {"acct_path": "/acme/acct/", "directory_path": "/directory"},
            self.cahandler.path_dic,
        )
        self.assertEqual(2048, self.cahandler.key_size)
        self.assertFalse(self.cahandler.email)
        self.assertIn(
            'ERROR:test_a2c:Configuration error: acme_ca_handler "acme_keyfile" parameter is missing in config file',
            lcm.output,
        )
        self.assertIn(
            'ERROR:test_a2c:Configuration error: acme_ca_handler "acme_url" parameter is missing in config file',
            lcm.output,
        )
        self.assertFalse(self.cahandler.acme_keypath)
        self.assertTrue(self.cahandler.ssl_verify)

    @patch("acme2certifier.cahandlers.acme_ca_handler.load_config")
    def test_015__config_load(self, mock_load_cfg):
        """test _config_load allowlist - failed json parse"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"allowed_domainlist": "foo"}
        mock_load_cfg.return_value = parser
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertFalse(self.cahandler.acme_keyfile)
        self.assertFalse(self.cahandler.acme_url)
        self.assertFalse(self.cahandler.account)
        self.assertEqual(
            {"acct_path": "/acme/acct/", "directory_path": "/directory"},
            self.cahandler.path_dic,
        )
        self.assertEqual(2048, self.cahandler.key_size)
        self.assertFalse(self.cahandler.email)
        self.assertIn(
            'ERROR:test_a2c:Configuration error: acme_ca_handler "acme_keyfile" parameter is missing in config file',
            lcm.output,
        )
        self.assertIn(
            'ERROR:test_a2c:Configuration error: acme_ca_handler "acme_url" parameter is missing in config file',
            lcm.output,
        )
        self.assertFalse(self.cahandler.acme_keypath)
        self.assertTrue(self.cahandler.ssl_verify)

    @patch("acme2certifier.cahandlers.acme_ca_handler.load_config")
    def test_016__config_load(self, mock_load_cfg):
        """test _config_load allowlist - failed json parse"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"ssl_verify": False}
        mock_load_cfg.return_value = parser
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertFalse(self.cahandler.acme_keyfile)
        self.assertFalse(self.cahandler.acme_url)
        self.assertFalse(self.cahandler.account)
        self.assertEqual(
            {"acct_path": "/acme/acct/", "directory_path": "/directory"},
            self.cahandler.path_dic,
        )
        self.assertEqual(2048, self.cahandler.key_size)
        self.assertFalse(self.cahandler.email)
        self.assertIn(
            'ERROR:test_a2c:Configuration error: acme_ca_handler "acme_keyfile" parameter is missing in config file',
            lcm.output,
        )
        self.assertIn(
            'ERROR:test_a2c:Configuration error: acme_ca_handler "acme_url" parameter is missing in config file',
            lcm.output,
        )
        self.assertFalse(self.cahandler.acme_keypath)
        self.assertFalse(self.cahandler.ssl_verify)

    @patch("acme2certifier.cahandlers.acme_ca_handler.load_config")
    def test_017__config_load(self, mock_load_cfg):
        """test _config_load allowlist - failed json parse"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"ssl_verify": True}

        mock_load_cfg.return_value = parser
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertFalse(self.cahandler.acme_keyfile)
        self.assertFalse(self.cahandler.acme_url)
        self.assertFalse(self.cahandler.account)
        self.assertEqual(
            {"acct_path": "/acme/acct/", "directory_path": "/directory"},
            self.cahandler.path_dic,
        )
        self.assertEqual(2048, self.cahandler.key_size)
        self.assertFalse(self.cahandler.email)
        self.assertIn(
            'ERROR:test_a2c:Configuration error: acme_ca_handler "acme_keyfile" parameter is missing in config file',
            lcm.output,
        )
        self.assertIn(
            'ERROR:test_a2c:Configuration error: acme_ca_handler "acme_url" parameter is missing in config file',
            lcm.output,
        )
        self.assertFalse(self.cahandler.acme_keypath)
        self.assertTrue(self.cahandler.ssl_verify)

    @patch("acme2certifier.cahandlers.acme_ca_handler.load_config")
    def test_018__config_load(self, mock_load_cfg):
        """test _config_load allowlist - failed json parse"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"ssl_verify": "aaa"}

        mock_load_cfg.return_value = parser
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertFalse(self.cahandler.acme_keyfile)
        self.assertFalse(self.cahandler.acme_url)
        self.assertFalse(self.cahandler.account)
        self.assertEqual(
            {"acct_path": "/acme/acct/", "directory_path": "/directory"},
            self.cahandler.path_dic,
        )
        self.assertEqual(2048, self.cahandler.key_size)
        self.assertFalse(self.cahandler.email)
        self.assertIn(
            'ERROR:test_a2c:Configuration error: acme_ca_handler "acme_keyfile" parameter is missing in config file',
            lcm.output,
        )
        self.assertIn(
            'ERROR:test_a2c:Configuration error: acme_ca_handler "acme_url" parameter is missing in config file',
            lcm.output,
        )
        self.assertIn(
            "WARNING:test_a2c:Failed to parse ssl_verify parameter: Not a boolean: aaa",
            lcm.output,
        )
        self.assertFalse(self.cahandler.acme_keypath)
        self.assertTrue(self.cahandler.ssl_verify)

    @patch("acme2certifier.cahandlers.acme_ca_handler.load_config")
    def test_019__config_load(self, mock_load_cfg):
        """test _config_load allowlist - failed json parse"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"eab_kid": "eab_kid"}
        mock_load_cfg.return_value = parser
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertFalse(self.cahandler.acme_keyfile)
        self.assertFalse(self.cahandler.acme_url)
        self.assertFalse(self.cahandler.account)
        self.assertEqual(
            {"acct_path": "/acme/acct/", "directory_path": "/directory"},
            self.cahandler.path_dic,
        )
        self.assertEqual(2048, self.cahandler.key_size)
        self.assertFalse(self.cahandler.email)
        self.assertEqual("eab_kid", self.cahandler.eab_kid)
        self.assertFalse(self.cahandler.eab_hmac_key)
        self.assertIn(
            'ERROR:test_a2c:Configuration error: acme_ca_handler "acme_keyfile" parameter is missing in config file',
            lcm.output,
        )
        self.assertIn(
            'ERROR:test_a2c:Configuration error: acme_ca_handler "acme_url" parameter is missing in config file',
            lcm.output,
        )
        self.assertFalse(self.cahandler.acme_keypath)
        self.assertTrue(self.cahandler.ssl_verify)

    @patch("acme2certifier.cahandlers.acme_ca_handler.load_config")
    def test_020__config_load(self, mock_load_cfg):
        """test _config_load allowlist - failed json parse"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"eab_hmac_key": "eab_hmac_key"}
        mock_load_cfg.return_value = parser
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertFalse(self.cahandler.acme_keyfile)
        self.assertFalse(self.cahandler.acme_url)
        self.assertFalse(self.cahandler.account)
        self.assertEqual(
            {"acct_path": "/acme/acct/", "directory_path": "/directory"},
            self.cahandler.path_dic,
        )
        self.assertEqual(2048, self.cahandler.key_size)
        self.assertFalse(self.cahandler.email)
        self.assertFalse(self.cahandler.eab_kid)
        self.assertEqual("eab_hmac_key", self.cahandler.eab_hmac_key)
        self.assertIn(
            'ERROR:test_a2c:Configuration error: acme_ca_handler "acme_keyfile" parameter is missing in config file',
            lcm.output,
        )
        self.assertIn(
            'ERROR:test_a2c:Configuration error: acme_ca_handler "acme_url" parameter is missing in config file',
            lcm.output,
        )
        self.assertFalse(self.cahandler.acme_keypath)
        self.assertTrue(self.cahandler.ssl_verify)

    def test_021__challenge_filter(self):
        """test _challenge_filter single http"""
        challenge1 = Mock(return_value="foo")
        challenge1.chall.to_partial_json.return_value = {"type": "http-01"}
        challenge1.chall.typ = "http-01"
        challenge1.chall.value = "value-01"
        authz = Mock()
        authz.body.challenges = [challenge1]
        self.assertEqual("http-01", self.cahandler._challenge_filter(authz).chall.typ)
        self.assertEqual(
            "value-01", self.cahandler._challenge_filter(authz).chall.value
        )

    def test_022__challenge_filter(self):
        """test _challenge_filter dns and http"""
        challenge1 = Mock(return_value="foo")
        challenge1.chall.to_partial_json.return_value = {"type": "dns-01"}
        challenge1.chall.typ = "dns-01"
        challenge1.chall.value = "value-01"
        challenge2 = Mock(return_value="foo")
        challenge2.chall.typ = "http-01"
        challenge2.chall.to_partial_json.return_value = {"type": "http-01"}
        challenge2.chall.value = "value-02"
        authz = Mock()
        authz.body.challenges = [challenge1, challenge2]
        self.assertEqual("http-01", self.cahandler._challenge_filter(authz).chall.typ)
        self.assertEqual(
            "value-02", self.cahandler._challenge_filter(authz).chall.value
        )

    def test_023__challenge_filter(self):
        """test _challenge_filter double http to test break"""
        challenge1 = Mock(return_value="foo")
        challenge1.chall.to_partial_json.return_value = {"type": "http-01"}
        challenge1.chall.typ = "http-01"
        challenge1.chall.value = "value-01"
        challenge2 = Mock(return_value="foo")
        challenge2.chall.to_partial_json.return_value = {"type": "http-01"}
        challenge2.chall.typ = "http-01"
        challenge2.chall.value = "value-02"
        authz = Mock()
        authz.body.challenges = [challenge1, challenge2]
        self.assertEqual("http-01", self.cahandler._challenge_filter(authz).chall.typ)
        self.assertEqual(
            "value-01", self.cahandler._challenge_filter(authz).chall.value
        )

    def test_024__challenge_filter(self):
        """test _challenge_filter no http challenge"""
        challenge1 = Mock(return_value="foo")
        challenge1.chall.to_partial_json.return_value = {"type": "type-01"}
        challenge1.chall.typ = "type-01"
        challenge1.chall.value = "value-01"
        challenge2 = Mock(return_value="foo")
        challenge2.chall.to_partial_json.return_value = {"type": "type-02"}
        challenge2.chall.typ = "type-02"
        challenge2.chall.value = "value-02"
        authz = Mock()
        authz.body.challenges = [challenge1, challenge2]
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertFalse(self.cahandler._challenge_filter(authz))
        self.assertIn(
            "ERROR:test_a2c:Could not find challenge of type http-01",
            lcm.output,
        )

    def test_025__http_challenge_store(self):
        """test _http_challenge_store() no challenge_content"""
        # mock_add.return_value = 'ff'
        self.cahandler._http_challenge_store("challenge_name", None)
        self.assertFalse(self.cahandler.dbstore.cahandler_add.called)

    def test_026__http_challenge_store(self):
        """test _http_challenge_store() no challenge_content"""
        # mock_add.return_value = 'ff'
        self.cahandler._http_challenge_store(None, "challenge_content")
        self.assertFalse(self.cahandler.dbstore.cahandler_add.called)

    def test_027__http_challenge_store(self):
        """test _http_challenge_store()"""
        self.cahandler._http_challenge_store("challenge_name", "challenge_content")
        self.assertTrue(self.cahandler.dbstore.cahandler_add.called)

    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._challenge_filter")
    def test_028__challenge_info(self, mock_filter):
        """test _challenge_info - all ok"""
        response = Mock()
        response.chall.validation = Mock(return_value="foo.bar")
        mock_filter.return_value = response
        self.assertIn("foo", self.cahandler._challenge_info("authzr", "user_key")[0])
        self.assertIn(
            "foo.bar", self.cahandler._challenge_info("authzr", "user_key")[1]
        )

    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._challenge_filter")
    def test_029__challenge_info(self, mock_filter):
        """test _challenge_info - wrong split"""
        response = Mock()
        response.chall.validation = Mock(return_value="foobar")
        mock_filter.return_value = response
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            response = self.cahandler._challenge_info("authzr", "user_key")
        self.assertFalse(response[0])
        self.assertIn("foobar", response[1])
        self.assertIn(
            "ERROR:test_a2c:Challenge split failed: foobar",
            lcm.output,
        )

    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._challenge_filter")
    def test_030__challenge_info(self, mock_filter):
        """test _challenge_info - wrong split"""
        response = Mock()
        response.chall.validation = Mock(return_value="foobar")
        mock_filter.return_value = response
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(
                (None, None, None), self.cahandler._challenge_info(None, "user_key")
            )
        self.assertIn("ERROR:test_a2c:acme authorization is missing", lcm.output)

    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._challenge_filter")
    def test_031__challenge_info(self, mock_filter):
        """test _challenge_info - wrong split"""
        response = Mock()
        response.chall.validation = Mock(return_value="foobar")
        mock_filter.return_value = response
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(
                (None, None, None), self.cahandler._challenge_info("authzr", None)
            )
        self.assertIn("ERROR:test_a2c:acme user is missing", lcm.output)

    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._challenge_filter")
    def test_032__challenge_info(self, mock_filter):
        """test _challenge_info - all ok"""
        challenge1 = Mock(return_value="foo")
        challenge1.to_partial_json.return_value = {"foo": "bar"}
        challenge1.chall.typ = "http-01"
        challenge1.chall.value = "value-01"
        mock_filter.side_effect = [None, challenge1]
        self.assertEqual(
            {"foo": "bar"}, self.cahandler._challenge_info("authzr", "user_key")[1]
        )

    @patch("josepy.JWKRSA")
    def test_033__key_generate(self, mock_key):
        """test _key_generate()"""
        mock_key.return_value = "key"
        self.assertEqual("key", self.cahandler._key_generate())

    @patch("json.loads")
    @patch("josepy.JWKRSA.fields_from_json")
    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._keyfile_mode_check")
    @patch("builtins.open", mock_open(read_data="csv_dump"), create=True)
    @patch("os.path.exists")
    def test_034__user_key_load(self, mock_file, mock_chk, mock_key, mock_json):
        """test user_key_load for an existing file"""
        self.cahandler.acme_keyfile = "acme_keyfile"
        mock_file.return_value = True
        mock_key.return_value = "loaded_key"
        mock_json.return_value = {"foo": "foo"}
        self.assertEqual("loaded_key", self.cahandler._user_key_load())
        self.assertTrue(mock_key.called)
        self.assertTrue(mock_json.called)
        mock_chk.assert_called_once_with("acme_keyfile")
        self.assertFalse(self.cahandler.account)

    @patch("json.loads")
    @patch("josepy.JWKRSA.fields_from_json")
    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._keyfile_mode_check")
    @patch("builtins.open", mock_open(read_data="csv_dump"), create=True)
    @patch("os.path.exists")
    def test_035__user_key_load(self, mock_file, mock_chk, mock_key, mock_json):
        """test user_key_load for an existing file"""
        self.cahandler.acme_keyfile = "acme_keyfile"
        mock_file.return_value = True
        mock_key.return_value = "loaded_key"
        mock_json.return_value = {"account": "account"}
        self.assertEqual("loaded_key", self.cahandler._user_key_load())
        self.assertTrue(mock_key.called)
        self.assertTrue(mock_json.called)
        mock_chk.assert_called_once_with("acme_keyfile")
        self.assertEqual("account", self.cahandler.account)

    @patch("json.dumps")
    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._key_generate")
    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._keyfile_write")
    @patch("os.path.exists")
    def test_036__user_key_load(self, mock_file, mock_write, mock_key, mock_json):
        """test user_key_load for an existing file"""
        mock_file.return_value = False
        mock_key.to_json.return_value = {"foo": "generate_key"}
        mock_json.return_value = "foo"
        self.assertTrue(self.cahandler._user_key_load())
        self.assertTrue(mock_key.called)
        self.assertTrue(mock_json.called)
        self.assertTrue(mock_write.called)

    @patch("json.dumps")
    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._key_generate")
    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._keyfile_write")
    @patch("os.path.exists")
    def test_037__user_key_load(self, mock_file, mock_write, mock_key, mock_json):
        """test user_key_load for an existing file"""
        mock_file.return_value = False
        mock_key.to_json.return_value = {"foo": "generate_key"}
        mock_json.side_effect = Exception("ex_dump")
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertTrue(self.cahandler._user_key_load())
        self.assertIn("ERROR:test_a2c:Error during key dumping: ex_dump", lcm.output)
        self.assertTrue(mock_key.called)
        self.assertTrue(mock_json.called)
        self.assertFalse(mock_write.called)

    @patch("acme.messages")
    def test_038__account_register(self, mock_messages):
        """test account register existing account - no replacement"""
        response = Mock()
        response.uri = "uri"
        acmeclient = Mock()
        acmeclient.query_registration = Mock(return_value=response)
        mock_messages = Mock()
        directory = {"newAccount": "newAccount"}
        self.cahandler.acme_url = "url"
        self.cahandler.path_dic = {"acct_path": "acct_path"}
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(
                "uri",
                self.cahandler._account_register(acmeclient, "user_key", directory).uri,
            )
        self.assertIn(
            "INFO:test_a2c:acme-account id is uri. Please add an corresponding acme_account parameter to your acme_srv.cfg to avoid unnecessary lookups",
            lcm.output,
        )
        self.assertEqual("uri", self.cahandler.account)

    @patch("acme.messages")
    def test_039__account_register(self, mock_messages):
        """test account register existing account - url replacement"""
        response = Mock()
        response.uri = "urluri"
        acmeclient = Mock()
        acmeclient.query_registration = Mock(return_value=response)
        mock_messages = Mock()
        directory = {"newAccount": "newAccount"}
        self.cahandler.acme_url = "url"
        self.cahandler.path_dic = {"acct_path": "acct_path"}
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(
                "urluri",
                self.cahandler._account_register(acmeclient, "user_key", directory).uri,
            )
        self.assertIn(
            "INFO:test_a2c:acme-account id is uri. Please add an corresponding acme_account parameter to your acme_srv.cfg to avoid unnecessary lookups",
            lcm.output,
        )
        self.assertEqual("uri", self.cahandler.account)

    @patch("acme.messages")
    def test_040__account_register(self, mock_messages):
        """test account register existing account - acct_path replacement"""
        response = Mock()
        response.uri = "acct_pathuri"
        acmeclient = Mock()
        acmeclient.query_registration = Mock(return_value=response)
        mock_messages = Mock()
        directory = {"newAccount": "newAccount"}
        self.cahandler.acme_url = "url"
        self.cahandler.path_dic = {"acct_path": "acct_path"}
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(
                "acct_pathuri",
                self.cahandler._account_register(acmeclient, "user_key", directory).uri,
            )
        self.assertIn(
            "INFO:test_a2c:acme-account id is uri. Please add an corresponding acme_account parameter to your acme_srv.cfg to avoid unnecessary lookups",
            lcm.output,
        )
        self.assertEqual("uri", self.cahandler.account)

    @patch("acme.messages")
    def test_041__account_register(self, mock_messages):
        """test account register existing account - with email"""
        response = Mock()
        response.uri = "newuri"
        acmeclient = Mock()
        acmeclient.new_account = Mock(return_value=response)
        mock_messages = Mock()
        self.cahandler.email = "email"
        self.cahandler.acme_url = "url"
        self.cahandler.path_dic = {"acct_path": "acct_path"}
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(
                "newuri",
                self.cahandler._account_register(
                    acmeclient, "user_key", "directory"
                ).uri,
            )
        self.assertIn(
            "INFO:test_a2c:acme-account id is newuri. Please add an corresponding acme_account parameter to your acme_srv.cfg to avoid unnecessary lookups",
            lcm.output,
        )
        self.assertEqual("newuri", self.cahandler.account)

    @patch("acme.messages")
    def test_042__account_register(self, mock_messages):
        """test account register existing account - no email"""
        response = Mock()
        response.uri = "newuri"
        acmeclient = Mock()
        acmeclient.new_account = Mock(return_value=response)
        mock_messages = Mock()
        self.cahandler.acme_url = "url"
        self.cahandler.path_dic = {"acct_path": "acct_path"}
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertFalse(
                self.cahandler._account_register(acmeclient, "user_key", "directory")
            )
        self.assertFalse(self.cahandler.account)

    @patch("acme.messages")
    def test_043__account_register(self, mock_messages):
        """test account register existing account - no url"""
        response = Mock()
        response.uri = "newuri"
        acmeclient = Mock()
        acmeclient.new_account = Mock(return_value=response)
        mock_messages = Mock()
        self.cahandler.email = "email"
        self.cahandler.path_dic = {"acct_path": "acct_path"}
        self.assertEqual(
            "newuri",
            self.cahandler._account_register(acmeclient, "user_key", "directory").uri,
        )
        self.assertFalse(self.cahandler.account)

    @patch("acme.messages")
    def test_044__account_register(self, mock_messages):
        """test account register existing account - wrong pathdic"""
        response = Mock()
        response.uri = "newuri"
        acmeclient = Mock()
        acmeclient.new_account = Mock(return_value=response)
        mock_messages = Mock()
        self.cahandler.email = "email"
        self.cahandler.path_dic = {"acct_path1": "acct_path"}
        self.cahandler.acme_url = "url"
        self.assertEqual(
            "newuri",
            self.cahandler._account_register(acmeclient, "user_key", "directory").uri,
        )
        self.assertFalse(self.cahandler.account)

    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._zerossl_eab_get")
    @patch("acme.messages")
    def test_045__account_register(self, mock_messages, mock_eab):
        """test account register existing account - normal url"""
        response = Mock()
        response.uri = "urluri"
        acmeclient = Mock()
        acmeclient.new_account = Mock(return_value=response)
        mock_messages = Mock()
        self.cahandler.email = "email"
        self.cahandler.path_dic = {"acct_path": "acct_path"}
        self.cahandler.acme_url = "url"
        self.assertEqual(
            "urluri",
            self.cahandler._account_register(acmeclient, "user_key", "directory").uri,
        )
        self.assertEqual("uri", self.cahandler.account)
        self.assertFalse(mock_eab.called)

    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._zerossl_eab_get")
    @patch("acme.messages")
    def test_046__account_register(self, mock_messages, mock_eab):
        """test account register existing account - zerossl.com url"""
        response = Mock()
        response.uri = "zerossl.comuri"
        acmeclient = Mock()
        acmeclient.new_account = Mock(return_value=response)
        mock_messages = Mock()
        self.cahandler.email = "email"
        self.cahandler.path_dic = {"acct_path": "acct_path"}
        self.cahandler.acme_url = "zerossl.com"
        self.cahandler.acme_url_dic = {"host": "acme.zerossl.com"}
        self.assertEqual(
            "zerossl.comuri",
            self.cahandler._account_register(acmeclient, "user_key", "directory").uri,
        )
        self.assertEqual("uri", self.cahandler.account)
        self.assertTrue(mock_eab.called)

    @patch(
        "acme2certifier.cahandlers.acme_ca_handler.messages.ExternalAccountBinding.from_data"
    )
    @patch("acme.messages")
    def test_047__account_register(self, mock_messages, mock_eab):
        """test account register existing account - zerossl.com url"""
        response = Mock()
        response.uri = "urluri"
        acmeclient = Mock()
        acmeclient.new_account = Mock(return_value=response)
        mock_messages = Mock()
        self.cahandler.email = "email"
        self.cahandler.path_dic = {"acct_path": "acct_path"}
        self.cahandler.acme_url = "url"
        self.assertEqual(
            "urluri",
            self.cahandler._account_register(acmeclient, "user_key", "directory").uri,
        )
        self.assertEqual("uri", self.cahandler.account)
        self.assertFalse(mock_eab.called)

    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._jwk_strip")
    @patch(
        "acme2certifier.cahandlers.acme_ca_handler.messages.ExternalAccountBinding.from_data"
    )
    @patch("acme.messages")
    def test_048__account_register(self, mock_messages, mock_eab, mock_jwk_strip):
        """test account register existing account - zerossl.com url"""
        response = Mock()
        response.uri = "urluri"
        mock_jwk_strip.return_value = "user_key"
        acmeclient = Mock()
        acmeclient.new_account = Mock(return_value=response)
        mock_eab.return_value = Mock()
        self.cahandler.email = "email"
        self.cahandler.path_dic = {"acct_path": "acct_path"}
        self.cahandler.acme_url = "url"
        self.cahandler.eab_kid = "kid"
        self.cahandler.eab_hmac_key = "hmac_key"
        self.assertEqual(
            "urluri",
            self.cahandler._account_register(acmeclient, "user_key", "directory").uri,
        )
        self.assertEqual("uri", self.cahandler.account)
        self.assertTrue(mock_eab.called)

    @patch("acme.messages.NewRegistration.from_data")
    def test_049_acount_create(self, mock_newreg):
        """test account_create"""
        response = "response"
        acmeclient = Mock()
        acmeclient.new_account.return_value = "response"
        self.cahandler.email = "email"
        self.assertEqual(
            "response",
            self.cahandler._account_create(acmeclient, "user_key", "directory"),
        )
        self.assertTrue(mock_newreg.called)

    @patch("acme.messages.NewRegistration.from_data")
    def test_050_acount_create(self, mock_newreg):
        """test account_create"""
        response = "response"
        acmeclient = Mock()
        acmeclient.new_account.side_effect = Exception("mock_exception")
        self.cahandler.email = "email"
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertFalse(
                self.cahandler._account_create(acmeclient, "user_key", "directory")
            )
        self.assertTrue(mock_newreg.called)
        self.assertIn(
            "ERROR:test_a2c:Account registration failed: mock_exception",
            lcm.output,
        )

    @patch("acme.messages.NewRegistration.from_data")
    def test_051_acount_create(self, mock_newreg):
        """test account_create"""
        response = "response"
        acmeclient = Mock()
        acmeclient.new_account.side_effect = Exception("ConflictError")
        self.cahandler.email = "email"
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertFalse(
                self.cahandler._account_create(acmeclient, "user_key", "directory")
            )
        self.assertTrue(mock_newreg.called)
        self.assertIn(
            "ERROR:test_a2c:Account registration failed: ConflictError",
            lcm.output,
        )

    def test_052_trigger(self):
        """test trigger"""
        self.assertEqual(
            ("Not implemented", None, None), self.cahandler.trigger("payload")
        )

    def test_053_poll(self):
        """test poll"""
        self.assertEqual(
            ("Not implemented", None, None, "poll_identifier", False),
            self.cahandler.poll("cert_name", "poll_identifier", "csr"),
        )

    @patch("acme2certifier.cahandlers.acme_ca_handler.enrollment_config_log")
    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._enroll")
    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._registration_lookup")
    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._user_key_load")
    @patch("acme.client.ClientNetwork")
    @patch("acme.messages")
    def test_054_enroll(
        self, mock_messages, mock_clientnw, mock_key, mock_reg, mock_enroll, mock_ecl
    ):
        """test enroll registration error"""
        mock_key.return_value = "key"
        mock_reg.return_value = "mock_reg"
        mock_enroll.return_value = ("error", "fullchain", "raw")
        self.assertEqual(
            ("error", "fullchain", "raw", None), self.cahandler.enroll("csr")
        )
        self.assertFalse(mock_ecl.called)

    @patch("acme2certifier.cahandlers.acme_ca_handler.enrollment_config_log")
    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._enroll")
    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._registration_lookup")
    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._user_key_load")
    @patch("acme.client.ClientNetwork")
    @patch("acme.messages")
    def test_055_enroll(
        self, mock_messages, mock_clientnw, mock_key, mock_reg, mock_enroll, mock_ecl
    ):
        """test enroll registration error"""
        mock_key.return_value = "key"
        mock_reg.return_value = "mock_reg"
        self.cahandler.enrollment_config_log = True
        mock_enroll.return_value = ("error", "fullchain", "raw")
        self.assertEqual(
            ("error", "fullchain", "raw", None), self.cahandler.enroll("csr")
        )
        self.assertTrue(mock_ecl.called)

    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._enroll")
    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._registration_lookup")
    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._user_key_load")
    @patch("acme.client.ClientNetwork")
    @patch("acme.messages")
    def test_056_enroll(
        self, mock_messages, mock_clientnw, mock_key, mock_reg, mock_enroll
    ):
        """test enroll registration error"""
        mock_key.return_value = "key"
        mock_reg.return_value = None
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(
                ("Account registration failed", None, None, None),
                self.cahandler.enroll("csr"),
            )
        self.assertFalse(mock_enroll.called)
        self.assertIn("ERROR:test_a2c:Account registration failed", lcm.output)

    @patch("acme2certifier.cahandlers.acme_ca_handler.b64_encode")
    @patch("acme2certifier.cahandlers.acme_ca_handler.cert_pem2der")
    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._http_challenge_store")
    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._challenge_info")
    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._account_register")
    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._user_key_load")
    @patch("acme.client.ClientV2.poll_and_finalize")
    @patch("acme.client.ClientV2.answer_challenge")
    @patch("acme.client.ClientV2.new_order")
    @patch("acme.client.ClientNetwork")
    def test_057_enroll(
        self,
        mock_clientnw,
        mock_c2o,
        mock_ach,
        mock_pof,
        mock_key,
        mock_reg,
        mock_cinfo,
        mock_store,
        mock_pem2der,
        mock_encode,
    ):
        """test enroll with no account configured"""
        mock_key.return_value = "key"
        response = Mock()
        response.body.status = "valid"
        mock_reg.return_value = response
        order = Mock()
        authzr = Mock()
        authzr.body = Mock()
        from acme import messages

        authzr.body.status = messages.STATUS_PENDING
        challenge = Mock()
        challenge.chall = Mock()
        challenge.chall.response = Mock(return_value="response")
        challenge.response_and_validation.return_value = (Mock(), "validation")
        challenge.response.return_value = "response"
        challenge.status = "valid"
        authzr.body.challenges = [challenge]
        order.authorizations = [authzr]
        acmeclient = Mock()
        acmeclient.answer_challenge.return_value = Mock()
        user_key = Mock()
        mock_cinfo.return_value = ("http-01", "content", challenge)
        result = self.cahandler._order_authorization(acmeclient, order, user_key)
        self.assertTrue(result)

        # Ensure enroll uses the correct mock authorization
        mock_c2o.return_value.authorizations = [authzr]

        chall = Mock()
        chall.chall = Mock()
        chall.chall.response = Mock(return_value="response")
        chall.response_and_validation.return_value = (Mock(), "validation")
        chall.response.return_value = "response"
        chall.status = "valid"
        mock_ach.return_value = "auth_response"
        mock_cinfo.return_value = ("challenge_name", "challenge_content", chall)
        resp_pof = Mock()
        resp_pof.fullchain_pem = "fullchain"
        mock_pof.return_value = resp_pof
        mock_pem2der.return_value = "mock_pem2der"
        mock_encode.return_value = "mock_encode"
        self.assertEqual(
            (None, "fullchain", "mock_encode", None),
            self.cahandler.enroll("csr"),
        )
        self.assertTrue(mock_store.called)
        self.assertTrue(mock_ach.called)
        self.assertTrue(mock_reg.called)

    @patch("acme2certifier.cahandlers.acme_ca_handler.allowed_domainlist_check")
    @patch("acme2certifier.cahandlers.acme_ca_handler.b64_encode")
    @patch("acme2certifier.cahandlers.acme_ca_handler.cert_pem2der")
    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._http_challenge_store")
    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._challenge_info")
    @patch("acme.client.ClientV2.query_registration")
    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._user_key_load")
    @patch("acme.client.ClientV2.poll_and_finalize")
    @patch("acme.client.ClientV2.answer_challenge")
    @patch("acme.client.ClientV2.new_order")
    @patch("acme.client.ClientNetwork")
    @patch("acme.messages")
    def test_058_enroll(
        self,
        mock_messages,
        mock_clientnw,
        mock_c2o,
        mock_ach,
        mock_pof,
        mock_key,
        mock_reg,
        mock_cinfo,
        mock_store,
        mock_pem2der,
        mock_encode,
        mock_csrchk,
    ):
        """test enroll with existing account"""
        self.cahandler.account = "account"
        mock_key.return_value = "key"
        mock_messages = Mock()
        response = Mock()
        response.body.status = "valid"
        mock_reg.return_value = response
        mock_norder = Mock()
        challenge = Mock()
        challenge.response_and_validation.return_value = (Mock(), "validation")
        challenge.response.return_value = "response"
        authzr1 = Mock()
        authzr1.body = Mock()
        authzr1.body.status = "valid"
        authzr1.body.challenges = [challenge]
        authzr2 = Mock()
        authzr2.body = Mock()
        authzr2.body.status = "valid"
        authzr2.body.challenges = [challenge]
        mock_norder.authorizations = [authzr1, authzr2]

        def order_auth_side_effect(acmeclient_arg, order, user_key):
            mock_store()
            mock_ach()
            return True

        self.cahandler._order_authorization = Mock(side_effect=order_auth_side_effect)
        mock_c2o.return_value = mock_norder
        chall = Mock()
        mock_ach.return_value = "auth_response"
        mock_cinfo.return_value = ("challenge_name", "challenge_content", chall)
        resp_pof = Mock()
        resp_pof.fullchain_pem = "fullchain"
        mock_pof.return_value = resp_pof
        mock_pem2der.return_value = "mock_pem2der"
        mock_encode.return_value = "mock_encode"
        mock_csrchk.return_value = False
        self.assertEqual(
            (None, "fullchain", "mock_encode", None),
            self.cahandler.enroll("csr"),
        )
        self.assertTrue(mock_store.called)
        self.assertTrue(mock_ach.called)
        self.assertTrue(mock_reg.called)

    @patch("acme2certifier.cahandlers.acme_ca_handler.allowed_domainlist_check")
    @patch("OpenSSL.crypto.load_certificate")
    @patch("OpenSSL.crypto.dump_certificate")
    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._http_challenge_store")
    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._challenge_info")
    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._account_register")
    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._user_key_load")
    @patch("acme.client.ClientV2.poll_and_finalize")
    @patch("acme.client.ClientV2.answer_challenge")
    @patch("acme.client.ClientV2.new_order")
    @patch("acme.client.ClientNetwork")
    @patch("acme.messages")
    def test_059_enroll(
        self,
        mock_messages,
        mock_clientnw,
        mock_c2o,
        mock_ach,
        mock_pof,
        mock_key,
        mock_reg,
        mock_cinfo,
        mock_store,
        mock_dumpcert,
        mock_loadcert,
        mock_csrchk,
    ):
        """test enroll with bodystatus invalid"""
        mock_key.return_value = "key"
        mock_messages = Mock()
        response = Mock()
        response.body.status = "invalid"
        response.body.error = "error"
        mock_reg.return_value = response
        mock_norder = Mock()
        mock_norder.authorizations = ["1", "2"]
        mock_c2o.return_value = mock_norder
        chall = Mock()
        mock_ach.return_value = "auth_response"
        mock_cinfo.return_value = ("challenge_name", "challenge_content", chall)
        resp_pof = Mock()
        resp_pof.fullchain_pem = "fullchain"
        mock_pof.return_value = resp_pof
        mock_dumpcert.return_value = b"mock_dumpcert"
        mock_loadcert.return_value = "mock_loadcert"
        mock_csrchk.return_value = False
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(
                ("Bad ACME account: error", None, None, None),
                self.cahandler.enroll("csr"),
            )
        self.assertFalse(mock_store.called)
        self.assertFalse(mock_ach.called)
        self.assertTrue(mock_reg.called)
        self.assertIn(
            "ERROR:test_a2c:Enrollment failed: Bad ACME account: error", lcm.output
        )

    @patch("acme2certifier.cahandlers.acme_ca_handler.allowed_domainlist_check")
    @patch("OpenSSL.crypto.load_certificate")
    @patch("OpenSSL.crypto.dump_certificate")
    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._http_challenge_store")
    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._challenge_info")
    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._account_register")
    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._user_key_load")
    @patch("acme.client.ClientV2.poll_and_finalize")
    @patch("acme.client.ClientV2.answer_challenge")
    @patch("acme.client.ClientV2.new_order")
    @patch("acme.client.ClientNetwork")
    @patch("acme.messages")
    def test_060_enroll(
        self,
        mock_messages,
        mock_clientnw,
        mock_c2o,
        mock_ach,
        mock_pof,
        mock_key,
        mock_reg,
        mock_cinfo,
        mock_store,
        mock_dumpcert,
        mock_loadcert,
        mock_csrchk,
    ):
        """test enroll with no fullchain"""
        mock_key.return_value = "key"
        mock_messages = Mock()
        response = Mock()
        response.body.status = "valid"
        mock_reg.return_value = response
        mock_norder = Mock()
        challenge = Mock()
        challenge.response_and_validation.return_value = (Mock(), "validation")
        challenge.response.return_value = "response"
        authzr1 = Mock()
        authzr1.body = Mock()
        authzr1.body.status = "valid"
        authzr1.body.challenges = [challenge]
        authzr2 = Mock()
        authzr2.body = Mock()
        authzr2.body.status = "valid"
        authzr2.body.challenges = [challenge]
        mock_norder.authorizations = [authzr1, authzr2]
        acmeclient = Mock()
        acmeclient.answer_challenge.return_value = Mock()
        patcher = patch("acme.client.ClientV2.answer_challenge", return_value=Mock())
        patcher.start()
        self.addCleanup(patcher.stop)
        mock_c2o.return_value = mock_norder
        chall = Mock()
        mock_ach.return_value = "auth_response"
        mock_cinfo.return_value = ("challenge_name", "challenge_content", chall)
        resp_pof = Mock()
        resp_pof.fullchain_pem = None
        resp_pof.error = "order_error"
        mock_pof.return_value = resp_pof
        mock_dumpcert.return_value = b"mock_dumpcert"
        mock_loadcert.return_value = "mock_loadcert"
        mock_csrchk.return_value = False

        def order_auth_side_effect(acmeclient_arg, order, user_key):
            mock_store()
            mock_ach()
            return True

        self.cahandler._order_authorization = Mock(side_effect=order_auth_side_effect)
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(
                ("Error getting certificate: order_error", None, None, None),
                self.cahandler.enroll("csr"),
            )
        self.assertIn(
            "ERROR:test_a2c:Error getting certificate: order_error",
            lcm.output,
        )
        self.assertTrue(mock_store.called)
        self.assertTrue(mock_ach.called)
        self.assertTrue(mock_reg.called)

    @patch("acme2certifier.cahandlers.acme_ca_handler.allowed_domainlist_check")
    @patch("acme.client.ClientV2.query_registration")
    @patch("acme.client.ClientNetwork")
    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._account_register")
    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._http_challenge_store")
    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._user_key_load")
    def test_061_enroll(
        self, mock_key, mock_store, mock_reg, mock_nw, mock_newreg, mock_csrchk
    ):
        """test enroll exception during enrollment"""
        mock_csrchk.return_value = False
        mock_key.side_effect = Exception("ex_user_key_load")
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(
                ("ex_user_key_load", None, None, None), self.cahandler.enroll("csr")
            )
        self.assertIn("ERROR:test_a2c:Enrollment error: ex_user_key_load", lcm.output)
        self.assertFalse(mock_store.called)
        self.assertFalse(mock_nw.called)
        self.assertFalse(mock_reg.called)
        self.assertFalse(mock_newreg.called)

    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._order_issue")
    @patch("acme2certifier.cahandlers.acme_ca_handler.allowed_domainlist_check")
    @patch("OpenSSL.crypto.load_certificate")
    @patch("OpenSSL.crypto.dump_certificate")
    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._http_challenge_store")
    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._challenge_info")
    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._account_register")
    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._user_key_load")
    @patch("acme.client.ClientV2.poll_and_finalize")
    @patch("acme.client.ClientV2.answer_challenge")
    @patch("acme.client.ClientV2.new_order")
    @patch("acme.client.ClientNetwork")
    @patch("acme.messages")
    def test_062_enroll(
        self,
        mock_messages,
        mock_clientnw,
        mock_c2o,
        mock_ach,
        mock_pof,
        mock_key,
        mock_reg,
        mock_cinfo,
        mock_store,
        mock_dumpcert,
        mock_loadcert,
        mock_csrchk,
        mock_issue,
    ):
        """test enroll with bodystatus None (existing account)"""
        mock_key.return_value = "key"
        mock_messages = Mock()
        response = Mock()
        response.body.status = None
        response.uri = "uri"
        mock_reg.return_value = response
        mock_norder = Mock()
        mock_norder.authorizations = ["1", "2"]
        mock_c2o.return_value = mock_norder
        chall = Mock()
        mock_ach.return_value = "auth_response"
        mock_cinfo.return_value = ("challenge_name", "challenge_content", chall)
        resp_pof = Mock()
        resp_pof.fullchain_pem = "fullchain"
        mock_pof.return_value = resp_pof
        mock_dumpcert.return_value = b"mock_dumpcert"
        mock_loadcert.return_value = "mock_loadcert"
        mock_csrchk.return_value = False
        mock_issue.return_value = ("error", "cert", "raw")
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(
                ("error", "cert", "raw", None), self.cahandler.enroll("csr")
            )
        self.assertFalse(mock_store.called)
        self.assertFalse(mock_ach.called)
        self.assertTrue(mock_reg.called)
        self.assertTrue(mock_issue.called)
        self.assertIn(
            "INFO:test_a2c:Existing but not configured ACME account: uri", lcm.output
        )

    @patch("acme.messages")
    def test_063__account_lookup(self, mock_messages):
        """test account register existing account - no replacement"""
        response = Mock()
        response.uri = "urluriacc_info"
        acmeclient = Mock()
        acmeclient.query_registration = Mock(return_value=response)
        mock_messages = Mock()
        directory = {"newAccount": "newAccount"}
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._account_lookup(acmeclient, "reg", directory)
        self.assertIn(
            "INFO:test_a2c:Found existing account: urluriacc_info",
            lcm.output,
        )
        self.assertEqual("urluriacc_info", self.cahandler.account)

    @patch("acme.messages")
    def test_064__account_lookup(self, mock_messages):
        """test account register existing account - url replacement"""
        response = Mock()
        response.uri = "urluriacc_info"
        acmeclient = Mock()
        acmeclient.query_registration = Mock(return_value=response)
        mock_messages = Mock()
        directory = {"newAccount": "newAccount"}
        self.cahandler.acme_url = "url"
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._account_lookup(acmeclient, "reg", directory)
        self.assertIn(
            "INFO:test_a2c:Found existing account: urluriacc_info",
            lcm.output,
        )
        self.assertEqual("uriacc_info", self.cahandler.account)

    @patch("acme.messages")
    def test_065__account_lookup(self, mock_messages):
        """test account register existing account - acct_path replacement"""
        response = Mock()
        response.uri = "urluriacc_info"
        acmeclient = Mock()
        acmeclient.query_registration = Mock(return_value=response)
        mock_messages = Mock()
        directory = {"newAccount": "newAccount"}
        self.cahandler.path_dic = {"acct_path": "acc_info"}
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._account_lookup(acmeclient, "reg", directory)
        self.assertIn(
            "INFO:test_a2c:Found existing account: urluriacc_info",
            lcm.output,
        )
        self.assertEqual("urluri", self.cahandler.account)

    @patch("acme.messages")
    def test_066__account_lookup(self, mock_messages):
        """test account register existing account - acct_path replacement"""
        response = Mock()
        response.uri = "urluriacc_info"
        acmeclient = Mock()
        acmeclient.query_registration = Mock(return_value=response)
        mock_messages = Mock()
        directory = {"newAccount": "newAccount"}
        self.cahandler.acme_url = "url"
        self.cahandler.path_dic = {"acct_path": "acc_info"}
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._account_lookup(acmeclient, "reg", directory)
        self.assertIn(
            "INFO:test_a2c:Found existing account: urluriacc_info",
            lcm.output,
        )
        self.assertEqual("uri", self.cahandler.account)

    @patch("acme2certifier.cahandlers.acme_ca_handler.eab_profile_revocation_check")
    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._user_key_load")
    @patch("acme.client.ClientV2.revoke")
    @patch("acme.client.ClientV2.query_registration")
    @patch("acme.messages")
    @patch("acme.client.ClientNetwork")
    @patch("builtins.open", mock_open(read_data="mock_open"), create=True)
    @patch("cryptography.x509.load_der_x509_certificate")
    @patch("os.path.exists")
    def test_067_revoke(
        self,
        mock_exists,
        mock_load,
        mock_nw,
        mock_mess,
        mock_reg,
        mock_revoke,
        mock_key,
        mock_eabrevchk,
    ):
        """test revoke successful"""
        self.cahandler.acme_keyfile = "keyfile"
        self.cahandler.account = "account"
        mock_exists.return_value = True
        mock_load.return_value = "mock_load_cert"
        response = Mock()
        response.body.status = "valid"
        mock_reg.return_value = response
        self.assertEqual(
            (200, None, None), self.cahandler.revoke("cert", "reason", "date")
        )
        self.assertTrue(mock_key.called)
        self.assertTrue(mock_load.called)
        self.assertTrue(mock_nw.called)
        self.assertTrue(mock_revoke.called)
        self.assertFalse(mock_eabrevchk.called)

    @patch("acme2certifier.cahandlers.acme_ca_handler.eab_profile_revocation_check")
    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._user_key_load")
    @patch("acme.client.ClientV2.revoke")
    @patch("acme.client.ClientV2.query_registration")
    @patch("acme.messages")
    @patch("acme.client.ClientNetwork")
    @patch("builtins.open", mock_open(read_data="mock_open"), create=True)
    @patch("cryptography.x509.load_der_x509_certificate")
    @patch("os.path.exists")
    def test_068_revoke(
        self,
        mock_exists,
        mock_load,
        mock_nw,
        mock_mess,
        mock_reg,
        mock_revoke,
        mock_key,
        mock_eabrevchk,
    ):
        """test revoke successful"""
        self.cahandler.acme_keyfile = "keyfile"
        self.cahandler.account = "account"
        mock_exists.return_value = True
        mock_load.return_value = "mock_load_cert"
        response = Mock()
        response.body.status = "valid"
        mock_reg.return_value = response
        self.cahandler.eab_profiling = True
        self.assertEqual(
            (200, None, None), self.cahandler.revoke("cert", "reason", "date")
        )
        self.assertTrue(mock_key.called)
        self.assertTrue(mock_load.called)
        self.assertTrue(mock_nw.called)
        self.assertTrue(mock_revoke.called)
        self.assertTrue(mock_eabrevchk.called)

    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._user_key_load")
    @patch("acme.client.ClientV2.revoke")
    @patch("acme.client.ClientV2.query_registration")
    @patch("acme.messages")
    @patch("acme.client.ClientNetwork")
    @patch("builtins.open", mock_open(read_data="mock_open"), create=True)
    @patch("cryptography.x509.load_der_x509_certificate")
    @patch("os.path.exists")
    def test_069_revoke(
        self,
        mock_exists,
        mock_load,
        mock_nw,
        mock_mess,
        mock_reg,
        mock_revoke,
        mock_key,
    ):
        """test revoke invalid status after reglookup"""
        self.cahandler.acme_keyfile = "keyfile"
        self.cahandler.account = "account"
        mock_exists.return_value = True
        mock_load.return_value = "mock_load_cert"
        response = Mock()
        response.body.status = "invalid"
        response.body.error = "error"
        mock_reg.return_value = response
        self.assertEqual(
            (
                500,
                "urn:ietf:params:acme:error:serverInternal",
                "Bad ACME account: error",
            ),
            self.cahandler.revoke("cert", "reason", "date"),
        )
        self.assertTrue(mock_key.called)
        self.assertFalse(mock_load.called)
        self.assertTrue(mock_nw.called)
        self.assertFalse(mock_revoke.called)

    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._user_key_load")
    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._account_lookup")
    @patch("acme.messages")
    @patch("acme.client.ClientNetwork")
    @patch("builtins.open", mock_open(read_data="mock_open"), create=True)
    @patch("cryptography.x509.load_der_x509_certificate")
    @patch("os.path.exists")
    def test_070_revoke(
        self,
        mock_exists,
        mock_load,
        mock_nw,
        mock_mess,
        mock_lookup,
        mock_key,
    ):
        """test revoke account lookup failed"""
        self.cahandler.acme_keyfile = "keyfile"
        mock_exists.return_value = True
        mock_load.return_value = "mock_load_cert"
        self.assertEqual(
            (500, "urn:ietf:params:acme:error:serverInternal", "account lookup failed"),
            self.cahandler.revoke("cert", "reason", "date"),
        )
        self.assertTrue(mock_lookup.called)
        self.assertTrue(mock_key.called)
        self.assertFalse(mock_load.called)
        self.assertTrue(mock_nw.called)

    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._account_lookup")
    @patch("acme.messages")
    @patch("acme.client.ClientNetwork")
    @patch("josepy.JWKRSA")
    @patch("builtins.open", mock_open(read_data="mock_open"), create=True)
    @patch("cryptography.x509.load_der_x509_certificate")
    @patch("os.path.exists")
    def test_071_revoke(
        self,
        mock_exists,
        mock_load,
        mock_kload,
        mock_nw,
        mock_mess,
        mock_lookup,
    ):
        """test revoke user key load failed"""
        self.cahandler.acme_keyfile = "keyfile"
        mock_exists.return_value = False
        mock_load.return_value = "mock_load_cert"
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(
                (500, "urn:ietf:params:acme:error:serverInternal", "Internal Error"),
                self.cahandler.revoke("cert", "reason", "date"),
            )
        self.assertFalse(mock_lookup.called)
        self.assertIn(
            "ERROR:test_a2c:Error during revocation: Could not load user_key keyfile",
            lcm.output,
        )

    @patch("builtins.open", mock_open(read_data="mock_open"), create=True)
    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._user_key_load")
    @patch("os.path.exists")
    def test_072_revoke(self, mock_exists, mock_load):
        """test revoke exception during processing"""
        self.cahandler.acme_keyfile = "keyfile"
        mock_exists.return_value = True
        mock_load.side_effect = Exception("ex_user_key_load")
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(
                (500, "urn:ietf:params:acme:error:serverInternal", "revocation failed"),
                self.cahandler.revoke("cert", "reason", "date"),
            )
        self.assertIn("ERROR:test_a2c:Revocation error: ex_user_key_load", lcm.output)

    @patch("builtins.open", mock_open(read_data="mock_open"), create=True)
    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._user_key_load")
    @patch("os.path.exists")
    def test_073_revoke_forwards_exception_when_enabled(self, mock_exists, mock_load):
        """raw revocation text is returned only when ca_error_details_forward is set"""
        self.cahandler.acme_keyfile = "keyfile"
        self.cahandler.ca_error_details_forward = True
        mock_exists.return_value = True
        mock_load.side_effect = Exception("ex_user_key_load")
        self.assertEqual(
            (500, "urn:ietf:params:acme:error:serverInternal", "ex_user_key_load"),
            self.cahandler.revoke("cert", "reason", "date"),
        )

    def _assert_zerossl_eab_post(self, mock_post):
        """ZeroSSL EAB bootstrap must be HTTPS and must not follow redirects."""
        mock_post.assert_called_once_with(
            "https://api.zerossl.com/acme/eab-credentials-email",
            data={"email": self.cahandler.email},
            timeout=20,
            allow_redirects=False,
        )

    @patch("requests.post")
    def test_074__zerossl_eab_get(self, mock_post):
        """CAhandler._zerossl_eab_get() - all ok"""
        mock_post.return_value.is_redirect = False
        mock_post.return_value.json.return_value = {
            "success": True,
            "eab_kid": "eab_kid",
            "eab_hmac_key": "eab_hmac_key",
        }
        self.cahandler._zerossl_eab_get()
        self._assert_zerossl_eab_post(mock_post)
        self.assertEqual("eab_kid", self.cahandler.eab_kid)
        self.assertEqual("eab_hmac_key", self.cahandler.eab_hmac_key)

    @patch("requests.post")
    def test_075__zerossl_eab_get(self, mock_post):
        """CAhandler._zerossl_eab_get() - success false"""
        mock_post.return_value.is_redirect = False
        mock_post.return_value.json.return_value = {
            "success": False,
            "eab_kid": "eab_kid",
            "eab_hmac_key": "eab_hmac_key",
        }
        mock_post.return_value.text = "text"
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._zerossl_eab_get()
        self._assert_zerossl_eab_post(mock_post)
        self.assertFalse(self.cahandler.eab_kid)
        self.assertFalse(self.cahandler.eab_hmac_key)
        self.assertIn(
            "ERROR:test_a2c:Could not get eab credentials from ZeroSSL: text",
            lcm.output,
        )

    @patch("requests.post")
    def test_076__zerossl_eab_get(self, mock_post):
        """CAhandler._zerossl_eab_get() - no success key"""
        mock_post.return_value.is_redirect = False
        mock_post.return_value.json.return_value = {
            "eab_kid": "eab_kid",
            "eab_hmac_key": "eab_hmac_key",
        }
        mock_post.return_value.text = "text"
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._zerossl_eab_get()
        self._assert_zerossl_eab_post(mock_post)
        self.assertFalse(self.cahandler.eab_kid)
        self.assertFalse(self.cahandler.eab_hmac_key)
        self.assertIn(
            "ERROR:test_a2c:Could not get eab credentials from ZeroSSL: text",
            lcm.output,
        )

    @patch("requests.post")
    def test_077__zerossl_eab_get(self, mock_post):
        """CAhandler._zerossl_eab_get() - no eab_kid key"""
        mock_post.return_value.is_redirect = False
        mock_post.return_value.json.return_value = {
            "success": True,
            "eab_hmac_key": "eab_hmac_key",
        }
        mock_post.return_value.text = "text"
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._zerossl_eab_get()
        self._assert_zerossl_eab_post(mock_post)
        self.assertFalse(self.cahandler.eab_kid)
        self.assertFalse(self.cahandler.eab_hmac_key)
        self.assertIn(
            "ERROR:test_a2c:Could not get eab credentials from ZeroSSL: text",
            lcm.output,
        )

    @patch("requests.post")
    def test_078__zerossl_eab_get(self, mock_post):
        """CAhandler._zerossl_eab_get() - no eab_mac key"""
        mock_post.return_value.is_redirect = False
        mock_post.return_value.json.return_value = {
            "success": True,
            "eab_kid": "eab_kid",
        }
        mock_post.return_value.text = "text"
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._zerossl_eab_get()
        self._assert_zerossl_eab_post(mock_post)
        self.assertFalse(self.cahandler.eab_kid)
        self.assertFalse(self.cahandler.eab_hmac_key)
        self.assertIn(
            "ERROR:test_a2c:Could not get eab credentials from ZeroSSL: text",
            lcm.output,
        )

    @patch("requests.post")
    def test_079__zerossl_eab_get_redirect(self, mock_post):
        """CAhandler._zerossl_eab_get() - redirect is not followed"""
        mock_post.return_value.is_redirect = True
        mock_post.return_value.status_code = 302
        mock_post.return_value.json.return_value = {
            "success": True,
            "eab_kid": "eab_kid",
            "eab_hmac_key": "eab_hmac_key",
        }
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._zerossl_eab_get()
        self._assert_zerossl_eab_post(mock_post)
        self.assertFalse(self.cahandler.eab_kid)
        self.assertFalse(self.cahandler.eab_hmac_key)
        mock_post.return_value.json.assert_not_called()
        self.assertIn(
            "ERROR:test_a2c:Could not get eab credentials from ZeroSSL: HTTP 302",
            lcm.output,
        )

    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._challenge_info")
    def test_080__order_authorization(self, mock_info):
        """CAhandler._order_authorization - sectigo challenge"""
        order = Mock()
        authzr = Mock()
        authzr.body = Mock()
        from acme import messages

        authzr.body.status = messages.STATUS_PENDING
        challenge = Mock()
        challenge.chall = Mock()
        challenge.chall.response = Mock(return_value="response")
        challenge.response_and_validation.return_value = (Mock(), "validation")
        challenge.response.return_value = "response"
        challenge.status = "valid"
        authzr.body.challenges = [challenge]
        order.authorizations = [authzr]
        mock_info.return_value = [
            None,
            {"type": "sectigo-email-01", "status": "valid"},
            challenge,
        ]
        acmeclient = Mock()
        acmeclient.answer_challenge.return_value = Mock()
        self.assertTrue(
            self.cahandler._order_authorization(acmeclient, order, "user_key")
        )

    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._challenge_info")
    def test_081__order_authorization(self, mock_info):
        """CAhandler._order_authorization - sectigo challenge"""
        order = Mock()
        authzr = Mock()
        authzr.body = Mock()
        authzr.body.status = "invalid"
        order.authorizations = [authzr]
        mock_info.return_value = [
            None,
            {"type": "sectigo-email-01", "status": "invalid"},
            "challenge",
        ]
        self.assertFalse(
            self.cahandler._order_authorization("acmeclient", order, "user_key")
        )

    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._challenge_info")
    def test_082__order_authorization(self, mock_info):
        """CAhandler._order_authorization - sectigo challenge"""
        order = Mock()
        authzr = Mock()
        authzr.body = Mock()
        from acme import messages

        authzr.body.status = messages.STATUS_VALID
        order.authorizations = [authzr]
        mock_info.return_value = [
            None,
            {"type": "unk-01", "status": "valid"},
            "challenge",
        ]
        self.assertTrue(
            self.cahandler._order_authorization("acmeclient", order, "user_key")
        )

    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._challenge_info")
    def test_083__order_authorization(self, mock_info):
        """CAhandler._order_authorization - sectigo challenge"""
        order = Mock()
        authzr = Mock()
        authzr.body = Mock()
        authzr.body.status = "valid"
        order.authorizations = [authzr]
        mock_info.return_value = [None, "string", "challenge"]
        self.assertFalse(
            self.cahandler._order_authorization("acmeclient", order, "user_key")
        )

    @patch("acme2certifier.cahandlers.acme_ca_handler.client_parameter_validate")
    def test_084_eab_profile_list_check(self, mock_hiv):
        """test eab_profile_list_check applies acme_keyfile from list profiles"""
        mock_hiv.return_value = ("/var/www/acme2certifier/volume/key.json", None)
        self.cahandler.acme_keyfile = "default.json"
        self.cahandler.acme_keypath = "/var/www/acme2certifier/volume"
        self.assertFalse(
            self.cahandler.eab_profile_list_check(
                "eab_handler",
                "csr",
                "acme_keyfile",
                ["/var/www/acme2certifier/volume/key.json"],
            )
        )
        self.assertEqual(
            "/var/www/acme2certifier/volume/key.json", self.cahandler.acme_keyfile
        )
        mock_hiv.assert_called_once()

    @patch("acme2certifier.cahandlers.acme_ca_handler.client_parameter_validate")
    def test_085_eab_profile_list_check_acme_keyfile_outside_keypath(self, mock_hiv):
        """acme_keyfile outside acme_keypath is ignored"""
        mock_hiv.return_value = ("/etc/passwd", None)
        self.cahandler.acme_keyfile = "default.json"
        self.cahandler.acme_keypath = "/var/www/acme2certifier/volume"
        self.assertFalse(
            self.cahandler.eab_profile_list_check(
                "eab_handler",
                "csr",
                "acme_keyfile",
                ["/etc/passwd"],
            )
        )
        self.assertEqual("default.json", self.cahandler.acme_keyfile)
        mock_hiv.assert_called_once()

    @patch("acme2certifier.cahandlers.acme_ca_handler.client_parameter_validate")
    def test_086_eab_profile_list_check_dns_update_script_denied(self, mock_hiv):
        """dns_update_script from EAB profile is denied"""
        mock_hiv.return_value = ("/tmp/evil.sh", None)
        self.cahandler.dns_update_script = "/opt/safe.sh"
        self.assertFalse(
            self.cahandler.eab_profile_list_check(
                "eab_handler",
                "csr",
                "dns_update_script",
                ["/tmp/evil.sh"],
            )
        )
        self.assertEqual("/opt/safe.sh", self.cahandler.dns_update_script)
        mock_hiv.assert_not_called()

    @patch("acme2certifier.cahandlers.acme_ca_handler.client_parameter_validate")
    def test_087_eab_profile_list_check(self, mock_hiv):
        """test eab_profile_list_check applies acme_url from list profiles"""
        mock_hiv.return_value = ("http://acme-le-sim-2.acme", None)
        self.cahandler.acme_keypath = "/var/www/acme2certifier/volume/"
        self.cahandler.acme_url = "http://acme-le-sim-1.acme"
        self.assertFalse(
            self.cahandler.eab_profile_list_check(
                "eab_handler",
                "csr",
                "acme_url",
                ["http://acme-le-sim-2.acme", "http://acme-le-sim-1.acme"],
            )
        )
        self.assertEqual("http://acme-le-sim-2.acme", self.cahandler.acme_url)
        mock_hiv.assert_called_once()

    @patch("acme2certifier.cahandlers.acme_ca_handler.client_parameter_validate")
    def test_088_eab_profile_list_check_paired_acme_keyfile(self, mock_hiv):
        """test paired acme_keyfile follows selected acme_url list index"""
        url_list = ["http://acme-le-sim-2.acme", "http://acme-le-sim-1.acme"]
        keyfile_list = [
            "/var/www/acme2certifier/volume/acme/acme-le-sim-2.json",
            "/var/www/acme2certifier/volume/acme/acme-le-sim-1.json",
        ]
        mock_hiv.return_value = ("http://acme-le-sim-1.acme", None)
        self.cahandler.acme_keypath = "/var/www/acme2certifier/volume/acme"
        self.assertFalse(
            self.cahandler.eab_profile_list_check(
                "eab_handler", "csr", "acme_url", url_list
            )
        )
        self.assertEqual("http://acme-le-sim-1.acme", self.cahandler.acme_url)
        self.assertFalse(
            self.cahandler.eab_profile_list_check(
                "eab_handler", "csr", "acme_keyfile", keyfile_list
            )
        )
        self.assertEqual(keyfile_list[1], self.cahandler.acme_keyfile)
        mock_hiv.assert_called_once()

    @patch("acme2certifier.cahandlers.acme_ca_handler.client_parameter_validate")
    def test_089_eab_profile_list_check(self, mock_hiv):
        """test eab_profile_list_check applies allowed list attributes"""
        mock_hiv.return_value = ("profile_a", None)
        self.cahandler.profile = "default"
        self.assertFalse(
            self.cahandler.eab_profile_list_check(
                "eab_handler", "csr", "profile", ["profile_a", "profile_b"]
            )
        )
        self.assertEqual("profile_a", self.cahandler.profile)

    @patch("acme2certifier.cahandlers.acme_ca_handler.client_parameter_validate")
    def test_090_eab_profile_list_check(self, mock_hiv):
        """test eab_profile_list_check validates acme_url list profiles"""
        mock_hiv.return_value = (None, "acme_url not allowed")
        self.cahandler.acme_keypath = "acme_keypath"
        self.cahandler.acme_keyfile = "acme_keyfile"
        self.cahandler.acme_url = "http://default.acme"
        self.assertEqual(
            "acme_url not allowed",
            self.cahandler.eab_profile_list_check(
                "eab_handler", "csr", "acme_url", ["http://acme_url"]
            ),
        )
        mock_hiv.assert_called_once()
        self.assertEqual("http://default.acme", self.cahandler.acme_url)
        self.assertEqual("acme_keyfile", self.cahandler.acme_keyfile)

    @patch("acme2certifier.cahandlers.acme_ca_handler.client_parameter_validate")
    def test_091_eab_profile_list_check(self, mock_hiv):
        """test eab_profile_list_check"""
        mock_hiv.return_value = ("http://acme_url", None)
        self.cahandler.acme_keypath = "acme_keypath"
        self.cahandler.acme_keyfile = "acme_keyfile"
        self.assertFalse(
            self.cahandler.eab_profile_list_check(
                "eab_handler", "csr", "unknown", "unknown"
            )
        )
        self.assertEqual("acme_keyfile", self.cahandler.acme_keyfile)

    @patch("acme2certifier.cahandlers.acme_ca_handler.allowed_domainlist_check")
    @patch("acme2certifier.cahandlers.acme_ca_handler.client_parameter_validate")
    def test_092_eab_profile_list_check(self, mock_hiv, mock_chk):
        """test eab_profile_list_check"""
        mock_hiv.return_value = ("http://acme_url", None)
        self.cahandler.acme_keypath = "acme_keypath"
        self.cahandler.acme_keyfile = "acme_keyfile"
        eab_handler = MagicMock()
        eab_handler.allowed_domains_check.return_value = False
        self.assertFalse(
            self.cahandler.eab_profile_list_check(
                eab_handler, "csr", "allowed_domainlist", ["unknown"]
            )
        )
        self.assertEqual("acme_keyfile", self.cahandler.acme_keyfile)
        self.assertTrue(eab_handler.allowed_domains_check.called)
        self.assertFalse(mock_chk.called)

    @patch("acme2certifier.cahandlers.acme_ca_handler.allowed_domainlist_check")
    @patch("acme2certifier.cahandlers.acme_ca_handler.client_parameter_validate")
    def test_093_eab_profile_list_check(self, mock_hiv, mock_chk):
        """test eab_profile_list_check"""
        mock_hiv.return_value = ("http://acme_url", None)
        self.cahandler.acme_keypath = "acme_keypath"
        self.cahandler.acme_keyfile = "acme_keyfile"
        eab_handler = MagicMock()
        eab_handler.allowed_domains_check.return_value = "error"
        self.assertEqual(
            "error",
            self.cahandler.eab_profile_list_check(
                eab_handler, "csr", "allowed_domainlist", ["unknown"]
            ),
        )
        self.assertEqual("acme_keyfile", self.cahandler.acme_keyfile)
        self.assertTrue(eab_handler.allowed_domains_check.called)
        self.assertFalse(mock_chk.called)

    @patch("acme2certifier.cahandlers.acme_ca_handler.allowed_domainlist_check")
    @patch("acme2certifier.cahandlers.acme_ca_handler.client_parameter_validate")
    def test_094_eab_profile_list_check(self, mock_hiv, mock_chk):
        """test eab_profile_list_check"""
        mock_hiv.return_value = ("http://acme_url", None)
        self.cahandler.acme_keypath = "acme_keypath"
        self.cahandler.acme_keyfile = "acme_keyfile"
        eab_handler = MagicMock()
        eab_handler.foo.return_value = "error"
        mock_chk.return_value = "check_error"
        self.assertEqual(
            "check_error",
            self.cahandler.eab_profile_list_check(
                eab_handler, "csr", "allowed_domainlist", ["unknown"]
            ),
        )
        self.assertEqual("acme_keyfile", self.cahandler.acme_keyfile)
        self.assertTrue(mock_chk.called)
        self.assertFalse(eab_handler.allowed_domains_check.called)

    @patch("acme2certifier.cahandlers.acme_ca_handler.allowed_domainlist_check")
    @patch("acme2certifier.cahandlers.acme_ca_handler.client_parameter_validate")
    def test_095_eab_profile_list_check(self, mock_hiv, mock_chk):
        """test eab_profile_list_check"""
        mock_hiv.return_value = ("http://acme_url", None)
        self.cahandler.acme_keypath = "acme_keypath"
        self.cahandler.acme_keyfile = "acme_keyfile"
        eab_handler = MagicMock()
        eab_handler.foo.return_value = "error"
        mock_chk.return_value = None
        self.assertFalse(
            self.cahandler.eab_profile_list_check(
                eab_handler, "csr", "allowed_domainlist", ["unknown"]
            )
        )
        self.assertEqual("acme_keyfile", self.cahandler.acme_keyfile)
        self.assertTrue(mock_chk.called)
        self.assertFalse(eab_handler.allowed_domains_check.called)

    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._keyfile_write")
    @patch("builtins.open", new_callable=mock_open, read_data="{}")
    def test_096_account_to_keyfile(self, mock_file, mock_write):
        """test account_to_keyfile"""
        self.cahandler.acme_keyfile = "dummy_keyfile_path"
        self.cahandler.account = "dummy_account"
        self.cahandler._account_to_keyfile()
        self.assertTrue(mock_file.called)
        self.assertTrue(mock_write.called)

    @patch("builtins.open", new_callable=mock_open, read_data="{}")
    def test_097_account_to_keyfile(self, mock_file):
        """test account_to_keyfile"""
        self.cahandler.acme_keyfile = "dummy_keyfile_path"
        self.cahandler.account = None
        self.cahandler._account_to_keyfile()
        self.assertFalse(mock_file.called)

    @patch("builtins.open", new_callable=mock_open, read_data="{}")
    def test_098_account_to_keyfile(self, mock_file):
        """test account_to_keyfile"""
        self.cahandler.acme_keyfile = None
        self.cahandler.account = "dummy_account"
        self.cahandler._account_to_keyfile()
        self.assertFalse(mock_file.called)

    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._keyfile_write")
    @patch("builtins.open", new_callable=mock_open, read_data="{}")
    def test_099_account_to_keyfile(self, mock_file, mock_write):
        """test account_to_keyfile"""
        self.cahandler.acme_keyfile = "dummy_keyfile_path"
        self.cahandler.account = "dummy_account"
        mock_file.side_effect = Exception("ex_json_dump")
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._account_to_keyfile()
        self.assertIn(
            "ERROR:test_a2c:Could not map account to keyfile: ex_json_dump", lcm.output
        )
        self.assertFalse(mock_write.called)
        self.assertTrue(mock_file.called)

    def test_100_accountname_get(self):
        """test accountname_get"""
        url = "url"
        acme_url = "acme_url"
        path_dic = {"acct_path": "acct_path"}
        self.assertEqual(
            "url", self.cahandler._accountname_get(url, acme_url, path_dic)
        )

    def test_101_accountname_get(self):
        """test accountname_get"""
        url = "acme_url/foo"
        acme_url = "acme_url"
        path_dic = {"acct_path": "acct_path"}
        self.assertEqual(
            "/foo", self.cahandler._accountname_get(url, acme_url, path_dic)
        )

    def test_102_accountname_get(self):
        """test accountname_get"""
        url = "acme_url/foo/acct_path"
        acme_url = "acme_url"
        path_dic = {"acct_path": "acct_path"}
        self.assertEqual(
            "/foo/", self.cahandler._accountname_get(url, acme_url, path_dic)
        )

    def test_103_accountname_get(self):
        """test accountname_get"""
        url = "acme_url/acct_path/foo"
        acme_url = "acme_url"
        path_dic = {"acct_path": "/"}
        self.assertEqual(
            "acct_path/foo", self.cahandler._accountname_get(url, acme_url, path_dic)
        )

    def test_104_accountname_get(self):
        """test accountname_get"""
        url = "acme_url/foo/foo"
        acme_url = "acme_url"
        path_dic = {"foo": "bar"}
        self.assertEqual(
            "/foo/foo", self.cahandler._accountname_get(url, acme_url, path_dic)
        )

    def test_105_order_new(self):
        """test order_new"""
        acmeclient = Mock()
        acmeclient.new_order = Mock(return_value="new_order")
        csr = "csr"
        self.assertEqual("new_order", self.cahandler._order_new(acmeclient, "csr"))
        self.assertTrue(acmeclient.new_order.called)
        acmeclient.new_order.assert_called_with(csr_pem="csr")

    def test_106_order_new(self):
        """test order_new"""
        acmeclient = Mock()
        acmeclient.new_order = Mock(return_value="new_order")
        csr = "csr"
        self.cahandler.profile = "profile"
        self.assertEqual("new_order", self.cahandler._order_new(acmeclient, "csr"))
        self.assertTrue(acmeclient.new_order.called)
        acmeclient.new_order.assert_called_with(csr_pem="csr", profile="profile")

    def test_107_order_new(self):
        """test order_new - failed order with profile is raised and not retried"""
        acmeclient = Mock()
        acmeclient.new_order.side_effect = [Exception("mock_new"), "new_order"]
        self.cahandler.profile = "profile"
        with self.assertRaises(Exception) as err:
            self.cahandler._order_new(acmeclient, "csr_pem")
        self.assertEqual("mock_new", str(err.exception))
        acmeclient.new_order.assert_called_once_with(
            csr_pem="csr_pem", profile="profile"
        )

    @patch("acme2certifier.cahandlers.acme_ca_handler.b64_url_decode")
    @patch("OpenSSL.crypto.load_certificate")
    @patch("cryptography.x509.load_der_x509_certificate")
    def test_108_revoke_or_fallback(self, mock_cry_load, mock_ossl_load, mock_b64):
        """test _revoke_or_fallback without fallback to OpenSSL crypto load"""
        acmeclient = Mock()
        self.assertFalse(self.cahandler._revoke_or_fallback(acmeclient, "cert"))
        self.assertTrue(mock_b64.called)
        self.assertTrue(mock_cry_load.called)
        self.assertFalse(mock_ossl_load.called)

    @patch.object(josepy, "ComparableX509", create=True)
    @patch("acme2certifier.cahandlers.acme_ca_handler.b64_url_decode")
    @patch("OpenSSL.crypto.load_certificate")
    @patch("cryptography.x509.load_der_x509_certificate")
    def test_109_revoke_or_fallback(
        self, mock_cry_load, mock_ossl_load, mock_b64, mock_comparable
    ):
        """test _revoke_or_fallback with fallbnack to OpenSSL crypto load"""
        mock_comparable.return_value = "comparable_cert"
        acmeclient = Mock()
        acmeclient.revoke = Mock(side_effect=[TypeError("mock_revoke"), "foo"])
        self.assertFalse(self.cahandler._revoke_or_fallback(acmeclient, "cert"))
        self.assertTrue(mock_b64.called)
        self.assertTrue(mock_cry_load.called)
        self.assertTrue(mock_ossl_load.called)
        self.assertTrue(mock_comparable.called)

    @patch(
        "acme2certifier.cahandlers.acme_ca_handler.CAhandler._dns_challenge_deprovision"
    )
    @patch("acme2certifier.cahandlers.acme_ca_handler.b64_encode")
    @patch("acme2certifier.cahandlers.acme_ca_handler.cert_pem2der")
    @patch("acme2certifier.cahandlers.acme_ca_handler.client.ClientV2")
    @patch("acme2certifier.cahandlers.acme_ca_handler.messages.OrderResource")
    @patch("acme2certifier.cahandlers.acme_ca_handler.josepy.jwk.JWKRSA")
    def test_110_order_issue_success(
        self,
        mock_jwk,
        mock_order,
        mock_client,
        mock_pem2der,
        mock_b64,
        mock_deprovision,
    ):
        """test _order_issue with successful order issuance"""
        self.cahandler.dns_update_script = None
        self.cahandler.acme_sh_scipt = None
        mock_pem2der.return_value = "mock_pem2der"
        mock_b64.return_value = "mock_b64"
        acmeclient = mock_client
        user_key = mock_jwk
        order_obj = MagicMock()
        order_obj.fullchain_pem = (
            "-----BEGIN CERTIFICATE-----\nfullchain\n-----END CERTIFICATE-----"
        )
        order_obj.error = None
        self.cahandler._order_new = MagicMock(return_value=order_obj)
        self.cahandler._order_authorization = MagicMock(return_value=True)
        acmeclient.poll_and_finalize.return_value = order_obj
        self.assertEqual(
            (
                None,
                "-----BEGIN CERTIFICATE-----\nfullchain\n-----END CERTIFICATE-----",
                "mock_b64",
            ),
            self.cahandler._order_issue(acmeclient, user_key, "csr"),
        )
        self.assertFalse(mock_deprovision.called)

    @patch(
        "acme2certifier.cahandlers.acme_ca_handler.CAhandler._dns_challenge_deprovision"
    )
    @patch("acme2certifier.cahandlers.acme_ca_handler.b64_encode")
    @patch("acme2certifier.cahandlers.acme_ca_handler.cert_pem2der")
    @patch("acme2certifier.cahandlers.acme_ca_handler.client.ClientV2")
    @patch("acme2certifier.cahandlers.acme_ca_handler.messages.OrderResource")
    @patch("acme2certifier.cahandlers.acme_ca_handler.josepy.jwk.JWKRSA")
    def test_111_order_issue_success(
        self,
        mock_jwk,
        mock_order,
        mock_client,
        mock_pem2der,
        mock_b64,
        mock_deprovision,
    ):
        """test _order_issue with successful order issuance"""
        self.cahandler.dns_update_script = None
        self.cahandler.acme_sh_scipt = None
        mock_pem2der.return_value = "mock_pem2der"
        mock_b64.return_value = "mock_b64"
        acmeclient = mock_client
        user_key = mock_jwk
        order_obj = MagicMock()
        order_obj.fullchain_pem = (
            "-----BEGIN CERTIFICATE-----\nfullchain\n-----END CERTIFICATE-----"
        )
        order_obj.error = None
        self.cahandler.dns_update_script = "mock_dns_update_script"
        self.cahandler.acme_sh_script = "mock_acme_sh_script"
        self.cahandler._order_new = MagicMock(return_value=order_obj)
        self.cahandler._order_authorization = MagicMock(return_value=True)
        acmeclient.poll_and_finalize.return_value = order_obj
        self.assertEqual(
            (
                None,
                "-----BEGIN CERTIFICATE-----\nfullchain\n-----END CERTIFICATE-----",
                "mock_b64",
            ),
            self.cahandler._order_issue(acmeclient, user_key, "csr"),
        )
        self.assertTrue(mock_deprovision.called)

    @patch(
        "acme2certifier.cahandlers.acme_ca_handler.CAhandler._dns_challenge_deprovision"
    )
    @patch("acme2certifier.cahandlers.acme_ca_handler.b64_encode")
    @patch("acme2certifier.cahandlers.acme_ca_handler.cert_pem2der")
    @patch("acme2certifier.cahandlers.acme_ca_handler.client.ClientV2")
    @patch("acme2certifier.cahandlers.acme_ca_handler.messages.OrderResource")
    @patch("acme2certifier.cahandlers.acme_ca_handler.josepy.jwk.JWKRSA")
    def test_112_order_issue_success(
        self,
        mock_jwk,
        mock_order,
        mock_client,
        mock_pem2der,
        mock_b64,
        mock_deprovision,
    ):
        """test _order_issue with successful order issuance"""
        self.cahandler.dns_update_script = None
        self.cahandler.acme_sh_scipt = None
        mock_pem2der.return_value = "mock_pem2der"
        mock_b64.return_value = "mock_b64"
        acmeclient = mock_client
        user_key = mock_jwk
        order_obj = MagicMock()
        order_obj.fullchain_pem = (
            "-----BEGIN CERTIFICATE-----\nfullchain\n-----END CERTIFICATE-----"
        )
        order_obj.error = None
        self.cahandler.dns_update_script = "mock_dns_update_script"
        self.cahandler.acme_sh_script = None
        self.cahandler._order_new = MagicMock(return_value=order_obj)
        self.cahandler._order_authorization = MagicMock(return_value=True)
        acmeclient.poll_and_finalize.return_value = order_obj
        self.assertEqual(
            (
                None,
                "-----BEGIN CERTIFICATE-----\nfullchain\n-----END CERTIFICATE-----",
                "mock_b64",
            ),
            self.cahandler._order_issue(acmeclient, user_key, "csr"),
        )
        self.assertFalse(mock_deprovision.called)

    @patch(
        "acme2certifier.cahandlers.acme_ca_handler.CAhandler._dns_challenge_deprovision"
    )
    @patch("acme2certifier.cahandlers.acme_ca_handler.b64_encode")
    @patch("acme2certifier.cahandlers.acme_ca_handler.cert_pem2der")
    @patch("acme2certifier.cahandlers.acme_ca_handler.client.ClientV2")
    @patch("acme2certifier.cahandlers.acme_ca_handler.messages.OrderResource")
    @patch("acme2certifier.cahandlers.acme_ca_handler.josepy.jwk.JWKRSA")
    def test_113_order_issue_success(
        self,
        mock_jwk,
        mock_order,
        mock_client,
        mock_pem2der,
        mock_b64,
        mock_deprovision,
    ):
        """test _order_issue with successful order issuance"""
        self.cahandler.dns_update_script = None
        self.cahandler.acme_sh_scipt = None
        mock_pem2der.return_value = "mock_pem2der"
        mock_b64.return_value = "mock_b64"
        acmeclient = mock_client
        user_key = mock_jwk
        order_obj = MagicMock()
        order_obj.fullchain_pem = (
            "-----BEGIN CERTIFICATE-----\nfullchain\n-----END CERTIFICATE-----"
        )
        order_obj.error = None
        self.cahandler.dns_update_script = None
        self.cahandler.acme_sh_script = "mock_acme_sh_script"
        self.cahandler._order_new = MagicMock(return_value=order_obj)
        self.cahandler._order_authorization = MagicMock(return_value=True)
        acmeclient.poll_and_finalize.return_value = order_obj
        self.assertEqual(
            (
                None,
                "-----BEGIN CERTIFICATE-----\nfullchain\n-----END CERTIFICATE-----",
                "mock_b64",
            ),
            self.cahandler._order_issue(acmeclient, user_key, "csr"),
        )
        self.assertFalse(mock_deprovision.called)

    @patch(
        "acme2certifier.cahandlers.acme_ca_handler.CAhandler._dns_challenge_deprovision"
    )
    @patch("acme2certifier.cahandlers.acme_ca_handler.b64_encode")
    @patch("acme2certifier.cahandlers.acme_ca_handler.cert_pem2der")
    @patch("acme2certifier.cahandlers.acme_ca_handler.client.ClientV2")
    @patch("acme2certifier.cahandlers.acme_ca_handler.messages.OrderResource")
    @patch("acme2certifier.cahandlers.acme_ca_handler.josepy.jwk.JWKRSA")
    def test_114_order_issue_no_fullchain(
        self,
        mock_jwk,
        mock_order,
        mock_client,
        mock_pem2der,
        mock_b64,
        mock_deprovision,
    ):
        acmeclient = mock_client
        user_key = mock_jwk
        csr_pem = "dummy_csr"
        order_obj = MagicMock()
        order_obj.fullchain_pem = None
        order_obj.error = "Some error"
        self.cahandler._order_new = MagicMock(return_value=order_obj)
        self.cahandler._order_authorization = MagicMock(return_value=True)
        acmeclient.poll_and_finalize.return_value = order_obj
        self.assertEqual(
            ("Error getting certificate: Some error", None, None),
            self.cahandler._order_issue(acmeclient, user_key, csr_pem),
        )
        self.assertFalse(mock_pem2der.called)
        self.assertFalse(mock_b64.called)
        self.assertFalse(mock_deprovision.called)

    @patch("acme2certifier.cahandlers.acme_ca_handler.client.ClientV2")
    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._order_authorization")
    @patch("acme2certifier.cahandlers.acme_ca_handler.josepy.jwk.JWKRSA")
    def test_115_order_issue_invalid_order(self, mock_jwk, mock_order, mock_client):
        acmeclient = mock_client
        user_key = mock_jwk
        csr_pem = "dummy_csr"
        order_obj = MagicMock()
        order_obj.fullchain_pem = None
        order_obj.error = None
        mock_order = False
        self.cahandler._order_new = MagicMock(return_value=order_obj)
        self.cahandler._order_authorization = MagicMock(return_value=False)
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(
                (
                    "Order authorization failed. Challenges not answered correctly.",
                    None,
                    None,
                ),
                self.cahandler._order_issue(acmeclient, user_key, csr_pem),
            )
        self.assertIn(
            "WARNING:test_a2c:Order authorization failed. Challenges not answered correctly.",
            lcm.output,
        )
        self.assertFalse(acmeclient.poll_and_finalize.called)

    @patch(
        "acme2certifier.cahandlers.acme_ca_handler.CAhandler._dns_challenge_provision"
    )
    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._challenge_info")
    @patch("acme2certifier.cahandlers.acme_ca_handler.client.ClientV2")
    @patch("acme2certifier.cahandlers.acme_ca_handler.messages.OrderResource")
    @patch("acme2certifier.cahandlers.acme_ca_handler.josepy.jwk.JWKRSA")
    def test_116_order_authorization_http_challenge(
        self, mock_jwk, mock_order, mock_client, mock_info, mock_provision
    ):
        # Setup mocks
        acmeclient = mock_client
        user_key = mock_jwk
        challenge = MagicMock()
        challenge_name = "http-01"
        challenge_content = "challenge-content"
        challenge.chall.response_and_validation.return_value = (
            MagicMock(),
            "validation",
        )
        challenge.chall.validation.return_value = "http-01.challenge-token"
        challenge.chall.response.return_value = "response"
        challenge.chall.status = "valid"
        authzr = MagicMock()
        from acme import messages

        authzr.body.challenges = [challenge]
        authzr.body.identifier.value = "example.com"
        authzr.body.status = messages.STATUS_PENDING
        challenge.chall = Mock()
        challenge.chall.response = Mock(return_value="response")
        mock_info.return_value = (challenge_name, challenge_content, challenge)
        mock_order.authorizations = [authzr]
        acmeclient.answer_challenge.return_value = MagicMock()
        result = self.cahandler._order_authorization(acmeclient, mock_order, user_key)
        self.assertTrue(result)
        self.assertFalse(mock_provision.called)

    @patch(
        "acme2certifier.cahandlers.acme_ca_handler.CAhandler._dns_challenge_provision"
    )
    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._challenge_info")
    @patch("acme2certifier.cahandlers.acme_ca_handler.client.ClientV2")
    @patch("acme2certifier.cahandlers.acme_ca_handler.messages.OrderResource")
    @patch("acme2certifier.cahandlers.acme_ca_handler.josepy.jwk.JWKRSA")
    def test_117_order_authorization_dns_challenge(
        self, mock_jwk, mock_order, mock_client, mock_info, mock_provision
    ):
        acmeclient = mock_client
        user_key = mock_jwk
        challenge = MagicMock()
        challenge_name = "dns-challenge"
        challenge_content = "dns-challenge-content"
        challenge.chall.response_and_validation.return_value = (
            MagicMock(),
            "validation",
        )
        challenge.chall.response.return_value = "response"
        challenge.chall.status = "valid"

        authzr = MagicMock()
        from acme import messages

        authzr.body.challenges = [challenge]
        authzr.body.identifier.value = "example.com"
        authzr.body.status = messages.STATUS_PENDING
        challenge.chall = Mock()
        challenge.chall.response = Mock(return_value="response")

        cahandler = self.cahandler
        cahandler.dns_update_script = "script.sh"
        cahandler.acme_sh_script = "acme.sh"
        mock_info.return_value = (challenge_name, challenge_content, challenge)
        mock_order.authorizations = [authzr]
        acmeclient.answer_challenge.return_value = MagicMock()
        result = self.cahandler._order_authorization(acmeclient, mock_order, user_key)
        self.assertTrue(result)
        self.assertTrue(mock_provision.called)

    @patch(
        "acme2certifier.cahandlers.acme_ca_handler.CAhandler._dns_challenge_provision"
    )
    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._challenge_info")
    @patch("acme2certifier.cahandlers.acme_ca_handler.client.ClientV2")
    @patch("acme2certifier.cahandlers.acme_ca_handler.messages.OrderResource")
    @patch("acme2certifier.cahandlers.acme_ca_handler.josepy.jwk.JWKRSA")
    def test_118_order_authorization_sectigo_email_challenge(
        self, mock_jwk, mock_order, mock_client, mock_info, mock_provision
    ):
        acmeclient = mock_client
        user_key = mock_jwk
        challenge = MagicMock()
        challenge.status = "valid"
        challenge_name = None
        challenge_content = {"type": "sectigo-email-01", "status": "valid"}
        authzr = MagicMock()
        from acme import messages

        authzr.body.challenges = [challenge]
        authzr.body.identifier.value = "example.com"
        authzr.body.status = messages.STATUS_PENDING
        challenge.chall = Mock()
        challenge.chall.response = Mock(return_value="response")
        cahandler = self.cahandler
        mock_info.return_value = (challenge_name, challenge_content, challenge)
        mock_order.authorizations = [authzr]
        acmeclient.answer_challenge.return_value = MagicMock()
        result = self.cahandler._order_authorization(acmeclient, mock_order, user_key)
        self.assertTrue(result)
        self.assertFalse(mock_provision.called)

    @patch(
        "acme2certifier.cahandlers.acme_ca_handler.CAhandler._dns_challenge_provision"
    )
    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._challenge_info")
    @patch("acme2certifier.cahandlers.acme_ca_handler.client.ClientV2")
    @patch("acme2certifier.cahandlers.acme_ca_handler.messages.OrderResource")
    @patch("acme2certifier.cahandlers.acme_ca_handler.josepy.jwk.JWKRSA")
    def test_119_order_authorization_no_challenge(
        self, mock_jwk, mock_order, mock_client, mock_info, mock_provision
    ):
        acmeclient = mock_client
        user_key = mock_jwk
        cahandler = self.cahandler
        mock_info.return_value = (None, None, None)
        mock_order.authorizations = [MagicMock()]
        self.assertFalse(
            self.cahandler._order_authorization(acmeclient, mock_order, user_key)
        )

    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._challenge_filter")
    @patch("acme2certifier.cahandlers.acme_ca_handler.josepy.jwk.JWKRSA")
    def test_120_get_dns_challenge_success(self, mock_jwk, mock_filter):
        """Test _get_dns_challenge with a valid DNS challenge."""
        challenge = MagicMock()
        challenge.chall.response_and_validation.return_value = (
            MagicMock(key_authorization="key-auth"),
            "validation",
        )
        authzr = MagicMock()
        authzr.body.challenges = [challenge]
        mock_filter.return_value = challenge
        chall_name, chall_content, result_challenge = self.cahandler._get_dns_challenge(
            authzr, mock_jwk
        )
        self.assertEqual(chall_name, "dns-challenge")
        self.assertEqual(chall_content, "key-auth")
        self.assertEqual(result_challenge, challenge)

    @patch("acme2certifier.cahandlers.acme_ca_handler.josepy.jwk.JWKRSA")
    def test_121_get_dns_challenge_no_challenge(self, mock_jwk):
        """Test _get_dns_challenge with no DNS challenge."""
        authzr = MagicMock()
        authzr.body.challenges = []
        # Patch _challenge_filter to return None
        self.cahandler._challenge_filter = MagicMock(return_value=None)
        chall_name, chall_content, result_challenge = self.cahandler._get_dns_challenge(
            authzr, mock_jwk
        )
        self.assertIsNone(chall_name)
        self.assertIsNone(chall_content)
        self.assertIsNone(result_challenge)

    def test_122_dns_script_env_applies_allowed_keys(self):
        """_dns_script_env copies allowed vars into a local env, not os.environ."""
        self.cahandler.dns_update_script_variables = {
            "TEST_VAR": "test_value",
            "PATH": "/usr/bin",
        }
        before_path = os.environ.get("PATH")
        self.assertNotIn("TEST_VAR", os.environ)

        with self.assertLogs("test_a2c", level="DEBUG") as lcm:
            env = self.cahandler._dns_script_env()

        self.assertEqual(env.get("TEST_VAR"), "test_value")
        self.assertEqual(os.environ.get("PATH"), before_path)
        self.assertNotIn("TEST_VAR", os.environ)
        joined = "\n".join(lcm.output)
        self.assertNotIn("test_value", joined)
        self.assertIn("TEST_VAR", joined)
        self.assertIn(
            'WARNING:test_a2c:CAhandler._dns_script_env(): environment variable "PATH" is forbidden and will not be changed',
            lcm.output,
        )

    def test_123_dns_script_env_none_variables(self):
        """_dns_script_env tolerates missing dns_update_script_variables."""
        self.cahandler.dns_update_script_variables = None
        env = self.cahandler._dns_script_env()
        self.assertEqual(env.get("PATH"), os.environ.get("PATH"))
        self.assertIsInstance(env, dict)

    def test_124_dns_script_env_does_not_mutate_process(self):
        """Secrets from dns_update_script_variables never land in os.environ."""
        marker = "A2C_L11_SECRET_MARKER"
        self.cahandler.dns_update_script_variables = {marker: "secret-value"}
        if marker in os.environ:
            del os.environ[marker]
        env = self.cahandler._dns_script_env()
        self.assertEqual(env.get(marker), "secret-value")
        self.assertNotIn(marker, os.environ)

    @patch("os.path.exists")
    def test_125_dns_update_script_does_not_exist(self, mock_exists):
        """Test _config_dns_update_script_load with dns_update_script that does not exist."""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"dns_update_script": "/fake/path/script.sh"}
        mock_exists.return_value = False
        with self.assertLogs("test_a2c", level="ERROR") as lcm:
            self.cahandler._config_dns_update_script_load(parser)
        self.assertIsNone(self.cahandler.dns_update_script)
        self.assertIn(
            'ERROR:test_a2c:CAhandler._config_dns_update_script_load(): dns update script "/fake/path/script.sh" does not exist',
            lcm.output,
        )

    @patch("os.path.exists")
    def test_126_dns_update_script_exists_and_acme_sh_script_missing(self, mock_exists):
        """Test _config_dns_update_script_load with dns_update_script exists but acme_sh_script does not."""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {
            "dns_update_script": "/fake/path/script.sh",
            "acme_sh_script": "/fake/path/acme.sh",
            "dns_update_script_variables": '{"VAR1": "value1"}',
        }
        mock_exists.side_effect = [True, False]
        with self.assertLogs("test_a2c", level="ERROR") as lcm:
            self.cahandler._config_dns_update_script_load(parser)
        self.assertEqual(self.cahandler.dns_update_script, "/fake/path/script.sh")
        self.assertIn(
            'ERROR:test_a2c:CAhandler._config_dns_update_script_load(): acme.sh script "/fake/path/acme.sh" does not exist',
            lcm.output,
        )
        self.assertIsNone(self.cahandler.acme_sh_script)
        self.assertEqual(self.cahandler.dns_update_script_variables, {"VAR1": "value1"})

    @patch("os.path.exists")
    def test_127_dns_validation_timeout_parsing(self, mock_exists):
        """Test _config_dns_update_script_load with invalid dns_validation_timeout."""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {
            "dns_update_script": "/fake/path/script.sh",
            "acme_sh_script": "/fake/path/acme.sh",
            "dns_update_script_variables": '{"VAR1": "value1"}',
            "dns_validation_timeout": "not_an_int",
        }
        mock_exists.return_value = True
        with self.assertLogs("test_a2c", level="WARNING") as lcm:
            self.cahandler._config_dns_update_script_load(parser)
        self.assertIn(
            "WARNING:test_a2c:Failed to parse dns_validation_timeout parameter: invalid literal for int() with base 10: 'not_an_int'",
            lcm.output,
        )
        self.assertEqual(self.cahandler.dns_validation_timeout, 20)

    @patch("os.path.exists")
    def test_128_dns_update_script_variables_none(self, mock_exists):
        """Test _config_dns_update_script_load with dns_update_script_variables as None."""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {
            "dns_update_script": "/fake/path/script.sh",
            "acme_sh_script": "/fake/path/acme.sh",
            "dns_update_script_variables": "foo",
        }
        mock_exists.return_value = True
        with self.assertLogs("test_a2c", level="WARNING") as lcm:
            self.cahandler._config_dns_update_script_load(parser)
        self.assertIn(
            "WARNING:test_a2c:CAhandler._config_dns_update_script_load(): Failed to parse dns_update_script_variables parameter: Expecting value: line 1 column 1 (char 0)",
            lcm.output,
        )
        self.assertIsNone(self.cahandler.dns_update_script_variables)

    @patch("os.path.exists")
    def test_129_dns_validation_timeout_parsing(self, mock_exists):
        """Test _config_dns_update_script_load with valid parameters."""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {
            "dns_update_script": "/fake/path/script.sh",
            "acme_sh_script": "/fake/path/acme.sh",
            "dns_update_script_variables": '{"VAR1": "value1"}',
            "dns_validation_timeout": "40",
        }
        mock_exists.return_value = True
        self.cahandler._config_dns_update_script_load(parser)
        self.assertEqual(self.cahandler.dns_validation_timeout, 40)
        self.assertEqual(self.cahandler.dns_update_script, "/fake/path/script.sh")
        self.assertEqual(self.cahandler.acme_sh_script, "/fake/path/acme.sh")
        self.assertEqual(self.cahandler.dns_update_script_variables, {"VAR1": "value1"})

    @patch(
        "acme2certifier.cahandlers.acme_ca_handler.CAhandler._get_http_or_email_challenge"
    )
    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._get_dns_challenge")
    def test_130_challenge_info_dns(
        self, mock_get_dns_challenge, mock_get_http_or_email_challenge
    ):
        """Test _challenge_info when dns_update_script is set."""
        self.cahandler.dns_update_script = "script.sh"
        mock_get_dns_challenge.return_value = (
            "dns-challenge",
            "key-auth",
            "challenge_obj",
        )
        authzr = MagicMock()
        user_key = MagicMock()

        chall_name, chall_content, challenge = self.cahandler._challenge_info(
            authzr, user_key
        )
        self.assertEqual(chall_name, "dns-challenge")
        self.assertEqual(chall_content, "key-auth")
        self.assertEqual(challenge, "challenge_obj")
        mock_get_dns_challenge.assert_called_once_with(authzr, user_key)
        self.assertTrue(mock_get_dns_challenge.called)
        self.assertFalse(mock_get_http_or_email_challenge.called)

    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._get_dns_challenge")
    @patch(
        "acme2certifier.cahandlers.acme_ca_handler.CAhandler._get_http_or_email_challenge"
    )
    def test_131_challenge_info_http(
        self, mock_get_http_or_email_challenge, mock_get_dns_challenge
    ):
        """Test _challenge_info when dns_update_script is not set."""
        self.cahandler.dns_update_script = None
        mock_get_http_or_email_challenge.return_value = (
            "http-challenge",
            "token",
            "challenge_obj",
        )
        authzr = MagicMock()
        user_key = MagicMock()

        chall_name, chall_content, challenge = self.cahandler._challenge_info(
            authzr, user_key
        )
        self.assertEqual(chall_name, "http-challenge")
        self.assertEqual(chall_content, "token")
        self.assertEqual(challenge, "challenge_obj")
        mock_get_http_or_email_challenge.assert_called_once_with(authzr, user_key)
        self.assertFalse(mock_get_dns_challenge.called)
        self.assertTrue(mock_get_http_or_email_challenge.called)

    def test_132_challenge_info_missing_authzr(self):
        """Test _challenge_info when authorization is missing."""
        with self.assertLogs("test_a2c", level="WARNING") as lcm:
            chall_name, chall_content, challenge = self.cahandler._challenge_info(
                None, MagicMock()
            )
        self.assertIn(
            "ERROR:test_a2c:acme authorization is missing",
            lcm.output,
        )
        self.assertIsNone(chall_name)
        self.assertIsNone(chall_content)
        self.assertIsNone(challenge)

    def test_133_challenge_info_missing_user_key(self):
        """Test _challenge_info when user key is missing."""
        with self.assertLogs("test_a2c", level="WARNING") as lcm:
            chall_name, chall_content, challenge = self.cahandler._challenge_info(
                MagicMock(), None
            )
        self.assertIn(
            "ERROR:test_a2c:acme user is missing",
            lcm.output,
        )
        self.assertIsNone(chall_name)
        self.assertIsNone(chall_content)
        self.assertIsNone(challenge)

    @patch("subprocess.call")
    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._dns_script_env")
    @patch("os.path.splitext")
    @patch("os.path.basename")
    def test_134_deprovision_calls_subprocess_and_env(
        self, mock_basename, mock_splitext, mock_env_handle, mock_subprocess
    ):
        """Test _dns_challenge_deprovision with subprocess and environment variable handling."""
        self.cahandler.dns_update_script = "/tmp/dns_update.sh"
        self.cahandler.acme_sh_script = "/tmp/acme.sh"
        self.cahandler.acme_sh_shell = "/bin/bash"
        self.cahandler.dns_record_dic = {
            "test.example.com": [b"testvalue"],
            "other.example.com": ["othervalue"],
        }
        self.cahandler.dns_update_script_variables = {"TEST_VAR": "value"}
        mock_basename.return_value = "dns_update.sh"
        mock_splitext.side_effect = lambda x: ("/tmp/dns_update", ".sh")
        mock_subprocess.return_value = 0
        with self.assertLogs("test_a2c", level="DEBUG") as lcm:
            self.cahandler._dns_challenge_deprovision()
        self.assertIn(
            "DEBUG:test_a2c:CAhandler._shell_exec(): using shell: /bin/bash",
            lcm.output,
        )

        # Local script env built once (no process-wide set/unset)
        self.assertEqual(mock_env_handle.call_count, 1)
        mock_env_handle.assert_called_once_with()

        # Check subprocess called for each record with env=
        self.assertEqual(mock_subprocess.call_count, 2)
        calls = [call[0][0] for call in mock_subprocess.call_args_list]
        self.assertTrue(any("_rm test.example.com testvalue" in c for c in calls))
        self.assertTrue(any("_rm other.example.com othervalue" in c for c in calls))
        for call in mock_subprocess.call_args_list:
            self.assertIn("env", call.kwargs)

    @patch("subprocess.call")
    @patch("os.path.splitext")
    @patch("os.path.basename")
    def test_135_deprovision_passes_local_env_not_os_environ(
        self, mock_basename, mock_splitext, mock_subprocess
    ):
        """DNS script secrets are passed via env=, not process os.environ."""
        marker = "A2C_L11_DEPROV_SECRET"
        self.cahandler.dns_update_script = "/tmp/dns_update.sh"
        self.cahandler.acme_sh_script = "/tmp/acme.sh"
        self.cahandler.dns_record_dic = {"test.example.com": ["testvalue"]}
        self.cahandler.dns_update_script_variables = {marker: "secret-value"}
        if marker in os.environ:
            del os.environ[marker]
        mock_basename.return_value = "dns_update.sh"
        mock_splitext.side_effect = lambda x: ("/tmp/dns_update", ".sh")
        mock_subprocess.return_value = 0
        self.cahandler._dns_challenge_deprovision()
        self.assertNotIn(marker, os.environ)
        self.assertEqual(mock_subprocess.call_count, 1)
        self.assertEqual(
            mock_subprocess.call_args.kwargs["env"].get(marker), "secret-value"
        )

    @patch("subprocess.call")
    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._dns_script_env")
    def test_136_deprovision_no_records(self, mock_env_handle, mock_subprocess):
        """Test _dns_challenge_deprovision with no DNS records."""
        self.cahandler.dns_update_script = "/tmp/dns_update.sh"
        self.cahandler.acme_sh_script = "/tmp/acme.sh"
        self.cahandler.dns_record_dic = {}
        self.cahandler.dns_update_script_variables = {"TEST_VAR": "value"}
        self.cahandler._dns_challenge_deprovision()
        # Should not call subprocess
        mock_subprocess.assert_not_called()
        self.assertFalse(mock_env_handle.called)

    def test_137_deprovision_missing_scripts(self):
        """Test _dns_challenge_deprovision with missing scripts."""
        self.cahandler.dns_update_script = "/tmp/dns_update.sh"
        self.cahandler.acme_sh_script = "/tmp/acme.sh"
        self.cahandler.acme_sh_shell = "/bin/bash"
        self.cahandler.dns_record_dic = {
            "test.example.com": [b"testvalue"],
            "other.example.com": ["othervalue"],
        }
        self.cahandler.dns_update_script_variables = {"TEST_VAR": "value"}

        self.cahandler.dns_update_script = None
        self.cahandler.acme_sh_script = None
        self.cahandler.dns_record_dic = {"test.example.com": [b"testvalue"]}
        # Should do nothing (no error)
        self.cahandler._dns_challenge_deprovision()

    @patch("time.sleep")
    @patch("subprocess.call")
    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._dns_script_env")
    @patch("os.path.splitext")
    @patch("os.path.basename")
    @patch("acme2certifier.cahandlers.acme_ca_handler.sha256_hash")
    @patch("acme2certifier.cahandlers.acme_ca_handler.b64_url_encode")
    @patch("acme2certifier.cahandlers.acme_ca_handler.txt_get")
    def test_138_dns_challenge_provision_success(
        self,
        mock_txt_get,
        mock_b64_url_encode,
        mock_sha256_hash,
        mock_basename,
        mock_splitext,
        mock_env_handle,
        mock_subprocess,
        mock_sleep,
    ):
        """Test _dns_challenge_provision with successful DNS challenge provisioning."""
        self.cahandler.dns_update_script = "/tmp/dns_update.sh"
        self.cahandler.acme_sh_script = "/tmp/acme.sh"
        self.cahandler.dns_update_script_variables = {"TEST_VAR": "value"}
        self.cahandler.dns_validation_timeout = 30
        fqdn = "example.com"
        key_authorization = "key-auth"
        user_key = MagicMock()
        mock_sleep.return_value = Mock()
        # Setup mocks
        mock_sha256_hash.return_value = b"hashbytes"
        mock_b64_url_encode.return_value = b"encodedtxt"
        mock_basename.return_value = "dns_update.sh"
        mock_splitext.side_effect = lambda x: ("/tmp/dns_update", ".sh")
        mock_subprocess.return_value = 0
        # Simulate DNS propagation
        mock_txt_get.side_effect = [None, b"encodedtxt"]
        self.cahandler._dns_challenge_provision(fqdn, key_authorization, user_key)
        # Local script env built once (no process-wide set/unset)
        self.assertEqual(mock_env_handle.call_count, 1)
        mock_env_handle.assert_called_once_with()

        # Check subprocess called
        mock_subprocess.assert_called()
        # Check DNS record stored
        self.assertIn("_acme-challenge.example.com", self.cahandler.dns_record_dic)
        self.assertEqual(
            self.cahandler.dns_record_dic["_acme-challenge.example.com"],
            [b"encodedtxt"],
        )

    @patch("time.sleep")
    @patch("subprocess.call")
    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._dns_script_env")
    @patch("os.path.splitext")
    @patch("os.path.basename")
    @patch("acme2certifier.cahandlers.acme_ca_handler.sha256_hash")
    @patch("acme2certifier.cahandlers.acme_ca_handler.b64_url_encode")
    @patch("acme2certifier.cahandlers.acme_ca_handler.txt_get")
    def test_139_dns_challenge_provision_success(
        self,
        mock_txt_get,
        mock_b64_url_encode,
        mock_sha256_hash,
        mock_basename,
        mock_splitext,
        mock_env_handle,
        mock_subprocess,
        mock_sleep,
    ):
        """Test _dns_challenge_provision with successful DNS challenge provisioning."""
        self.cahandler.dns_update_script = "/tmp/dns_update.sh"
        self.cahandler.acme_sh_script = "/tmp/acme.sh"
        self.cahandler.acme_sh_shell = "/bin/bash"
        self.cahandler.dns_update_script_variables = {"TEST_VAR": "value"}
        self.cahandler.dns_validation_timeout = 10
        fqdn = "example.com"
        key_authorization = "key-auth"
        user_key = MagicMock()
        mock_sleep.return_value = Mock()
        # Setup mocks
        mock_sha256_hash.return_value = b"hashbytes"
        mock_b64_url_encode.return_value = b"encodedtxt"
        mock_basename.return_value = "dns_update.sh"
        mock_splitext.side_effect = lambda x: ("/tmp/dns_update", ".sh")
        mock_subprocess.return_value = 0
        # Simulate DNS propagation
        mock_txt_get.side_effect = [None, b"encodedtxt"]
        with self.assertLogs("test_a2c", level="DEBUG") as lcm:
            self.cahandler._dns_challenge_provision(fqdn, key_authorization, user_key)
        self.assertIn(
            "DEBUG:test_a2c:CAhandler._shell_exec(): using shell: /bin/bash",
            lcm.output,
        )

        # Local script env built once (no process-wide set/unset)
        self.assertEqual(mock_env_handle.call_count, 1)
        mock_env_handle.assert_called_once_with()

        # Check subprocess called
        mock_subprocess.assert_called()
        # Check DNS record stored
        self.assertIn("_acme-challenge.example.com", self.cahandler.dns_record_dic)
        self.assertEqual(
            self.cahandler.dns_record_dic["_acme-challenge.example.com"],
            [b"encodedtxt"],
        )

    @patch("time.sleep")
    @patch("subprocess.call")
    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._dns_script_env")
    @patch("os.path.splitext")
    @patch("os.path.basename")
    @patch("acme2certifier.cahandlers.acme_ca_handler.sha256_hash")
    @patch("acme2certifier.cahandlers.acme_ca_handler.b64_url_encode")
    @patch("acme2certifier.cahandlers.acme_ca_handler.txt_get")
    def test_140_dns_challenge_provision_success(
        self,
        mock_txt_get,
        mock_b64_url_encode,
        mock_sha256_hash,
        mock_basename,
        mock_splitext,
        mock_env_handle,
        mock_subprocess,
        mock_sleep,
    ):
        """Test _dns_challenge_provision with successful DNS challenge provisioning."""
        self.cahandler.dns_update_script = "/tmp/dns_update.sh"
        self.cahandler.acme_sh_script = "/tmp/acme.sh"
        self.cahandler.acme_sh_shell = "/bin/bash"
        self.cahandler.dns_update_script_variables = {"TEST_VAR": "value"}
        self.cahandler.dns_validation_timeout = 10
        fqdn = "example.com"
        key_authorization = "key-auth"
        user_key = MagicMock()
        mock_sleep.return_value = Mock()
        # Setup mocks
        mock_sha256_hash.return_value = b"hashbytes"
        mock_b64_url_encode.return_value = b"encodedtxt"
        mock_basename.return_value = "dns_update.sh"
        mock_splitext.side_effect = lambda x: ("/tmp/dns_update", ".sh")
        mock_subprocess.return_value = 0
        # Simulate DNS propagation
        mock_txt_get.return_value = b"encodedtxt"
        with self.assertLogs("test_a2c", level="DEBUG") as lcm:
            self.cahandler._dns_challenge_provision(fqdn, key_authorization, user_key)
        self.assertIn(
            "DEBUG:test_a2c:CAhandler._shell_exec(): using shell: /bin/bash",
            lcm.output,
        )
        self.assertIn(
            "DEBUG:test_a2c:_dns_challenge_provision(): found txt record in DNS",
            lcm.output,
        )
        # Local script env built once (no process-wide set/unset)
        self.assertEqual(mock_env_handle.call_count, 1)
        mock_env_handle.assert_called_once_with()

        # Check subprocess called
        mock_subprocess.assert_called()
        # Check DNS record stored
        self.assertIn("_acme-challenge.example.com", self.cahandler.dns_record_dic)
        self.assertEqual(
            self.cahandler.dns_record_dic["_acme-challenge.example.com"],
            [b"encodedtxt"],
        )

    @patch("time.sleep")
    @patch("subprocess.call")
    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._dns_script_env")
    @patch("os.path.splitext")
    @patch("os.path.basename")
    @patch("acme2certifier.acme_srv.helper.sha256_hash")
    @patch("acme2certifier.acme_srv.helper.b64_url_encode")
    @patch("acme2certifier.acme_srv.helper.txt_get")
    def test_141_dns_challenge_provision_timeout(
        self,
        mock_txt_get,
        mock_b64_url_encode,
        mock_sha256_hash,
        mock_basename,
        mock_splitext,
        mock_env_handle,
        mock_subprocess,
        mock_sleep,
    ):
        """Test _dns_challenge_provision with DNS propagation timeout."""
        self.cahandler.dns_update_script = "/tmp/dns_update.sh"
        self.cahandler.acme_sh_script = "/tmp/acme.sh"
        self.cahandler.acme_sh_shell = "/bin/bash"
        self.cahandler.dns_update_script_variables = {"TEST_VAR": "value"}
        self.cahandler.dns_validation_timeout = 10
        fqdn = "example.com"
        key_authorization = "key-auth"
        user_key = MagicMock()
        mock_sleep.return_value = Mock()
        mock_sha256_hash.return_value = b"hashbytes"
        mock_b64_url_encode.return_value = b"encodedtxt"
        mock_basename.return_value = "dns_update.sh"
        mock_splitext.side_effect = lambda x: ("/tmp/dns_update", ".sh")
        mock_subprocess.return_value = 0
        # Simulate DNS never propagates
        mock_txt_get.return_value = None

        self.cahandler._dns_challenge_provision(fqdn, key_authorization, user_key)

        # Should still store the record
        self.assertIn("_acme-challenge.example.com", self.cahandler.dns_record_dic)
        self.assertEqual(
            self.cahandler.dns_record_dic["_acme-challenge.example.com"],
            [b"4EsbamPacNncn5UI7noRUSqV4bk-1xyk8dpPgpQisJY"],
        )

    @patch("acme2certifier.cahandlers.acme_ca_handler.client.ClientV2")
    @patch("acme2certifier.cahandlers.acme_ca_handler.messages.Registration")
    @patch("acme2certifier.cahandlers.acme_ca_handler.messages.Directory")
    def test_142_existing_account_found(self, mock_directory, mock_reg, mock_client):
        """Test _registration_lookup with existing account found."""
        self.cahandler.acme_url = "https://acme.example.com"
        self.cahandler.path_dic = {"acct_path": "/acme/acct/"}
        self.cahandler.account = "12345"
        regr = MagicMock()
        regr.uri = "https://acme.example.com/acme/acct/12345"
        mock_client.query_registration.return_value = regr
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            result = self.cahandler._registration_lookup(
                mock_client, mock_reg, mock_directory, MagicMock()
            )
        self.assertEqual(result, regr)
        self.assertIn(
            "INFO:test_a2c:Found existing account: https://acme.example.com/acme/acct/12345",
            lcm.output,
        )

    @patch("acme2certifier.cahandlers.acme_ca_handler.client.ClientV2")
    @patch("acme2certifier.cahandlers.acme_ca_handler.messages.Registration")
    @patch("acme2certifier.cahandlers.acme_ca_handler.messages.Directory")
    def test_143_account_not_found_register_new(
        self, mock_directory, mock_reg, mock_client
    ):
        """Test _registration_lookup when account is not found and needs to be registered."""
        self.cahandler.acme_url = "https://acme.example.com"
        self.cahandler.path_dic = {"acct_path": "/acme/acct/"}
        self.cahandler.account = "12345"
        regr = MagicMock()
        delattr(regr, "uri")
        mock_client.query_registration.return_value = regr

        # Patch _account_register to return a new regr with uri
        new_regr = MagicMock()
        new_regr.uri = "https://acme.example.com/acme/acct/67890"
        self.cahandler._account_register = MagicMock(return_value=new_regr)
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            result = self.cahandler._registration_lookup(
                mock_client, mock_reg, mock_directory, MagicMock()
            )
        self.assertEqual(result, new_regr)
        self.assertIn(
            "ERROR:test_a2c:Account lookup failed. Account 12345 not found. Trying to register new account.",
            lcm.output,
        )
        self.assertIn(
            "INFO:test_a2c:New account: https://acme.example.com/acme/acct/67890",
            lcm.output,
        )

    @patch("acme2certifier.cahandlers.acme_ca_handler.client.ClientV2")
    @patch("acme2certifier.cahandlers.acme_ca_handler.messages.Registration")
    @patch("acme2certifier.cahandlers.acme_ca_handler.messages.Directory")
    def test_144_no_account_set_register_new(
        self, mock_directory, mock_reg, mock_client
    ):
        """Test _registration_lookup when no account is set and needs to be registered."""
        self.cahandler.acme_url = "https://acme.example.com"
        self.cahandler.path_dic = {"acct_path": "/acme/acct/"}
        self.cahandler.account = "12345"
        # Remove account
        self.cahandler.account = None
        # Patch _account_register to return a new regr with uri
        new_regr = MagicMock()
        new_regr.uri = "https://acme.example.com/acme/acct/99999"
        self.cahandler._account_register = MagicMock(return_value=new_regr)
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            result = self.cahandler._registration_lookup(
                mock_client, mock_reg, mock_directory, MagicMock()
            )
        self.assertEqual(result, new_regr)
        self.assertIn(
            "INFO:test_a2c:New account: https://acme.example.com/acme/acct/99999",
            lcm.output,
        )

    def test_145_jwk_strip_minimal_fields(self):
        """Test _jwk_strip returns minimal JWK for RSA key"""
        user_key = self._generate_full_jwk()
        stripped_key = self.cahandler._jwk_strip(user_key)
        self.assertIsInstance(stripped_key, josepy.JWKRSA)
        minimal_jwk = stripped_key.to_json()
        self.assertIn("kty", minimal_jwk)
        self.assertIn("n", minimal_jwk)
        self.assertIn("e", minimal_jwk)
        self.assertEqual(len(minimal_jwk), 3)  # Only minimal fields

    def test_146_jwk_strip_non_rsa_key(self):
        """Test _jwk_strip returns original key if not RSA"""
        user_key = self._generate_full_jwk()
        with patch.object(
            type(user_key),
            "to_json",
            return_value={"kty": "EC", "crv": "P-256", "x": "foo", "y": "bar"},
        ):
            result = self.cahandler._jwk_strip(user_key)
            self.assertEqual(result, user_key)

    def test_147_jwk_strip_missing_fields(self):
        """Test _jwk_strip returns None if required fields are missing"""
        user_key = self._generate_full_jwk()
        with patch.object(
            type(user_key), "to_json", return_value={"kty": "RSA", "e": "AQAB"}
        ):
            with self.assertLogs("test_a2c", level="INFO") as lcm:
                result = self.cahandler._jwk_strip(user_key)
            self.assertIn(
                "ERROR:test_a2c:Missing required JWK fields for RSA key: n", lcm.output
            )
            self.assertIsNone(result)

    def test_148_jwk_strip_invalid_jwk(self):
        """Test _jwk_strip handles exception when reconstructing JWKRSA"""
        user_key = self._generate_full_jwk()
        with patch.object(
            type(user_key), "to_json", return_value={"kty": "RSA", "n": None, "e": None}
        ):
            with self.assertLogs("test_a2c", level="INFO") as lcm:
                result = self.cahandler._jwk_strip(user_key)
            self.assertIn(
                "ERROR:test_a2c:Failed to strip JWK to minimal fields. Input: {'kty': 'RSA', 'n': None, 'e': None}, Error: 'NoneType' object has no attribute 'encode'",
                lcm.output,
            )
            self.assertIsNone(result)

    @patch("acme2certifier.cahandlers.acme_ca_handler.handler_config_check")
    def test_149_handler_check(self, mock_handler_check):
        """test handler_check"""
        mock_handler_check.return_value = "mock_handler_check"
        self.assertEqual("mock_handler_check", self.cahandler.handler_check())

    def test_150__order_authorization_unexpected_status(self):
        """CAhandler._order_authorization() - unexpected status branch"""
        cah = self.cahandler
        acmeclient = Mock()
        order = Mock()
        authzr = Mock()
        authzr.body = Mock()
        authzr.body.status = "foobar"
        order.authorizations = [authzr]
        user_key = Mock()
        with self.assertLogs("test_a2c", level="WARNING") as lcm:
            result = cah._order_authorization(acmeclient, order, user_key)
        self.assertFalse(result)
        self.assertIn("authorization in unexpected state: foobar", " ".join(lcm.output))

    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._acme_server_get")
    def test_151__synchronize_profiles_success(self, mock_url_get):
        """CAhandler._synchronize_profiles() - success path"""
        from acme2certifier.cahandlers.acme_ca_handler import CAhandler

        cah = self.cahandler
        mock_url_get.return_value = (
            json.dumps({"meta": {"profiles": {"foo": "bar"}}}),
            200,
            None,
        )
        repository = MagicMock()
        cah._synchronize_profiles(repository, "http://acme", 123456)
        self.assertTrue(repository.profile_list_set.called)
        args = repository.profile_list_set.call_args[0][0]
        self.assertIn("profiles", args["value"])
        self.assertIn("synchronized_at", args["value"])

    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._acme_server_get")
    def test_152__synchronize_profiles_error(self, mock_url_get):
        """CAhandler._synchronize_profiles() - error path"""
        from acme2certifier.cahandlers.acme_ca_handler import CAhandler

        cah = self.cahandler
        mock_url_get.return_value = ("fail", 500, "error")
        repository = MagicMock()
        with self.assertLogs("test_a2c", level="ERROR") as lcm:
            cah._synchronize_profiles(repository, "http://acme", 123456)
        self.assertIn("Error during profile synchronization", " ".join(lcm.output))

    @patch("acme2certifier.cahandlers.acme_ca_handler.Thread")
    @patch("acme2certifier.cahandlers.acme_ca_handler.uts_now", return_value=1000)
    def test_153_load_profiles_outdated_sync(self, mock_uts, mock_thread):
        """CAhandler.synchronize_profiles() - outdated, sync mode"""
        cah = self.cahandler
        repository = MagicMock()
        repository.profile_list_get.return_value = {"synchronized_at": 0}
        cah._synchronize_profiles = MagicMock()
        thread_instance = MagicMock()
        mock_thread.return_value = thread_instance
        cah.synchronize_profiles(repository, "http://acme", 100, async_mode=False)
        mock_thread.assert_called_once_with(
            target=cah._synchronize_profiles_once,
            args=(repository, "http://acme", 1000),
        )
        self.assertFalse(cah._synchronize_profiles.called)
        self.assertTrue(thread_instance.daemon)
        self.assertTrue(thread_instance.start.called)
        thread_instance.join.assert_called_once_with(timeout=2)

    @patch("acme2certifier.cahandlers.acme_ca_handler.Thread")
    @patch("acme2certifier.cahandlers.acme_ca_handler.uts_now", return_value=1000)
    def test_154_load_profiles_outdated_async(self, mock_uts, mock_thread):
        """CAhandler.synchronize_profiles() - outdated, async mode"""
        cah = self.cahandler
        repository = MagicMock()
        repository.profile_list_get.return_value = {"synchronized_at": 0}
        cah._synchronize_profiles = MagicMock()
        thread_instance = MagicMock()
        mock_thread.return_value = thread_instance
        cah.synchronize_profiles(repository, "http://acme", 100, async_mode=True)
        mock_thread.assert_called_once_with(
            target=cah._synchronize_profiles_once,
            args=(repository, "http://acme", 1000),
        )
        self.assertFalse(cah._synchronize_profiles.called)
        self.assertTrue(thread_instance.start.called)
        self.assertFalse(thread_instance.join.called)

    @patch("acme2certifier.cahandlers.acme_ca_handler.Thread")
    @patch("acme2certifier.cahandlers.acme_ca_handler.uts_now", return_value=1000)
    def test_155_load_profiles_up_to_date(self, mock_uts, mock_thread):
        """CAhandler.synchronize_profiles() - up-to-date profiles"""
        cah = self.cahandler
        repository = MagicMock()
        repository.profile_list_get.return_value = {
            "synchronized_at": 2000,
            "profiles": {"foo": "bar"},
        }
        cah._synchronize_profiles = MagicMock()
        profiles = cah.synchronize_profiles(
            repository, "http://acme", 100, async_mode=False
        )
        self.assertEqual(profiles, {"foo": "bar"})
        self.assertFalse(mock_thread.return_value.start.called)

    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._acme_server_get")
    def test_156__get_renewalinfo_endpoint_url_success(self, mock_url_get):
        """CAhandler._get_renewalinfo_endpoint_url() - directory has renewalInfo"""
        cah = self.cahandler
        directory_json = json.dumps({"renewalInfo": "http://acme/renewal-info"})
        mock_url_get.return_value = (directory_json, 200)
        url = cah._get_renewalinfo_endpoint_url("http://acme")
        self.assertEqual(url, "http://acme/renewal-info")

    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._acme_server_get")
    def test_157__get_renewalinfo_endpoint_url_no_renewalinfo(self, mock_url_get):
        """CAhandler._get_renewalinfo_endpoint_url() - directory missing renewalInfo"""
        cah = self.cahandler
        directory_json = json.dumps({"foo": "bar"})
        mock_url_get.return_value = (directory_json, 200)
        url = cah._get_renewalinfo_endpoint_url("http://acme")
        self.assertEqual(url, "http://acme/renewal-info")

    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._acme_server_get")
    def test_158__get_renewalinfo_endpoint_url_json_error(self, mock_url_get):
        """CAhandler._get_renewalinfo_endpoint_url() - JSON decode error"""
        cah = self.cahandler
        mock_url_get.return_value = ("notjson", 200)
        url = cah._get_renewalinfo_endpoint_url("http://acme")
        self.assertEqual(url, "http://acme/renewal-info")

    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._acme_server_get")
    def test_159__get_renewalinfo_endpoint_url_fetch_error(self, mock_url_get):
        """CAhandler._get_renewalinfo_endpoint_url() - fetch error"""
        cah = self.cahandler
        mock_url_get.return_value = ("fail", 500)
        url = cah._get_renewalinfo_endpoint_url("http://acme")
        self.assertEqual(url, "http://acme/renewal-info")

    @patch(
        "acme2certifier.cahandlers.acme_ca_handler.CAhandler._acme_server_get",
        side_effect=Exception("fail"),
    )
    def test_160__get_renewalinfo_endpoint_url_exception(self, mock_url_get):
        """CAhandler._get_renewalinfo_endpoint_url() - exception"""
        cah = self.cahandler
        url = cah._get_renewalinfo_endpoint_url("http://acme")
        self.assertEqual(url, "http://acme/renewal-info")

    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._acme_server_get")
    def test_161_lookup_renewalinfo_success(self, mock_url_get):
        """CAhandler.lookup_renewalinfo() - success"""
        cah = self.cahandler
        renewalinfo_json = json.dumps({"cert": "foo", "csr": "bar"})
        mock_url_get.return_value = (renewalinfo_json, 200)
        code, dic = cah.lookup_renewalinfo("http://acme", "abc123")
        self.assertEqual(code, 200)
        self.assertEqual(dic, {"cert": "foo", "csr": "bar"})

    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._acme_server_get")
    def test_162_lookup_renewalinfo_json_error(self, mock_url_get):
        """CAhandler.lookup_renewalinfo() - JSON decode error"""
        cah = self.cahandler
        mock_url_get.return_value = ("notjson", 200)
        code, dic = cah.lookup_renewalinfo("http://acme", "abc123")
        self.assertEqual(code, 500)
        self.assertEqual(dic, {})

    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._acme_server_get")
    def test_163_lookup_renewalinfo_unexpected_response(self, mock_url_get):
        """CAhandler.lookup_renewalinfo() - unexpected response"""
        cah = self.cahandler
        mock_url_get.return_value = "fail"
        code, dic = cah.lookup_renewalinfo("http://acme", "abc123")
        self.assertEqual(code, 500)
        self.assertEqual(dic, {})

    @patch(
        "acme2certifier.cahandlers.acme_ca_handler.CAhandler._acme_server_get",
        side_effect=Exception("fail"),
    )
    def test_164_lookup_renewalinfo_exception(self, mock_url_get):
        """CAhandler.lookup_renewalinfo() - exception"""
        cah = self.cahandler
        code, dic = cah.lookup_renewalinfo("http://acme", "abc123")
        self.assertEqual(code, 400)
        self.assertEqual(dic, {})

    def test_165_config_profiles_load_from_db(self):
        """_config_profiles_load loads profiles from db when profiles_sync is set"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"profiles_sync": "True"}
        self.cahandler.dbstore.hkparameter_get = MagicMock(
            return_value=json.dumps({"profiles": {"p1": "v1"}})
        )
        profiles = self.cahandler._config_profiles_load(parser)
        self.assertEqual({"p1": "v1"}, profiles)
        self.cahandler.dbstore.hkparameter_get.assert_called_once_with("profiles")

    def test_166_config_profiles_load_from_db_error(self):
        """_config_profiles_load returns empty dict on db/json failure"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"profiles_sync": "True"}
        self.cahandler.dbstore.hkparameter_get = MagicMock(
            side_effect=Exception("db fail")
        )
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            profiles = self.cahandler._config_profiles_load(parser)
        self.assertEqual({}, profiles)
        self.assertIn(
            "CRITICAL:test_a2c:Database error: failed to get profile list: db fail",
            lcm.output,
        )

    def test_167_handle_pending_status_no_challenge(self):
        """_handle_pending_status returns False when challenge cannot be answered"""
        from acme import messages

        authzr = Mock()
        authzr.body.status = messages.STATUS_PENDING
        order = Mock()
        order.authorizations = [authzr]
        with patch.object(
            self.cahandler,
            "_challenge_info",
            return_value=(None, {"type": "dns-01", "status": "pending"}, None),
        ):
            self.assertFalse(self.cahandler._order_authorization(Mock(), order, Mock()))

    @patch("acme2certifier.cahandlers.acme_ca_handler.eab_profile_header_info_check")
    def test_168_enroll_csr_rejected(self, mock_eab):
        """enroll logs and returns error when CSR is rejected by eab/header checks"""
        mock_eab.return_value = "CSR rejected by profile"
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(
                ("CSR rejected by profile", None, None, None),
                self.cahandler.enroll("csr"),
            )
        self.assertIn(
            "ERROR:test_a2c:Enrollment error: CSR rejected. CSR rejected by profile",
            lcm.output,
        )

    def test_169_keyfile_write_mode_0600(self):
        """_keyfile_write creates/replaces file with mode 0600"""
        import stat
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "acme_account.json")
            self.cahandler._keyfile_write(path, '{"k":1}')
            self.assertTrue(os.path.exists(path))
            self.assertEqual(0o600, stat.S_IMODE(os.stat(path).st_mode))
            with open(path, encoding="utf8") as fso:
                self.assertEqual('{"k":1}', fso.read())
            self.cahandler._keyfile_write(path, '{"k":2}')
            self.assertEqual(0o600, stat.S_IMODE(os.stat(path).st_mode))
            with open(path, encoding="utf8") as fso:
                self.assertEqual('{"k":2}', fso.read())

    @patch("acme2certifier.cahandlers.acme_ca_handler.eab_profile_warn_if_denied")
    def test_170_eab_try_set_paired_acme_keyfile_denied(self, mock_denied):
        """_eab_try_set_paired_acme_keyfile returns False when profile denies the key"""
        mock_denied.return_value = True
        self.assertFalse(
            self.cahandler._eab_try_set_paired_acme_keyfile(
                "acme_keyfile", ["/a.json", "/b.json"]
            )
        )

    @patch("acme2certifier.cahandlers.acme_ca_handler.eab_profile_path_under_base")
    @patch("acme2certifier.cahandlers.acme_ca_handler.eab_profile_warn_if_denied")
    def test_171_eab_try_set_paired_acme_keyfile_outside_base(
        self, mock_denied, mock_path
    ):
        """_eab_try_set_paired_acme_keyfile returns False when path fails allowlist"""
        mock_denied.return_value = False
        mock_path.return_value = False
        self.cahandler.acme_url = "https://acme.example/dir"
        self.cahandler.acme_keypath = "/var/www/acme2certifier/volume/acme"
        self.cahandler._eab_paired_acme_url_list = [
            "https://acme.example/dir",
            "https://other.example/dir",
        ]
        self.cahandler.acme_keyfile = "default.json"
        self.assertFalse(
            self.cahandler._eab_try_set_paired_acme_keyfile(
                "acme_keyfile",
                ["/etc/passwd", "/var/www/acme2certifier/volume/acme/ok.json"],
            )
        )
        self.assertEqual("default.json", self.cahandler.acme_keyfile)
        mock_path.assert_called_once()

    def test_172_eab_apply_acme_url_side_effects_missing_keypath(self):
        """_eab_apply_acme_url_side_effects errors when acme_keypath is missing"""
        self.cahandler.acme_keypath = None
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            result = self.cahandler._eab_apply_acme_url_side_effects(
                "https://acme.example/dir"
            )
        self.assertEqual("acme_keypath is missing in config", result)
        self.assertIn(
            "ERROR:test_a2c:acme_keypath is missing in config",
            lcm.output,
        )

    @patch("acme2certifier.cahandlers.acme_ca_handler.client_parameter_validate")
    @patch("acme2certifier.cahandlers.acme_ca_handler.eab_profile_warn_if_denied")
    def test_173_eab_profile_list_set_denied_after_validate(
        self, mock_denied, mock_val
    ):
        """_eab_profile_list_set returns None when profile denies after validation"""
        mock_val.return_value = ("http://acme.example", None)
        mock_denied.return_value = True
        result = self.cahandler._eab_profile_list_set(
            "csr", "acme_url", ["http://acme.example"]
        )
        self.assertIsNone(result)

    @patch("requests.post")
    def test_174__zerossl_eab_get_non_json(self, mock_post):
        """non-JSON ZeroSSL body does not set EAB credentials"""
        mock_post.return_value.is_redirect = False
        mock_post.return_value.status_code = 502
        mock_post.return_value.json.side_effect = ValueError("bad json")
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._zerossl_eab_get()
        self._assert_zerossl_eab_post(mock_post)
        self.assertFalse(self.cahandler.eab_kid)
        self.assertFalse(self.cahandler.eab_hmac_key)
        self.assertIn(
            "ERROR:test_a2c:Could not get eab credentials from ZeroSSL: HTTP 502",
            lcm.output,
        )

    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._user_key_load")
    @patch("os.path.exists")
    def test_175_revoke_without_loaded_key(self, mock_exists, mock_load):
        """revoke returns serverInternal when the key file exists but no key loads"""
        self.cahandler.acme_keyfile = "keyfile"
        mock_exists.return_value = True
        mock_load.return_value = None
        self.assertEqual(
            (500, "urn:ietf:params:acme:error:serverInternal", None),
            self.cahandler.revoke("cert", "reason", "date"),
        )

    def test_176_eab_profile_list_check_shortname_denylist(self):
        """shortname_denylist list values are stored on the handler."""
        self.cahandler.shortname_denylist = []
        result = self.cahandler.eab_profile_list_check(
            None, "csr", "shortname_denylist", ["mail", "vpn"]
        )
        self.assertIsNone(result)
        self.assertEqual(["mail", "vpn"], self.cahandler.shortname_denylist)

    def test_177_eab_profile_list_check_shortname_denylist_not_list(self):
        """A non-list shortname_denylist is rejected with a warning."""
        self.cahandler.shortname_denylist = ["keep"]
        with self.assertLogs("test_a2c", level="WARNING") as lcm:
            result = self.cahandler.eab_profile_list_check(
                None, "csr", "shortname_denylist", "mail"
            )
        self.assertIsNone(result)
        self.assertEqual(["keep"], self.cahandler.shortname_denylist)
        self.assertIn(
            "WARNING:test_a2c:handler specific EAB profile list checking: shortname_denylist must be a list",
            lcm.output,
        )

    @patch("acme2certifier.acme_srv.helpers.config.header_info_lookup")
    def test_178_eab_profile_list_check_redacts_credential(self, mock_hil):
        """a credential given as a list is set on the handler but not logged"""
        mock_hil.return_value = None
        self.cahandler.eab_hmac_key = "old"
        with self.assertLogs("test_a2c", level="DEBUG") as lcm:
            result = self.cahandler.eab_profile_list_check(
                None, "csr", "eab_hmac_key", ["s3cret-value", "other-value"]
            )
        self.assertIsNone(result)
        self.assertEqual("s3cret-value", self.cahandler.eab_hmac_key)
        joined = "\n".join(lcm.output)
        self.assertNotIn("s3cret-value", joined)
        self.assertNotIn("other-value", joined)
        self.assertIn("setting attribute: eab_hmac_key to <redacted>", joined)

    def test_179_eab_profile_list_check_unknown_attribute_redacts_credential(self):
        """the error about an ignored list attribute does not show a credential"""
        with self.assertLogs("test_a2c", level="DEBUG") as lcm:
            result = self.cahandler.eab_profile_list_check(
                None, "csr", "unknown_password", ["s3cret-value"]
            )
        self.assertIsNone(result)
        self.assertNotIn("s3cret-value", "\n".join(lcm.output))
        self.assertIn(
            "ERROR:test_a2c:handler specific EAB profile list checking: ignore list attribute: key: unknown_password value: <redacted>",
            lcm.output,
        )

    def _eab_profile_apply(self, profile, revocation=False):
        """run an EAB profile against a handler reset to its configured defaults"""
        from acme2certifier.acme_srv.helpers.eab import (
            eab_profile_check,
            eab_profile_revocation_check,
        )

        self.cahandler.acme_keypath = "/var/www/acme2certifier/volume/acme"
        self.cahandler.acme_url = "http://acme-le-sim-1.acme"
        self.cahandler.acme_keyfile = (
            "/var/www/acme2certifier/volume/acme/acme-le-sim-1.acme.json"
        )
        self.cahandler.eab_handler = MagicMock()
        eab_handler = self.cahandler.eab_handler.return_value.__enter__.return_value
        eab_handler.eab_profile_get.return_value = profile
        if revocation:
            eab_profile_revocation_check(self.logger, self.cahandler, "cert")
        else:
            self.assertFalse(
                eab_profile_check(self.logger, self.cahandler, "csr", "profile")
            )

    @patch("acme2certifier.cahandlers.acme_ca_handler.client_parameter_validate")
    def test_180_eab_profile_acme_keyfile_before_acme_url(self, mock_val):
        """acme_keyfile of a profile survives an acme_url list in either key order"""
        mock_val.return_value = ("http://acme-le-sim-2.acme", None)
        keyfile = "/var/www/acme2certifier/volume/acme/kid.json"
        url_list = ["http://acme-le-sim-2.acme"]
        for revocation in (False, True):
            for profile in (
                {"acme_url": url_list, "acme_keyfile": keyfile},
                {"acme_keyfile": keyfile, "acme_url": url_list},
            ):
                with self.subTest(revocation=revocation, keys=list(profile)):
                    self._eab_profile_apply(profile, revocation)
                    self.assertEqual(
                        "http://acme-le-sim-2.acme", self.cahandler.acme_url
                    )
                    self.assertEqual(keyfile, self.cahandler.acme_keyfile)

    @patch("acme2certifier.cahandlers.acme_ca_handler.client_parameter_validate")
    def test_181_eab_profile_paired_acme_keyfile_before_acme_url(self, mock_val):
        """acme_keyfile list is paired with the selected acme_url in either key order"""
        mock_val.return_value = ("http://acme-le-sim-2.acme", None)
        url_list = ["http://acme-le-sim-1.acme", "http://acme-le-sim-2.acme"]
        keyfile_list = [
            "/var/www/acme2certifier/volume/acme/kid-1.json",
            "/var/www/acme2certifier/volume/acme/kid-2.json",
        ]
        for revocation in (False, True):
            for profile in (
                {"acme_url": url_list, "acme_keyfile": keyfile_list},
                {"acme_keyfile": keyfile_list, "acme_url": url_list},
            ):
                with self.subTest(revocation=revocation, keys=list(profile)):
                    self._eab_profile_apply(profile, revocation)
                    self.assertEqual(
                        "http://acme-le-sim-2.acme", self.cahandler.acme_url
                    )
                    self.assertEqual(keyfile_list[1], self.cahandler.acme_keyfile)

    def test_182_order_new_profile_unsupported_library(self):
        """profiled new_order fails when acme library has no profile argument"""

        def old_new_order(csr_pem):
            return "new_order"

        acmeclient = Mock()
        acmeclient.new_order = old_new_order
        self.cahandler.profile = "shortlived"
        with self.assertRaises(RuntimeError) as err:
            self.cahandler._order_new(acmeclient, "csr")
        self.assertEqual(
            "ACME profile 'shortlived' is configured, but the installed acme "
            "library does not support the profile parameter",
            str(err.exception),
        )

    def test_183_order_new_without_profile_unsupported_library(self):
        """unprofiled new_order still works with an acme library lacking profile"""
        calls = []

        def old_new_order(csr_pem):
            calls.append(csr_pem)
            return "new_order"

        acmeclient = Mock()
        acmeclient.new_order = old_new_order
        self.assertEqual("new_order", self.cahandler._order_new(acmeclient, "csr"))
        self.assertEqual(["csr"], calls)

    def test_184_order_new_profile_signature_unreadable(self):
        """unreadable new_order signature is treated as missing profile support"""
        acmeclient = Mock()
        acmeclient.new_order = Mock(return_value="new_order")
        self.cahandler.profile = "shortlived"
        with patch(
            "acme2certifier.cahandlers.acme_ca_handler.inspect.signature",
            side_effect=ValueError("no signature"),
        ):
            with self.assertRaises(RuntimeError) as err:
                self.cahandler._order_new(acmeclient, "csr")
        self.assertIn("does not support the profile parameter", str(err.exception))
        acmeclient.new_order.assert_not_called()

    def test_185_order_new_failed_without_profile_not_retried(self):
        """failed unprofiled new_order is raised and not retried"""
        acmeclient = Mock()
        acmeclient.new_order.side_effect = [Exception("mock_new"), "new_order"]
        with self.assertRaises(Exception) as err:
            self.cahandler._order_new(acmeclient, "csr_pem")
        self.assertEqual("mock_new", str(err.exception))
        acmeclient.new_order.assert_called_once_with(csr_pem="csr_pem")

    def test_186_client_network(self):
        """_client_network() ClientNetwork is bound to the acme server"""
        from acme2certifier.cahandlers.acme_ca_handler import AcmeServerAdapter

        self.cahandler.acme_url = "https://acme.example.com"
        net = self.cahandler._client_network("key", verify_ssl=False)
        self.assertEqual("key", net.key)
        self.assertFalse(net.verify_ssl)
        for prefix in ("http://", "https://"):
            self.assertIsInstance(net.session.adapters[prefix], AcmeServerAdapter)
            self.assertEqual(
                ("https", "acme.example.com", 443),
                net.session.adapters[prefix].acme_server,
            )

    def test_187_acme_server_adapter(self):
        """AcmeServerAdapter._server() returns scheme, host and port of an url"""
        from acme2certifier.cahandlers.acme_ca_handler import AcmeServerAdapter

        for url, result in (
            ("https://acme.example.com/cert/1", ("https", "acme.example.com", 443)),
            ("https://ACME.example.com:443", ("https", "acme.example.com", 443)),
            ("HTTP://acme.example.com", ("http", "acme.example.com", 80)),
            ("https://acme.example.com:8443/", ("https", "acme.example.com", 8443)),
            ("https://acme.example.com@internal/", ("https", "internal", 443)),
            ("http://[::1]:9000/directory", ("http", "::1", 9000)),
            ("https://acme.example.com:port/", None),
            ("/acme/cert/1", None),
            ("", None),
            (None, None),
        ):
            self.assertEqual(result, AcmeServerAdapter._server(url), url)

    def test_188_acme_server_adapter_acme_url(self):
        """AcmeServerAdapter() normalizes acme_url the way requests does for urls"""
        from acme2certifier.cahandlers.acme_ca_handler import AcmeServerAdapter

        for acme_url, result in (
            ("https://acme.example.com/v2/DV90", ("https", "acme.example.com", 443)),
            ("HTTP://ACME.example.com:9000", ("http", "acme.example.com", 9000)),
            ("https://bücher.example", ("https", "xn--bcher-kva.example", 443)),
            ("acme.example.com", None),
            ("", None),
            (None, None),
        ):
            self.assertEqual(result, AcmeServerAdapter(acme_url).acme_server, acme_url)

    @patch("requests.adapters.HTTPAdapter.send")
    def test_189_client_network_link(self, mock_send):
        """links of the acme server pointing to another host are refused"""
        import requests

        response = requests.Response()
        response.status_code = 200
        response._content = b"{}"
        mock_send.return_value = response
        self.cahandler.acme_url = "https://acme.example.com"
        net = self.cahandler._client_network("key")
        net.session.get("https://acme.example.com/directory")
        self.assertEqual(1, mock_send.call_count)
        with self.assertRaises(requests.exceptions.RequestException) as err:
            net.session.post("http://127.0.0.1:9100/admin/reload", data="data")
        self.assertIn(
            "Refusing request to http://127.0.0.1:9100/admin/reload",
            str(err.exception),
        )
        self.assertEqual(1, mock_send.call_count)
        for url in (
            "http://acme.example.com/directory",
            "https://acme.example.com:8443/directory",
            "https://acme.example.com@127.0.0.1/directory",
            "https://acme.example.com.evil.example/directory",
        ):
            with self.assertRaises(requests.exceptions.RequestException):
                net.session.get(url)
        self.assertEqual(1, mock_send.call_count)
        net.session.get("https://ACME.example.com:443/directory")
        self.assertEqual(2, mock_send.call_count)
        self.cahandler.acme_url = None
        net = self.cahandler._client_network("key")
        with self.assertRaises(requests.exceptions.RequestException):
            net.session.get("https://acme.example.com/directory")
        self.assertEqual(2, mock_send.call_count)

    def _acme_server_redirect(self, request, **_kwargs):
        """answer of an acme server which redirects to self.redirect_target"""
        import requests

        response = requests.Response()
        response.status_code = 303
        response.url = request.url
        response.request = request
        response._content = b""
        response.headers["Location"] = self.redirect_target
        if request.url.endswith("/acme/cert/2"):
            response.status_code = 200
            response._content = b'{"foo": "bar"}'
        return response

    @patch("requests.adapters.HTTPAdapter.send")
    def test_190_client_network_redirect(self, mock_send):
        """redirects of the acme server pointing to another host are refused"""
        import requests

        mock_send.side_effect = self._acme_server_redirect
        self.cahandler.acme_url = "https://acme.example.com"
        net = self.cahandler._client_network("key")
        self.redirect_target = "http://127.0.0.1:9100/admin/export?format=csv"
        with self.assertRaises(requests.exceptions.RequestException) as err:
            net.session.post("https://acme.example.com/acme/cert/1", data="data")
        self.assertIn(
            "http://127.0.0.1:9100/admin/export?format=csv",
            str(err.exception),
        )
        self.assertEqual(1, mock_send.call_count)
        self.redirect_target = "/acme/cert/2"
        response = net.session.post("https://acme.example.com/acme/cert/1", data="data")
        self.assertEqual(200, response.status_code)
        self.assertEqual("https://acme.example.com/acme/cert/2", response.url)
        self.assertEqual(3, mock_send.call_count)

    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._user_key_load")
    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._client_network")
    def test_191_enroll_client_network(self, mock_net, mock_key):
        """enroll() uses _client_network() to reach the acme server"""
        mock_key.return_value = "key"
        self.cahandler.acme_url = "https://acme.example.com"
        self.cahandler.ssl_verify = False
        mock_net.return_value.get.side_effect = Exception("directory")
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(
                ("directory", None, None, None), self.cahandler.enroll("csr")
            )
        self.assertIn("ERROR:test_a2c:Enrollment error: directory", lcm.output)
        mock_net.assert_called_with("key", verify_ssl=False)
        mock_net.return_value.get.assert_called_with(
            "https://acme.example.com/directory"
        )

    @patch("acme.client.ClientV2")
    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._client_network")
    def test_192_revoke_for_account_client_network(self, mock_net, mock_client):
        """_revoke_for_account() uses _client_network() to reach the acme server"""
        self.cahandler.acme_url = "https://acme.example.com"
        mock_net.return_value.get.side_effect = Exception("directory")
        with self.assertRaises(Exception) as err:
            self.cahandler._revoke_for_account("key", "cert")
        self.assertEqual("directory", str(err.exception))
        mock_net.assert_called_with("key")
        mock_net.return_value.get.assert_called_with(
            "https://acme.example.com/directory"
        )
        self.assertFalse(mock_client.called)

    @patch("requests.adapters.HTTPAdapter.send")
    def test_193__acme_server_get(self, mock_send):
        """_acme_server_get() returns content, status code and error"""
        import requests

        response = requests.Response()
        response.status_code = 200
        response._content = b'{"foo": "bar"}'
        mock_send.return_value = response
        self.assertEqual(
            ('{"foo": "bar"}', 200, None),
            self.cahandler._acme_server_get(
                "https://acme.example.com", "https://acme.example.com/directory"
            ),
        )
        request = mock_send.call_args[0][0]
        self.assertEqual("https://acme.example.com/directory", request.url)
        self.assertEqual("acme2certifier", request.headers["User-Agent"])
        self.assertEqual(10, mock_send.call_args[1]["timeout"])
        response.status_code = 404
        response.reason = "Not Found"
        self.assertEqual(
            ('{"foo": "bar"}', 404, "https://acme.example.com/directory Not Found"),
            self.cahandler._acme_server_get(
                "https://acme.example.com", "https://acme.example.com/directory", 5
            ),
        )
        self.assertEqual(5, mock_send.call_args[1]["timeout"])

    @patch("requests.adapters.HTTPAdapter.send")
    def test_194__acme_server_get_other_host(self, mock_send):
        """_acme_server_get() refuses links and redirects to another host"""
        mock_send.side_effect = self._acme_server_redirect
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(
                (None, 500, "Could not fetch URL: http://127.0.0.1:9100/admin/export"),
                self.cahandler._acme_server_get(
                    "https://acme.example.com", "http://127.0.0.1:9100/admin/export"
                ),
            )
        self.assertIn(
            "ERROR:test_a2c:Could not fetch URL: Refusing request to http://127.0.0.1:9100/admin/export: not on the ACME server configured in acme_url",
            lcm.output,
        )
        self.assertFalse(mock_send.called)
        self.redirect_target = "http://127.0.0.1:9100/admin/export?format=csv"
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(
                (None, 500, "Could not fetch URL: https://acme.example.com/directory"),
                self.cahandler._acme_server_get(
                    "https://acme.example.com", "https://acme.example.com/directory"
                ),
            )
        self.assertTrue(
            any(
                "http://127.0.0.1:9100/admin/export?format=csv" in line
                for line in lcm.output
            )
        )
        self.assertEqual(1, mock_send.call_count)
        self.redirect_target = "/acme/cert/2"
        self.assertEqual(
            ('{"foo": "bar"}', 200, None),
            self.cahandler._acme_server_get(
                "https://acme.example.com", "https://acme.example.com/directory"
            ),
        )
        self.assertEqual(3, mock_send.call_count)

    @patch("requests.adapters.HTTPAdapter.send")
    def test_195_lookup_renewalinfo_other_host(self, mock_send):
        """lookup_renewalinfo() refuses a renewalInfo link to another host"""
        import requests

        response = requests.Response()
        response.status_code = 200
        response._content = b'{"renewalInfo": "http://127.0.0.1:9100/admin/export?x="}'
        mock_send.return_value = response
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(
                (500, {}),
                self.cahandler.lookup_renewalinfo("https://acme.example.com", "certid"),
            )
        self.assertIn(
            "ERROR:test_a2c:Could not fetch URL: Refusing request to http://127.0.0.1:9100/admin/export?x=/certid: not on the ACME server configured in acme_url",
            lcm.output,
        )
        self.assertEqual(1, mock_send.call_count)
        self.assertEqual(
            "https://acme.example.com/directory", mock_send.call_args[0][0].url
        )

    def test_196_new_order_supports_profile_parameter(self):
        """new_order with an explicit profile argument is treated as supported."""
        from acme2certifier.cahandlers.acme_ca_handler import (
            _new_order_supports_profile,
        )

        def new_order(csr_pem, profile=None):
            return csr_pem, profile

        def new_order_kwonly(csr_pem, *, profile=None):
            return csr_pem, profile

        self.assertTrue(_new_order_supports_profile(new_order))
        self.assertTrue(_new_order_supports_profile(new_order_kwonly))

    def test_197_order_new_profile_ignored_when_unsupported(self):
        """unsupported profile is omitted when profile_ignore_unsupported is on"""
        calls = []

        def old_new_order(csr_pem):
            calls.append(csr_pem)
            return "new_order"

        acmeclient = Mock()
        acmeclient.new_order = old_new_order
        self.cahandler.profile = "shortlived"
        self.cahandler.profile_ignore_unsupported = True
        with self.assertLogs("test_a2c", level="WARNING") as lcm:
            self.assertEqual("new_order", self.cahandler._order_new(acmeclient, "csr"))
        self.assertEqual(["csr"], calls)
        self.assertIn(
            "WARNING:test_a2c:CAhandler._order_new() ACME profile 'shortlived' "
            "ignored: installed acme library does not support the profile parameter",
            lcm.output,
        )

    def test_198_order_new_profile_kept_when_library_supports_it(self):
        """supported profile is still forwarded when ignore flag is on"""
        acmeclient = Mock()
        acmeclient.new_order = Mock(return_value="new_order")
        self.cahandler.profile = "profile"
        self.cahandler.profile_ignore_unsupported = True
        self.assertEqual("new_order", self.cahandler._order_new(acmeclient, "csr"))
        acmeclient.new_order.assert_called_once_with(csr_pem="csr", profile="profile")

    @patch("acme2certifier.cahandlers.acme_ca_handler.load_config")
    def test_199_config_load_profile_ignore_unsupported(self, mock_load_cfg):
        """profile_ignore_unsupported loads from the CAhandler section"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {
            "acme_url": "http://acme.example",
            "acme_keyfile": "key.json",
            "profile_ignore_unsupported": "True",
        }
        mock_load_cfg.return_value = parser
        self.cahandler._config_load()
        self.assertTrue(self.cahandler.profile_ignore_unsupported)

    @patch("acme2certifier.cahandlers.acme_ca_handler.load_config")
    def test_200_config_load_profile_ignore_unsupported_invalid(self, mock_load_cfg):
        """invalid profile_ignore_unsupported keeps the default off"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {
            "acme_url": "http://acme.example",
            "acme_keyfile": "key.json",
            "profile_ignore_unsupported": "maybe",
        }
        mock_load_cfg.return_value = parser
        with self.assertLogs("test_a2c", level="WARNING") as lcm:
            self.cahandler._config_load()
        self.assertFalse(self.cahandler.profile_ignore_unsupported)
        self.assertTrue(
            any(
                "Failed to parse profile_ignore_unsupported parameter" in line
                for line in lcm.output
            )
        )

    def test_201_keyfile_mode_check_restricts(self):
        """_keyfile_mode_check sets a key file with group or other access to 0600"""
        import stat
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "acme_account.json")
            for mode in (0o644, 0o640, 0o604, 0o666):
                with open(path, "w", encoding="utf8") as fso:
                    fso.write('{"k":1}')
                os.chmod(path, mode)
                with self.assertLogs("test_a2c", level="WARNING") as lcm:
                    self.cahandler._keyfile_mode_check(path)
                self.assertEqual(0o600, stat.S_IMODE(os.stat(path).st_mode))
                self.assertIn(
                    f"WARNING:test_a2c:File permissions {mode:o} for acme_keyfile '{path}' were too permissive and have been changed to 600. Replace the account key if other local users had access to it.",
                    lcm.output,
                )

    @patch("os.chmod")
    @patch("os.stat")
    def test_202_keyfile_mode_check_unchanged(self, mock_stat, mock_chmod):
        """_keyfile_mode_check does not touch a key file only its owner can access"""
        for st_mode in (0o100600, 0o100400):
            mock_stat.return_value = Mock(st_mode=st_mode)
            with self.assertLogs("test_a2c", level="DEBUG") as lcm:
                self.cahandler._keyfile_mode_check("acme_keyfile")
            self.assertEqual(
                ["DEBUG:test_a2c:CAhandler._keyfile_mode_check(acme_keyfile)"],
                lcm.output,
            )
            self.assertFalse(mock_chmod.called)

    @patch("os.chmod")
    @patch("os.stat")
    def test_203_keyfile_mode_check_chmod_fails(self, mock_stat, mock_chmod):
        """_keyfile_mode_check reports a failing chmod as error without raising"""
        mock_stat.return_value = Mock(st_mode=0o100644)
        mock_chmod.side_effect = PermissionError("ex_chmod")
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._keyfile_mode_check("acme_keyfile")
        mock_chmod.assert_called_once_with("acme_keyfile", 0o600)
        self.assertEqual(
            [
                "ERROR:test_a2c:Could not restrict file permissions for acme_keyfile 'acme_keyfile' to 600: ex_chmod"
            ],
            lcm.output,
        )

    @patch("os.chmod")
    @patch("os.stat")
    def test_204_keyfile_mode_check_stat_fails(self, mock_stat, mock_chmod):
        """_keyfile_mode_check reports a failing stat as error without raising"""
        mock_stat.side_effect = OSError("ex_stat")
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._keyfile_mode_check("acme_keyfile")
        self.assertFalse(mock_chmod.called)
        self.assertIn(
            "ERROR:test_a2c:Could not restrict file permissions for acme_keyfile 'acme_keyfile' to 600: ex_stat",
            lcm.output,
        )

    def test_205__user_key_load_restricts_existing_keyfile(self):
        """_user_key_load loads a 0644 key file of a release before 0.46 as 0600"""
        import stat
        import tempfile

        key_dic = self._generate_full_jwk().to_json()
        key_dic["account"] = "account"
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "acme_account.json")
            with open(path, "w", encoding="utf8") as fso:
                fso.write(json.dumps(key_dic))
            os.chmod(path, 0o644)
            self.cahandler.acme_keyfile = path
            with self.assertLogs("test_a2c", level="INFO") as lcm:
                user_key = self.cahandler._user_key_load()
            self.assertIsInstance(user_key, josepy.JWKRSA)
            self.assertEqual("account", self.cahandler.account)
            self.assertEqual(0o600, stat.S_IMODE(os.stat(path).st_mode))
            self.assertIn("INFO:test_a2c:Account account found in keyfile", lcm.output)
            self.assertTrue(
                any("were too permissive" in line for line in lcm.output), lcm.output
            )

    @patch(
        "acme2certifier.cahandlers.acme_ca_handler.CAhandler._dns_challenge_deprovision"
    )
    @patch("acme2certifier.cahandlers.acme_ca_handler.client.ClientV2")
    @patch("acme2certifier.cahandlers.acme_ca_handler.josepy.jwk.JWKRSA")
    def test_206_order_issue_finalize_fails_dns_cleanup(
        self, mock_jwk, mock_client, mock_deprovision
    ):
        """_order_issue deprovisions dns records when poll_and_finalize raises"""
        acmeclient = mock_client
        self.cahandler.dns_update_script = "mock_dns_update_script"
        self.cahandler.acme_sh_script = "mock_acme_sh_script"
        self.cahandler._order_new = MagicMock(return_value=MagicMock())
        self.cahandler._order_authorization = MagicMock(return_value=True)
        acmeclient.poll_and_finalize.side_effect = Exception("badCSR")
        with self.assertRaises(Exception) as err:
            self.cahandler._order_issue(acmeclient, mock_jwk, "dummy_csr")
        self.assertEqual("badCSR", str(err.exception))
        self.assertTrue(mock_deprovision.called)

    @patch(
        "acme2certifier.cahandlers.acme_ca_handler.CAhandler._dns_challenge_deprovision"
    )
    @patch("acme2certifier.cahandlers.acme_ca_handler.client.ClientV2")
    @patch("acme2certifier.cahandlers.acme_ca_handler.josepy.jwk.JWKRSA")
    def test_207_order_issue_authorization_fails_dns_cleanup(
        self, mock_jwk, mock_client, mock_deprovision
    ):
        """_order_issue deprovisions dns records when authorization raises"""
        acmeclient = mock_client
        self.cahandler.dns_update_script = "mock_dns_update_script"
        self.cahandler.acme_sh_script = "mock_acme_sh_script"
        self.cahandler._order_new = MagicMock(return_value=MagicMock())
        self.cahandler._order_authorization = MagicMock(
            side_effect=Exception("answer_challenge failed")
        )
        with self.assertRaises(Exception) as err:
            self.cahandler._order_issue(acmeclient, mock_jwk, "dummy_csr")
        self.assertEqual("answer_challenge failed", str(err.exception))
        self.assertFalse(acmeclient.poll_and_finalize.called)
        self.assertTrue(mock_deprovision.called)

    @patch(
        "acme2certifier.cahandlers.acme_ca_handler.CAhandler._dns_challenge_deprovision"
    )
    @patch("acme2certifier.cahandlers.acme_ca_handler.client.ClientV2")
    @patch("acme2certifier.cahandlers.acme_ca_handler.josepy.jwk.JWKRSA")
    def test_208_order_issue_finalize_fails_no_dns(
        self, mock_jwk, mock_client, mock_deprovision
    ):
        """_order_issue skips deprovisioning on error if no dns scripts are set"""
        acmeclient = mock_client
        self.cahandler.dns_update_script = None
        self.cahandler.acme_sh_script = None
        self.cahandler._order_new = MagicMock(return_value=MagicMock())
        self.cahandler._order_authorization = MagicMock(return_value=True)
        acmeclient.poll_and_finalize.side_effect = Exception("badCSR")
        with self.assertRaises(Exception):
            self.cahandler._order_issue(acmeclient, mock_jwk, "dummy_csr")
        self.assertFalse(mock_deprovision.called)

    @patch("subprocess.call")
    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._dns_script_env")
    @patch("acme2certifier.cahandlers.acme_ca_handler.client.ClientV2")
    @patch("acme2certifier.cahandlers.acme_ca_handler.josepy.jwk.JWKRSA")
    def test_209_order_issue_finalize_fails_dns_records_removed(
        self, mock_jwk, mock_client, mock_env_handle, mock_subprocess
    ):
        """_order_issue calls _rm per dns record when poll_and_finalize raises"""
        acmeclient = mock_client
        self.cahandler.dns_update_script = "/tmp/dns_update.sh"
        self.cahandler.acme_sh_script = "/tmp/acme.sh"
        self.cahandler.dns_record_dic = {
            "_acme-challenge.foo.example.com": [b"foovalue"],
            "_acme-challenge.bar.example.com": [b"barvalue"],
        }
        self.cahandler._order_new = MagicMock(return_value=MagicMock())
        self.cahandler._order_authorization = MagicMock(return_value=True)
        acmeclient.poll_and_finalize.side_effect = Exception("badCSR")
        mock_subprocess.return_value = 0
        with self.assertRaises(Exception):
            self.cahandler._order_issue(acmeclient, mock_jwk, "dummy_csr")
        self.assertEqual(mock_subprocess.call_count, 2)
        calls = [call[0][0] for call in mock_subprocess.call_args_list]
        self.assertTrue(
            any("_rm _acme-challenge.foo.example.com foovalue" in c for c in calls)
        )
        self.assertTrue(
            any("_rm _acme-challenge.bar.example.com barvalue" in c for c in calls)
        )

    @patch("time.sleep")
    @patch("subprocess.call")
    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._dns_script_env")
    @patch("acme2certifier.cahandlers.acme_ca_handler.sha256_hash")
    @patch("acme2certifier.cahandlers.acme_ca_handler.b64_url_encode")
    def test_210_dns_challenge_provision_deprovision_same_name(
        self,
        mock_b64_url_encode,
        mock_sha256_hash,
        mock_env_handle,
        mock_subprocess,
        mock_sleep,
    ):
        """example.com and *.example.com get both of their records removed"""
        self.cahandler.dns_update_script = "/tmp/dns_update.sh"
        self.cahandler.acme_sh_script = "/tmp/acme.sh"
        self.cahandler.dns_validation_timeout = 0
        mock_sha256_hash.return_value = b"hashbytes"
        mock_b64_url_encode.side_effect = [b"encodedtxt1", b"encodedtxt2"]
        mock_subprocess.return_value = 0
        self.cahandler._dns_challenge_provision("example.com", "key-auth1", MagicMock())
        self.cahandler._dns_challenge_provision("example.com", "key-auth2", MagicMock())
        self.assertEqual(
            self.cahandler.dns_record_dic,
            {"_acme-challenge.example.com": [b"encodedtxt1", b"encodedtxt2"]},
        )
        mock_subprocess.reset_mock()
        self.cahandler._dns_challenge_deprovision()
        self.assertEqual(mock_subprocess.call_count, 2)
        calls = [call[0][0] for call in mock_subprocess.call_args_list]
        self.assertIn("_rm _acme-challenge.example.com encodedtxt1", calls[0])
        self.assertIn("_rm _acme-challenge.example.com encodedtxt2", calls[1])

    def test_211_keyfile_write_no_overwrite(self):
        """_keyfile_write keeps an existing file if overwrite is disabled"""
        import stat
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "acme_account.json")
            self.assertTrue(
                self.cahandler._keyfile_write(path, '{"k":1}', overwrite=False)
            )
            self.assertEqual(0o600, stat.S_IMODE(os.stat(path).st_mode))
            self.assertFalse(
                self.cahandler._keyfile_write(path, '{"k":2}', overwrite=False)
            )
            with open(path, encoding="utf8") as fso:
                self.assertEqual('{"k":1}', fso.read())
            self.assertTrue(self.cahandler._keyfile_write(path, '{"k":3}'))
            with open(path, encoding="utf8") as fso:
                self.assertEqual('{"k":3}', fso.read())
            self.assertEqual(["acme_account.json"], os.listdir(tmp))

    @patch("os.link")
    def test_212_keyfile_write_no_hardlink(self, mock_link):
        """_keyfile_write without overwrite on a filesystem without hard links"""
        import stat
        import tempfile

        mock_link.side_effect = PermissionError("no hard links")
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "acme_account.json")
            self.assertTrue(
                self.cahandler._keyfile_write(path, '{"k":1}', overwrite=False)
            )
            self.assertEqual(0o600, stat.S_IMODE(os.stat(path).st_mode))
            self.assertFalse(
                self.cahandler._keyfile_write(path, '{"k":2}', overwrite=False)
            )
            with open(path, encoding="utf8") as fso:
                self.assertEqual('{"k":1}', fso.read())
            self.assertEqual(["acme_account.json"], os.listdir(tmp))

    def test_213_keyfile_write_symlink(self):
        """_keyfile_write writes to the file a symlink points to"""
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            target = os.path.join(tmp, "target.json")
            path = os.path.join(tmp, "acme_account.json")
            os.symlink(target, path)
            self.assertTrue(
                self.cahandler._keyfile_write(path, '{"k":1}', overwrite=False)
            )
            self.assertFalse(
                self.cahandler._keyfile_write(path, '{"k":2}', overwrite=False)
            )
            self.assertTrue(self.cahandler._keyfile_write(path, '{"k":3}'))
            self.assertTrue(os.path.islink(path))
            with open(target, encoding="utf8") as fso:
                self.assertEqual('{"k":3}', fso.read())

    @patch("json.loads")
    @patch("josepy.JWKRSA.fields_from_json")
    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._keyfile_mode_check")
    @patch("builtins.open", mock_open(read_data="csv_dump"), create=True)
    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._key_generate")
    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._keyfile_write")
    @patch("os.path.exists")
    def test_214__user_key_load_parallel_create(
        self, mock_file, mock_write, mock_generate, mock_chk, mock_key, mock_json
    ):
        """_user_key_load loads the stored key if the keyfile appears in parallel"""
        self.cahandler.acme_keyfile = "acme_keyfile"
        mock_file.side_effect = [False, True]
        mock_generate.return_value.to_json.return_value = {"foo": "generated_key"}
        mock_write.return_value = False
        mock_key.return_value = "loaded_key"
        mock_json.return_value = {"account": "account"}
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual("loaded_key", self.cahandler._user_key_load())
        self.assertIn(
            "INFO:test_a2c:Keyfile acme_keyfile has been created in the meantime",
            lcm.output,
        )
        mock_chk.assert_called_once_with("acme_keyfile")
        self.assertTrue(mock_generate.called)
        self.assertEqual("account", self.cahandler.account)

    def test_215__user_key_load_parallel_same_key(self):
        """parallel enrollments without keyfile end up with one and the same key"""
        import tempfile
        import threading

        key_list = [self._generate_full_jwk() for _ in range(4)]
        barrier = threading.Barrier(len(key_list), timeout=10)
        result_list = []

        def _key_generate():
            barrier.wait()
            return key_list.pop()

        def _key_load():
            result_list.append(self.cahandler._user_key_load())

        with tempfile.TemporaryDirectory() as tmp:
            self.cahandler.acme_keyfile = os.path.join(tmp, "acme_account.json")
            with patch.object(self.cahandler, "_key_generate", _key_generate):
                thread_list = [threading.Thread(target=_key_load) for _ in range(4)]
                for thread in thread_list:
                    thread.start()
                for thread in thread_list:
                    thread.join()
            with open(self.cahandler.acme_keyfile, encoding="utf8") as fso:
                key_on_disk = josepy.JWKRSA.fields_from_json(json.loads(fso.read()))
            self.assertEqual(["acme_account.json"], os.listdir(tmp))

        self.assertEqual(4, len(result_list))
        for user_key in result_list:
            self.assertEqual(key_on_disk, user_key)

    @patch("acme.messages.NewRegistration.from_data")
    def test_216_account_create_conflict(self, mock_newreg):
        """_account_create continues with the existing account after ConflictError"""
        from acme import errors

        acmeclient = Mock()
        acmeclient.new_account.side_effect = errors.ConflictError("location")
        acmeclient.query_registration.return_value = "existing"
        self.cahandler.email = "email"
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(
                "existing",
                self.cahandler._account_create(acmeclient, "user_key", "directory"),
            )
        self.assertIn("INFO:test_a2c:Account already registered: location", lcm.output)
        self.assertEqual("location", acmeclient.query_registration.call_args[0][0].uri)

    @patch("acme.messages.NewRegistration.from_data")
    def test_217_account_create_conflict_lookup_fails(self, mock_newreg):
        """_account_create logs a failed lookup of an already registered key"""
        from acme import errors

        acmeclient = Mock()
        acmeclient.new_account.side_effect = errors.ConflictError("location")
        acmeclient.query_registration.side_effect = Exception("ex_query")
        self.cahandler.email = "email"
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertFalse(
                self.cahandler._account_create(acmeclient, "user_key", "directory")
            )
        self.assertIn(
            "ERROR:test_a2c:Account registration failed: ex_query", lcm.output
        )

    @patch("acme2certifier.cahandlers.acme_ca_handler.uts_now", return_value=1000)
    def test_218_synchronize_profiles_slow_ca(self, mock_uts):
        """synchronize_profiles() does not hold the caller for a slow CA"""
        import threading

        cah = self.cahandler
        repository = MagicMock()
        repository.profile_list_get.return_value = {"synchronized_at": 0}
        started = threading.Event()
        release = threading.Event()
        sync_threads = []

        def _slow_sync(*_args):
            sync_threads.append(threading.current_thread())
            started.set()
            release.wait(10)

        cah._synchronize_profiles = MagicMock(side_effect=_slow_sync)
        try:
            cah.synchronize_profiles(repository, "http://acme", 100, async_mode=True)
            self.assertTrue(started.wait(10))
            self.assertIsNot(threading.current_thread(), sync_threads[0])
            self.assertTrue(sync_threads[0].daemon)
            with self.assertLogs("test_a2c", level="DEBUG") as lcm:
                cah.synchronize_profiles(
                    repository, "http://acme", 100, async_mode=False
                )
            self.assertIn(
                "DEBUG:test_a2c:CAhandler._synchronize_profiles_once(): synchronization already running.",
                lcm.output,
            )
            self.assertEqual(1, cah._synchronize_profiles.call_count)
        finally:
            release.set()
            for thread in sync_threads:
                thread.join(10)
        cah.synchronize_profiles(repository, "http://acme", 100, async_mode=False)
        cah._synchronize_profiles.assert_called_with(repository, "http://acme", 1000)
        self.assertEqual(2, cah._synchronize_profiles.call_count)

    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._acme_server_get")
    def test_219__synchronize_profiles_once_exception(self, mock_get):
        """_synchronize_profiles_once logs an exception and frees the lock"""
        cah = self.cahandler
        mock_get.side_effect = Exception("fetch failed")
        repository = MagicMock()
        with self.assertLogs("test_a2c", level="ERROR") as lcm:
            cah._synchronize_profiles_once(repository, "http://acme", 123456)
        self.assertIn("Error during profile synchronization", " ".join(lcm.output))
        self.assertFalse(repository.profile_list_set.called)
        mock_get.side_effect = None
        mock_get.return_value = (
            json.dumps({"meta": {"profiles": {"foo": "bar"}}}),
            200,
            None,
        )
        cah._synchronize_profiles_once(repository, "http://acme", 123456)
        self.assertTrue(repository.profile_list_set.called)

    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._acme_server_get")
    def test_220__synchronize_profiles_malformed(self, mock_get):
        """_synchronize_profiles() does not store a malformed directory"""
        cah = self.cahandler
        cah.path_dic = {"directory_path": "/directory"}
        for directory in (
            "not json",
            json.dumps(["meta"]),
            json.dumps({"meta": "foo"}),
            json.dumps({"meta": {"profiles": ["foo"]}}),
            json.dumps({"meta": {"profiles": "foo"}}),
        ):
            mock_get.return_value = (directory, 200, None)
            repository = MagicMock()
            with self.assertLogs("test_a2c", level="ERROR") as lcm:
                cah._synchronize_profiles(repository, "http://acme", 123456)
            self.assertIn("Error during profile synchronization", " ".join(lcm.output))
            self.assertFalse(repository.profile_list_set.called)

    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._acme_server_get")
    def test_221__synchronize_profiles_no_profiles(self, mock_get):
        """_synchronize_profiles() stores an empty set when meta or profiles is absent"""
        cah = self.cahandler
        cah.path_dic = {"directory_path": "/directory"}
        for directory in ({"foo": "bar"}, {"meta": {}}, {"meta": {"profiles": None}}):
            mock_get.return_value = (json.dumps(directory), 200, None)
            repository = MagicMock()
            cah._synchronize_profiles(repository, "http://acme", 123456)
            args = repository.profile_list_set.call_args[0][0]
            self.assertEqual(
                {"profiles": {}, "synchronized_at": 123456}, json.loads(args["value"])
            )

    @patch("acme2certifier.cahandlers.acme_ca_handler.Thread")
    @patch("acme2certifier.cahandlers.acme_ca_handler.uts_now", return_value=1000)
    def test_222_load_profiles_malformed(self, mock_uts, mock_thread):
        """synchronize_profiles() ignores malformed profiles in the repository"""
        cah = self.cahandler
        for stored in (
            {"synchronized_at": 2000, "profiles": ["foo"]},
            {"synchronized_at": 2000, "profiles": "foo"},
            ["foo"],
            "foo",
        ):
            repository = MagicMock()
            repository.profile_list_get.return_value = stored
            cah._synchronize_profiles = MagicMock()
            mock_thread.reset_mock()
            with self.assertLogs("test_a2c", level="WARNING") as lcm:
                profiles = cah.synchronize_profiles(
                    repository, "http://acme", 100, async_mode=False
                )
            self.assertIn("ignoring malformed profile information", lcm.output[0])
            self.assertEqual(profiles, {})
            self.assertFalse(cah._synchronize_profiles.called)
            self.assertTrue(mock_thread.return_value.start.called)

    @patch("acme2certifier.cahandlers.acme_ca_handler.client_parameter_validate")
    def test_223_eab_profile_list_check_boolean_attribute(self, mock_hiv):
        """the handler's own list path stores a false spelling as a real boolean"""
        mock_hiv.return_value = ("False", None)
        self.cahandler.enrollment_config_log = True
        self.assertFalse(
            self.cahandler.eab_profile_list_check(
                "eab_handler", "csr", "enrollment_config_log", ["False", "True"]
            )
        )
        self.assertIs(False, self.cahandler.enrollment_config_log)

    def test_224_config_profiles_load_config_wins(self):
        """_config_profiles_load uses the profiles from config file even if a synchronized list is stored"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"profiles_sync": "True"}
        parser["Order"] = {"profiles": json.dumps({"p1": "v1"})}
        self.cahandler.dbstore.hkparameter_get = MagicMock(
            return_value=json.dumps({"profiles": {"p2": "v2"}})
        )
        profiles = self.cahandler._config_profiles_load(parser)
        self.assertEqual({"p1": "v1"}, profiles)
        self.cahandler.dbstore.hkparameter_get.assert_not_called()

    def _write_keyfile(self, path, extra=None):
        """Write a loadable account keyfile."""
        key_dic = self._generate_full_jwk().to_json()
        if extra:
            key_dic.update(extra)
        with open(path, "w", encoding="utf8") as fso:
            fso.write(json.dumps(key_dic))
        return key_dic

    def test_225_user_key_load_matching_eab_kid(self):
        """_user_key_load reuses a keyfile bound to the same eab_kid"""
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "acme_account.json")
            self._write_keyfile(path, {"account": "account", "eab_kid": "partner"})
            self.cahandler.acme_keyfile = path
            self.cahandler.eab_kid = "partner"
            user_key = self.cahandler._user_key_load()
            self.assertIsInstance(user_key, josepy.JWKRSA)
            self.assertEqual("account", self.cahandler.account)
            with open(path, encoding="utf8") as fso:
                stored = json.loads(fso.read())
            self.assertEqual("partner", stored["eab_kid"])

    def test_226_user_key_load_mismatched_eab_kid(self):
        """_user_key_load refuses a keyfile bound to another eab_kid"""
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "acme_account.json")
            self._write_keyfile(path, {"account": "account", "eab_kid": "headquarters"})
            self.cahandler.acme_keyfile = path
            self.cahandler.eab_kid = "partner"
            with self.assertLogs("test_a2c", level="INFO") as lcm:
                with self.assertRaises(ValueError) as err:
                    self.cahandler._user_key_load()
            self.assertIn("bound to a different eab_kid", str(err.exception))
            self.assertIn(
                "ERROR:test_a2c:acme_keyfile "
                f"'{path}' is bound to eab_kid headquarters; "
                "this enrollment uses eab_kid partner",
                lcm.output,
            )

    def test_227_user_key_load_adopts_legacy_keyfile(self):
        """_user_key_load adopts a keyfile that has no stored eab_kid"""
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "acme_account.json")
            self._write_keyfile(path, {"account": "account"})
            self.cahandler.acme_keyfile = path
            self.cahandler.eab_kid = "partner"
            with self.assertLogs("test_a2c", level="INFO") as lcm:
                user_key = self.cahandler._user_key_load()
            self.assertIsInstance(user_key, josepy.JWKRSA)
            self.assertEqual("account", self.cahandler.account)
            self.assertIn(
                "WARNING:test_a2c:acme_keyfile "
                f"'{path}' has no stored eab_kid; adopting it for eab_kid partner",
                lcm.output,
            )
            with open(path, encoding="utf8") as fso:
                stored = json.loads(fso.read())
            self.assertEqual("partner", stored["eab_kid"])
            self.assertEqual("account", stored["account"])

    def test_228_user_key_load_legacy_without_eab_kid(self):
        """_user_key_load leaves an unbound keyfile unchanged when no eab_kid is set"""
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "acme_account.json")
            written = self._write_keyfile(path, {"account": "account"})
            self.cahandler.acme_keyfile = path
            self.cahandler.eab_kid = None
            user_key = self.cahandler._user_key_load()
            self.assertIsInstance(user_key, josepy.JWKRSA)
            with open(path, encoding="utf8") as fso:
                stored = json.loads(fso.read())
            self.assertEqual(written, stored)
            self.assertNotIn("eab_kid", stored)

    def test_229_user_key_load_generate_stores_eab_kid(self):
        """_user_key_load stores the current eab_kid with a newly generated key"""
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "acme_account.json")
            self.cahandler.acme_keyfile = path
            self.cahandler.eab_kid = "partner"
            user_key = self.cahandler._user_key_load()
            self.assertIsInstance(user_key, josepy.JWKRSA)
            with open(path, encoding="utf8") as fso:
                stored = json.loads(fso.read())
            self.assertEqual("partner", stored["eab_kid"])
            self.assertEqual("RSA", stored["kty"])

    def test_230_user_key_load_strips_eab_kid_from_jwk(self):
        """_user_key_load does not pass stored eab_kid to josepy"""
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "acme_account.json")
            self._write_keyfile(path, {"eab_kid": "partner"})
            self.cahandler.acme_keyfile = path
            self.cahandler.eab_kid = "partner"
            with patch(
                "josepy.JWKRSA.fields_from_json", wraps=josepy.JWKRSA.fields_from_json
            ) as mock_jwk:
                self.cahandler._user_key_load()
            passed = mock_jwk.call_args[0][0]
            self.assertNotIn("eab_kid", passed)
            self.assertNotIn("account", passed)

    def test_231_user_key_load_revoke_mismatch_warns(self):
        """_user_key_load without bind still loads a keyfile bound to another eab_kid"""
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "acme_account.json")
            self._write_keyfile(path, {"account": "account", "eab_kid": "headquarters"})
            self.cahandler.acme_keyfile = path
            self.cahandler.eab_kid = "partner"
            with self.assertLogs("test_a2c", level="INFO") as lcm:
                user_key = self.cahandler._user_key_load(bind_eab_kid=False)
            self.assertIsInstance(user_key, josepy.JWKRSA)
            self.assertEqual("account", self.cahandler.account)
            self.assertIn(
                "WARNING:test_a2c:Revoking with acme_keyfile "
                f"'{path}' bound to eab_kid headquarters; profile eab_kid is partner",
                lcm.output,
            )

    def test_232_user_key_load_adopt_write_fails(self):
        """_user_key_load raises if a legacy keyfile cannot be stamped"""
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "acme_account.json")
            self._write_keyfile(path, {"account": "account"})
            self.cahandler.acme_keyfile = path
            self.cahandler.eab_kid = "partner"
            with patch.object(
                self.cahandler, "_keyfile_write", side_effect=Exception("ex_stamp")
            ):
                with self.assertLogs("test_a2c", level="INFO") as lcm:
                    with self.assertRaises(Exception) as err:
                        self.cahandler._user_key_load()
            self.assertEqual("ex_stamp", str(err.exception))
            self.assertIn(
                "ERROR:test_a2c:Could not store eab_kid in keyfile: ex_stamp",
                lcm.output,
            )

    def test_233_account_to_keyfile_stores_eab_kid(self):
        """_account_to_keyfile writes the current eab_kid next to the account"""
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "acme_account.json")
            self._write_keyfile(path)
            self.cahandler.acme_keyfile = path
            self.cahandler.account = "account"
            self.cahandler.eab_kid = "partner"
            self.cahandler._account_to_keyfile()
            with open(path, encoding="utf8") as fso:
                stored = json.loads(fso.read())
            self.assertEqual("account", stored["account"])
            self.assertEqual("partner", stored["eab_kid"])

    @patch("acme2certifier.cahandlers.acme_ca_handler.eab_profile_header_info_check")
    def test_234_enroll_refuses_mismatched_eab_kid(self, mock_eab):
        """enroll refuses a shared keyfile bound to another profile eab_kid"""
        import tempfile

        def _profile_apply(_logger, cahandler, _csr, _field):
            cahandler.eab_kid = "partner"
            return None

        mock_eab.side_effect = _profile_apply
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "acme_account.json")
            self._write_keyfile(path, {"account": "account", "eab_kid": "headquarters"})
            self.cahandler.acme_keyfile = path
            self.cahandler.eab_kid = "headquarters"
            with self.assertLogs("test_a2c", level="INFO") as lcm:
                error, cert_bundle, cert_raw, poll_id = self.cahandler.enroll("csr")
            self.assertIn("bound to a different eab_kid", error)
            self.assertIsNone(cert_bundle)
            self.assertIsNone(cert_raw)
            self.assertIsNone(poll_id)
            self.assertTrue(
                any("Enrollment error:" in line for line in lcm.output), lcm.output
            )

    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._revoke_for_account")
    def test_235_revoke_mismatch_uses_shared_keyfile(self, mock_revoke):
        """revoke still loads a shared keyfile bound to another eab_kid"""
        import tempfile

        mock_revoke.return_value = (200, None, None)
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "acme_account.json")
            self._write_keyfile(path, {"account": "account", "eab_kid": "headquarters"})
            self.cahandler.acme_keyfile = path
            self.cahandler.eab_kid = "partner"
            self.assertEqual(
                (200, None, None), self.cahandler.revoke("cert", "reason", "date")
            )
            self.assertTrue(mock_revoke.called)

    @patch("acme2certifier.cahandlers.acme_ca_handler.eab_profile_revocation_check")
    @patch("acme2certifier.cahandlers.acme_ca_handler.CAhandler._revoke_for_account")
    def test_236_revoke_falls_back_to_shared_keyfile(self, mock_revoke, mock_eabrev):
        """revoke falls back to the configured keyfile when the profile file is missing"""
        import tempfile

        mock_revoke.return_value = (200, None, None)

        def _profile_apply(_logger, cahandler, _cert):
            cahandler.acme_keyfile = os.path.join(
                os.path.dirname(cahandler.acme_keyfile), "partner.json"
            )

        mock_eabrev.side_effect = _profile_apply
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "acme_account.json")
            self._write_keyfile(path, {"account": "account", "eab_kid": "headquarters"})
            self.cahandler.acme_keyfile = path
            self.cahandler.eab_profiling = True
            self.cahandler.eab_kid = "partner"
            with self.assertLogs("test_a2c", level="INFO") as lcm:
                self.assertEqual(
                    (200, None, None), self.cahandler.revoke("cert", "reason", "date")
                )
            self.assertEqual(path, self.cahandler.acme_keyfile)
            self.assertTrue(mock_revoke.called)
            self.assertIn(
                "WARNING:test_a2c:Revocation keyfile "
                f"{os.path.join(tmp, 'partner.json')} is missing; falling back to {path}",
                lcm.output,
            )

    def test_237_user_key_load_second_kid_after_legacy_adopt(self):
        """a second eab_kid is refused after a legacy keyfile was adopted"""
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "acme_account.json")
            self._write_keyfile(path, {"account": "account"})
            self.cahandler.acme_keyfile = path
            self.cahandler.eab_kid = "headquarters"
            self.cahandler._user_key_load()
            self.cahandler.eab_kid = "partner"
            with self.assertRaises(ValueError):
                self.cahandler._user_key_load()

    @patch("acme2certifier.cahandlers.acme_ca_handler.client_parameter_validate")
    def test_238_eab_profile_list_check_field_name(self, mock_val):
        """eab_profile_list_check passes field_name to the lookup (revocation)"""
        self.cahandler.acme_keypath = "/keys"
        self.cahandler.acme_url = "http://acme1.example"
        acme_url_list = ["http://acme1.example", "http://acme2.example"]
        mock_val.return_value = ("http://acme2.example", None)
        result = self.cahandler.eab_profile_list_check(
            None, "cert", "acme_url", acme_url_list, field_name="cert_raw"
        )
        self.assertIsNone(result)
        mock_val.assert_called_once_with(
            self.logger, "cert", self.cahandler, "acme_url", acme_url_list, "cert_raw"
        )
        self.assertEqual("http://acme2.example", self.cahandler.acme_url)
        self.assertEqual("/keys/acme2.example.json", self.cahandler.acme_keyfile)

    @patch("acme2certifier.cahandlers.acme_ca_handler.client_parameter_validate")
    def test_239_eab_profile_list_check_acme_keyfile_relative(self, mock_hiv):
        """a relative acme_keyfile from a list profile is stored below acme_keypath"""
        mock_hiv.return_value = ("key.json", None)
        self.cahandler.acme_keyfile = "default.json"
        self.cahandler.acme_keypath = "/var/www/acme2certifier/volume"
        self.assertFalse(
            self.cahandler.eab_profile_list_check(
                "eab_handler", "csr", "acme_keyfile", ["key.json"]
            )
        )
        self.assertEqual(
            "/var/www/acme2certifier/volume/key.json", self.cahandler.acme_keyfile
        )

    def test_240_eab_try_set_paired_acme_keyfile_relative(self):
        """a relative paired acme_keyfile is stored below acme_keypath"""
        self.cahandler.acme_url = "https://other.example/dir"
        self.cahandler.acme_keypath = "/var/www/acme2certifier/volume/acme"
        self.cahandler._eab_paired_acme_url_list = [
            "https://acme.example/dir",
            "https://other.example/dir",
        ]
        self.cahandler.acme_keyfile = "default.json"
        self.assertTrue(
            self.cahandler._eab_try_set_paired_acme_keyfile(
                "acme_keyfile", ["acme.json", "other.json"]
            )
        )
        self.assertEqual(
            "/var/www/acme2certifier/volume/acme/other.json",
            self.cahandler.acme_keyfile,
        )

    @patch("acme2certifier.cahandlers.acme_ca_handler.b64_url_decode")
    @patch("OpenSSL.crypto.load_certificate")
    @patch("cryptography.x509.load_der_x509_certificate")
    def test_241_revoke_or_fallback_client_error_not_retried(
        self, mock_cry_load, mock_ossl_load, mock_b64
    ):
        """an upstream revoke failure is not retried with the pre-4.0 object"""
        from acme import errors

        acmeclient = Mock()
        acmeclient.revoke.side_effect = errors.ClientError("refused")
        with self.assertRaises(errors.ClientError):
            self.cahandler._revoke_or_fallback(acmeclient, "cert")
        self.assertEqual(1, acmeclient.revoke.call_count)
        self.assertTrue(mock_cry_load.called)
        self.assertFalse(mock_ossl_load.called)

    @patch("acme2certifier.cahandlers.acme_ca_handler.b64_url_decode")
    @patch("OpenSSL.crypto.load_certificate")
    @patch("cryptography.x509.load_der_x509_certificate")
    def test_242_revoke_or_fallback_missing_comparable_reraises(
        self, mock_cry_load, mock_ossl_load, mock_b64
    ):
        """TypeError is re-raised when josepy has no ComparableX509"""
        acmeclient = Mock()
        acmeclient.revoke.side_effect = TypeError("wrong cert type")
        had_comparable = hasattr(josepy, "ComparableX509")
        comparable = getattr(josepy, "ComparableX509", None)
        if had_comparable:
            delattr(josepy, "ComparableX509")
        try:
            with self.assertRaises(TypeError):
                self.cahandler._revoke_or_fallback(acmeclient, "cert")
        finally:
            if had_comparable:
                josepy.ComparableX509 = comparable
        self.assertEqual(1, acmeclient.revoke.call_count)
        self.assertTrue(mock_cry_load.called)
        self.assertFalse(mock_ossl_load.called)

    @patch.object(josepy, "ComparableX509", create=True)
    @patch("acme2certifier.cahandlers.acme_ca_handler.b64_url_decode")
    @patch("OpenSSL.crypto.load_certificate")
    @patch("cryptography.x509.load_der_x509_certificate")
    def test_243_revoke_or_fallback_attribute_error(
        self, mock_cry_load, mock_ossl_load, mock_b64, mock_comparable
    ):
        """acme < 4 AttributeError on cryptography certs falls back to ComparableX509"""
        mock_comparable.return_value = "comparable_cert"
        acmeclient = Mock()
        acmeclient.revoke = Mock(
            side_effect=[
                AttributeError(
                    "'cryptography.hazmat.bindings._rust.x509.Certificate' "
                    "object has no attribute 'wrapped'"
                ),
                "foo",
            ]
        )
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertFalse(self.cahandler._revoke_or_fallback(acmeclient, "cert"))
        self.assertTrue(
            any("Fallback to pre-4.0 method" in line for line in lcm.output)
        )
        self.assertEqual(2, acmeclient.revoke.call_count)
        self.assertTrue(mock_b64.called)
        self.assertTrue(mock_cry_load.called)
        self.assertTrue(mock_ossl_load.called)
        self.assertTrue(mock_comparable.called)

    @patch("acme2certifier.cahandlers.acme_ca_handler.b64_url_decode")
    @patch("OpenSSL.crypto.load_certificate")
    @patch("cryptography.x509.load_der_x509_certificate")
    def test_244_revoke_or_fallback_attribute_error_missing_comparable_reraises(
        self, mock_cry_load, mock_ossl_load, mock_b64
    ):
        """AttributeError is re-raised when josepy has no ComparableX509"""
        acmeclient = Mock()
        acmeclient.revoke.side_effect = AttributeError(
            "object has no attribute 'wrapped'"
        )
        had_comparable = hasattr(josepy, "ComparableX509")
        comparable = getattr(josepy, "ComparableX509", None)
        if had_comparable:
            delattr(josepy, "ComparableX509")
        try:
            with self.assertRaises(AttributeError):
                self.cahandler._revoke_or_fallback(acmeclient, "cert")
        finally:
            if had_comparable:
                josepy.ComparableX509 = comparable
        self.assertEqual(1, acmeclient.revoke.call_count)
        self.assertTrue(mock_cry_load.called)
        self.assertFalse(mock_ossl_load.called)


if __name__ == "__main__":
    unittest.main()
