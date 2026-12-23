#!/usr/bin/python
# -*- coding: utf-8 -*-
"""unittests for acme2certifier"""

# pylint: disable= C0415, W0212
import unittest
import sys
import os
from OpenSSL import crypto
from unittest.mock import patch, Mock, MagicMock, mock_open
import requests
import configparser

sys.path.insert(0, ".")
sys.path.insert(1, "..")


class TestACMEHandler(unittest.TestCase):
    """test class for cgi_handler"""

    def setUp(self):
        """setup unittest"""
        import logging

        logging.basicConfig(level=logging.CRITICAL)
        self.logger = logging.getLogger("test_a2c")
        from acme2certifier.eabhandlers.file_handler import EABhandler

        self.eabhandler = EABhandler(self.logger)
        self.dir_path = os.path.dirname(os.path.realpath(__file__))

    def test_001_default(self):
        """default test which always passes"""
        self.assertEqual("foo", "foo")

    @patch("acme2certifier.eabhandlers.file_handler.EABhandler._config_load")
    def test_002__enter__(self, mock_cfg):
        """test enter  called"""
        mock_cfg.return_value = True
        self.eabhandler.__enter__()
        self.assertTrue(mock_cfg.called)

    @patch("acme2certifier.eabhandlers.base.load_config")
    def test_003_config_load(self, mock_load_cfg):
        """test _config_load - empty dictionary"""
        parser = configparser.ConfigParser()
        mock_load_cfg.return_value = parser
        self.eabhandler._config_load()
        self.assertFalse(self.eabhandler.key_file)

    @patch("acme2certifier.eabhandlers.base.load_config")
    def test_004_config_load(self, mock_load_cfg):
        """test _config_load - no values"""
        parser = configparser.ConfigParser()
        parser["foo"] = {"foo": "bar"}
        mock_load_cfg.return_value = parser
        self.eabhandler._config_load()
        self.assertFalse(self.eabhandler.key_file)

    @patch("acme2certifier.eabhandlers.base.load_config")
    def test_005_config_load(self, mock_load_cfg):
        """test _config_load - bogus values"""
        parser = configparser.ConfigParser()
        parser["EABhandler"] = {"foo": "bar"}
        mock_load_cfg.return_value = parser
        self.eabhandler._config_load()
        self.assertFalse(self.eabhandler.key_file)

    @patch("acme2certifier.eabhandlers.base.load_config")
    def test_006_config_load(self, mock_load_cfg):
        """test _config_load - bogus values"""
        parser = configparser.ConfigParser()
        parser["EABhandler"] = {"key_file": "key_file"}
        mock_load_cfg.return_value = parser
        self.eabhandler._config_load()
        self.assertEqual("key_file", self.eabhandler.key_file)

    def test_007_mac_key_get(self):
        """test mac_key_get without file specified and without kid"""
        with self.assertLogs("test_a2c", level="WARNING") as lcm:
            self.assertFalse(self.eabhandler.mac_key_get(None))
        self.assertIn("WARNING:test_a2c:MAC key retrieval failed: kid=None", lcm.output)

    def test_008_mac_key_get_missing_key_file(self):
        """test mac_key_get with kid but no key_file"""
        from acme2certifier.eabhandlers.base import EABStoreError

        with self.assertLogs("test_a2c", level="WARNING") as lcm:
            with self.assertRaises(EABStoreError):
                self.eabhandler.mac_key_get("kid")
        self.assertIn(
            "WARNING:test_a2c:MAC key retrieval failed: key_file is None",
            lcm.output,
        )

    @patch("builtins.open", mock_open(read_data="foo"), create=True)
    def test_009_mac_key_get(self):
        """test mac_key_get with file but no kid"""
        self.eabhandler.key_file = "file"
        with self.assertLogs("test_a2c", level="WARNING") as lcm:
            self.assertFalse(self.eabhandler.mac_key_get(None))
        self.assertIn("WARNING:test_a2c:MAC key retrieval failed: kid=None", lcm.output)

    @patch("csv.DictReader")
    @patch("builtins.open", mock_open(read_data="foo"), create=True)
    def test_010_mac_key_get(self, mock_csv):
        """test mac_key_get csv reader return bogus values"""
        self.eabhandler.key_file = "file"
        mock_csv.return_value = ["foo", "bar"]
        from acme2certifier.eabhandlers.base import EABStoreError

        with self.assertLogs("test_a2c", level="WARNING") as lcm:
            with self.assertRaises(EABStoreError):
                self.eabhandler.mac_key_get("kid")
        self.assertTrue(
            any("Failed to load EAB key file" in line for line in lcm.output)
        )

    @patch("csv.DictReader")
    @patch("builtins.open", mock_open(read_data="foo"), create=True)
    def test_011_mac_key_get(self, mock_csv):
        """test mac_key_get csv reader return match"""
        self.eabhandler.key_file = "file"
        mock_csv.return_value = [{"eab_kid": "kid", "eab_mac": "mac"}]
        self.assertEqual("mac", self.eabhandler.mac_key_get("kid"))

    @patch("csv.DictReader")
    @patch("builtins.open", mock_open(read_data="foo"), create=True)
    def test_012_mac_key_get(self, mock_csv):
        """test mac_key_get csv reader no match"""
        self.eabhandler.key_file = "file"
        mock_csv.return_value = [{"eab_kid": "kid1", "eab_mac": "mac"}]
        with self.assertLogs("test_a2c", level="WARNING") as lcm:
            self.assertFalse(self.eabhandler.mac_key_get("kid"))
        self.assertIn(
            "WARNING:test_a2c:MAC key retrieval failed: kid=kid not found in key file",
            lcm.output,
        )

    @patch("csv.DictReader")
    @patch("builtins.open", mock_open(read_data="foo"), create=True)
    def test_013_mac_key_get(self, mock_csv):
        """test mac_key_get check break after first match"""
        self.eabhandler.key_file = "file"
        mock_csv.return_value = [
            {"eab_kid": "kid1", "eab_mac": "mac1"},
            {"eab_kid": "kid2", "eab_mac": "mac2"},
        ]
        self.assertEqual("mac1", self.eabhandler.mac_key_get("kid1"))

    @patch("csv.DictReader")
    @patch("builtins.open", mock_open(read_data="foo"), create=True)
    def test_014_mac_key_get(self, mock_csv):
        """test mac_key_get match in the 2nd record"""
        self.eabhandler.key_file = "file"
        mock_csv.return_value = [
            {"eab_kid": "kid1", "eab_mac": "mac1"},
            {"eab_kid": "kid2", "eab_mac": "mac2"},
        ]
        self.assertEqual("mac2", self.eabhandler.mac_key_get("kid2"))

    @patch("csv.DictReader")
    @patch("builtins.open", mock_open(read_data="foo"), create=True)
    def test_015_mac_key_get(self, mock_csv):
        """test mac_key_get csv reader no eab_kid"""
        self.eabhandler.key_file = "file"
        mock_csv.return_value = [{"eab__kid": "kid", "eab_mac": "mac"}]
        from acme2certifier.eabhandlers.base import EABStoreError

        with self.assertRaises(EABStoreError):
            self.eabhandler.mac_key_get("kid")

    @patch("csv.DictReader")
    @patch("builtins.open", mock_open(read_data="foo"), create=True)
    def test_016_mac_key_get(self, mock_csv):
        """test mac_key_get csv reader no mac but match"""
        self.eabhandler.key_file = "file"
        mock_csv.return_value = [{"eab_kid": "kid", "_eab_mac": "mac"}]
        from acme2certifier.eabhandlers.base import EABStoreError

        with self.assertRaises(EABStoreError):
            self.eabhandler.mac_key_get("kid")

    @patch("csv.DictReader")
    @patch("builtins.open", mock_open(read_data="foo"), create=True)
    def test_017_mac_key_get(self, mock_csv):
        """test mac_key_get csv key file cannot be loaded"""
        from acme2certifier.eabhandlers.base import EABStoreError

        self.eabhandler.key_file = "file"
        mock_csv.side_effect = Exception("ex_mock_csv")
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            with self.assertRaises(EABStoreError):
                self.eabhandler.mac_key_get("kid")
        self.assertIn(
            "ERROR:test_a2c:Failed to load EAB key file: ex_mock_csv", lcm.output
        )

    def test_018_keyfile_base_key_file_load_not_implemented(self):
        """KeyFileEABhandler.key_file_load raises NotImplementedError"""
        from acme2certifier.eabhandlers.base import KeyFileEABhandler

        handler = KeyFileEABhandler(self.logger)
        with self.assertRaises(NotImplementedError):
            handler.key_file_load()

    @patch("csv.DictReader")
    @patch("builtins.open", mock_open(read_data="foo"), create=True)
    def test_019_key_file_load_exception(self, mock_csv):
        """test key_file_load raises on a load error only if strict is set"""
        from acme2certifier.eabhandlers.base import EABStoreError

        self.eabhandler.key_file = "file"
        mock_csv.side_effect = Exception("ex_mock_csv")
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual({}, self.eabhandler.key_file_load())
            with self.assertRaises(EABStoreError):
                self.eabhandler.key_file_load(strict=True)
        self.assertIn(
            "ERROR:test_a2c:Failed to load EAB key file: ex_mock_csv", lcm.output
        )

    def test_020_key_file_load_strict_without_key_file(self):
        """strict key_file_load raises when key_file is not configured."""
        from acme2certifier.eabhandlers.base import EABStoreError

        with self.assertRaises(EABStoreError):
            self.eabhandler.key_file_load(strict=True)

    def test_021_mac_key_get_rejects_non_dict_key_file(self):
        """mac_key_get raises when the key file is not a kid -> mac mapping."""
        from acme2certifier.eabhandlers.base import EABStoreError, KeyFileEABhandler

        class _ListHandler(KeyFileEABhandler):
            def key_file_load(self, strict: bool = False):
                return ["not-a-mapping"]

        handler = _ListHandler(self.logger)
        handler.key_file = "file"
        with self.assertRaises(EABStoreError):
            handler.mac_key_get("kid")


if __name__ == "__main__":

    unittest.main()
