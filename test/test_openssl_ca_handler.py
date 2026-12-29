#!/usr/bin/python
# -*- coding: utf-8 -*-
"""unittests for openssl_ca_handler"""

# pylint: disable=C0415, R0904, W0212
import sys
import os
import unittest
import configparser
import base64
import datetime
import tempfile
import threading
import time
from unittest.mock import patch, mock_open, Mock
from OpenSSL import crypto
import hashlib

sys.path.insert(0, ".")
sys.path.insert(1, "..")


def convert_string_to_byte(value):
    """convert a variable to byte if needed"""
    if hasattr(value, "encode"):
        result = value.encode()
    else:
        result = value
    return result


class TestACMEHandler(unittest.TestCase):
    """test class for cgi_handler"""

    def setUp(self):
        """setup unittest"""
        import logging
        from acme2certifier.cahandlers.openssl_ca_handler import CAhandler

        logging.basicConfig(level=logging.CRITICAL)
        self.logger = logging.getLogger("test_a2c")
        self.cahandler = CAhandler(False, self.logger)
        self.dir_path = os.path.dirname(os.path.realpath(__file__))
        self._saved_base_dir = os.environ.pop("ACME2CERTIFIER_BASE_DIR", None)

    def tearDown(self):
        """restore ACME2CERTIFIER_BASE_DIR for other tests/process env"""
        if self._saved_base_dir is not None:
            os.environ["ACME2CERTIFIER_BASE_DIR"] = self._saved_base_dir
        else:
            os.environ.pop("ACME2CERTIFIER_BASE_DIR", None)

    def test_001_default(self):
        """default test which always passes"""
        self.assertEqual("foo", "foo")

    def test_002_check_config(self):
        """CAhandler._config_check with an empty config_dict"""
        self.cahandler.issuer_dict = {}
        self.assertEqual(
            "issuing_ca_key not specfied in config_file", self.cahandler._config_check()
        )

    @patch("os.path.exists")
    def test_003_check_config(self, mock_file):
        """CAhandler._config_check with key in config_dict but not existing"""
        self.cahandler.issuer_dict = {"issuing_ca_key": "foo.pem"}
        mock_file.side_effect = [False]
        self.assertEqual(
            "issuing_ca_key foo.pem does not exist", self.cahandler._config_check()
        )

    @patch("os.path.exists")
    def test_004_check_config(self, mock_file):
        """CAhandler._config_check with key in config_dict key is existing"""
        self.cahandler.issuer_dict = {
            "issuing_ca_key": self.dir_path + "/ca/sub-ca-key.pem"
        }
        mock_file.side_effect = [True]
        self.assertEqual(
            "issuing_ca_cert must be specified in config file",
            self.cahandler._config_check(),
        )

    @patch("os.path.exists")
    def test_005_check_config(self, mock_file):
        """CAhandler._config_check with key and cert in config_dict but cert does not exist"""
        self.cahandler.issuer_dict = {
            "issuing_ca_key": self.dir_path + "/ca/sub-ca-key.pem",
            "issuing_ca_cert": "bar",
        }
        mock_file.side_effect = [True, False]
        self.assertEqual(
            "issuing_ca_cert bar does not exist", self.cahandler._config_check()
        )

    @patch("os.path.exists")
    def test_006_check_config(self, mock_file):
        """CAhandler._config_check withoutissuing_ca_crl in config_dic"""
        self.cahandler.issuer_dict = {
            "issuing_ca_key": self.dir_path + "/ca/sub-ca-key.pem",
            "issuing_ca_cert": self.dir_path + "/ca/sub-ca-cert.pem",
        }
        mock_file.side_effect = [True, True]
        self.assertEqual(
            "issuing_ca_crl must be specified in config file",
            self.cahandler._config_check(),
        )

    @patch("os.path.exists")
    def test_007_check_config(self, mock_file):
        """CAhandler._config_check with wrong CRL in config_dic"""
        self.cahandler.issuer_dict = {
            "issuing_ca_key": self.dir_path + "/ca/sub-ca-key.pem",
            "issuing_ca_cert": self.dir_path + "/ca/sub-ca-cert.pem",
            "issuing_ca_crl": "foo.pem",
        }
        mock_file.side_effect = [True, True, False]
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(
                "cert_save_path must be specified in config file",
                self.cahandler._config_check(),
            )
        self.assertIn(
            "INFO:test_a2c:Issuing_ca_crl foo.pem does not exist.",
            lcm.output,
        )

    @patch("os.path.exists")
    def test_008_check_config(self, mock_file):
        """CAhandler._config_check without cert save path"""
        self.cahandler.issuer_dict = {
            "issuing_ca_key": self.dir_path + "/ca/sub-ca-key.pem",
            "issuing_ca_cert": self.dir_path + "/ca/sub-ca-cert.pem",
            "issuing_ca_crl": self.dir_path + "/ca/sub-ca-crl.pem",
        }
        mock_file.side_effect = [True, True, True]
        self.assertEqual(
            "cert_save_path must be specified in config file",
            self.cahandler._config_check(),
        )

    @patch("os.path.exists")
    def test_009_check_config(self, mock_file):
        """CAhandler._config_check with key and cert in config_dict"""
        self.cahandler.issuer_dict = {
            "issuing_ca_key": self.dir_path + "/ca/sub-ca-key.pem",
            "issuing_ca_cert": self.dir_path + "/ca/sub-ca-cert.pem",
            "issuing_ca_crl": self.dir_path + "/ca/sub-ca-crl.pem",
        }
        self.cahandler.cert_save_path = "foo"
        mock_file.side_effect = [True, True, True, False]
        self.assertEqual(
            "cert_save_path foo does not exist", self.cahandler._config_check()
        )

    @patch("os.path.exists")
    def test_010_check_config(self, mock_file):
        """CAhandler._config_check completed"""
        self.cahandler.issuer_dict = {
            "issuing_ca_key": self.dir_path + "/ca/sub-ca-key.pem",
            "issuing_ca_cert": self.dir_path + "/ca/sub-ca-cert.pem",
            "issuing_ca_crl": self.dir_path + "/ca/sub-ca-crl.pem",
        }
        self.cahandler.cert_save_path = self.dir_path + "/ca/certs"
        self.cahandler.ca_cert_chain_list = ["foo", "bar"]
        mock_file.side_effect = [True, True, True, True]
        self.assertFalse(self.cahandler._config_check())

    @patch("os.path.exists")
    def test_011_check_config(self, mock_file):
        """CAhandler._config_check with wrong openssl.conf"""
        self.cahandler.issuer_dict = {
            "issuing_ca_key": self.dir_path + "/ca/sub-ca-key.pem",
            "issuing_ca_cert": self.dir_path + "/ca/sub-ca-cert.pem",
            "issuing_ca_crl": self.dir_path + "/ca/sub-ca-crl.pem",
        }
        self.cahandler.cert_save_path = self.dir_path + "/ca/certs"
        self.cahandler.ca_cert_chain_list = ["foo", "bar"]
        self.cahandler.openssl_conf = "foo"
        mock_file.side_effect = [True, True, True, True, False]
        self.assertEqual(
            "openssl_conf foo does not exist", self.cahandler._config_check()
        )

    @patch("os.path.exists")
    def test_012_check_config(self, mock_file):
        """CAhandler._config_check with openssl.conf completed successfully"""
        self.cahandler.issuer_dict = {
            "issuing_ca_key": self.dir_path + "/ca/sub-ca-key.pem",
            "issuing_ca_cert": self.dir_path + "/ca/sub-ca-cert.pem",
            "issuing_ca_crl": self.dir_path + "/ca/sub-ca-crl.pem",
        }
        self.cahandler.cert_save_path = self.dir_path + "/ca/certs"
        self.cahandler.ca_cert_chain_list = ["foo", "bar"]
        self.cahandler.openssl_conf = self.dir_path + "/ca/fr1.txt"
        mock_file.side_effect = [True, True, True, True, True]
        self.assertFalse(self.cahandler._config_check())

    def test_013_generate_pem_chain(self):
        """CAhandler._pemcertchain_generate with EE cert but no ca cert"""
        self.assertEqual(
            "ee-cert", self.cahandler._pemcertchain_generate("ee-cert", None)
        )

    def test_014_generate_pem_chain(self):
        """CAhandler._pemcertchain_generate with EE cert and ca cert"""
        self.assertEqual(
            "ee-certca-cert",
            self.cahandler._pemcertchain_generate("ee-cert", "ca-cert"),
        )

    def test_015_generate_pem_chain(self):
        """CAhandler._pemcertchain_generate with EE cert ca and an invalit entry in cert_cain_list cert"""
        self.cahandler.ca_cert_chain_list = ["foo.pem"]
        self.assertEqual(
            "ee-certca-cert",
            self.cahandler._pemcertchain_generate("ee-cert", "ca-cert"),
        )

    @patch("builtins.open", mock_open(read_data="_fakeroot-cert-1"), create=True)
    @patch("os.path.exists")
    def test_016_generate_pem_chain(self, mock_file):
        """CAhandler._pemcertchain_generate with EE cert ca and an valid entry in cert_cain_list cert"""
        self.cahandler.ca_cert_chain_list = [self.dir_path + "/ca/fr1.txt"]
        mock_file.return_value = True
        mock_open.return_vlaue = "foo"
        self.assertEqual(
            "ee-cert_ca-cert_fakeroot-cert-1",
            self.cahandler._pemcertchain_generate("ee-cert", "_ca-cert"),
        )

    @patch("builtins.open", mock_open(read_data="_fakeroot-cert-1"), create=True)
    @patch("os.path.exists")
    def test_017_generate_pem_chain(self, mock_file):
        """CAhandler._pemcertchain_generate with EE cert ca and two valid entry in cert_cain_list"""
        self.cahandler.ca_cert_chain_list = [
            self.dir_path + "/ca/fr1.txt",
            self.dir_path + "/ca/fr2.txt",
        ]
        mock_file.side_effect = [True, True]
        self.assertEqual(
            "ee-cert_ca-cert_fakeroot-cert-1_fakeroot-cert-1",
            self.cahandler._pemcertchain_generate("ee-cert", "_ca-cert"),
        )

    @patch("builtins.open", mock_open(read_data="_fakeroot-cert-1"), create=True)
    @patch("os.path.exists")
    def test_018_generate_pem_chain(self, mock_file):
        """CAhandler._pemcertchain_generate with EE cert ca and two valid entry in cert_cain_list and two invalid entriest"""
        self.cahandler.ca_cert_chain_list = [
            self.dir_path + "/ca/fr1.txt",
            "foo1",
            self.dir_path + "/ca/fr2.txt",
            "foo2",
        ]
        mock_file.side_effect = [True, False, True, False]
        self.assertEqual(
            "ee-cert_ca-cert_fakeroot-cert-1_fakeroot-cert-1",
            self.cahandler._pemcertchain_generate("ee-cert", "_ca-cert"),
        )

    def test_019_load_ca_key_cert(self):
        """CAhandler._ca_load() with empty issuer_dict"""
        self.cahandler.issuer_dict = {}
        self.assertEqual((None, None), self.cahandler._ca_load())

    def test_020_load_ca_key_cert(self):
        """CAhandler._ca_load() with issuer_dict containing invalid key"""
        self.cahandler.issuer_dict = {"issuing_ca_key": "foo.pem"}
        self.assertEqual((None, None), self.cahandler._ca_load())

    @patch("builtins.open", mock_open(read_data="test"), create=True)
    @patch("os.path.exists")
    @patch("cryptography.hazmat.primitives.serialization.load_pem_private_key")
    def test_021_load_ca_key_cert(self, mock_crypto, mock_file):
        """CAhandler._ca_load() with issuer_dict containing valid key"""
        self.cahandler.issuer_dict = {
            "issuing_ca_key": self.dir_path + "/ca/sub-ca-key.pem"
        }
        mock_crypto.return_value = "foo"
        mock_file.return_value = True
        self.assertEqual(("foo", None), self.cahandler._ca_load())

    @patch("builtins.open", mock_open(read_data="test"), create=True)
    @patch("os.path.exists")
    @patch("cryptography.x509.load_pem_x509_certificate")
    @patch("cryptography.hazmat.primitives.serialization.load_pem_private_key")
    def test_022_load_ca_key_cert(self, mock_crypto_key, mock_crypto_cert, mock_file):
        """CAhandler._ca_load() with issuer_dict containing key and passphrase"""
        self.cahandler.issuer_dict = {
            "issuing_ca_key": self.dir_path + "/ca/sub-ca-key.pem",
            "passphrase": "Test1234",
        }
        mock_crypto_cert.return_value = "cert"
        mock_crypto_key.return_value = "key"
        mock_file.return_value = True
        self.assertEqual(("key", None), self.cahandler._ca_load())

    @patch("builtins.open", mock_open(read_data="test"), create=True)
    @patch("os.path.exists")
    @patch("cryptography.x509.load_pem_x509_certificate")
    @patch("cryptography.hazmat.primitives.serialization.load_pem_private_key")
    def test_023_load_ca_key_cert(self, mock_crypto_key, mock_crypto_cert, mock_file):
        """CAhandler._ca_load() with issuer_dict containing key and invalid cert"""
        self.cahandler.issuer_dict = {
            "issuing_ca_key": self.dir_path + "/ca/sub-ca-key.pem",
            "passphrase": "Test1234",
            "issuing_ca_cert": "foo.pem",
        }
        mock_crypto_cert.return_value = None
        mock_crypto_key.return_value = "key"
        mock_file.return_value = True
        self.assertEqual(("key", None), self.cahandler._ca_load())

    @patch("builtins.open", mock_open(read_data="test"), create=True)
    @patch("os.path.exists")
    @patch("cryptography.x509.load_pem_x509_certificate")
    @patch("cryptography.hazmat.primitives.serialization.load_pem_private_key")
    def test_024_load_ca_key_cert(self, mock_crypto_key, mock_crypto_cert, mock_file):
        """CAhandler._ca_load() with issuer_dict containing key and invalid cert"""
        self.cahandler.issuer_dict = {
            "issuing_ca_key": self.dir_path + "/ca/sub-ca-key.pem",
            "passphrase": "Test1234",
            "issuing_ca_cert": self.dir_path + "/ca/sub-ca-cert.pem",
        }
        mock_crypto_key.return_value = "foo"
        mock_crypto_cert.return_value = "bar"
        mock_file.return_value = True
        self.assertEqual(("foo", "bar"), self.cahandler._ca_load())

    def test_025_revocation(self):
        """revocation without having a CRL in issuer_dic"""
        with open(self.dir_path + "/ca/sub-ca-client.txt", "r") as fso:
            cert = fso.read()
        self.assertEqual(
            (400, "urn:ietf:params:acme:error:serverInternal", "Unsupported operation"),
            self.cahandler.revoke(cert),
        )

    def test_026_revocation(self):
        """revocation without having a CRL in issuer_dic but none"""
        self.cahandler.issuer_dict = {"crl": None}
        with open(self.dir_path + "/ca/sub-ca-client.txt", "r") as fso:
            cert = fso.read()
        self.assertEqual(
            (400, "urn:ietf:params:acme:error:serverInternal", "Unsupported operation"),
            self.cahandler.revoke(cert),
        )

    @patch("acme2certifier.cahandlers.openssl_ca_handler.cert_serial_get")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.CAhandler._ca_load")
    def test_027_revocation(self, mock_ca_load, mock_serial):
        """revocation cert no CA key"""
        with open(self.dir_path + "/ca/sub-ca-client.txt", "r") as fso:
            cert = fso.read()
        self.cahandler.issuer_dict = {
            "issuing_ca_key": self.dir_path + "/ca/sub-ca-key.pem",
            "passphrase": "Test1234",
            "issuing_ca_cert": self.dir_path + "/ca/sub-ca-cert.pem",
            "issuing_ca_crl": self.dir_path + "/ca/foo-ca-crl.pem",
        }
        mock_ca_load.return_value = (None, "ca_cert")
        mock_serial.return_value = "serial"
        self.assertEqual(
            (400, "urn:ietf:params:acme:error:serverInternal", "Configuration error"),
            self.cahandler.revoke(cert),
        )

    @patch("acme2certifier.cahandlers.openssl_ca_handler.cert_serial_get")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.CAhandler._ca_load")
    def test_028_revocation(self, mock_ca_load, mock_serial):
        """revocation cert no CA cert"""
        with open(self.dir_path + "/ca/sub-ca-client.txt", "r") as fso:
            cert = fso.read()
        self.cahandler.issuer_dict = {
            "issuing_ca_key": self.dir_path + "/ca/sub-ca-key.pem",
            "passphrase": "Test1234",
            "issuing_ca_cert": self.dir_path + "/ca/sub-ca-cert.pem",
            "issuing_ca_crl": self.dir_path + "/ca/foo-ca-crl.pem",
        }
        mock_ca_load.return_value = ("ca_key", None)
        mock_serial.return_value = "serial"
        self.assertEqual(
            (400, "urn:ietf:params:acme:error:serverInternal", "Configuration error"),
            self.cahandler.revoke(cert),
        )

    @patch("acme2certifier.cahandlers.openssl_ca_handler.cert_serial_get")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.CAhandler._ca_load")
    def test_029_revocation(self, mock_ca_load, mock_serial):
        """revocation cert no serial"""
        with open(self.dir_path + "/ca/sub-ca-client.txt", "r") as fso:
            cert = fso.read()
        self.cahandler.issuer_dict = {
            "issuing_ca_key": self.dir_path + "/ca/sub-ca-key.pem",
            "passphrase": "Test1234",
            "issuing_ca_cert": self.dir_path + "/ca/sub-ca-cert.pem",
            "issuing_ca_crl": self.dir_path + "/ca/foo-ca-crl.pem",
        }
        mock_ca_load.return_value = ("ca_key", "ca_cert")
        mock_serial.return_value = None
        self.assertEqual(
            (
                400,
                "urn:ietf:params:acme:error:serverInternal",
                "Failed to parse certificate serial",
            ),
            self.cahandler.revoke(cert),
        )

    def test_030_list_check(self):
        """CAhandler._list_check failed check as empty entry"""
        list_ = ["bar.foo$", "foo.bar$"]
        entry = None
        self.assertFalse(self.cahandler._list_check(entry, list_))

    def test_031_list_check(self):
        """CAhandler._list_check check against empty list"""
        list_ = []
        entry = "host.bar.foo"
        self.assertTrue(self.cahandler._list_check(entry, list_))

    def test_032_list_check(self):
        """CAhandler._list_check successful check against 1st element of a list"""
        list_ = ["bar.foo$", "foo.bar$"]
        entry = "host.bar.foo"
        self.assertTrue(self.cahandler._list_check(entry, list_))

    def test_033_list_check(self):
        """CAhandler._list_check unsuccessful as endcheck failed"""
        list_ = ["bar.foo$", "foo.bar$"]
        entry = "host.bar.foo.bar_"
        self.assertFalse(self.cahandler._list_check(entry, list_))

    def test_034_list_check(self):
        """CAhandler._list_check successful without $"""
        list_ = ["bar.foo", "foo.bar$"]
        entry = "host.bar.foo.bar_"
        self.assertTrue(self.cahandler._list_check(entry, list_))

    def test_035_list_check(self):
        """CAhandler._list_check wildcard check"""
        list_ = ["bar.foo$", "foo.bar$"]
        entry = "*.bar.foo"
        self.assertTrue(self.cahandler._list_check(entry, list_))

    def test_036_list_check(self):
        """CAhandler._list_check failed wildcard check"""
        list_ = ["bar.foo$", "foo.bar$"]
        entry = "*.bar.foo_"
        self.assertFalse(self.cahandler._list_check(entry, list_))

    def test_037_list_check(self):
        """CAhandler._list_check not end check"""
        list_ = ["bar.foo$", "foo.bar$"]
        entry = "bar.foo gna"
        self.assertFalse(self.cahandler._list_check(entry, list_))

    def test_038_list_check(self):
        """CAhandler._list_check $ at the end"""
        list_ = ["bar.foo$", "foo.bar$"]
        entry = "bar.foo$"
        self.assertFalse(self.cahandler._list_check(entry, list_))

    def test_039_list_check(self):
        """CAhandler._list_check check against empty list flip"""
        list_ = []
        entry = "host.bar.foo"
        self.assertFalse(self.cahandler._list_check(entry, list_, True))

    def test_040_list_check(self):
        """CAhandler._list_check flip successful check"""
        list_ = ["bar.foo$", "foo.bar$"]
        entry = "host.bar.foo"
        self.assertFalse(self.cahandler._list_check(entry, list_, True))

    def test_041_list_check(self):
        """CAhandler._list_check flip unsuccessful check"""
        list_ = ["bar.foo$", "foo.bar$"]
        entry = "host.bar.foo"
        self.assertFalse(self.cahandler._list_check(entry, list_, True))

    def test_042_list_check(self):
        """CAhandler._list_check unsuccessful whildcard check"""
        list_ = ["foo.bar$", r"\*.bar.foo"]
        entry = "host.bar.foo"
        self.assertFalse(self.cahandler._list_check(entry, list_))

    def test_043_list_check(self):
        """CAhandler._list_check successful whildcard check"""
        list_ = ["foo.bar$", r"\*.bar.foo"]
        entry = "*.bar.foo"
        self.assertTrue(self.cahandler._list_check(entry, list_))

    def test_044_list_check(self):
        """CAhandler._list_check DNS wildcard matches a name under bar.foo"""
        list_ = ["foo.bar$", "*.bar.foo"]
        entry = "foo.bar.foo"
        self.assertTrue(self.cahandler._list_check(entry, list_))

    def test_045_string_wlbl_check(self):
        """CAhandler._string_wlbl_check against empty lists"""
        white_list = []
        black_list = []
        entry = "host.bar.foo"
        self.assertTrue(
            self.cahandler._string_wlbl_check(entry, white_list, black_list)
        )

    def test_046_string_wlbl_check(self):
        """CAhandler._string_wlbl_check against empty whitlist but match in blocked_domainlist"""
        white_list = []
        black_list = ["host.bar.foo$"]
        entry = "host.bar.foo"
        self.assertFalse(
            self.cahandler._string_wlbl_check(entry, white_list, black_list)
        )

    def test_047_string_wlbl_check(self):
        """CAhandler._string_wlbl_check against empty whitlist but no match in blocked_domainlist"""
        white_list = []
        black_list = ["faulty.bar.foo$"]
        entry = "host.bar.foo"
        self.assertTrue(
            self.cahandler._string_wlbl_check(entry, white_list, black_list)
        )

    def test_048_string_wlbl_check(self):
        """CAhandler._string_wlbl_check against empty whitlist wildcard check does not hit"""
        white_list = []
        black_list = [r"\*.bar.foo$"]
        entry = "host.bar.foo"
        self.assertTrue(
            self.cahandler._string_wlbl_check(entry, white_list, black_list)
        )

    def test_049_string_wlbl_check(self):
        """CAhandler._string_wlbl_check against empty whitlist wildcard check hit"""
        white_list = []
        black_list = [r"\*.bar.foo$"]
        entry = "*.bar.foo"
        self.assertFalse(
            self.cahandler._string_wlbl_check(entry, white_list, black_list)
        )

    def test_050_string_wlbl_check(self):
        """CAhandler._string_wlbl_check successful wl check with empty bl"""
        white_list = ["foo.foo", "bar.foo$"]
        black_list = []
        entry = "host.bar.foo"
        self.assertTrue(
            self.cahandler._string_wlbl_check(entry, white_list, black_list)
        )

    def test_051_string_wlbl_check(self):
        """CAhandler._string_wlbl_check unsuccessful empty bl"""
        white_list = ["foo.foo$", "host.bar.foo$"]
        black_list = []
        entry = "host.bar.foo.bar"
        self.assertFalse(
            self.cahandler._string_wlbl_check(entry, white_list, black_list)
        )

    def test_052_string_wlbl_check(self):
        """CAhandler._string_wlbl_check unsuccessful host in bl"""
        white_list = ["foo.foo", "bar.foo$"]
        black_list = ["host.bar.foo"]
        entry = "host.bar.foo"
        self.assertFalse(
            self.cahandler._string_wlbl_check(entry, white_list, black_list)
        )

    def test_053_string_wlbl_check(self):
        """CAhandler._string_wlbl_check unsuccessful host in bl but not on first position"""
        white_list = ["foo.foo", "bar.foo$"]
        black_list = ["foo.bar$", "host.bar.foo", "foo.foo"]
        entry = "host.bar.foo"
        self.assertFalse(
            self.cahandler._string_wlbl_check(entry, white_list, black_list)
        )

    def test_054_string_wlbl_check(self):
        """CAhandler._string_wlbl_check wildcard in entry covers host in bl"""
        white_list = ["foo.foo", "bar.foo$"]
        black_list = ["host.bar.foo"]
        entry = "*.bar.foo"
        self.assertFalse(
            self.cahandler._string_wlbl_check(entry, white_list, black_list)
        )

    def test_055_string_wlbl_check(self):
        """CAhandler._string_wlbl_check successful wildcard blocked_domainlisting - no match"""
        white_list = ["foo.foo", "bar.foo$"]
        black_list = [r"\*.bar.foo"]
        entry = "host.bar.foo"
        self.assertTrue(
            self.cahandler._string_wlbl_check(entry, white_list, black_list)
        )

    def test_056_string_wlbl_check(self):
        """CAhandler._string_wlbl_check  failed wildcard black-listing"""
        white_list = ["foo.foo", "bar.foo$"]
        black_list = [r"\*.bar.foo"]
        entry = "*.bar.foo"
        self.assertFalse(
            self.cahandler._string_wlbl_check(entry, white_list, black_list)
        )

    def test_057_string_wlbl_check(self):
        """CAhandler._string_wlbl_check faked domain"""
        white_list = ["foo.foo", "bar.foo$"]
        black_list = ["google.com.bar.foo"]
        entry = "foo.google.com.bar.foo"
        self.assertFalse(
            self.cahandler._string_wlbl_check(entry, white_list, black_list)
        )

    def test_058_string_wlbl_check(self):
        """CAhandler._string_wlbl_check faked wc domain"""
        white_list = ["foo.foo", "bar.foo$"]
        black_list = ["google.com.bar.foo$"]
        entry = "*.google.com.bar.foo"
        self.assertFalse(
            self.cahandler._string_wlbl_check(entry, white_list, black_list)
        )

    def test_059_string_wlbl_check(self):
        """CAhandler._string_wlbl_check faked domain"""
        white_list = ["foo.foo", "bar.foo$"]
        black_list = ["google.com"]
        entry = "*.google.com.bar.foo"
        self.assertFalse(
            self.cahandler._string_wlbl_check(entry, white_list, black_list)
        )

    def test_060_string_wlbl_check(self):
        """CAhandler._string_wlbl_check faked hostname and domain"""
        white_list = ["foo.foo", "bar.foo$"]
        black_list = ["google.com"]
        entry = "www.google.com.bar.foo"
        self.assertFalse(
            self.cahandler._string_wlbl_check(entry, white_list, black_list)
        )

    @patch("acme2certifier.cahandlers.openssl_ca_handler.csr_cn_get")
    @patch("acme2certifier.acme_srv.helpers.domain_utils.csr_san_get")
    def test_061_csr_check(self, mock_san, mock_cn):
        """CAhandler._check_csr with empty allowed_domainlist and blocked_domainlists"""
        self.cahandler.allowed_domainlist = []
        self.cahandler.blocked_domainlist = []
        mock_san.return_value = ["DNS:host.foo.bar"]
        mock_cn.return_value = "host2.foo.bar"
        csr = "csr"
        self.assertEqual((True, None), self.cahandler._csr_check(csr))

    @patch("acme2certifier.cahandlers.openssl_ca_handler.CAhandler._string_wlbl_check")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.csr_cn_get")
    @patch("acme2certifier.acme_srv.helpers.domain_utils.csr_san_get")
    def test_062_csr_check(self, mock_san, mock_cn, mock_lcheck):
        """CAhandler._check_csr with list and failed check"""
        self.cahandler.allowed_domainlist = ["foo.bar"]
        self.cahandler.blocked_domainlist = []
        mock_san.return_value = ["DNS:host.foo.bar"]
        mock_cn.return_value = "host2.foo.bar"
        mock_lcheck.side_effect = [True, False]
        csr = "csr"
        self.assertEqual((False, None), self.cahandler._csr_check(csr))

    @patch("acme2certifier.cahandlers.openssl_ca_handler.CAhandler._string_wlbl_check")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.csr_cn_get")
    @patch("acme2certifier.acme_srv.helpers.domain_utils.csr_san_get")
    def test_063_csr_check(self, mock_san, mock_cn, mock_lcheck):
        """CAhandler._check_csr with list and successful check"""
        self.cahandler.allowed_domainlist = ["foo.bar"]
        self.cahandler.blocked_domainlist = []
        mock_san.return_value = ["DNS:host.foo.bar"]
        mock_cn.return_value = "host2.foo.bar"
        mock_lcheck.side_effect = [True, True]
        csr = "csr"
        self.assertEqual((True, None), self.cahandler._csr_check(csr))

    @patch("acme2certifier.cahandlers.openssl_ca_handler.CAhandler._string_wlbl_check")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.csr_cn_get")
    @patch("acme2certifier.acme_srv.helpers.domain_utils.csr_san_get")
    def test_064_csr_check(self, mock_san, mock_cn, mock_lcheck):
        """CAhandler._check_csr san parsing failed"""
        self.cahandler.allowed_domainlist = ["foo.bar"]
        self.cahandler.blocked_domainlist = []
        mock_san.return_value = ["host.google.com"]
        mock_cn.return_value = "host2.foo.bar"
        mock_lcheck.side_effect = [True, True]
        csr = "csr"
        self.assertEqual((False, None), self.cahandler._csr_check(csr))

    @patch("acme2certifier.cahandlers.openssl_ca_handler.csr_cn_get")
    @patch("acme2certifier.acme_srv.helpers.domain_utils.csr_san_get")
    def test_065_csr_check(self, mock_san, mock_cn):
        """CAhandler._check_csr san parsing failed"""
        self.cahandler.allowed_domainlist = ["foo.bar"]
        self.cahandler.blocked_domainlist = []
        mock_san.return_value = []
        mock_cn.return_value = None
        csr = "csr"
        self.assertEqual((False, None), self.cahandler._csr_check(csr))

    @patch("acme2certifier.cahandlers.openssl_ca_handler.csr_cn_get")
    @patch("acme2certifier.acme_srv.helpers.domain_utils.csr_san_get")
    def test_066_csr_check(self, mock_san, mock_cn):
        """CAhandler._check_csr cn_enforce"""
        mock_san.return_value = ["DNS:host.foo.bar"]
        mock_cn.return_value = None
        csr = "csr"
        self.assertEqual((True, "host.foo.bar"), self.cahandler._csr_check(csr))

    @patch("acme2certifier.cahandlers.openssl_ca_handler.csr_cn_get")
    @patch("acme2certifier.acme_srv.helpers.domain_utils.csr_san_get")
    def test_067_csr_check(self, mock_san, mock_cn):
        """CAhandler._check_csr cn_enforce  but no san"""
        mock_san.return_value = []
        mock_cn.return_value = None
        csr = "csr"
        self.assertEqual((True, None), self.cahandler._csr_check(csr))

    @patch("acme2certifier.cahandlers.openssl_ca_handler.csr_cn_get")
    @patch("acme2certifier.acme_srv.helpers.domain_utils.csr_san_get")
    def test_068_csr_check_shortname_rejected_when_flag_off(self, mock_san, mock_cn):
        """Shortname SAN rejected when allow_shortname_from_fqdn is off."""
        self.cahandler.allowed_domainlist = [r".*\.intra\.net$"]
        self.cahandler.blocked_domainlist = []
        self.cahandler.allow_shortname_from_fqdn = False
        mock_san.return_value = ["DNS:host.intra.net", "DNS:host"]
        mock_cn.return_value = None
        self.assertEqual((False, "host.intra.net"), self.cahandler._csr_check("csr"))

    @patch("acme2certifier.cahandlers.openssl_ca_handler.csr_cn_get")
    @patch("acme2certifier.acme_srv.helpers.domain_utils.csr_san_get")
    def test_069_csr_check_shortname_accepted_when_flag_on(self, mock_san, mock_cn):
        """Shortname SAN accepted when covered by allowed sibling FQDN."""
        self.cahandler.allowed_domainlist = [r".*\.intra\.net$"]
        self.cahandler.blocked_domainlist = []
        self.cahandler.allow_shortname_from_fqdn = True
        mock_san.return_value = ["DNS:host.intra.net", "DNS:host"]
        mock_cn.return_value = None
        self.assertEqual((True, "host.intra.net"), self.cahandler._csr_check("csr"))

    @patch("acme2certifier.cahandlers.openssl_ca_handler.csr_cn_get")
    @patch("acme2certifier.acme_srv.helpers.domain_utils.csr_san_get")
    def test_070_csr_check_shortname_denylist_rejects(self, mock_san, mock_cn):
        """Denylisted shortname rejected despite matching sibling FQDN."""
        self.cahandler.allowed_domainlist = [r".*\.intra\.net$"]
        self.cahandler.blocked_domainlist = []
        self.cahandler.allow_shortname_from_fqdn = True
        self.cahandler.shortname_denylist = ["mail"]
        mock_san.return_value = ["DNS:mail.intra.net", "DNS:mail"]
        mock_cn.return_value = None
        self.assertEqual((False, "mail.intra.net"), self.cahandler._csr_check("csr"))

    @patch("acme2certifier.cahandlers.openssl_ca_handler.CAhandler._config_load")
    def test_071__enter__(self, mock_cfg):
        """test enter"""
        mock_cfg.return_value = True
        self.cahandler.__enter__()
        self.assertTrue(mock_cfg.called)

    def test_072_trigger(self):
        """test trigger without payload"""
        self.assertEqual(("No payload given", None, None), self.cahandler.trigger(""))

    def test_073_trigger_missing_issuing_ca(self):
        """trigger fails when issuing_ca_cert missing"""
        self.cahandler.issuer_dict = {
            "issuing_ca_key": None,
            "issuing_ca_cert": "/no/such/ca.pem",
            "issuing_ca_crl": None,
        }
        self.assertEqual(
            ("issuing_ca_cert missing or unreadable", None, None),
            self.cahandler.trigger("cGF5bG9hZA=="),
        )

    @patch("acme2certifier.cahandlers.openssl_ca_handler.CAhandler._config_load")
    def test_074_trigger_loads_config_when_issuer_unset(self, mock_cfg):
        """trigger calls _config_load when issuing_ca_cert unset"""
        self.cahandler.issuer_dict = {
            "issuing_ca_key": None,
            "issuing_ca_cert": None,
            "issuing_ca_crl": None,
        }

        def _load():
            self.cahandler.issuer_dict["issuing_ca_cert"] = "/still/missing.pem"

        mock_cfg.side_effect = _load
        err, bundle, raw = self.cahandler.trigger("cGF5bG9hZA==")
        self.assertEqual("issuing_ca_cert missing or unreadable", err)
        self.assertIsNone(bundle)
        self.assertIsNone(raw)
        self.assertTrue(mock_cfg.called)

    def test_075_trigger_pem_and_der_payload(self):
        """trigger accepts base64 PEM and DER payloads"""
        import base64
        import os

        ca_cert = os.path.join("test", "ca", "sub-ca-cert.pem")
        self.cahandler.issuer_dict = {
            "issuing_ca_key": os.path.join("test", "ca", "sub-ca-key.pem"),
            "issuing_ca_cert": ca_cert,
            "issuing_ca_crl": os.path.join("test", "ca", "sub-ca-crl.pem"),
        }
        self.cahandler.ca_cert_chain_list = [
            os.path.join("test", "ca", "root-ca-cert.pem")
        ]
        # Fresh leaf signed by test sub-ca
        import datetime
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID
        from cryptography.hazmat.backends import default_backend

        with open(ca_cert, "rb") as fso:
            ca = x509.load_pem_x509_certificate(fso.read(), default_backend())
        with open(self.cahandler.issuer_dict["issuing_ca_key"], "rb") as fso:
            ca_key = serialization.load_pem_private_key(
                fso.read(), password=b"Test1234", backend=default_backend()
            )
        ee_key = rsa.generate_private_key(65537, 2048)
        leaf = (
            x509.CertificateBuilder()
            .subject_name(
                x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "trig.example")])
            )
            .issuer_name(ca.subject)
            .public_key(ee_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(
                datetime.datetime.now(datetime.timezone.utc)
                - datetime.timedelta(days=1)
            )
            .not_valid_after(
                datetime.datetime.now(datetime.timezone.utc)
                + datetime.timedelta(days=1)
            )
            .sign(ca_key, hashes.SHA256())
        )
        pem = leaf.public_bytes(serialization.Encoding.PEM)
        der = leaf.public_bytes(serialization.Encoding.DER)
        err, bundle, raw = self.cahandler.trigger(base64.b64encode(pem).decode())
        self.assertIsNone(err)
        self.assertIn("BEGIN CERTIFICATE", bundle)
        self.assertTrue(raw)
        err2, bundle2, raw2 = self.cahandler.trigger(base64.b64encode(der).decode())
        self.assertIsNone(err2)
        self.assertTrue(bundle2)
        self.assertTrue(raw2)

    def test_076_poll(self):
        """test poll"""
        self.assertEqual(
            ("Method not implemented.", None, None, "poll_identifier", False),
            self.cahandler.poll("cert_name", "poll_identifier", "csr"),
        )

    def test_077_certificate_store(self):
        """_certificate_store()"""
        cert = Mock()
        cert.get_serial_number = Mock(return_value=42)
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._certificate_store(cert)
        self.assertIn(
            "ERROR:test_a2c:Certificate storage failed: cert_save_path is missing in the handler configuration.",
            lcm.output,
        )

    @patch("OpenSSL.crypto.dump_certificate")
    @patch("builtins.open", mock_open(read_data="foo"))
    @patch("os.mkdir")
    @patch("os.path.isdir")
    def test_078_certificate_store(self, mock_os, mock_mkdir, mock_dump):
        """_certificate_store()"""
        mock_os.return_value = True
        mock_mkdir.return_value = Mock()
        cert = Mock()
        cert.serial_number = 42
        self.cahandler.cert_save_path = "template"
        mock_dump.return_value = "foo"
        self.cahandler._certificate_store(cert)
        self.assertFalse(mock_mkdir.called)

    @patch("OpenSSL.crypto.dump_certificate")
    @patch("builtins.open", mock_open(read_data="foo"))
    @patch("os.mkdir")
    @patch("os.path.isdir")
    def test_079_certificate_store(self, mock_os, mock_mkdir, mock_dump):
        """_certificate_store()"""
        mock_os.return_value = False
        mock_mkdir.return_value = Mock()
        cert = Mock()
        cert.serial_number = 42
        self.cahandler.cert_save_path = "template"
        mock_dump.return_value = "foo"
        self.cahandler._certificate_store(cert)
        self.assertTrue(mock_mkdir.called)

    @patch("OpenSSL.crypto.dump_certificate")
    @patch("builtins.open", mock_open(read_data="foo"))
    @patch("os.mkdir")
    @patch("os.path.isdir")
    def test_080_certificate_store(self, mock_os, mock_mkdir, mock_dump):
        """_certificate_store()"""
        mock_os.return_value = True
        mock_mkdir.return_value = Mock()
        cert = Mock()
        cert.serial_number = 42
        self.cahandler.cert_save_path = "template"
        self.cahandler.save_cert_as_hex = True
        mock_dump.return_value = "foo"
        with self.assertLogs("test_a2c", level="DEBUG") as lcm:
            self.cahandler._certificate_store(cert)
        self.assertIn("DEBUG:test_a2c:Convert serial to hex: 42: 2A", lcm.output)

    @patch("acme2certifier.cahandlers.openssl_ca_handler.load_config")
    def test_081__config_load(self, mock_load_cfg):
        """config load"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"save_cert_as_hex": False}
        mock_load_cfg.return_value = parser
        self.cahandler._config_load()
        self.assertFalse(self.cahandler.save_cert_as_hex)

    @patch("acme2certifier.cahandlers.openssl_ca_handler.load_config")
    def test_082__config_load(self, mock_load_cfg):
        """config load"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"save_cert_as_hex": True}
        mock_load_cfg.return_value = parser
        self.cahandler._config_load()
        self.assertTrue(self.cahandler.save_cert_as_hex)

    @patch("json.loads")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.load_config")
    def test_083__config_load(self, mock_load_cfg, mock_jl):
        """config load"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"blocked_domainlist": "foo.json"}
        mock_load_cfg.return_value = parser
        mock_jl.return_value = "blocked_domainlist"
        self.cahandler._config_load()
        self.assertEqual("blocked_domainlist", self.cahandler.blocked_domainlist)

    @patch("json.loads")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.load_config")
    def test_084__config_load(self, mock_load_cfg, mock_jl):
        """config load"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"blacklist": "foo.json"}
        mock_load_cfg.return_value = parser
        mock_jl.return_value = "blocked_domainlist"
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertEqual("blocked_domainlist", self.cahandler.blocked_domainlist)
        self.assertIn(
            'ERROR:test_a2c:Deprecated config: found "blacklist". Please rename to "blocked_domainlist".',
            lcm.output,
        )

    @patch("json.loads")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.load_config")
    def test_085__config_load(self, mock_load_cfg, mock_jl):
        """config load"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"whitelist": "foo.json"}
        mock_load_cfg.return_value = parser
        mock_jl.return_value = "allowed_domainlist"
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertEqual("allowed_domainlist", self.cahandler.allowed_domainlist)
        self.assertIn(
            'ERROR:test_a2c:Deprecated config: found "whitelist". Please rename to "allowed_domainlist".',
            lcm.output,
        )

    @patch("json.loads")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.load_config")
    def test_086__config_load(self, mock_load_cfg, mock_jl):
        """config load"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"allowed_domainlist": "foo.json"}
        mock_load_cfg.return_value = parser
        mock_jl.return_value = "allowed_domainlist"
        self.cahandler._config_load()
        self.assertEqual("allowed_domainlist", self.cahandler.allowed_domainlist)

    @patch("acme2certifier.cahandlers.openssl_ca_handler.load_config")
    def test_087__config_load(self, mock_load_cfg):
        """config load"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"allowed_domainlist": '["*.bar.local"]'}
        mock_load_cfg.return_value = parser
        self.cahandler._config_load()
        self.assertEqual(["*.bar.local"], self.cahandler.allowed_domainlist)

    @patch("json.loads")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.load_config")
    def test_088__config_load(self, mock_load_cfg, mock_jl):
        """config load"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"allowed_domainlist": '["*.bar.local"]'}
        mock_load_cfg.return_value = parser
        mock_jl.side_effect = Exception("mock_jl")
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertIn(
            "ERROR:test_a2c:Unable to load allowed_domainlist parameter. Block all domains: mock_jl",
            lcm.output,
        )
        self.assertEqual(["block.all"], self.cahandler.allowed_domainlist)

    @patch("acme2certifier.cahandlers.openssl_ca_handler.load_config")
    def test_089__config_load(self, mock_load_cfg):
        """config load"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"blocked_domainlist": '["*.bar.local"]'}
        mock_load_cfg.return_value = parser
        self.cahandler._config_load()
        self.assertEqual(["*.bar.local"], self.cahandler.blocked_domainlist)

    @patch("json.loads")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.load_config")
    def test_090__config_load(self, mock_load_cfg, mock_jl):
        """config load"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"blocked_domainlist": '["*.bar.local"]'}
        mock_load_cfg.return_value = parser
        mock_jl.side_effect = Exception("mock_jl")
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertIn(
            "ERROR:test_a2c:Unable to load blocked_domainlist parameter. Block all domains: mock_jl",
            lcm.output,
        )
        self.assertEqual(["block.all"], self.cahandler.allowed_domainlist)

    @patch("acme2certifier.cahandlers.openssl_ca_handler.load_config")
    def test_091__config_load(self, mock_load_cfg):
        """config load"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"whitelist": '["*.bar.local"]'}
        mock_load_cfg.return_value = parser
        self.cahandler._config_load()
        self.assertEqual(["*.bar.local"], self.cahandler.allowed_domainlist)

    @patch("json.loads")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.load_config")
    def test_092__config_load(self, mock_load_cfg, mock_jl):
        """config load"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"whitelist": '["*.bar.local"]'}
        mock_load_cfg.return_value = parser
        mock_jl.side_effect = Exception("mock_jl")
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertIn(
            "ERROR:test_a2c:Unable to load whitelist parameter. Block all domains: mock_jl",
            lcm.output,
        )
        self.assertEqual(["block.all"], self.cahandler.allowed_domainlist)

    @patch("acme2certifier.cahandlers.openssl_ca_handler.load_config")
    def test_093__config_load(self, mock_load_cfg):
        """config load"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"blacklist": '["*.bar.local"]'}
        mock_load_cfg.return_value = parser
        self.cahandler._config_load()
        self.assertEqual(["*.bar.local"], self.cahandler.blocked_domainlist)

    @patch("json.loads")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.load_config")
    def test_094__config_load(self, mock_load_cfg, mock_jl):
        """config load"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"blacklist": '["*.bar.local"]'}
        mock_load_cfg.return_value = parser
        mock_jl.side_effect = Exception("mock_jl")
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertIn(
            "ERROR:test_a2c:Unable to load blacklist parameter. Block all domains: mock_jl",
            lcm.output,
        )
        self.assertEqual(["block.all"], self.cahandler.allowed_domainlist)

    @patch("json.loads")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.load_config")
    def test_095__config_load(self, mock_load_cfg, mock_jl):
        """config load"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"openssl_conf": "openssl_conf"}
        mock_load_cfg.return_value = parser
        mock_jl.return_value = "openssl_conf"
        self.cahandler._config_load()
        self.assertEqual("openssl_conf", self.cahandler.openssl_conf)

    @patch("acme2certifier.cahandlers.openssl_ca_handler.load_config")
    def test_096__config_load(self, mock_load_cfg):
        """config load"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"issuing_ca_key": "issuing_ca_key"}
        mock_load_cfg.return_value = parser
        self.cahandler._config_load()
        self.assertEqual("issuing_ca_key", self.cahandler.issuer_dict["issuing_ca_key"])

    @patch("acme2certifier.cahandlers.openssl_ca_handler.load_config")
    def test_097__config_load(self, mock_load_cfg):
        """config load"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"issuing_ca_cert": "issuing_ca_cert"}
        mock_load_cfg.return_value = parser
        self.cahandler._config_load()
        self.assertEqual(
            "issuing_ca_cert", self.cahandler.issuer_dict["issuing_ca_cert"]
        )

    @patch("acme2certifier.cahandlers.openssl_ca_handler.load_config")
    def test_098__config_load(self, mock_load_cfg):
        """config load"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"issuing_ca_key_passphrase": "issuing_ca_key_passphrase"}
        mock_load_cfg.return_value = parser
        self.cahandler._config_load()
        self.assertEqual(
            b"issuing_ca_key_passphrase", self.cahandler.issuer_dict["passphrase"]
        )

    @patch("acme2certifier.cahandlers.openssl_ca_handler.load_config")
    def test_099__config_load(self, mock_load_cfg):
        """config load"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"cert_validity_days": 10}
        mock_load_cfg.return_value = parser
        self.cahandler._config_load()
        self.assertEqual(10, self.cahandler.cert_validity_days)

    @patch("acme2certifier.cahandlers.openssl_ca_handler.load_config")
    def test_100__config_load(self, mock_load_cfg):
        """config load"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"cert_save_path": "cert_save_path"}
        mock_load_cfg.return_value = parser
        self.cahandler._config_load()
        self.assertEqual("cert_save_path", self.cahandler.cert_save_path)

    @patch("acme2certifier.cahandlers.openssl_ca_handler.load_config")
    def test_101__config_load(self, mock_load_cfg):
        """config load"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"ca_cert_chain_list": '["root_ca"]'}
        mock_load_cfg.return_value = parser
        self.cahandler._config_load()
        self.assertEqual(["root_ca"], self.cahandler.ca_cert_chain_list)

    @patch("acme2certifier.cahandlers.openssl_ca_handler.load_config")
    def test_102__config_load(self, mock_load_cfg):
        """config load"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"ca_cert_chain_list": '["root_ca", "sub_ca"]'}
        mock_load_cfg.return_value = parser
        self.cahandler._config_load()
        self.assertEqual(["root_ca", "sub_ca"], self.cahandler.ca_cert_chain_list)

    @patch("acme2certifier.cahandlers.openssl_ca_handler.load_config")
    def test_103__config_load(self, mock_load_cfg):
        """config load"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"issuing_ca_crl": "issuing_ca_crl"}
        mock_load_cfg.return_value = parser
        self.cahandler._config_load()
        self.assertEqual("issuing_ca_crl", self.cahandler.issuer_dict["issuing_ca_crl"])

    @patch.dict("os.environ", {"foo": "foo_var"})
    @patch("acme2certifier.cahandlers.openssl_ca_handler.load_config")
    def test_104_config_load(self, mock_load_cfg):
        """test _config_load - load template with passphrase variable"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"issuing_ca_key_passphrase_variable": "foo"}
        mock_load_cfg.return_value = parser
        self.cahandler._config_load()
        self.assertEqual(b"foo_var", self.cahandler.issuer_dict["passphrase"])

    @patch.dict("os.environ", {"foo": "foo_var"})
    @patch("acme2certifier.cahandlers.openssl_ca_handler.load_config")
    def test_105_config_load(self, mock_load_cfg):
        """test _config_load - load template passpharese variable configured but does not exist"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"issuing_ca_key_passphrase_variable": "does_not_exist"}
        mock_load_cfg.return_value = parser
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertIn(
            "ERROR:test_a2c:Could not load issuing_ca_key_passphrase_variable:'does_not_exist'",
            lcm.output,
        )

    @patch.dict("os.environ", {"foo": "foo_var"})
    @patch("acme2certifier.cahandlers.openssl_ca_handler.load_config")
    def test_106_config_load(self, mock_load_cfg):
        """test _config_load - load template with passphrase variable  - overwritten bei cfg file"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {
            "issuing_ca_key_passphrase_variable": "foo",
            "issuing_ca_key_passphrase": "foo_file",
        }
        mock_load_cfg.return_value = parser
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertEqual(b"foo_file", self.cahandler.issuer_dict["passphrase"])
        self.assertIn(
            "INFO:test_a2c:Overwrite issuing_ca_key_passphrase",
            lcm.output,
        )

    @patch("acme2certifier.cahandlers.openssl_ca_handler.load_config")
    def test_107__config_load(self, mock_load_cfg):
        """config load no cn_enforce"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"foo": "bar"}
        mock_load_cfg.return_value = parser
        self.cahandler._config_load()
        self.assertFalse(self.cahandler.cn_enforce)

    @patch("acme2certifier.cahandlers.openssl_ca_handler.load_config")
    def test_108__config_load(self, mock_load_cfg):
        """config load cn_enforce True"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"cn_enforce": True}
        mock_load_cfg.return_value = parser
        self.cahandler._config_load()
        self.assertTrue(self.cahandler.cn_enforce)

    @patch("acme2certifier.cahandlers.openssl_ca_handler.load_config")
    def test_109__config_load(self, mock_load_cfg):
        """config load cn_enforce True"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"cn_enforce": False}
        mock_load_cfg.return_value = parser
        self.cahandler._config_load()
        self.assertFalse(self.cahandler.cn_enforce)

    @patch("acme2certifier.cahandlers.openssl_ca_handler.load_config")
    def test_110__config_load(self, mock_load_cfg):
        """config load cn_enforce True"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"cn_enforce": "bar"}
        mock_load_cfg.return_value = parser
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertFalse(self.cahandler.cn_enforce)
        self.assertIn(
            "ERROR:test_a2c:Could not parse cn_enforce from config file.",
            lcm.output,
        )

    @patch("acme2certifier.cahandlers.openssl_ca_handler.load_config")
    def test_111__config_load(self, mock_load_cfg):
        """config load cn_enforce True"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"cert_validity_adjust": "bar"}
        mock_load_cfg.return_value = parser
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertFalse(self.cahandler.cn_enforce)
        self.assertIn(
            "ERROR:test_a2c:Could not parse cert_validity_adjust from config file.",
            lcm.output,
        )

    @patch("acme2certifier.cahandlers.openssl_ca_handler.load_config")
    def test_112___certificate_extensions_load(self, mock_load_cfg):
        """extension list load - empty list"""
        # mock_load_cfg.return_value = {'extensions': {'foo': 'critical, serverAuth'}}
        mock_load_cfg.return_value = {"extensions": {"foo": "bar"}}
        result = {"foo": {"critical": False, "value": "bar"}}
        self.assertEqual(result, self.cahandler._certificate_extensions_load())

    @patch("acme2certifier.cahandlers.openssl_ca_handler.load_config")
    def test_113___certificate_extensions_load(self, mock_load_cfg):
        """extension list load - empty list"""
        # mock_load_cfg.return_value = {'extensions': {'foo': 'critical, serverAuth'}}
        mock_load_cfg.return_value = {"extensions": {"foo": "bar, foobar"}}
        result = {"foo": {"critical": False, "value": "bar, foobar"}}
        self.assertEqual(result, self.cahandler._certificate_extensions_load())

    @patch("acme2certifier.cahandlers.openssl_ca_handler.load_config")
    def test_114___certificate_extensions_load(self, mock_load_cfg):
        """extension list load - empty list"""
        # mock_load_cfg.return_value = {'extensions': {'foo': 'critical, serverAuth'}}
        mock_load_cfg.return_value = {"extensions": {"foo": "bar", "foo1": "bar1"}}
        result = {
            "foo": {"critical": False, "value": "bar"},
            "foo1": {"critical": False, "value": "bar1"},
        }
        self.assertEqual(result, self.cahandler._certificate_extensions_load())

    @patch("acme2certifier.cahandlers.openssl_ca_handler.load_config")
    def test_115___certificate_extensions_load(self, mock_load_cfg):
        """extension list load - empty list"""
        mock_load_cfg.return_value = {"extensions": {"foo": "critical, bar"}}
        result = {"foo": {"critical": True, "value": "bar"}}
        self.assertEqual(result, self.cahandler._certificate_extensions_load())

    @patch("acme2certifier.cahandlers.openssl_ca_handler.load_config")
    def test_116___certificate_extensions_load(self, mock_load_cfg):
        """extension list load - empty list"""
        # mock_load_cfg.return_value = {'extensions': {'foo': 'critical, serverAuth'}}
        mock_load_cfg.return_value = {"extensions": {"foo": " bar, foobar"}}
        result = {"foo": {"critical": False, "value": "bar, foobar"}}
        self.assertEqual(result, self.cahandler._certificate_extensions_load())

    @patch("acme2certifier.cahandlers.openssl_ca_handler.load_config")
    def test_117___certificate_extensions_load(self, mock_load_cfg):
        """extension list load - empty list"""
        # mock_load_cfg.return_value = {'extensions': {'foo': 'critical, serverAuth'}}
        mock_load_cfg.return_value = {"extensions": {"foo": " bar, issuer:"}}
        result = {"foo": {"critical": False, "issuer": True, "value": "bar"}}
        self.assertEqual(result, self.cahandler._certificate_extensions_load())

    @patch("acme2certifier.cahandlers.openssl_ca_handler.load_config")
    def test_118___certificate_extensions_load(self, mock_load_cfg):
        """extension list load - empty list"""
        # mock_load_cfg.return_value = {'extensions': {'foo': 'critical, serverAuth'}}
        mock_load_cfg.return_value = {"extensions": {"foo": " bar, subject:"}}
        result = {"foo": {"critical": False, "subject": True, "value": "bar"}}
        self.assertEqual(result, self.cahandler._certificate_extensions_load())

    def test_119_cert_subject_from_request_drops_ou_and_extra_cn(self):
        """H4 residual: openssl issued subject keeps first CN only"""
        from cryptography import x509
        from cryptography.x509.oid import NameOID

        req = Mock()
        req.subject = x509.Name(
            [
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Evil Org"),
                x509.NameAttribute(NameOID.COMMON_NAME, "ok.example"),
                x509.NameAttribute(NameOID.COMMON_NAME, "second.example"),
            ]
        )
        subject = self.cahandler._cert_subject_from_request(req)
        self.assertEqual(
            [attr.rfc4514_string() for attr in subject],
            ["CN=ok.example"],
        )

    def test_120_cert_subject_from_request_cn_enforce(self):
        """cn_enforce replaces subject with a single CN"""
        from cryptography import x509
        from cryptography.x509.oid import NameOID

        self.cahandler.cn_enforce = True
        req = Mock()
        req.subject = x509.Name(
            [
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Evil Org"),
                x509.NameAttribute(NameOID.COMMON_NAME, "ok.example"),
            ]
        )
        subject = self.cahandler._cert_subject_from_request(req, "enforced.example")
        self.assertEqual(
            [attr.rfc4514_string() for attr in subject],
            ["CN=enforced.example"],
        )

    @patch("acme2certifier.cahandlers.openssl_ca_handler.CAhandler._config_check")
    def test_121_enroll(self, mock_chk):
        """enroll test error returned from config_check"""
        mock_chk.return_value = "error"
        self.assertEqual(("error", None, None, None), self.cahandler.enroll("csr"))

    def test_122__cert_extension_ku_parse(self):
        """test _cert_extension_ku_parse()"""
        ext = ""
        result = {
            "digital_signature": False,
            "content_commitment": False,
            "key_encipherment": False,
            "data_encipherment": False,
            "key_agreement": False,
            "key_cert_sign": False,
            "crl_sign": False,
            "encipher_only": False,
            "decipher_only": False,
        }
        self.assertEqual(result, self.cahandler._cert_extension_ku_parse(ext))

    def test_123__cert_extension_ku_parse(self):
        """test _cert_extension_ku_parse()"""
        ext = "digitalSignature"
        result = {
            "digital_signature": True,
            "content_commitment": False,
            "key_encipherment": False,
            "data_encipherment": False,
            "key_agreement": False,
            "key_cert_sign": False,
            "crl_sign": False,
            "encipher_only": False,
            "decipher_only": False,
        }
        self.assertEqual(result, self.cahandler._cert_extension_ku_parse(ext))

    def test_124__cert_extension_ku_parse(self):
        """test _cert_extension_ku_parse()"""
        ext = "critical, digitalSignature"
        result = {
            "digital_signature": True,
            "content_commitment": False,
            "key_encipherment": False,
            "data_encipherment": False,
            "key_agreement": False,
            "key_cert_sign": False,
            "crl_sign": False,
            "encipher_only": False,
            "decipher_only": False,
        }
        self.assertEqual(result, self.cahandler._cert_extension_ku_parse(ext))

    def test_125__cert_extension_ku_parse(self):
        """test _cert_extension_ku_parse()"""
        ext = "critical, digitalSignature,keyEncipherment"
        result = {
            "digital_signature": True,
            "content_commitment": False,
            "key_encipherment": True,
            "data_encipherment": False,
            "key_agreement": False,
            "key_cert_sign": False,
            "crl_sign": False,
            "encipher_only": False,
            "decipher_only": False,
        }
        self.assertEqual(result, self.cahandler._cert_extension_ku_parse(ext))

    def test_126__cert_extension_ku_parse(self):
        """test _cert_extension_ku_parse()"""
        ext = "critical, digitalSignature,keyEncipherment, nonRepudiation"
        result = {
            "digital_signature": True,
            "content_commitment": True,
            "key_encipherment": True,
            "data_encipherment": False,
            "key_agreement": False,
            "key_cert_sign": False,
            "crl_sign": False,
            "encipher_only": False,
            "decipher_only": False,
        }
        self.assertEqual(result, self.cahandler._cert_extension_ku_parse(ext))

    def test_127__cert_extension_eku_parse(self):
        """test _cert_extension_eku_parse()"""
        extension = "ekeyuse"
        self.assertEqual(
            ["eKeyUse"], self.cahandler._cert_extension_eku_parse(extension)
        )

    def test_128__cert_extension_eku_parse(self):
        """test _cert_extension_eku_parse()"""
        extension = "ekeyUSE"
        self.assertEqual(
            ["eKeyUse"], self.cahandler._cert_extension_eku_parse(extension)
        )

    def test_129__cert_extension_eku_parse(self):
        """test _cert_extension_eku_parse()"""
        extension = "ekeyUSE, ekeyUSE"
        self.assertEqual(
            ["eKeyUse", "eKeyUse"], self.cahandler._cert_extension_eku_parse(extension)
        )

    def test_130__cert_extension_eku_parse(self):
        """test _cert_extension_eku_parse()"""
        extension = "ekeyUSE, unknown"
        self.assertEqual(
            ["eKeyUse"], self.cahandler._cert_extension_eku_parse(extension)
        )

    @patch("acme2certifier.cahandlers.openssl_ca_handler.ExtendedKeyUsage")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.KeyUsage")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.SubjectKeyIdentifier")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.KeyUsage")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.BasicConstraints")
    def test_131__cert_extension_dic_parse(
        self, mock_bc, mock_ku, mock_ski, mock_aki, mock_eku
    ):
        """test _cert_extension_dic_parse()"""
        cert = Mock()
        mock_bc.return_value = "mock_bc"
        mock_ku.return_value = "mock_ku"
        mock_eku.return_value = "mock_eku"
        mock_ski.from_public_key.return_value = "mock_ski"
        mock_aki.from_issuer_public_key.return_value = "mock_aki"
        cert_extension_dic = {
            "basicConstraints": {"critical": False, "value": "CA:TRUE, pathlen:0"}
        }
        result = [{"critical": False, "name": "mock_bc"}]
        self.assertEqual(
            result,
            self.cahandler._cert_extension_dic_parse(cert_extension_dic, cert, cert),
        )
        self.assertTrue(mock_bc.called)
        self.assertFalse(mock_ku.called)
        self.assertFalse(mock_eku.called)
        self.assertFalse(mock_ski.called)
        self.assertFalse(mock_aki.called)

    @patch("acme2certifier.cahandlers.openssl_ca_handler.ExtendedKeyUsage")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.KeyUsage")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.SubjectKeyIdentifier")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.KeyUsage")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.BasicConstraints")
    def test_132__cert_extension_dic_parse(
        self, mock_bc, mock_ku, mock_ski, mock_aki, mock_eku
    ):
        """test _cert_extension_dic_parse()"""
        cert = Mock()
        mock_bc.return_value = "mock_bc"
        mock_ku.return_value = "mock_ku"
        mock_eku.return_value = "mock_eku"
        mock_ski.from_public_key.return_value = "mock_ski"
        mock_aki.from_issuer_public_key.return_value = "mock_aki"
        cert_extension_dic = {
            "basicConstraints": {"critical": True, "value": "CA:TRUE, pathlen:0"}
        }
        result = [{"critical": True, "name": "mock_bc"}]
        self.assertEqual(
            result,
            self.cahandler._cert_extension_dic_parse(cert_extension_dic, cert, cert),
        )

    @patch("acme2certifier.cahandlers.openssl_ca_handler.ExtendedKeyUsage")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.KeyUsage")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.AuthorityKeyIdentifier")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.SubjectKeyIdentifier")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.BasicConstraints")
    def test_133__cert_extension_dic_parse(
        self, mock_bc, mock_ski, mock_aki, mock_ku, mock_eku
    ):
        """test _cert_extension_dic_parse()"""
        cert = Mock()
        mock_bc.return_value = "mock_bc"
        mock_ski.from_public_key.return_value = "mock_ski"
        mock_aki.from_issuer_public_key.return_value = "mock_aki"
        mock_ku.return_value = "mock_ku"
        mock_eku.return_value = "mock_eku"
        cert_extension_dic = {
            "subjectKeyIdentifier": {"critical": True, "value": "value"}
        }
        result = [{"critical": False, "name": "mock_ski"}]
        self.assertEqual(
            result,
            self.cahandler._cert_extension_dic_parse(cert_extension_dic, cert, cert),
        )

    @patch("acme2certifier.cahandlers.openssl_ca_handler.ExtendedKeyUsage")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.KeyUsage")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.AuthorityKeyIdentifier")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.SubjectKeyIdentifier")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.BasicConstraints")
    def test_134__cert_extension_dic_parse(
        self, mock_bc, mock_ski, mock_aki, mock_ku, mock_eku
    ):
        """test _cert_extension_dic_parse()"""
        cert = Mock()
        mock_bc.return_value = "mock_bc"
        mock_ski.from_public_key.return_value = "mock_ski"
        mock_aki.from_issuer_public_key.return_value = "mock_aki"
        mock_ku.return_value = "mock_ku"
        mock_eku.return_value = "mock_eku"
        cert_extension_dic = {
            "authorityKeyIdentifier": {"critical": True, "value": "value"}
        }
        result = [{"critical": True, "name": "mock_aki"}]
        self.assertEqual(
            result,
            self.cahandler._cert_extension_dic_parse(cert_extension_dic, cert, cert),
        )

    @patch("acme2certifier.cahandlers.openssl_ca_handler.ExtendedKeyUsage")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.KeyUsage")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.AuthorityKeyIdentifier")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.SubjectKeyIdentifier")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.BasicConstraints")
    def test_135__cert_extension_dic_parse(
        self, mock_bc, mock_ski, mock_aki, mock_ku, mock_eku
    ):
        """test _cert_extension_dic_parse()"""
        cert = Mock()
        mock_bc.return_value = "mock_bc"
        mock_ski.from_public_key.return_value = "mock_ski"
        mock_aki.from_issuer_public_key.return_value = "mock_aki"
        mock_ku.return_value = "mock_ku"
        mock_eku.return_value = "mock_eku"
        cert_extension_dic = {"keyUsage": {"critical": True, "value": "value"}}
        result = [{"critical": True, "name": "mock_ku"}]
        self.assertEqual(
            result,
            self.cahandler._cert_extension_dic_parse(cert_extension_dic, cert, cert),
        )

    @patch("acme2certifier.cahandlers.openssl_ca_handler.ExtendedKeyUsage")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.KeyUsage")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.AuthorityKeyIdentifier")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.SubjectKeyIdentifier")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.BasicConstraints")
    def test_136__cert_extension_dic_parse(
        self, mock_bc, mock_ski, mock_aki, mock_ku, mock_eku
    ):
        """test _cert_extension_dic_parse()"""
        cert = Mock()
        mock_bc.return_value = "mock_bc"
        mock_ski.from_public_key.return_value = "mock_ski"
        mock_aki.from_issuer_public_key.return_value = "mock_aki"
        mock_ku.return_value = "mock_ku"
        mock_eku.return_value = "mock_eku"
        cert_extension_dic = {"extendedKeyUsage": {"critical": True, "value": "value"}}
        result = [{"critical": True, "name": "mock_eku"}]
        self.assertEqual(
            result,
            self.cahandler._cert_extension_dic_parse(cert_extension_dic, cert, cert),
        )

    @patch("acme2certifier.cahandlers.xca_ca_handler.x509.CertificateBuilder")
    def test_137__cert_signing_prep(self, mock_builder):
        """test _cert_extension_dic_parse()"""
        req = cert = Mock()
        self.assertTrue(self.cahandler._cert_signing_prep(cert, req, "subject"))

    @patch("acme2certifier.cahandlers.openssl_ca_handler.ExtendedKeyUsage")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.KeyUsage")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.AuthorityKeyIdentifier")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.SubjectKeyIdentifier")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.BasicConstraints")
    def test_138__cert_extension_default(
        self, mock_bc, mock_ski, mock_aki, mock_ku, mock_eku
    ):
        """test _cert_extension_default()"""
        mock_bc.return_value = "mock_bc"
        mock_ski.from_public_key.return_value = "mock_ski"
        mock_aki.from_issuer_public_key.return_value = "mock_aki"
        mock_ku.return_value = "mock_ku"
        mock_eku.return_value = "mock_eku"
        result = [
            {"name": "mock_bc", "critical": True},
            {"name": "mock_eku", "critical": False},
            {"name": "mock_ku", "critical": True},
        ]
        self.assertEqual(result, self.cahandler._cert_extension_default(False, False))

    @patch("acme2certifier.cahandlers.openssl_ca_handler.ExtendedKeyUsage")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.KeyUsage")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.AuthorityKeyIdentifier")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.SubjectKeyIdentifier")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.BasicConstraints")
    def test_139__cert_extension_default(
        self, mock_bc, mock_ski, mock_aki, mock_ku, mock_eku
    ):
        """test _cert_extension_default()"""
        cert = Mock()
        mock_bc.return_value = "mock_bc"
        mock_ski.from_public_key.return_value = "mock_ski"
        mock_aki.from_issuer_public_key.return_value = "mock_aki"
        mock_ku.return_value = "mock_ku"
        mock_eku.return_value = "mock_eku"
        result = [
            {"name": "mock_bc", "critical": True},
            {"name": "mock_eku", "critical": False},
            {"name": "mock_ku", "critical": True},
            {"name": "mock_aki", "critical": False},
        ]
        self.assertEqual(result, self.cahandler._cert_extension_default(cert, False))

    @patch("acme2certifier.cahandlers.openssl_ca_handler.ExtendedKeyUsage")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.KeyUsage")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.AuthorityKeyIdentifier")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.SubjectKeyIdentifier")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.BasicConstraints")
    def test_140__cert_extension_default(
        self, mock_bc, mock_ski, mock_aki, mock_ku, mock_eku
    ):
        """test _cert_extension_default()"""
        cert = Mock()
        mock_bc.return_value = "mock_bc"
        mock_ski.from_public_key.return_value = "mock_ski"
        mock_aki.from_issuer_public_key.return_value = "mock_aki"
        mock_ku.return_value = "mock_ku"
        mock_eku.return_value = "mock_eku"
        result = [
            {"name": "mock_bc", "critical": True},
            {"name": "mock_eku", "critical": False},
            {"name": "mock_ku", "critical": True},
            {"name": "mock_ski", "critical": False},
        ]
        self.assertEqual(result, self.cahandler._cert_extension_default(False, cert))

    @patch("acme2certifier.cahandlers.openssl_ca_handler.ExtendedKeyUsage")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.KeyUsage")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.AuthorityKeyIdentifier")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.SubjectKeyIdentifier")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.BasicConstraints")
    def test_141__cert_extension_default(
        self, mock_bc, mock_ski, mock_aki, mock_ku, mock_eku
    ):
        """test _cert_extension_default()"""
        cert = Mock()
        mock_bc.return_value = "mock_bc"
        mock_ski.from_public_key.return_value = "mock_ski"
        mock_aki.from_issuer_public_key.return_value = "mock_aki"
        mock_ku.return_value = "mock_ku"
        mock_eku.return_value = "mock_eku"
        result = [
            {"name": "mock_bc", "critical": True},
            {"name": "mock_eku", "critical": False},
            {"name": "mock_ku", "critical": True},
            {"name": "mock_ski", "critical": False},
            {"name": "mock_aki", "critical": False},
        ]
        self.assertEqual(result, self.cahandler._cert_extension_default(cert, cert))

    @patch("acme2certifier.cahandlers.openssl_ca_handler.SubjectAlternativeName")
    @patch(
        "acme2certifier.cahandlers.openssl_ca_handler.CAhandler._cert_extension_default"
    )
    @patch(
        "acme2certifier.cahandlers.openssl_ca_handler.CAhandler._cert_extension_dic_parse"
    )
    @patch(
        "acme2certifier.cahandlers.openssl_ca_handler.CAhandler._certificate_extensions_load"
    )
    def test_142__cert_extension_apply(self, mock_cel, mock_cep, mock_ced, mock_san):
        """test _cert_extension_apply()"""

        mock_cel.return_value = {"foo": "bar"}
        mock_cep.return_value = [{"name": "mock_cep", "critical": False}]
        mock_ced.return_value = [{"name": "mock_ced", "critical": False}]
        mock_san.return_value = "mock_san"
        cert = Mock()
        builder = Mock()
        self.assertTrue(self.cahandler._cert_extension_apply(builder, cert, None))
        self.assertFalse(mock_cel.called)
        self.assertFalse(mock_cep.called)
        self.assertTrue(mock_ced.called)
        self.assertFalse(mock_san.called)

    @patch("acme2certifier.cahandlers.openssl_ca_handler.SubjectAlternativeName")
    @patch(
        "acme2certifier.cahandlers.openssl_ca_handler.CAhandler._cert_extension_default"
    )
    @patch(
        "acme2certifier.cahandlers.openssl_ca_handler.CAhandler._cert_extension_dic_parse"
    )
    @patch(
        "acme2certifier.cahandlers.openssl_ca_handler.CAhandler._certificate_extensions_load"
    )
    def test_143__cert_extension_apply(self, mock_cel, mock_cep, mock_ced, mock_san):
        """test _cert_extension_apply()"""

        mock_cel.return_value = {"foo": "bar"}
        mock_cep.return_value = [{"name": "mock_cep", "critical": False}]
        mock_ced.return_value = [{"name": "mock_ced", "critical": False}]
        mock_san.return_value = "mock_san"
        cert = Mock()
        builder = Mock()
        self.cahandler.openssl_conf = "openssl_conf"
        self.assertTrue(self.cahandler._cert_extension_apply(builder, cert, None))
        self.assertTrue(mock_cel.called)
        self.assertTrue(mock_cep.called)
        self.assertFalse(mock_ced.called)
        self.assertFalse(mock_san.called)

    @patch("acme2certifier.cahandlers.openssl_ca_handler.SubjectAlternativeName")
    @patch(
        "acme2certifier.cahandlers.openssl_ca_handler.CAhandler._cert_extension_default"
    )
    @patch(
        "acme2certifier.cahandlers.openssl_ca_handler.CAhandler._cert_extension_dic_parse"
    )
    @patch(
        "acme2certifier.cahandlers.openssl_ca_handler.CAhandler._certificate_extensions_load"
    )
    def test_144__cert_extension_apply(self, mock_cel, mock_cep, mock_ced, mock_san):
        """test _cert_extension_apply()"""
        from cryptography import x509

        mock_cel.return_value = {"foo": "bar"}
        mock_cep.return_value = [{"name": "mock_cep", "critical": False}]
        mock_ced.return_value = [{"name": "mock_ced", "critical": False}]
        mock_san.return_value = "mock_san"
        req = Mock()
        ext1 = Mock()
        ext1.oid._name = "subjectAltName"
        ext1.value = x509.SubjectAlternativeName([x509.DNSName("ok.example")])
        ext2 = Mock()
        ext2.oid._name = "mock_ext"
        req.extensions = [ext1, ext2]
        cert = Mock()
        builder = Mock()
        self.assertTrue(self.cahandler._cert_extension_apply(builder, cert, req))
        self.assertFalse(mock_cel.called)
        self.assertFalse(mock_cep.called)
        self.assertTrue(mock_ced.called)
        self.assertTrue(mock_san.called)

    @patch("builtins.open", mock_open(read_data="cacert"), create=True)
    @patch("acme2certifier.cahandlers.openssl_ca_handler.x509.NameAttribute")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.x509.Name")
    @patch("base64.b64encode")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.convert_byte_to_string")
    @patch(
        "acme2certifier.cahandlers.openssl_ca_handler.CAhandler._pemcertchain_generate"
    )
    @patch("acme2certifier.cahandlers.openssl_ca_handler.CAhandler._certificate_store")
    @patch(
        "acme2certifier.cahandlers.openssl_ca_handler.CAhandler._cert_extension_apply"
    )
    @patch("acme2certifier.cahandlers.openssl_ca_handler.CAhandler._cert_signing_prep")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.x509.load_pem_x509_csr")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.convert_string_to_byte")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.CAhandler._ca_load")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.build_pem_file")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.b64_url_recode")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.CAhandler._csr_check")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.CAhandler._config_check")
    def test_145_enroll(
        self,
        mock_cfgchk,
        mock_csrchk,
        mock_recode,
        mock_bpf,
        mock_caload,
        mock_c2b,
        mock_csrload,
        mock_csp,
        mock_csa,
        mock_store,
        mock_pem,
        mock_b2s,
        mock_b64e,
        mock_name,
        mock_nameattr,
    ):
        """enroll test"""
        mock_cfgchk.return_value = False
        mock_csrchk.return_value = (True, "enforce_cn")
        mock_caload.return_value = ("key", "cert")
        mock_pem.return_value = "mock_pem"
        mock_b2s.return_value = "mock_b2s"
        self.assertEqual(
            (False, "mock_pem", "mock_b2s", None), self.cahandler.enroll("csr")
        )
        self.assertTrue(mock_cfgchk.called)
        self.assertTrue(mock_csrchk.called)
        self.assertTrue(mock_caload.called)
        self.assertTrue(mock_pem.called)
        self.assertTrue(mock_b2s.called)
        self.assertTrue(mock_c2b.called)
        self.assertTrue(mock_csrload.called)
        self.assertTrue(mock_csp.called)
        self.assertTrue(mock_csa.called)
        self.assertTrue(mock_store.called)
        self.assertTrue(mock_bpf.called)
        self.assertTrue(mock_b64e.called)
        # H4: subject rebuilt via csr_subject_cn_only → x509.Name([]) for empty mock subject
        self.assertTrue(mock_name.called)
        self.assertFalse(mock_nameattr.called)

    @patch("builtins.open", mock_open(read_data="cacert"), create=True)
    @patch("acme2certifier.cahandlers.openssl_ca_handler.x509.NameAttribute")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.x509.Name")
    @patch("base64.b64encode")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.convert_byte_to_string")
    @patch(
        "acme2certifier.cahandlers.openssl_ca_handler.CAhandler._pemcertchain_generate"
    )
    @patch("acme2certifier.cahandlers.openssl_ca_handler.CAhandler._certificate_store")
    @patch(
        "acme2certifier.cahandlers.openssl_ca_handler.CAhandler._cert_extension_apply"
    )
    @patch("acme2certifier.cahandlers.openssl_ca_handler.CAhandler._cert_signing_prep")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.x509.load_pem_x509_csr")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.convert_string_to_byte")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.CAhandler._ca_load")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.build_pem_file")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.b64_url_recode")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.CAhandler._csr_check")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.CAhandler._config_check")
    def test_146_enroll(
        self,
        mock_cfgchk,
        mock_csrchk,
        mock_recode,
        mock_bpf,
        mock_caload,
        mock_c2b,
        mock_csrload,
        mock_csp,
        mock_csa,
        mock_store,
        mock_pem,
        mock_b2s,
        mock_b64e,
        mock_name,
        mock_nameattr,
    ):
        """enroll test config check failed"""
        mock_cfgchk.return_value = "error"
        mock_csrchk.return_value = (True, "enforce_cn")
        mock_caload.return_value = ("key", "cert")
        mock_pem.return_value = "mock_pem"
        mock_b2s.return_value = "mock_b2s"
        self.assertEqual(("error", None, None, None), self.cahandler.enroll("csr"))
        self.assertTrue(mock_cfgchk.called)
        self.assertFalse(mock_csrchk.called)
        self.assertFalse(mock_caload.called)
        self.assertFalse(mock_pem.called)
        self.assertFalse(mock_b2s.called)
        self.assertFalse(mock_c2b.called)
        self.assertFalse(mock_csrload.called)
        self.assertFalse(mock_csp.called)
        self.assertFalse(mock_csa.called)
        self.assertFalse(mock_store.called)
        self.assertFalse(mock_bpf.called)
        self.assertFalse(mock_b64e.called)
        self.assertFalse(mock_name.called)
        self.assertFalse(mock_nameattr.called)

    @patch("builtins.open", mock_open(read_data="cacert"), create=True)
    @patch("acme2certifier.cahandlers.openssl_ca_handler.x509.NameAttribute")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.x509.Name")
    @patch("base64.b64encode")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.convert_byte_to_string")
    @patch(
        "acme2certifier.cahandlers.openssl_ca_handler.CAhandler._pemcertchain_generate"
    )
    @patch("acme2certifier.cahandlers.openssl_ca_handler.CAhandler._certificate_store")
    @patch(
        "acme2certifier.cahandlers.openssl_ca_handler.CAhandler._cert_extension_apply"
    )
    @patch("acme2certifier.cahandlers.openssl_ca_handler.CAhandler._cert_signing_prep")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.x509.load_pem_x509_csr")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.convert_string_to_byte")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.CAhandler._ca_load")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.build_pem_file")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.b64_url_recode")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.CAhandler._csr_check")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.CAhandler._config_check")
    def test_147_enroll(
        self,
        mock_cfgchk,
        mock_csrchk,
        mock_recode,
        mock_bpf,
        mock_caload,
        mock_c2b,
        mock_csrload,
        mock_csp,
        mock_csa,
        mock_store,
        mock_pem,
        mock_b2s,
        mock_b64e,
        mock_name,
        mock_nameattr,
    ):
        """enroll test config check failed"""
        mock_cfgchk.return_value = False
        mock_csrchk.return_value = (False, "enforce_cn")
        mock_caload.return_value = ("key", "cert")
        mock_pem.return_value = "mock_pem"
        mock_b2s.return_value = "mock_b2s"
        self.assertEqual(
            ("urn:ietf:params:acme:badCSR", None, None, None),
            self.cahandler.enroll("csr"),
        )
        self.assertTrue(mock_cfgchk.called)
        self.assertTrue(mock_csrchk.called)
        self.assertFalse(mock_caload.called)
        self.assertFalse(mock_pem.called)
        self.assertFalse(mock_b2s.called)
        self.assertFalse(mock_c2b.called)
        self.assertFalse(mock_csrload.called)
        self.assertFalse(mock_csp.called)
        self.assertFalse(mock_csa.called)
        self.assertFalse(mock_store.called)
        self.assertFalse(mock_bpf.called)
        self.assertFalse(mock_b64e.called)
        self.assertFalse(mock_name.called)
        self.assertFalse(mock_nameattr.called)

    @patch("builtins.open", mock_open(read_data="cacert"), create=True)
    @patch("acme2certifier.cahandlers.openssl_ca_handler.x509.NameAttribute")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.x509.Name")
    @patch("base64.b64encode")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.convert_byte_to_string")
    @patch(
        "acme2certifier.cahandlers.openssl_ca_handler.CAhandler._pemcertchain_generate"
    )
    @patch("acme2certifier.cahandlers.openssl_ca_handler.CAhandler._certificate_store")
    @patch(
        "acme2certifier.cahandlers.openssl_ca_handler.CAhandler._cert_extension_apply"
    )
    @patch("acme2certifier.cahandlers.openssl_ca_handler.CAhandler._cert_signing_prep")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.x509.load_pem_x509_csr")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.convert_string_to_byte")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.CAhandler._ca_load")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.build_pem_file")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.b64_url_recode")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.CAhandler._csr_check")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.CAhandler._config_check")
    def test_148_enroll(
        self,
        mock_cfgchk,
        mock_csrchk,
        mock_recode,
        mock_bpf,
        mock_caload,
        mock_c2b,
        mock_csrload,
        mock_csp,
        mock_csa,
        mock_store,
        mock_pem,
        mock_b2s,
        mock_b64e,
        mock_name,
        mock_nameattr,
    ):
        """enroll test config check failed"""
        mock_cfgchk.return_value = None
        mock_csrchk.side_effect = Exception("exc_csr_check")
        mock_caload.return_value = ("key", "cert")
        mock_pem.return_value = "mock_pem"
        mock_b2s.return_value = "mock_b2s"
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(
                ("Unknown exception", None, None, None), self.cahandler.enroll("csr")
            )
        self.assertIn(
            "ERROR:test_a2c:Certificate enrollment failed due to exception: exc_csr_check",
            lcm.output,
        )
        self.assertTrue(mock_cfgchk.called)
        self.assertTrue(mock_csrchk.called)
        self.assertFalse(mock_caload.called)
        self.assertFalse(mock_pem.called)
        self.assertFalse(mock_b2s.called)
        self.assertFalse(mock_c2b.called)
        self.assertFalse(mock_csrload.called)
        self.assertFalse(mock_csp.called)
        self.assertFalse(mock_csa.called)
        self.assertFalse(mock_store.called)
        self.assertFalse(mock_bpf.called)
        self.assertFalse(mock_b64e.called)
        self.assertFalse(mock_name.called)
        self.assertFalse(mock_nameattr.called)

    @patch("builtins.open", mock_open(read_data="cacert"), create=True)
    @patch("acme2certifier.cahandlers.openssl_ca_handler.x509.NameAttribute")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.x509.Name")
    @patch("base64.b64encode")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.convert_byte_to_string")
    @patch(
        "acme2certifier.cahandlers.openssl_ca_handler.CAhandler._pemcertchain_generate"
    )
    @patch("acme2certifier.cahandlers.openssl_ca_handler.CAhandler._certificate_store")
    @patch(
        "acme2certifier.cahandlers.openssl_ca_handler.CAhandler._cert_extension_apply"
    )
    @patch("acme2certifier.cahandlers.openssl_ca_handler.CAhandler._cert_signing_prep")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.x509.load_pem_x509_csr")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.convert_string_to_byte")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.CAhandler._ca_load")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.build_pem_file")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.b64_url_recode")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.CAhandler._csr_check")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.CAhandler._config_check")
    def test_149_enroll(
        self,
        mock_cfgchk,
        mock_csrchk,
        mock_recode,
        mock_bpf,
        mock_caload,
        mock_c2b,
        mock_csrload,
        mock_csp,
        mock_csa,
        mock_store,
        mock_pem,
        mock_b2s,
        mock_b64e,
        mock_name,
        mock_nameattr,
    ):
        """enroll test"""
        mock_cfgchk.return_value = False
        mock_csrchk.return_value = (True, "enforce_cn")
        mock_caload.return_value = ("key", "cert")
        mock_pem.return_value = "mock_pem"
        mock_b2s.return_value = "mock_b2s"
        self.cahandler.cn_enforce = True
        mock_csrload.return_value.subject = None
        self.assertEqual(
            (False, "mock_pem", "mock_b2s", None), self.cahandler.enroll("csr")
        )
        self.assertTrue(mock_cfgchk.called)
        self.assertTrue(mock_csrchk.called)
        self.assertTrue(mock_caload.called)
        self.assertTrue(mock_pem.called)
        self.assertTrue(mock_b2s.called)
        self.assertTrue(mock_c2b.called)
        self.assertTrue(mock_csrload.called)
        self.assertTrue(mock_csp.called)
        self.assertTrue(mock_csa.called)
        self.assertTrue(mock_store.called)
        self.assertTrue(mock_bpf.called)
        self.assertTrue(mock_b64e.called)
        self.assertTrue(mock_name.called)
        self.assertTrue(mock_nameattr.called)

    @patch("acme2certifier.cahandlers.openssl_ca_handler.CAhandler._crl_save")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.fcntl.flock")
    @patch(
        "acme2certifier.cahandlers.openssl_ca_handler.cert_issued_by",
        return_value=True,
    )
    @patch("builtins.open", mock_open(read_data="test"), create=True)
    @patch("datetime.datetime")
    @patch("os.path.exists")
    @patch(
        "acme2certifier.cahandlers.openssl_ca_handler.x509.RevokedCertificateBuilder"
    )
    @patch(
        "acme2certifier.cahandlers.openssl_ca_handler.x509.CertificateRevocationListBuilder"
    )
    @patch("acme2certifier.cahandlers.openssl_ca_handler.x509.load_pem_x509_crl")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.cert_serial_get")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.CAhandler._ca_load")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.uts_now")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.uts_to_date_utc")
    def test_150_revoke(
        self,
        mock_uts,
        mock_now,
        mock_ca_load,
        mock_serial,
        mock_crl,
        mock_certbuilder,
        mock_revoke,
        mock_file,
        mock_datetime,
        mock_issued,
        mock_flock,
        mock_save,
    ):
        """test revoke)()"""
        self.cahandler.issuer_dict = {"issuing_ca_crl": "issuing_ca_crl"}
        mock_ca_load.return_value = ("ca_key", Mock())
        mock_serial.return_value = 42
        mock_crl = Mock()
        mock_crl.issuer = "issuer"
        mock_file.return_value = True
        mock_now.return_value = "now"
        mock_datetime.utcnow.return_value.utctimetuple.return_value = "utcnow"
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual((200, None, None), self.cahandler.revoke("cert"))
        self.assertIn(
            "INFO:test_a2c:Load existing crl issuing_ca_crl)",
            lcm.output,
        )
        self.assertTrue(mock_ca_load.called)
        self.assertTrue(mock_serial.called)
        self.assertTrue(mock_certbuilder.called)
        self.assertTrue(mock_revoke.called)
        self.assertTrue(mock_file.called)
        self.assertTrue(mock_now.called)
        self.assertTrue(mock_flock.called)
        self.assertTrue(mock_save.called)
        mock_issued.assert_called_with(
            self.logger, "cert", mock_ca_load.return_value[1]
        )

    @patch("acme2certifier.cahandlers.openssl_ca_handler.CAhandler._crl_save")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.fcntl.flock")
    @patch(
        "acme2certifier.cahandlers.openssl_ca_handler.cert_issued_by",
        return_value=True,
    )
    @patch("builtins.open", mock_open(read_data="test"), create=True)
    @patch("datetime.datetime")
    @patch("os.path.exists")
    @patch(
        "acme2certifier.cahandlers.openssl_ca_handler.x509.RevokedCertificateBuilder"
    )
    @patch(
        "acme2certifier.cahandlers.openssl_ca_handler.x509.CertificateRevocationListBuilder"
    )
    @patch("acme2certifier.cahandlers.openssl_ca_handler.x509.load_pem_x509_crl")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.cert_serial_get")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.CAhandler._ca_load")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.uts_now")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.uts_to_date_utc")
    def test_151_revoke(
        self,
        mock_uts,
        mock_now,
        mock_ca_load,
        mock_serial,
        mock_crl,
        mock_certbuilder,
        mock_revoke,
        mock_file,
        mock_datetime,
        mock_issued,
        mock_flock,
        mock_save,
    ):
        """test revoke)()"""
        self.cahandler.issuer_dict = {"issuing_ca_crl": "issuing_ca_crl"}
        mock_ca_load.return_value = ("ca_key", Mock())
        mock_serial.return_value = 42
        mock_crl = Mock()
        mock_crl.issuer = "issuer"
        mock_file.return_value = False
        mock_now.return_value = "now"
        mock_datetime.utcnow.return_value.utctimetuple.return_value = "utcnow"
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual((200, None, None), self.cahandler.revoke("cert"))
        self.assertIn(
            "INFO:test_a2c:Create new crl issuing_ca_crl)",
            lcm.output,
        )
        self.assertTrue(mock_ca_load.called)
        self.assertTrue(mock_serial.called)
        self.assertTrue(mock_certbuilder.called)
        self.assertTrue(mock_revoke.called)
        self.assertTrue(mock_file.called)
        self.assertTrue(mock_now.called)
        self.assertTrue(mock_flock.called)
        self.assertTrue(mock_save.called)

    @patch("acme2certifier.cahandlers.openssl_ca_handler.CAhandler._crl_save")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.fcntl.flock")
    @patch(
        "acme2certifier.cahandlers.openssl_ca_handler.cert_issued_by",
        return_value=True,
    )
    @patch("builtins.open", mock_open(read_data="test"), create=True)
    @patch("acme2certifier.cahandlers.openssl_ca_handler.isinstance", return_value=True)
    @patch("datetime.datetime")
    @patch("os.path.exists")
    @patch(
        "acme2certifier.cahandlers.openssl_ca_handler.x509.RevokedCertificateBuilder"
    )
    @patch(
        "acme2certifier.cahandlers.openssl_ca_handler.x509.CertificateRevocationListBuilder"
    )
    @patch("acme2certifier.cahandlers.openssl_ca_handler.x509.load_pem_x509_crl")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.cert_serial_get")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.CAhandler._ca_load")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.uts_now")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.uts_to_date_utc")
    def test_152_revoke(
        self,
        mock_uts,
        mock_now,
        mock_ca_load,
        mock_serial,
        mock_crl,
        mock_certbuilder,
        mock_revoke,
        mock_file,
        mock_datetime,
        mock_instance,
        mock_issued,
        mock_flock,
        mock_save,
    ):
        """test revoke)()"""
        self.cahandler.issuer_dict = {"issuing_ca_crl": "issuing_ca_crl"}
        mock_ca_load.return_value = ("ca_key", Mock())
        mock_serial.return_value = 42
        mock_crl = Mock()
        mock_crl.issuer = "issuer"
        mock_file.return_value = True
        mock_now.return_value = "now"
        mock_datetime.utcnow.return_value.utctimetuple.return_value = "utcnow"
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(
                (
                    400,
                    "urn:ietf:params:acme:error:alreadyRevoked",
                    "Certificate has already been revoked",
                ),
                self.cahandler.revoke("cert"),
            )
        self.assertIn(
            "INFO:test_a2c:Load existing crl issuing_ca_crl)",
            lcm.output,
        )
        self.assertTrue(mock_ca_load.called)
        self.assertTrue(mock_serial.called)
        self.assertTrue(mock_certbuilder.called)
        self.assertFalse(mock_revoke.called)
        self.assertTrue(mock_file.called)
        self.assertTrue(mock_now.called)
        self.assertTrue(mock_flock.called)
        self.assertFalse(mock_save.called)

    @patch("acme2certifier.cahandlers.openssl_ca_handler.datetime")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.CAhandler._cert_expiry_get")
    @patch("builtins.open", mock_open(read_data="test"), create=True)
    @patch("os.path.exists")
    @patch(
        "acme2certifier.cahandlers.openssl_ca_handler.x509.load_pem_x509_certificate"
    )
    def test_153__cacert_expiry_get(
        self, mock_certload, mock_exists, mock_exp, mock_now
    ):
        """test _cacert_expiry_get()"""
        mock_certload.return_value = "cert1"
        mock_exp.return_value = datetime.datetime(2024, 12, 31, 5, 0, 1)
        mock_now.datetime.now.return_value = datetime.datetime(2023, 12, 31, 5, 0, 1)
        mock_exists.return_value = True
        self.cahandler.ca_cert_chain_list = ["cacert1"]
        self.assertEqual((366, "cert1"), self.cahandler._cacert_expiry_get())

    @patch("acme2certifier.cahandlers.openssl_ca_handler.datetime")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.CAhandler._cert_expiry_get")
    @patch("builtins.open", mock_open(read_data="test"), create=True)
    @patch("os.path.exists")
    @patch(
        "acme2certifier.cahandlers.openssl_ca_handler.x509.load_pem_x509_certificate"
    )
    def test_154__cacert_expiry_get(
        self, mock_certload, mock_exists, mock_exp, mock_now
    ):
        """test _cacert_expiry_get()"""
        mock_certload.side_effect = ["cert1", "cert2"]
        mock_exp.side_effect = [
            datetime.datetime(2024, 12, 31, 5, 0, 1),
            datetime.datetime(2024, 11, 30, 5, 0, 1),
        ]
        mock_now.datetime.now.return_value = datetime.datetime(2023, 12, 31, 5, 0, 1)
        mock_exists.return_value = True
        self.cahandler.ca_cert_chain_list = ["cacert1", "cacert2"]
        self.assertEqual((335, "cert2"), self.cahandler._cacert_expiry_get())

    @patch("acme2certifier.cahandlers.openssl_ca_handler.datetime")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.CAhandler._cert_expiry_get")
    @patch("builtins.open", mock_open(read_data="test"), create=True)
    @patch("os.path.exists")
    @patch(
        "acme2certifier.cahandlers.openssl_ca_handler.x509.load_pem_x509_certificate"
    )
    def test_155__cacert_expiry_get(
        self, mock_certload, mock_exists, mock_exp, mock_now
    ):
        """test _cacert_expiry_get()"""
        mock_certload.side_effect = ["cert1", "cert2"]
        mock_exp.side_effect = [
            datetime.datetime(2024, 10, 30, 5, 0, 1),
            datetime.datetime(2024, 12, 31, 5, 0, 1),
        ]
        mock_now.datetime.now.return_value = datetime.datetime(2023, 12, 31, 5, 0, 1)
        mock_exists.return_value = True
        self.cahandler.ca_cert_chain_list = ["cacert1", "cacert2"]
        self.assertEqual((304, "cert1"), self.cahandler._cacert_expiry_get())

    @patch("acme2certifier.cahandlers.openssl_ca_handler.datetime")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.CAhandler._cert_expiry_get")
    @patch("builtins.open", mock_open(read_data="test"), create=True)
    @patch("os.path.exists")
    @patch(
        "acme2certifier.cahandlers.openssl_ca_handler.x509.load_pem_x509_certificate"
    )
    def test_156__cacert_expiry_get(
        self, mock_certload, mock_exists, mock_exp, mock_now
    ):
        """test _cacert_expiry_get()"""
        mock_certload.side_effect = ["cert1", "issuing_ca_cert"]
        mock_exp.side_effect = [
            datetime.datetime(2024, 12, 31, 5, 0, 1),
            datetime.datetime(2024, 11, 30, 5, 0, 1),
        ]
        mock_now.datetime.now.return_value = datetime.datetime(2023, 12, 31, 5, 0, 1)
        mock_exists.return_value = True
        self.cahandler.ca_cert_chain_list = ["cacert1"]
        self.cahandler.issuer_dict = {"issuing_ca_cert": "issuing_ca_cert"}
        self.assertEqual((335, "issuing_ca_cert"), self.cahandler._cacert_expiry_get())
        self.assertEqual(["cacert1"], self.cahandler.ca_cert_chain_list)

    @patch("acme2certifier.cahandlers.openssl_ca_handler.datetime")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.CAhandler._cert_expiry_get")
    @patch("builtins.open", mock_open(read_data="test"), create=True)
    @patch("os.path.exists")
    @patch(
        "acme2certifier.cahandlers.openssl_ca_handler.x509.load_pem_x509_certificate"
    )
    def test_157__cacert_expiry_get_does_not_mutate_chain_list(
        self, mock_certload, mock_exists, mock_exp, mock_now
    ):
        """_cacert_expiry_get must not append issuing CA onto ca_cert_chain_list"""
        mock_certload.side_effect = ["cert1", "issuing_ca_cert"]
        mock_exp.side_effect = [
            datetime.datetime(2024, 12, 31, 5, 0, 1),
            datetime.datetime(2024, 11, 30, 5, 0, 1),
        ]
        mock_now.datetime.now.return_value = datetime.datetime(2023, 12, 31, 5, 0, 1)
        mock_exists.return_value = True
        self.cahandler.ca_cert_chain_list = ["cacert1"]
        self.cahandler.issuer_dict = {"issuing_ca_cert": "issuing_ca_cert"}
        self.cahandler._cacert_expiry_get()
        self.assertEqual(["cacert1"], self.cahandler.ca_cert_chain_list)

    @patch("acme2certifier.cahandlers.openssl_ca_handler.datetime")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.CAhandler._cert_expiry_get")
    @patch("builtins.open", mock_open(read_data="test"), create=True)
    @patch("os.path.exists")
    @patch(
        "acme2certifier.cahandlers.openssl_ca_handler.x509.load_pem_x509_certificate"
    )
    def test_158__cacert_expiry_get(
        self, mock_certload, mock_exists, mock_exp, mock_now
    ):
        """test _cacert_expiry_get()"""
        mock_certload.side_effect = ["cert1", "issuing_ca_cert"]
        mock_exp.side_effect = [
            datetime.datetime(2024, 10, 30, 5, 0, 1),
            datetime.datetime(2024, 12, 31, 5, 0, 1),
        ]
        mock_now.datetime.now.return_value = datetime.datetime(2023, 12, 31, 5, 0, 1)
        mock_exists.return_value = True
        self.cahandler.ca_cert_chain_list = ["cacert1"]
        self.cahandler.issuer_dict = {"issuing_ca_cert": "issuing_ca_cert"}
        self.assertEqual((304, "cert1"), self.cahandler._cacert_expiry_get())

    @patch("acme2certifier.cahandlers.openssl_ca_handler.datetime")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.CAhandler._cert_expiry_get")
    @patch("builtins.open", mock_open(read_data="test"), create=True)
    @patch("os.path.exists")
    @patch(
        "acme2certifier.cahandlers.openssl_ca_handler.x509.load_pem_x509_certificate"
    )
    def test_159__cacert_expiry_get(
        self, mock_certload, mock_exists, mock_exp, mock_now
    ):
        """test _cacert_expiry_get()"""
        mock_certload.side_effect = ["cert1", "cert2"]
        mock_exp.side_effect = [
            datetime.datetime(2024, 12, 31, 5, 0, 1),
            datetime.datetime(2024, 11, 30, 5, 0, 1),
        ]
        mock_now.datetime.now.return_value = datetime.datetime(2023, 12, 31, 5, 0, 1)
        mock_exists.side_effect = [True, False]
        self.cahandler.ca_cert_chain_list = ["cacert1", "cacert2"]
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual((366, "cert1"), self.cahandler._cacert_expiry_get())
        self.assertIn(
            "ERROR:test_a2c:CA file cacert2 does not exist",
            lcm.output,
        )

    def test_160__cert_expiry_get(self):
        """test _cert_expiry_get()"""
        cert = Mock()
        cert.not_valid_after = "not_valid_after"
        self.assertEqual("not_valid_after", self.cahandler._cert_expiry_get(cert))

    @patch("acme2certifier.cahandlers.openssl_ca_handler.datetime")
    def test_161__certexpiry_date_default(self, mock_now):
        """test _certexpiry_date_default()"""
        mock_now.datetime.now.return_value = datetime.datetime(2023, 12, 31, 5, 0, 1)
        mock_now.timedelta.return_value = datetime.timedelta(days=2)
        self.assertEqual(
            datetime.datetime(2024, 1, 2, 5, 0, 1),
            self.cahandler._certexpiry_date_default(),
        )

    @patch("acme2certifier.cahandlers.openssl_ca_handler.CAhandler._cacert_expiry_get")
    @patch(
        "acme2certifier.cahandlers.openssl_ca_handler.CAhandler._certexpiry_date_default"
    )
    def test_162__certexpiry_date_set(self, mock_default, mock_get):
        """test _certexpiry_date_set()"""
        mock_default.return_value = 365
        mock_get.return_value = (720, "cert")
        self.assertEqual(365, self.cahandler._certexpiry_date_set())
        self.assertTrue(mock_default.called)
        self.assertFalse(mock_get.called)

    @patch("acme2certifier.cahandlers.openssl_ca_handler.CAhandler._cacert_expiry_get")
    @patch(
        "acme2certifier.cahandlers.openssl_ca_handler.CAhandler._certexpiry_date_default"
    )
    def test_163__certexpiry_date_set(self, mock_default, mock_get):
        """test _certexpiry_date_set()"""
        mock_default.return_value = 365
        mock_get.return_value = (720, "cert")
        self.cahandler.cert_validity_adjust = True
        self.cahandler.cert_validity_days = 30
        self.assertEqual(365, self.cahandler._certexpiry_date_set())
        self.assertTrue(mock_default.called)
        self.assertTrue(mock_get.called)

    @patch("acme2certifier.cahandlers.openssl_ca_handler.CAhandler._cacert_expiry_get")
    @patch(
        "acme2certifier.cahandlers.openssl_ca_handler.CAhandler._certexpiry_date_default"
    )
    def test_164__certexpiry_date_set(self, mock_default, mock_get):
        """test _certexpiry_date_set()"""
        mock_default.return_value = 365
        cert = Mock()
        cert.not_valid_after = "not_valid_after"
        mock_get.return_value = (20, cert)
        self.cahandler.cert_validity_adjust = True
        self.cahandler.cert_validity_days = 30
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual("not_valid_after", self.cahandler._certexpiry_date_set())
        self.assertIn(
            "INFO:test_a2c:Adjust validity to 20 days.",
            lcm.output,
        )
        self.assertTrue(mock_default.called)
        self.assertTrue(mock_get.called)

    def test_165_path_resolve_relative_without_base_dir(self):
        """relative paths stay relative when BASE_DIR is unset"""
        os.environ.pop("ACME2CERTIFIER_BASE_DIR", None)
        self.assertEqual(
            "volume/acme_ca/sub-ca-key.pem",
            self.cahandler._path_resolve("volume/acme_ca/sub-ca-key.pem"),
        )

    def test_166_path_resolve_relative_with_base_dir(self):
        """relative paths are joined with ACME2CERTIFIER_BASE_DIR"""
        os.environ["ACME2CERTIFIER_BASE_DIR"] = "/var/www/acme2certifier"
        try:
            self.assertEqual(
                "/var/www/acme2certifier/volume/acme_ca/sub-ca-key.pem",
                self.cahandler._path_resolve("volume/acme_ca/sub-ca-key.pem"),
            )
        finally:
            os.environ.pop("ACME2CERTIFIER_BASE_DIR", None)

    def test_167_path_resolve_absolute_unchanged(self):
        """absolute paths are not rewritten"""
        os.environ["ACME2CERTIFIER_BASE_DIR"] = "/var/www/acme2certifier"
        try:
            self.assertEqual(
                "/opt/keys/ca.pem",
                self.cahandler._path_resolve("/opt/keys/ca.pem"),
            )
        finally:
            os.environ.pop("ACME2CERTIFIER_BASE_DIR", None)

    @patch("acme2certifier.cahandlers.openssl_ca_handler.load_config")
    def test_168_config_load_resolves_paths_with_base_dir(self, mock_load_cfg):
        """_config_load applies BASE_DIR to CA path options"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {
            "issuing_ca_key": "volume/acme_ca/sub-ca-key.pem",
            "issuing_ca_cert": "volume/acme_ca/sub-ca-cert.pem",
            "issuing_ca_crl": "volume/acme_ca/sub-ca-crl.pem",
            "cert_save_path": "volume/acme_ca/certs",
            "ca_cert_chain_list": '["volume/acme_ca/root-ca-cert.pem"]',
            "openssl_conf": "volume/openssl.cnf",
        }
        mock_load_cfg.return_value = parser
        os.environ["ACME2CERTIFIER_BASE_DIR"] = "/var/www/acme2certifier"
        try:
            self.cahandler._config_load()
            self.assertEqual(
                "/var/www/acme2certifier/volume/acme_ca/sub-ca-key.pem",
                self.cahandler.issuer_dict["issuing_ca_key"],
            )
            self.assertEqual(
                "/var/www/acme2certifier/volume/acme_ca/sub-ca-cert.pem",
                self.cahandler.issuer_dict["issuing_ca_cert"],
            )
            self.assertEqual(
                "/var/www/acme2certifier/volume/acme_ca/sub-ca-crl.pem",
                self.cahandler.issuer_dict["issuing_ca_crl"],
            )
            self.assertEqual(
                "/var/www/acme2certifier/volume/acme_ca/certs",
                self.cahandler.cert_save_path,
            )
            self.assertEqual(
                ["/var/www/acme2certifier/volume/acme_ca/root-ca-cert.pem"],
                self.cahandler.ca_cert_chain_list,
            )
            self.assertEqual(
                "/var/www/acme2certifier/volume/openssl.cnf",
                self.cahandler.openssl_conf,
            )
        finally:
            os.environ.pop("ACME2CERTIFIER_BASE_DIR", None)

    @patch("acme2certifier.cahandlers.openssl_ca_handler.load_config")
    def test_169__config_load_ca_cert_chain_list_invalid_json(self, mock_load_cfg):
        """_config_load logs error when ca_cert_chain_list is invalid JSON"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"ca_cert_chain_list": "not-json"}
        mock_load_cfg.return_value = parser
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertTrue(
            any(
                "Could not load ca_cert_chain_list parameter from config file" in msg
                for msg in lcm.output
            )
        )
        self.assertEqual([], self.cahandler.ca_cert_chain)

    @patch("acme2certifier.cahandlers.openssl_ca_handler.config_enroll_config_log_load")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.load_config")
    def test_170_config_load_enrollment_config_log(self, mock_load_cfg, mock_enroll):
        """_config_load stores enrollment_config_log settings"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"save_cert_as_hex": False}
        mock_load_cfg.return_value = parser
        mock_enroll.return_value = (True, ["foo"])
        self.cahandler._config_load()
        self.assertTrue(self.cahandler.enrollment_config_log)
        self.assertEqual(["foo"], self.cahandler.enrollment_config_log_skip_list)

    @patch("acme2certifier.cahandlers.openssl_ca_handler.enrollment_config_log")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.CAhandler._csr_check")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.CAhandler._config_check")
    def test_171_enroll_skips_enrollment_config_log(self, mock_chk, mock_csr, mock_ecl):
        """enroll does not dump config when enrollment_config_log is False"""
        mock_chk.return_value = None
        mock_csr.return_value = (False, None)
        self.cahandler.enrollment_config_log = False
        self.cahandler.enroll("csr")
        self.assertFalse(mock_ecl.called)

    @patch("acme2certifier.cahandlers.openssl_ca_handler.enrollment_config_log")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.CAhandler._csr_check")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.CAhandler._config_check")
    def test_172_enroll_calls_enrollment_config_log(self, mock_chk, mock_csr, mock_ecl):
        """enroll dumps config when enrollment_config_log is True"""
        mock_chk.return_value = None
        mock_csr.return_value = (False, None)
        self.cahandler.enrollment_config_log = True
        self.cahandler.enrollment_config_log_skip_list = ["foo"]
        self.cahandler.enroll("csr")
        self.assertTrue(mock_ecl.called)
        self.assertIn("issuer_dict", mock_ecl.call_args[0][2])

    def test_173_list_regex_check(self):
        """CAhandler._list_regex_check matches and rejects regex entries"""
        self.assertTrue(
            self.cahandler._list_regex_check("foo.example.com", [r"foo\.example\.com"])
        )
        self.assertFalse(
            self.cahandler._list_regex_check("bar.example.com", [r"foo\.example\.com"])
        )

    def test_174_config_domainlists_load_allow_shortname(self):
        """Order.allow_shortname_from_fqdn is loaded with the domain lists."""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {}
        parser["Order"] = {"allow_shortname_from_fqdn": "true"}
        self.cahandler._config_domainlists_load(parser)
        self.assertTrue(self.cahandler.allow_shortname_from_fqdn)

    def test_175_shortname_allowed_rejects_multi_label(self):
        """A multi-label SAN is not treated as a shortname."""
        self.cahandler.allow_shortname_from_fqdn = True
        self.assertFalse(
            self.cahandler._shortname_allowed_for_san(
                "host.intra.net", ["host.intra.net"]
            )
        )

    def test_176_shortname_allowed_skips_non_matching_siblings(self):
        """Non-FQDN and wrong-label siblings do not authorize a shortname."""
        self.cahandler.allow_shortname_from_fqdn = True
        self.cahandler.allowed_domainlist = [r".*\.intra\.net$"]
        self.cahandler.blocked_domainlist = []
        self.assertFalse(
            self.cahandler._shortname_allowed_for_san(
                "host", ["host", "other.intra.net"]
            )
        )

    @patch(
        "acme2certifier.cahandlers.openssl_ca_handler.CAhandler._cert_extension_default"
    )
    @patch(
        "acme2certifier.cahandlers.openssl_ca_handler.CAhandler._cert_extension_dic_parse"
    )
    @patch(
        "acme2certifier.cahandlers.openssl_ca_handler.CAhandler._certificate_extensions_load"
    )
    def test_177_cert_extension_apply_unbound_san_warning(
        self, mock_cel, mock_cep, mock_ced
    ):
        """URI-only SAN is dropped with WARNING when no ACME-bound names remain"""
        from cryptography import x509

        mock_cel.return_value = {}
        mock_cep.return_value = []
        mock_ced.return_value = []
        self.cahandler.openssl_conf = None
        req = Mock()
        ext = Mock()
        ext.oid._name = "subjectAltName"
        ext.value = x509.SubjectAlternativeName(
            [x509.UniformResourceIdentifier("spiffe://corp/admin")]
        )
        req.extensions = [ext]
        builder = Mock()
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertTrue(self.cahandler._cert_extension_apply(builder, Mock(), req))
        self.assertIn(
            "WARNING:test_a2c:Dropped unbound SAN GeneralNames from CSR; none remain",
            lcm.output,
        )

    def test_178_trigger_payload_keeps_first_certificate(self):
        """trigger bundle keeps only the first certificate from a multi-PEM payload"""
        import base64
        import datetime
        import os
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID
        from cryptography.hazmat.backends import default_backend

        ca_cert = os.path.join("test", "ca", "sub-ca-cert.pem")
        self.cahandler.issuer_dict = {
            "issuing_ca_key": os.path.join("test", "ca", "sub-ca-key.pem"),
            "issuing_ca_cert": ca_cert,
            "issuing_ca_crl": os.path.join("test", "ca", "sub-ca-crl.pem"),
        }
        self.cahandler.ca_cert_chain_list = []
        with open(ca_cert, "rb") as fso:
            ca = x509.load_pem_x509_certificate(fso.read(), default_backend())
        with open(self.cahandler.issuer_dict["issuing_ca_key"], "rb") as fso:
            ca_key = serialization.load_pem_private_key(
                fso.read(), password=b"Test1234", backend=default_backend()
            )
        now = datetime.datetime.now(datetime.timezone.utc)
        ee_key = rsa.generate_private_key(65537, 2048)

        def _signed(cn):
            return (
                x509.CertificateBuilder()
                .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
                .issuer_name(ca.subject)
                .public_key(ee_key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - datetime.timedelta(days=1))
                .not_valid_after(now + datetime.timedelta(days=1))
                .sign(ca_key, hashes.SHA256())
            )

        leaf = _signed("trig.example")
        extra = _signed("extra.example")
        payload = base64.b64encode(
            leaf.public_bytes(serialization.Encoding.PEM)
            + extra.public_bytes(serialization.Encoding.PEM)
        ).decode()
        err, bundle, raw = self.cahandler.trigger(payload)
        self.assertIsNone(err)
        certs = x509.load_pem_x509_certificates(bundle.encode())
        self.assertEqual(2, len(certs))
        self.assertEqual(
            leaf.fingerprint(hashes.SHA256()), certs[0].fingerprint(hashes.SHA256())
        )
        self.assertEqual(
            ca.fingerprint(hashes.SHA256()), certs[1].fingerprint(hashes.SHA256())
        )
        extra_fp = extra.fingerprint(hashes.SHA256())
        self.assertTrue(
            all(cert.fingerprint(hashes.SHA256()) != extra_fp for cert in certs)
        )
        self.assertEqual(
            leaf.public_bytes(serialization.Encoding.DER), base64.b64decode(raw)
        )

    @patch("acme2certifier.cahandlers.openssl_ca_handler.CAhandler._crlobject_build")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.cert_issued_by")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.cert_serial_get")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.CAhandler._ca_load")
    def test_179_revoke_not_issued_by_ca(
        self, mock_ca_load, mock_serial, mock_issued, mock_crl
    ):
        """revoke() rejects a certificate which issuing_ca_cert did not issue"""
        self.cahandler.issuer_dict = {"issuing_ca_crl": "issuing_ca_crl"}
        mock_ca_load.return_value = ("ca_key", "ca_cert")
        mock_serial.return_value = 42
        mock_issued.return_value = False
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(
                (
                    400,
                    "urn:ietf:params:acme:error:serverInternal",
                    "Certificate was not issued by this CA",
                ),
                self.cahandler.revoke("cert"),
            )
        self.assertIn(
            "WARNING:test_a2c:Certificate revoke failed: certificate was not issued by issuing_ca_cert",
            lcm.output,
        )
        mock_issued.assert_called_with(self.logger, "cert", "ca_cert")
        self.assertFalse(mock_crl.called)

    def test_180_revoke_cert_of_other_ca(self):
        """revoke() does not create a crl for a certificate issued by another ca"""
        self.cahandler.issuer_dict = {
            "issuing_ca_key": self.dir_path + "/ca/sub-ca-key.pem",
            "passphrase": b"Test1234",
            "issuing_ca_cert": self.dir_path + "/ca/sub-ca-cert.pem",
            "issuing_ca_crl": self.dir_path + "/ca/foo-ca-crl.pem",
        }
        with open(self.dir_path + "/ca/root-ca-client.txt", "r") as fso:
            cert = fso.read().strip()
        self.assertEqual(
            (
                400,
                "urn:ietf:params:acme:error:serverInternal",
                "Certificate was not issued by this CA",
            ),
            self.cahandler.revoke(cert),
        )
        self.assertFalse(os.path.exists(self.dir_path + "/ca/foo-ca-crl.pem"))

    def test_181_string_wlbl_check_trailing_root_dot(self):
        """blocked_domainlist also stops a name written with a trailing root dot"""
        white_list = []
        black_list = ["*.google.com.foo.bar", "host\\.foo\\.bar$"]
        for entry in ("host.foo.bar.", "www.google.com.foo.bar."):
            self.assertFalse(
                self.cahandler._string_wlbl_check(entry, white_list, black_list)
            )
        self.assertTrue(
            self.cahandler._string_wlbl_check("www.foo.bar.", white_list, black_list)
        )
        self.assertTrue(
            self.cahandler._string_wlbl_check("www.foo.bar.", ["*.foo.bar"], black_list)
        )

    def test_182_string_wlbl_check_wildcard_covers_blocked_regex_host(self):
        """CAhandler._string_wlbl_check wildcard covers a host blocked by regex"""
        white_list = ["*.foo.bar", "*.bar.local"]
        black_list = ["*.google.com.foo.bar", r"host\.foo\.bar$", r"www\.foo\.bar$"]
        for entry in ("www.foo.bar", "*.foo.bar"):
            self.assertFalse(
                self.cahandler._string_wlbl_check(entry, white_list, black_list)
            )

    def test_183_string_wlbl_check_wildcard_not_covering_blocked_host(self):
        """CAhandler._string_wlbl_check wildcard not covering a blocked host"""
        white_list = ["*.foo.bar", "*.bar.local"]
        black_list = ["*.google.com.foo.bar", r"host\.foo\.bar$", r"www\.foo\.bar$"]
        for entry in ("app.foo.bar", "*.bar.local", "*.sub.foo.bar"):
            self.assertTrue(
                self.cahandler._string_wlbl_check(entry, white_list, black_list)
            )

    def test_184_string_wlbl_check_wildcard_and_blocked_wildcard_entries(self):
        """CAhandler._string_wlbl_check wildcard and blocked wildcard entries"""
        white_list = ["*.foo.bar", "*.bar.local"]
        black_list = [r"\*\.foo\.bar$", r"^.*\.int\.bar\.local$"]
        self.assertFalse(
            self.cahandler._string_wlbl_check("*.foo.bar", white_list, black_list)
        )
        self.assertTrue(
            self.cahandler._string_wlbl_check("*.bar.local", white_list, black_list)
        )

    def test_185_string_wlbl_check_wildcard_unlistable_regex(self):
        """CAhandler._string_wlbl_check wildcard with a regex which is not a hostname"""
        white_list = ["*.foo.bar", "*.bar.local"]
        black_list = [r"www[0-9]+\.foo\.bar$"]
        self.assertTrue(
            self.cahandler._string_wlbl_check("www.foo.bar", white_list, black_list)
        )
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertFalse(
                self.cahandler._string_wlbl_check("*.foo.bar", white_list, black_list)
            )
        self.assertIn(
            "WARNING:test_a2c:Wildcard *.foo.bar refused: blocklist entry www[0-9]+\\.foo\\.bar$ cannot be checked against wildcards",
            lcm.output,
        )

    @patch("acme2certifier.cahandlers.openssl_ca_handler.csr_cn_get")
    @patch("acme2certifier.acme_srv.helpers.domain_utils.csr_san_get")
    def test_186_csr_check_wildcard_covers_blocked_host(self, mock_san, mock_cn):
        """CAhandler._csr_check wildcard san covering a blocked host"""
        self.cahandler.allowed_domainlist = ["*.foo.bar", "*.bar.local"]
        self.cahandler.blocked_domainlist = [r"www\.foo\.bar$"]
        mock_san.return_value = ["DNS:*.foo.bar"]
        mock_cn.return_value = None
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual((False, "*.foo.bar"), self.cahandler._csr_check("csr"))
        self.assertIn(
            "WARNING:test_a2c:CSR check failed: domain not allowed by allowed_domainlist/blocked_domainlist",
            lcm.output,
        )
        mock_san.return_value = ["DNS:*.bar.local"]
        self.assertEqual((True, "*.bar.local"), self.cahandler._csr_check("csr"))

    def test_187_string_wlbl_check_wildcard_trailing_root_dot(self):
        """a trailing root dot on the wildcard does not hide a blocked host below it"""
        white_list = ["*.foo.bar"]
        black_list = [r"www\.foo\.bar$"]
        self.assertFalse(
            self.cahandler._string_wlbl_check("*.foo.bar.", white_list, black_list)
        )

    @patch("acme2certifier.cahandlers.openssl_ca_handler.csr_cn_get")
    @patch("acme2certifier.acme_srv.helpers.domain_utils.csr_san_get")
    def test_188_csr_check_shortname_blocked_domainlist_rejects(
        self, mock_san, mock_cn
    ):
        """CSR check fails for a blocked shortname even if its sibling FQDN is fine"""
        self.cahandler.allowed_domainlist = []
        self.cahandler.blocked_domainlist = ["^vpn$"]
        self.cahandler.allow_shortname_from_fqdn = True
        mock_cn.return_value = None
        mock_san.return_value = ["DNS:vpn.intra.net", "DNS:vpn"]
        self.assertEqual((False, "vpn.intra.net"), self.cahandler._csr_check("csr"))
        # same result when the shortname already fails the handler allowed_domainlist
        self.cahandler.allowed_domainlist = [r".*\.intra\.net$"]
        self.assertEqual((False, "vpn.intra.net"), self.cahandler._csr_check("csr"))
        # shortnames not matching the blocked_domainlist keep the sibling exception
        mock_san.return_value = ["DNS:host.intra.net", "DNS:host"]
        self.assertEqual((True, "host.intra.net"), self.cahandler._csr_check("csr"))

    def test_189_shortname_allowed_rejects_blocked_domainlist(self):
        """shortname helper refuses a blocked name and accepts an unblocked one"""
        self.cahandler.allow_shortname_from_fqdn = True
        self.cahandler.allowed_domainlist = [r".*\.intra\.net$"]
        self.cahandler.blocked_domainlist = ["^vpn$"]
        self.assertFalse(
            self.cahandler._shortname_allowed_for_san("VPN", ["vpn", "vpn.intra.net"])
        )
        self.assertTrue(
            self.cahandler._shortname_allowed_for_san(
                "host", ["host", "host.intra.net"]
            )
        )

    def _crl_test_ca_create(self, tmp_dir):
        """create root ca, issuing ca and a leaf certificate for crl tests"""
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import NameOID

        now = datetime.datetime.now(datetime.timezone.utc)

        def _cert_create(subject, issuer, public_key, signing_key, is_ca):
            """sign a certificate"""
            return (
                x509.CertificateBuilder()
                .subject_name(subject)
                .issuer_name(issuer)
                .public_key(public_key)
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - datetime.timedelta(days=1))
                .not_valid_after(now + datetime.timedelta(days=30))
                .add_extension(
                    x509.BasicConstraints(ca=is_ca, path_length=None), critical=True
                )
                .sign(signing_key, hashes.SHA256())
            )

        root_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "root-ca")])
        sub_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "sub-ca")])
        leaf_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "leaf")])
        root_key = ec.generate_private_key(ec.SECP256R1())
        sub_key = ec.generate_private_key(ec.SECP256R1())
        leaf_key = ec.generate_private_key(ec.SECP256R1())
        sub_cert = _cert_create(
            sub_name, root_name, sub_key.public_key(), root_key, True
        )
        leaf_cert = _cert_create(
            leaf_name, sub_name, leaf_key.public_key(), sub_key, False
        )

        with open(os.path.join(tmp_dir, "sub-ca-key.pem"), "wb") as fso:
            fso.write(
                sub_key.private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.PKCS8,
                    serialization.NoEncryption(),
                )
            )
        with open(os.path.join(tmp_dir, "sub-ca-cert.pem"), "wb") as fso:
            fso.write(sub_cert.public_bytes(serialization.Encoding.PEM))

        self.cahandler.issuer_dict = {
            "issuing_ca_key": os.path.join(tmp_dir, "sub-ca-key.pem"),
            "issuing_ca_cert": os.path.join(tmp_dir, "sub-ca-cert.pem"),
            "issuing_ca_crl": os.path.join(tmp_dir, "sub-ca-crl.pem"),
        }
        # the leaf the way an acme client sends it in a revokeCert request
        leaf_b64 = (
            base64.urlsafe_b64encode(leaf_cert.public_bytes(serialization.Encoding.DER))
            .decode()
            .rstrip("=")
        )
        return (root_name, sub_key, sub_cert, leaf_cert, leaf_b64)

    def test_190_revoke_crl_created(self):
        """crl created by revoke() is issued by the issuing ca and not expired"""
        from cryptography import x509

        with tempfile.TemporaryDirectory() as tmp_dir:
            _root_name, sub_key, sub_cert, leaf_cert, leaf_b64 = (
                self._crl_test_ca_create(tmp_dir)
            )
            self.assertEqual((200, None, None), self.cahandler.revoke(leaf_b64))
            with open(self.cahandler.issuer_dict["issuing_ca_crl"], "rb") as fso:
                crl = x509.load_pem_x509_crl(fso.read())

        self.assertEqual(sub_cert.subject, crl.issuer)
        self.assertNotEqual(sub_cert.issuer, crl.issuer)
        self.assertTrue(crl.is_signature_valid(sub_key.public_key()))
        self.assertEqual(
            datetime.timedelta(days=7),
            crl.next_update_utc - crl.last_update_utc,
        )
        self.assertIsNotNone(
            crl.get_revoked_certificate_by_serial_number(leaf_cert.serial_number)
        )

    def test_191_revoke_crl_existing(self):
        """revoke() keeps the entries of an existing crl and corrects its issuer"""
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization

        with tempfile.TemporaryDirectory() as tmp_dir:
            root_name, sub_key, sub_cert, leaf_cert, leaf_b64 = (
                self._crl_test_ca_create(tmp_dir)
            )
            # crl as older versions wrote it: named after the parent ca and expired
            crl_dt = datetime.datetime.now(datetime.timezone.utc).replace(
                microsecond=0
            ) - datetime.timedelta(days=1)
            old_crl = (
                x509.CertificateRevocationListBuilder()
                .issuer_name(root_name)
                .last_update(crl_dt)
                .next_update(crl_dt)
                .add_revoked_certificate(
                    x509.RevokedCertificateBuilder()
                    .serial_number(4711)
                    .revocation_date(crl_dt)
                    .build()
                )
                .sign(sub_key, hashes.SHA256())
            )
            with open(self.cahandler.issuer_dict["issuing_ca_crl"], "wb") as fso:
                fso.write(old_crl.public_bytes(serialization.Encoding.PEM))

            self.assertEqual((200, None, None), self.cahandler.revoke(leaf_b64))
            with open(self.cahandler.issuer_dict["issuing_ca_crl"], "rb") as fso:
                crl = x509.load_pem_x509_crl(fso.read())
            # revoking the same certificate once more must be refused
            self.assertEqual(
                (
                    400,
                    "urn:ietf:params:acme:error:alreadyRevoked",
                    "Certificate has already been revoked",
                ),
                self.cahandler.revoke(leaf_b64),
            )

        self.assertEqual(sub_cert.subject, crl.issuer)
        self.assertTrue(crl.is_signature_valid(sub_key.public_key()))
        self.assertEqual(
            datetime.timedelta(days=7),
            crl.next_update_utc - crl.last_update_utc,
        )
        self.assertGreater(
            crl.next_update_utc, datetime.datetime.now(datetime.timezone.utc)
        )
        self.assertIsNotNone(crl.get_revoked_certificate_by_serial_number(4711))
        self.assertIsNotNone(
            crl.get_revoked_certificate_by_serial_number(leaf_cert.serial_number)
        )

    def test_192_crl_lock(self):
        """CAhandler._crl_lock() excludes a second holder and is freed on exit"""
        import fcntl

        with tempfile.TemporaryDirectory() as tmp_dir:
            self.cahandler.issuer_dict = {"issuing_ca_crl": f"{tmp_dir}/crl.pem"}
            with self.cahandler._crl_lock():
                # taking the lock must not leave an empty crl behind
                self.assertEqual(["crl.pem.lock"], os.listdir(tmp_dir))
                with open(f"{tmp_dir}/crl.pem.lock", "ab") as lockf:
                    with self.assertRaises(BlockingIOError):
                        fcntl.flock(lockf, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with open(f"{tmp_dir}/crl.pem.lock", "ab") as lockf:
                fcntl.flock(lockf, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def test_193_crl_lock(self):
        """CAhandler._crl_lock() is freed when the update raises"""
        import fcntl

        with tempfile.TemporaryDirectory() as tmp_dir:
            self.cahandler.issuer_dict = {"issuing_ca_crl": f"{tmp_dir}/crl.pem"}
            with self.assertRaises(ValueError):
                with self.cahandler._crl_lock():
                    raise ValueError("update failed")
            with open(f"{tmp_dir}/crl.pem.lock", "ab") as lockf:
                fcntl.flock(lockf, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def test_194_crl_save(self):
        """CAhandler._crl_save() writes a new crl and replaces an existing one"""
        crl = Mock()
        with tempfile.TemporaryDirectory() as tmp_dir:
            self.cahandler.issuer_dict = {"issuing_ca_crl": f"{tmp_dir}/crl.pem"}
            crl.public_bytes.return_value = b"crl1"
            self.cahandler._crl_save(crl)
            with open(f"{tmp_dir}/crl.pem", "rb") as fso:
                self.assertEqual(b"crl1", fso.read())
            # the mode set on the crl must still be there after an update
            os.chmod(f"{tmp_dir}/crl.pem", 0o640)
            crl.public_bytes.return_value = b"crl2"
            self.cahandler._crl_save(crl)
            with open(f"{tmp_dir}/crl.pem", "rb") as fso:
                self.assertEqual(b"crl2", fso.read())
            self.assertEqual(0o640, os.stat(f"{tmp_dir}/crl.pem").st_mode & 0o777)
            self.assertEqual(["crl.pem"], os.listdir(tmp_dir))

    def test_195_crl_save(self):
        """CAhandler._crl_save() writes to the target of a symlinked crl"""
        crl = Mock()
        crl.public_bytes.return_value = b"crl2"
        with tempfile.TemporaryDirectory() as tmp_dir:
            os.mkdir(f"{tmp_dir}/pub")
            with open(f"{tmp_dir}/pub/crl.pem", "wb") as fso:
                fso.write(b"crl1")
            os.symlink(f"{tmp_dir}/pub/crl.pem", f"{tmp_dir}/crl.pem")
            self.cahandler.issuer_dict = {"issuing_ca_crl": f"{tmp_dir}/crl.pem"}
            self.cahandler._crl_save(crl)
            self.assertTrue(os.path.islink(f"{tmp_dir}/crl.pem"))
            with open(f"{tmp_dir}/pub/crl.pem", "rb") as fso:
                self.assertEqual(b"crl2", fso.read())
            self.assertEqual(["crl.pem"], os.listdir(f"{tmp_dir}/pub"))

    @patch("os.replace")
    def test_196_crl_save(self, mock_replace):
        """CAhandler._crl_save() leaves the old crl in place if the update fails"""
        crl = Mock()
        crl.public_bytes.return_value = b"crl2"
        mock_replace.side_effect = OSError("replace failed")
        with tempfile.TemporaryDirectory() as tmp_dir:
            with open(f"{tmp_dir}/crl.pem", "wb") as fso:
                fso.write(b"crl1")
            self.cahandler.issuer_dict = {"issuing_ca_crl": f"{tmp_dir}/crl.pem"}
            with self.assertRaises(OSError):
                self.cahandler._crl_save(crl)
            with open(f"{tmp_dir}/crl.pem", "rb") as fso:
                self.assertEqual(b"crl1", fso.read())
            self.assertEqual(["crl.pem"], os.listdir(tmp_dir))

    @patch(
        "acme2certifier.cahandlers.openssl_ca_handler.cert_issued_by",
        return_value=True,
    )
    @patch("acme2certifier.cahandlers.openssl_ca_handler.cert_serial_get")
    def test_197_revoke(self, mock_serial, mock_issued):
        """CAhandler.revoke() keeps every entry when revocations run in parallel"""
        from cryptography import x509

        mock_serial.side_effect = lambda _logger, cert: int(cert)
        crlobject_build = self.cahandler._crlobject_build

        def crlobject_build_slow(ca_cert, serial):
            """hold the update between read and write until the others are in"""
            result = crlobject_build(ca_cert, serial)
            time.sleep(0.2)
            return result

        serial_list = [1, 2, 3]
        result_list = []
        with tempfile.TemporaryDirectory() as tmp_dir:
            self.cahandler.issuer_dict = {
                "issuing_ca_key": self.dir_path + "/ca/sub-ca-key.pem",
                "passphrase": b"Test1234",
                "issuing_ca_cert": self.dir_path + "/ca/sub-ca-cert.pem",
                "issuing_ca_crl": f"{tmp_dir}/crl.pem",
            }
            thread_list = [
                threading.Thread(
                    target=lambda serial=serial: result_list.append(
                        self.cahandler.revoke(str(serial))
                    )
                )
                for serial in serial_list
            ]
            with patch.object(
                self.cahandler, "_crlobject_build", side_effect=crlobject_build_slow
            ):
                for thread in thread_list:
                    thread.start()
                for thread in thread_list:
                    thread.join()
            with open(f"{tmp_dir}/crl.pem", "rb") as fso:
                crl = x509.load_pem_x509_crl(fso.read())
            self.assertEqual([(200, None, None)] * len(serial_list), result_list)
            self.assertEqual(serial_list, sorted(entry.serial_number for entry in crl))
            # revoking one of them again is refused on the basis of the crl
            self.assertEqual(
                (
                    400,
                    "urn:ietf:params:acme:error:alreadyRevoked",
                    "Certificate has already been revoked",
                ),
                self.cahandler.revoke("1"),
            )
        self.assertTrue(mock_issued.called)

    def test_198_string_wlbl_check(self):
        """CAhandler._string_wlbl_check blocked_domainlist wildcard with a label refused by IDNA2008"""
        white_list = []
        black_list = ["*.eu--west.bar.foo"]
        self.assertFalse(
            self.cahandler._string_wlbl_check(
                "host.eu--west.bar.foo", white_list, black_list
            )
        )
        self.assertTrue(
            self.cahandler._string_wlbl_check("host.bar.foo", white_list, black_list)
        )

    def test_199_string_wlbl_check(self):
        """CAhandler._string_wlbl_check blocked_domainlist wildcard which can never match blocks all"""
        white_list = ["*.bar.foo"]
        entry_list = ["host.blocked.bar.foo", "block-all.bar.foo", "host.bar.foo"]
        invalid_list = [
            r"*.blocked\.bar\.foo",
            "*.blocked.bar.foo$",
            "*.*.bar.foo",
            "*.",
        ]
        for invalid in invalid_list:
            black_list = ["faulty.bar.foo$", invalid]
            for entry in entry_list:
                with self.assertLogs("test_a2c", level="INFO") as lcm:
                    self.assertFalse(
                        self.cahandler._string_wlbl_check(entry, white_list, black_list)
                    )
                self.assertIn(
                    f"ERROR:test_a2c:Invalid wildcard entry in blocked_domainlist. Block all domains: {[invalid]}",
                    lcm.output,
                )

    def test_200_string_wlbl_check(self):
        """CAhandler._string_wlbl_check valid wildcard and regex entries in blocked_domainlist"""
        white_list = ["*.bar.foo"]
        black_list = ["*.blocked.bar.foo", r"faulty\.bar\.foo$"]
        self.assertFalse(
            self.cahandler._string_wlbl_check(
                "host.blocked.bar.foo", white_list, black_list
            )
        )
        self.assertFalse(
            self.cahandler._string_wlbl_check("faulty.bar.foo", white_list, black_list)
        )
        self.assertTrue(
            self.cahandler._string_wlbl_check("host.bar.foo", white_list, black_list)
        )

    @patch("acme2certifier.cahandlers.openssl_ca_handler.csr_cn_get")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.chk_san_lists_get")
    def test_201_csr_check(self, mock_san, mock_cn):
        """CAhandler._csr_check refuses a name below a blocked wildcard which can never match"""
        mock_san.return_value = (["host.blocked.bar.foo"], [])
        mock_cn.return_value = None
        self.cahandler.allowed_domainlist = ["*.bar.foo"]
        self.cahandler.blocked_domainlist = [r"*.blocked\.bar\.foo"]
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(
                (False, "host.blocked.bar.foo"), self.cahandler._csr_check("csr")
            )
        self.assertIn(
            "WARNING:test_a2c:CSR check failed: domain not allowed by allowed_domainlist/blocked_domainlist",
            lcm.output,
        )

    def test_202_list_regex_check_case_insensitive(self):
        """CAhandler._list_regex_check ignores case of a regex entry"""
        self.assertTrue(
            self.cahandler._list_regex_check("dc01.foo.bar", [r"^DC01\.foo\.bar$"])
        )
        self.assertTrue(
            self.cahandler._list_regex_check("DC01.foo.bar", [r"^dc01\.foo\.bar$"])
        )
        self.assertFalse(
            self.cahandler._list_regex_check("dc02.foo.bar", [r"^DC01\.foo\.bar$"])
        )
        # upper-case escapes (\S, \D) still mean what they meant
        self.assertTrue(self.cahandler._list_regex_check("dc01.foo.bar", [r"^\S+$"]))
        self.assertFalse(self.cahandler._list_regex_check("dc01.foo.bar", [r"^\D+$"]))

    def test_203_string_wlbl_check_case_insensitive(self):
        """CAhandler._string_wlbl_check blocked/allowed regex entry with capital letters"""
        self.assertFalse(
            self.cahandler._string_wlbl_check("dc01.foo.bar", [], [r"^DC01\.foo\.bar$"])
        )
        self.assertTrue(
            self.cahandler._string_wlbl_check("dc02.foo.bar", [], [r"^DC01\.foo\.bar$"])
        )
        # a wildcard entry of the same list behaves alike
        self.assertFalse(
            self.cahandler._string_wlbl_check(
                "a.vault.foo.bar", [], ["*.VAULT.foo.bar"]
            )
        )
        self.assertTrue(
            self.cahandler._string_wlbl_check("dc01.foo.bar", [r"\.FOO\.bar$"], [])
        )
        # an allow-list expression that excludes a prefix must keep the name out
        self.assertFalse(
            self.cahandler._string_wlbl_check(
                "dc01.foo.bar", [r"^(?!DC)[^.]+\.foo\.bar$"], []
            )
        )

    def test_204_string_wlbl_check_wildcard_covers_capital_regex_host(self):
        """CAhandler._string_wlbl_check wildcard covers a host blocked by a capitalised regex"""
        self.assertFalse(
            self.cahandler._string_wlbl_check(
                "*.foo.bar", ["*.foo.bar"], [r"^DC01\.foo\.bar$"]
            )
        )

    @patch("acme2certifier.cahandlers.openssl_ca_handler.load_config")
    def test_205_certificate_extensions_load_section_blanks(self, mock_load_cfg):
        """extension list load - blanks around the section name are ignored"""
        mock_load_cfg.return_value = {" extensions ": {"foo": "critical, bar"}}
        result = {"foo": {"critical": True, "value": "bar"}}
        self.assertEqual(result, self.cahandler._certificate_extensions_load())

    def test_206_certificate_extensions_load_section_blanks_file(self):
        """extension list load - "[ extensions ]" header parsed from a real file"""
        with tempfile.TemporaryDirectory() as tmp_dir:
            self.cahandler.openssl_conf = os.path.join(tmp_dir, "openssl.cnf")
            with open(self.cahandler.openssl_conf, "w", encoding="utf8") as fso:
                fso.write("[ extensions ]\nextendedKeyUsage = critical, clientAuth\n")
            result = {"extendedKeyUsage": {"critical": True, "value": "clientAuth"}}
            self.assertEqual(result, self.cahandler._certificate_extensions_load())

    @patch("acme2certifier.cahandlers.openssl_ca_handler.load_config")
    def test_207_certificate_extensions_load_section_missing(self, mock_load_cfg):
        """extension list load - a missing extensions section raises"""
        self.cahandler.openssl_conf = "openssl_conf"
        mock_load_cfg.return_value = {"v3_req": {"foo": "critical, bar"}}
        with self.assertRaises(ValueError) as err:
            self.cahandler._certificate_extensions_load()
        self.assertEqual(
            "section [extensions] not found in openssl_conf openssl_conf",
            str(err.exception),
        )

    @patch("acme2certifier.cahandlers.openssl_ca_handler.load_config")
    def test_208_certificate_extensions_load_config_empty(self, mock_load_cfg):
        """extension list load - empty parser (file not readable) raises"""
        self.cahandler.openssl_conf = "openssl_conf"
        mock_load_cfg.return_value = configparser.ConfigParser()
        with self.assertRaises(ValueError):
            self.cahandler._certificate_extensions_load()

    @patch("acme2certifier.cahandlers.openssl_ca_handler.load_config")
    def test_209_certificate_extensions_load_section_empty(self, mock_load_cfg):
        """extension list load - extensions section without options is accepted"""
        mock_load_cfg.return_value = {"extensions": {}}
        self.assertEqual({}, self.cahandler._certificate_extensions_load())

    @patch("builtins.open", mock_open(read_data="cacert"), create=True)
    @patch("acme2certifier.cahandlers.openssl_ca_handler.x509.NameAttribute")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.x509.Name")
    @patch("base64.b64encode")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.convert_byte_to_string")
    @patch(
        "acme2certifier.cahandlers.openssl_ca_handler.CAhandler._pemcertchain_generate"
    )
    @patch("acme2certifier.cahandlers.openssl_ca_handler.CAhandler._certificate_store")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.CAhandler._cert_signing_prep")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.x509.load_pem_x509_csr")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.convert_string_to_byte")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.CAhandler._ca_load")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.build_pem_file")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.b64_url_recode")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.load_config")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.CAhandler._csr_check")
    @patch("acme2certifier.cahandlers.openssl_ca_handler.CAhandler._config_check")
    def test_210_enroll_openssl_conf_without_extensions(
        self,
        mock_cfgchk,
        mock_csrchk,
        mock_load_cfg,
        mock_recode,
        mock_bpf,
        mock_caload,
        mock_c2b,
        mock_csrload,
        mock_csp,
        mock_store,
        mock_pem,
        mock_b2s,
        mock_b64e,
        mock_name,
        mock_nameattr,
    ):
        """enroll - nothing is signed or stored without an extensions section"""
        mock_cfgchk.return_value = False
        mock_csrchk.return_value = (True, False)
        mock_caload.return_value = ("key", "cert")
        mock_load_cfg.return_value = configparser.ConfigParser()
        self.cahandler.openssl_conf = "openssl_conf"
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(
                ("Unknown exception", None, None, None), self.cahandler.enroll("csr")
            )
        self.assertIn(
            "ERROR:test_a2c:Certificate enrollment failed due to exception: "
            "section [extensions] not found in openssl_conf openssl_conf",
            lcm.output,
        )
        self.assertFalse(mock_csp.return_value.sign.called)
        self.assertFalse(mock_store.called)

    def test_211_crl_rebuild_in_bulk(self) -> None:
        """Preserve existing revocations without copying the list for every entry."""
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization

        with tempfile.TemporaryDirectory() as tmp_dir:
            _, key, ca, _, _ = self._crl_test_ca_create(tmp_dir)
            now = datetime.datetime.now(datetime.timezone.utc)
            entries = [
                x509.RevokedCertificateBuilder()
                .serial_number(serial)
                .revocation_date(now)
                .build()
                for serial in range(1, 101)
            ]
            crl = (
                x509.CertificateRevocationListBuilder(revoked_certificates=entries)
                .issuer_name(ca.subject)
                .last_update(now)
                .next_update(now + datetime.timedelta(days=1))
                .sign(key, hashes.SHA256())
            )
            with open(self.cahandler.issuer_dict["issuing_ca_crl"], "wb") as stream:
                stream.write(crl.public_bytes(serialization.Encoding.PEM))

            with patch.object(
                x509.CertificateRevocationListBuilder, "add_revoked_certificate"
            ) as add_entry:
                builder, duplicate = self.cahandler._crlobject_build(ca, 42)
                add_entry.assert_not_called()
            self.assertEqual(duplicate.serial_number, 42)
            rebuilt = (
                builder.last_update(now)
                .next_update(now + datetime.timedelta(days=1))
                .sign(key, hashes.SHA256())
            )
            self.assertEqual(
                [entry.serial_number for entry in rebuilt], list(range(1, 101))
            )


if __name__ == "__main__":

    unittest.main()
