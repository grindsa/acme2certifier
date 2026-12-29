#!/usr/bin/python
# -*- coding: utf-8 -*-
"""unittests for acme2certifier"""

# pylint: disable= C0415, W0212
import unittest
import sys
import os
from unittest.mock import patch, Mock, mock_open
import base64
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.backends import default_backend
from cryptography import x509
from pyasn1.codec.der import decoder as der_decoder
from pyasn1_modules import rfc2315

sys.path.insert(0, ".")
sys.path.insert(1, "..")


class TestACMEHandler(unittest.TestCase):
    """test class for cgi_handler"""

    def setUp(self):
        """setup unittest"""
        import logging

        logging.basicConfig(level=logging.CRITICAL)
        self.logger = logging.getLogger("test_a2c")
        from acme2certifier.cahandlers.pkcs7_soap_ca_handler import (
            CAhandler,
            binary_read,
            binary_write,
        )

        self.cahandler = CAhandler(False, self.logger)
        self.dir_path = os.path.dirname(os.path.realpath(__file__))
        self.binary_read = binary_read
        self.binary_write = binary_write

    def test_001_default(self):
        """default test which always passes"""
        self.assertEqual("foo", "foo")

    @patch("acme2certifier.cahandlers.pkcs7_soap_ca_handler.load_config")
    def test_002_config_load(self, mock_load_cfg):
        """test _config_load no cahandler section"""
        mock_load_cfg.return_value = {}
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertFalse(self.cahandler.soap_srv)
        self.assertFalse(self.cahandler.profilename)
        self.assertFalse(self.cahandler.email)
        self.assertFalse(self.cahandler.signing_cert)
        self.assertFalse(self.cahandler.signing_key)
        self.assertFalse(self.cahandler.password)
        self.assertFalse(self.cahandler.signing_script_dic)
        self.assertIn(
            "ERROR:test_a2c:CAhandler section is missing in configuration file.",
            lcm.output,
        )

    @patch("acme2certifier.cahandlers.pkcs7_soap_ca_handler.load_config")
    def test_003_config_load(self, mock_load_cfg):
        """test _config_load no cahandler section"""
        mock_load_cfg.return_value = {"CAhandler": {"foo": "bar"}}
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertFalse(self.cahandler.soap_srv)
        self.assertFalse(self.cahandler.profilename)
        self.assertFalse(self.cahandler.email)
        self.assertFalse(self.cahandler.signing_cert)
        self.assertFalse(self.cahandler.signing_key)
        self.assertTrue(self.cahandler.ca_bundle)
        self.assertFalse(self.cahandler.password)
        self.assertFalse(self.cahandler.signing_script_dic)
        error_buffer = [
            "ERROR:test_a2c:SOAP server URL (soap_srv) is missing in configuration file.",
            "ERROR:test_a2c:Profile name (profilename) is missing in configuration file.",
            "ERROR:test_a2c:Email option is missing in configuration file.",
            "ERROR:test_a2c:Signing certificate option is missing in configuration file.",
            "ERROR:test_a2c:Signing key option is missing in configuration file.",
        ]
        self.assertEqual(error_buffer, lcm.output)

    @patch("acme2certifier.cahandlers.pkcs7_soap_ca_handler.load_config")
    def test_004_config_load(self, mock_load_cfg):
        """test _config_load no cahandler section"""
        mock_load_cfg.return_value = {"CAhandler": {"email": "email", "foo": "bar"}}
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertFalse(self.cahandler.soap_srv)
        self.assertFalse(self.cahandler.profilename)
        self.assertEqual("email", self.cahandler.email)
        self.assertFalse(self.cahandler.signing_cert)
        self.assertFalse(self.cahandler.signing_key)
        self.assertTrue(self.cahandler.ca_bundle)
        self.assertFalse(self.cahandler.password)
        self.assertFalse(self.cahandler.signing_script_dic)
        error_buffer = [
            "ERROR:test_a2c:SOAP server URL (soap_srv) is missing in configuration file.",
            "ERROR:test_a2c:Profile name (profilename) is missing in configuration file.",
            "ERROR:test_a2c:Signing certificate option is missing in configuration file.",
            "ERROR:test_a2c:Signing key option is missing in configuration file.",
        ]
        self.assertEqual(error_buffer, lcm.output)

    @patch("acme2certifier.cahandlers.pkcs7_soap_ca_handler.load_config")
    def test_005_config_load(self, mock_load_cfg):
        """test _config_load no cahandler section"""
        mock_load_cfg.return_value = {"CAhandler": {"soap_srv": "soap_srv"}}
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertEqual("soap_srv", self.cahandler.soap_srv)
        self.assertFalse(self.cahandler.profilename)
        self.assertFalse(self.cahandler.email)
        self.assertFalse(self.cahandler.signing_cert)
        self.assertFalse(self.cahandler.signing_key)
        self.assertTrue(self.cahandler.ca_bundle)
        self.assertFalse(self.cahandler.password)
        self.assertFalse(self.cahandler.signing_script_dic)
        error_buffer = [
            "ERROR:test_a2c:Profile name (profilename) is missing in configuration file.",
            "ERROR:test_a2c:Email option is missing in configuration file.",
            "ERROR:test_a2c:Signing certificate option is missing in configuration file.",
            "ERROR:test_a2c:Signing key option is missing in configuration file.",
        ]
        self.assertEqual(error_buffer, lcm.output)

    @patch("acme2certifier.cahandlers.pkcs7_soap_ca_handler.load_config")
    def test_006_config_load(self, mock_load_cfg):
        """test _config_load no cahandler section"""
        mock_load_cfg.return_value = {"CAhandler": {"profilename": "profilename"}}
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertFalse(self.cahandler.soap_srv)
        self.assertEqual("profilename", self.cahandler.profilename)
        self.assertFalse(self.cahandler.email)
        self.assertFalse(self.cahandler.signing_cert)
        self.assertFalse(self.cahandler.signing_key)
        self.assertTrue(self.cahandler.ca_bundle)
        self.assertFalse(self.cahandler.password)
        self.assertFalse(self.cahandler.signing_script_dic)
        error_buffer = [
            "ERROR:test_a2c:SOAP server URL (soap_srv) is missing in configuration file.",
            "ERROR:test_a2c:Email option is missing in configuration file.",
            "ERROR:test_a2c:Signing certificate option is missing in configuration file.",
            "ERROR:test_a2c:Signing key option is missing in configuration file.",
        ]
        self.assertEqual(error_buffer, lcm.output)

    @patch("acme2certifier.cahandlers.pkcs7_soap_ca_handler.load_config")
    def test_007_config_load(self, mock_load_cfg):
        """test _config_load no cahandler section"""
        mock_load_cfg.return_value = {"CAhandler": {"ca_bundle": "ca_bundle"}}

        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertFalse(self.cahandler.soap_srv)
        self.assertFalse(self.cahandler.profilename)
        self.assertFalse(self.cahandler.email)
        self.assertFalse(self.cahandler.signing_cert)
        self.assertFalse(self.cahandler.signing_key)
        self.assertEqual("ca_bundle", self.cahandler.ca_bundle)
        self.assertFalse(self.cahandler.password)
        self.assertFalse(self.cahandler.signing_script_dic)
        error_buffer = [
            "ERROR:test_a2c:SOAP server URL (soap_srv) is missing in configuration file.",
            "ERROR:test_a2c:Profile name (profilename) is missing in configuration file.",
            "ERROR:test_a2c:Email option is missing in configuration file.",
            "ERROR:test_a2c:Signing certificate option is missing in configuration file.",
            "ERROR:test_a2c:Signing key option is missing in configuration file.",
        ]
        self.assertEqual(error_buffer, lcm.output)

    @patch("acme2certifier.cahandlers.pkcs7_soap_ca_handler.load_config")
    def test_008_config_load_ca_bundle_false(self, mock_load_cfg):
        """explicit ca_bundle False keeps warning"""
        mock_load_cfg.return_value = {"CAhandler": {"ca_bundle": False}}
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertFalse(self.cahandler.ca_bundle)
        self.assertIn(
            "WARNING:test_a2c:SOAP server certificate validation is disabled.",
            lcm.output,
        )

    @patch("os.path.exists")
    @patch("acme2certifier.cahandlers.pkcs7_soap_ca_handler.load_config")
    def test_009_config_load(self, mock_load_cfg, mock_file):
        """test _config_load signing cert configured but does not exist"""
        mock_file.return_value = False
        mock_load_cfg.return_value = {"CAhandler": {"signing_cert": "signing_cert"}}
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertFalse(self.cahandler.soap_srv)
        self.assertFalse(self.cahandler.profilename)
        self.assertFalse(self.cahandler.email)
        self.assertFalse(self.cahandler.signing_cert)
        self.assertFalse(self.cahandler.signing_key)
        self.assertFalse(self.cahandler.password)
        self.assertFalse(self.cahandler.signing_script_dic)
        error_buffer = [
            "ERROR:test_a2c:SOAP server URL (soap_srv) is missing in configuration file.",
            "ERROR:test_a2c:Profile name (profilename) is missing in configuration file.",
            "ERROR:test_a2c:Email option is missing in configuration file.",
            "ERROR:test_a2c:Signing certificate file not found: signing_cert",
            "ERROR:test_a2c:Signing key option is missing in configuration file.",
        ]
        self.assertEqual(error_buffer, lcm.output)

    @patch("builtins.open", mock_open(read_data="foo"), create=True)
    @patch("cryptography.x509.load_pem_x509_certificate")
    @patch("os.path.exists")
    @patch("acme2certifier.cahandlers.pkcs7_soap_ca_handler.load_config")
    def test_010_config_load(self, mock_load_cfg, mock_file, mock_load):
        """test _config_load signing cert configured but does not exist"""
        mock_file.return_value = True
        mock_load.return_value = "signing_cert"
        mock_load_cfg.return_value = {"CAhandler": {"signing_cert": "signing_cert"}}
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertFalse(self.cahandler.soap_srv)
        self.assertFalse(self.cahandler.profilename)
        self.assertFalse(self.cahandler.email)
        self.assertEqual("signing_cert", self.cahandler.signing_cert)
        self.assertFalse(self.cahandler.signing_key)
        self.assertFalse(self.cahandler.password)
        self.assertFalse(self.cahandler.signing_script_dic)
        error_buffer = [
            "ERROR:test_a2c:SOAP server URL (soap_srv) is missing in configuration file.",
            "ERROR:test_a2c:Profile name (profilename) is missing in configuration file.",
            "ERROR:test_a2c:Email option is missing in configuration file.",
            "ERROR:test_a2c:Signing key option is missing in configuration file.",
        ]
        self.assertEqual(error_buffer, lcm.output)

    @patch("os.path.exists")
    @patch("acme2certifier.cahandlers.pkcs7_soap_ca_handler.load_config")
    def test_011_config_load(self, mock_load_cfg, mock_file):
        """test _config_load signing cert configured but does not exist"""
        mock_file.return_value = False
        mock_load_cfg.return_value = {"CAhandler": {"password": "password"}}
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertFalse(self.cahandler.soap_srv)
        self.assertFalse(self.cahandler.profilename)
        self.assertFalse(self.cahandler.email)
        self.assertFalse(self.cahandler.signing_cert)
        self.assertFalse(self.cahandler.signing_key)
        self.assertEqual("password".encode("utf8"), self.cahandler.password)
        self.assertFalse(self.cahandler.signing_script_dic)

    @patch("os.path.exists")
    @patch("acme2certifier.cahandlers.pkcs7_soap_ca_handler.load_config")
    def test_012_config_load(self, mock_load_cfg, mock_file):
        """test _config_load signing cert configured but does not exist"""
        mock_file.return_value = False
        mock_load_cfg.return_value = {"CAhandler": {"signing_key": "signing_key"}}
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertFalse(self.cahandler.soap_srv)
        self.assertFalse(self.cahandler.profilename)
        self.assertFalse(self.cahandler.email)
        self.assertFalse(self.cahandler.signing_cert)
        self.assertFalse(self.cahandler.signing_key)
        self.assertFalse(self.cahandler.password)
        self.assertFalse(self.cahandler.signing_script_dic)
        error_buffer = [
            "ERROR:test_a2c:SOAP server URL (soap_srv) is missing in configuration file.",
            "ERROR:test_a2c:Profile name (profilename) is missing in configuration file.",
            "ERROR:test_a2c:Email option is missing in configuration file.",
            "ERROR:test_a2c:Signing certificate option is missing in configuration file.",
            "ERROR:test_a2c:Signing key file not found: signing_key",
        ]
        self.assertEqual(error_buffer, lcm.output)

    @patch("builtins.open", mock_open(read_data="foo"), create=True)
    @patch("cryptography.hazmat.primitives.serialization.load_pem_private_key")
    @patch("os.path.exists")
    @patch("acme2certifier.cahandlers.pkcs7_soap_ca_handler.load_config")
    def test_013_config_load(self, mock_load_cfg, mock_file, mock_load):
        """test _config_load signing cert configured but does not exist"""
        mock_file.return_value = True
        mock_load.return_value = "signing_key"
        mock_load_cfg.return_value = {"CAhandler": {"signing_key": "signing_key"}}
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertFalse(self.cahandler.soap_srv)
        self.assertFalse(self.cahandler.profilename)
        self.assertFalse(self.cahandler.email)
        self.assertFalse(self.cahandler.signing_cert)
        self.assertEqual("signing_key", self.cahandler.signing_key)
        self.assertFalse(self.cahandler.password)
        self.assertFalse(self.cahandler.signing_script_dic)
        error_buffer = [
            "ERROR:test_a2c:SOAP server URL (soap_srv) is missing in configuration file.",
            "ERROR:test_a2c:Profile name (profilename) is missing in configuration file.",
            "ERROR:test_a2c:Email option is missing in configuration file.",
            "ERROR:test_a2c:Signing certificate option is missing in configuration file.",
        ]
        self.assertEqual(error_buffer, lcm.output)

    @patch("builtins.open", mock_open(read_data="foo"), create=True)
    @patch("cryptography.hazmat.primitives.serialization.load_pem_private_key")
    @patch("os.path.exists")
    @patch("acme2certifier.cahandlers.pkcs7_soap_ca_handler.load_config")
    def test_014_config_load(self, mock_load_cfg, mock_file, mock_load):
        """test _config_load signing cert configured but does not exist"""
        mock_file.return_value = True
        mock_load.return_value = "signing_key"
        mock_load_cfg.return_value = {"CAhandler": {"signing_script": "signing_script"}}
        self.maxDiff = None
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertFalse(self.cahandler.soap_srv)
        self.assertFalse(self.cahandler.profilename)
        self.assertFalse(self.cahandler.email)
        self.assertFalse(self.cahandler.signing_cert)
        self.assertFalse(self.cahandler.signing_key)
        self.assertFalse(self.cahandler.password)
        self.assertEqual(
            {"signing_script": "signing_script"}, self.cahandler.signing_script_dic
        )
        error_buffer = [
            "ERROR:test_a2c:SOAP server URL (soap_srv) is missing in configuration file.",
            "ERROR:test_a2c:Profile name (profilename) is missing in configuration file.",
            "ERROR:test_a2c:Email option is missing in configuration file.",
            "ERROR:test_a2c:signing_alias option is missing in configuration file.",
            "ERROR:test_a2c:signing_csr_path option is missing in configuration file.",
            "ERROR:test_a2c:signing_config_variant option is missing in configuration file.",
        ]
        self.assertEqual(error_buffer, lcm.output)

    @patch("builtins.open", mock_open(read_data="foo"), create=True)
    @patch("cryptography.hazmat.primitives.serialization.load_pem_private_key")
    @patch("os.path.exists")
    @patch("acme2certifier.cahandlers.pkcs7_soap_ca_handler.load_config")
    def test_015_config_load(self, mock_load_cfg, mock_file, mock_load):
        """test _config_load signing cert configured but does not exist"""
        mock_file.return_value = True
        mock_load.return_value = "signing_key"
        mock_load_cfg.return_value = {
            "CAhandler": {
                "signing_script": "signing_script",
                "signing_alias": "signing_alias",
            }
        }
        self.maxDiff = None
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertFalse(self.cahandler.soap_srv)
        self.assertFalse(self.cahandler.profilename)
        self.assertFalse(self.cahandler.email)
        self.assertFalse(self.cahandler.signing_cert)
        self.assertFalse(self.cahandler.signing_key)
        self.assertFalse(self.cahandler.password)
        self.assertEqual(
            {"signing_alias": "signing_alias", "signing_script": "signing_script"},
            self.cahandler.signing_script_dic,
        )
        error_buffer = [
            "ERROR:test_a2c:SOAP server URL (soap_srv) is missing in configuration file.",
            "ERROR:test_a2c:Profile name (profilename) is missing in configuration file.",
            "ERROR:test_a2c:Email option is missing in configuration file.",
            "ERROR:test_a2c:signing_csr_path option is missing in configuration file.",
            "ERROR:test_a2c:signing_config_variant option is missing in configuration file.",
        ]
        self.assertEqual(error_buffer, lcm.output)

    @patch("builtins.open", mock_open(read_data="foo"), create=True)
    @patch("cryptography.hazmat.primitives.serialization.load_pem_private_key")
    @patch("os.path.exists")
    @patch("acme2certifier.cahandlers.pkcs7_soap_ca_handler.load_config")
    def test_016_config_load(self, mock_load_cfg, mock_file, mock_load):
        """test _config_load signing cert configured but does not exist"""
        mock_file.return_value = True
        mock_load.return_value = "signing_key"
        mock_load_cfg.return_value = {
            "CAhandler": {
                "signing_script": "signing_script",
                "signing_csr_path": "signing_csr_path",
            }
        }
        self.maxDiff = None
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertFalse(self.cahandler.soap_srv)
        self.assertFalse(self.cahandler.profilename)
        self.assertFalse(self.cahandler.email)
        self.assertFalse(self.cahandler.signing_cert)
        self.assertFalse(self.cahandler.signing_key)
        self.assertFalse(self.cahandler.password)
        self.assertEqual(
            {
                "signing_csr_path": "signing_csr_path",
                "signing_script": "signing_script",
            },
            self.cahandler.signing_script_dic,
        )
        error_buffer = [
            "ERROR:test_a2c:SOAP server URL (soap_srv) is missing in configuration file.",
            "ERROR:test_a2c:Profile name (profilename) is missing in configuration file.",
            "ERROR:test_a2c:Email option is missing in configuration file.",
            "ERROR:test_a2c:signing_alias option is missing in configuration file.",
            "ERROR:test_a2c:signing_config_variant option is missing in configuration file.",
        ]
        self.assertEqual(error_buffer, lcm.output)

    @patch("builtins.open", mock_open(read_data="foo"), create=True)
    @patch("cryptography.hazmat.primitives.serialization.load_pem_private_key")
    @patch("os.path.exists")
    @patch("acme2certifier.cahandlers.pkcs7_soap_ca_handler.load_config")
    def test_017_config_load(self, mock_load_cfg, mock_file, mock_load):
        """test _config_load signing cert configured but does not exist"""
        mock_file.return_value = True
        mock_load.return_value = "signing_key"
        mock_load_cfg.return_value = {
            "CAhandler": {
                "signing_script": "signing_script",
                "signing_config_variant": "signing_config_variant",
            }
        }
        self.maxDiff = None
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertFalse(self.cahandler.soap_srv)
        self.assertFalse(self.cahandler.profilename)
        self.assertFalse(self.cahandler.email)
        self.assertFalse(self.cahandler.signing_cert)
        self.assertFalse(self.cahandler.signing_key)
        self.assertFalse(self.cahandler.password)
        self.assertEqual(
            {
                "signing_script": "signing_script",
                "signing_config_variant": "signing_config_variant",
            },
            self.cahandler.signing_script_dic,
        )
        error_buffer = [
            "ERROR:test_a2c:SOAP server URL (soap_srv) is missing in configuration file.",
            "ERROR:test_a2c:Profile name (profilename) is missing in configuration file.",
            "ERROR:test_a2c:Email option is missing in configuration file.",
            "ERROR:test_a2c:signing_alias option is missing in configuration file.",
            "ERROR:test_a2c:signing_csr_path option is missing in configuration file.",
        ]
        self.assertEqual(error_buffer, lcm.output)

    @patch("builtins.open", mock_open(read_data="foo"), create=True)
    @patch("cryptography.hazmat.primitives.serialization.load_pem_private_key")
    @patch("os.path.exists")
    @patch("acme2certifier.cahandlers.pkcs7_soap_ca_handler.load_config")
    def test_018_config_load(self, mock_load_cfg, mock_file, mock_load):
        """test _config_load signing cert configured but does not exist"""
        mock_file.return_value = True
        mock_load.return_value = "signing_key"
        mock_load_cfg.return_value = {
            "CAhandler": {
                "signing_script": "signing_script",
                "signing_user": "signing_user",
            }
        }
        self.maxDiff = None
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertFalse(self.cahandler.soap_srv)
        self.assertFalse(self.cahandler.profilename)
        self.assertFalse(self.cahandler.email)
        self.assertFalse(self.cahandler.signing_cert)
        self.assertFalse(self.cahandler.signing_key)
        self.assertFalse(self.cahandler.password)
        self.assertEqual(
            {"signing_script": "signing_script", "signing_user": "signing_user"},
            self.cahandler.signing_script_dic,
        )
        error_buffer = [
            "ERROR:test_a2c:SOAP server URL (soap_srv) is missing in configuration file.",
            "ERROR:test_a2c:Profile name (profilename) is missing in configuration file.",
            "ERROR:test_a2c:Email option is missing in configuration file.",
            "ERROR:test_a2c:signing_alias option is missing in configuration file.",
            "ERROR:test_a2c:signing_csr_path option is missing in configuration file.",
            "ERROR:test_a2c:signing_config_variant option is missing in configuration file.",
        ]
        self.assertEqual(error_buffer, lcm.output)

    @patch("builtins.open", mock_open(read_data="foo"), create=True)
    @patch("cryptography.hazmat.primitives.serialization.load_pem_private_key")
    @patch("os.path.exists")
    @patch("acme2certifier.cahandlers.pkcs7_soap_ca_handler.load_config")
    def test_019_config_load(self, mock_load_cfg, mock_file, mock_load):
        """test _config_load signing cert configured but does not exist"""
        mock_file.return_value = True
        mock_load.return_value = "signing_key"
        mock_load_cfg.return_value = {
            "CAhandler": {
                "signing_script": "signing_script",
                "signing_sleep_timer": "signing_sleep_timer",
            }
        }
        self.maxDiff = None
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertFalse(self.cahandler.soap_srv)
        self.assertFalse(self.cahandler.profilename)
        self.assertFalse(self.cahandler.email)
        self.assertFalse(self.cahandler.signing_cert)
        self.assertFalse(self.cahandler.signing_key)
        self.assertFalse(self.cahandler.password)
        self.assertEqual(
            {
                "signing_script": "signing_script",
                "signing_sleep_timer": "signing_sleep_timer",
            },
            self.cahandler.signing_script_dic,
        )
        error_buffer = [
            "ERROR:test_a2c:SOAP server URL (soap_srv) is missing in configuration file.",
            "ERROR:test_a2c:Profile name (profilename) is missing in configuration file.",
            "ERROR:test_a2c:Email option is missing in configuration file.",
            "ERROR:test_a2c:signing_alias option is missing in configuration file.",
            "ERROR:test_a2c:signing_csr_path option is missing in configuration file.",
            "ERROR:test_a2c:signing_config_variant option is missing in configuration file.",
        ]
        self.assertEqual(error_buffer, lcm.output)

    @patch("builtins.open", mock_open(read_data="foo"), create=True)
    @patch("cryptography.hazmat.primitives.serialization.load_pem_private_key")
    @patch("os.path.exists")
    @patch("acme2certifier.cahandlers.pkcs7_soap_ca_handler.load_config")
    def test_020_config_load(self, mock_load_cfg, mock_file, mock_load):
        """test _config_load signing cert configured but does not exist"""
        mock_file.return_value = True
        mock_load.return_value = "signing_key"
        mock_load_cfg.return_value = {
            "CAhandler": {
                "signing_script": "signing_script",
                "signing_interpreter": "signing_interpreter",
            }
        }
        self.maxDiff = None
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertFalse(self.cahandler.soap_srv)
        self.assertFalse(self.cahandler.profilename)
        self.assertFalse(self.cahandler.email)
        self.assertFalse(self.cahandler.signing_cert)
        self.assertFalse(self.cahandler.signing_key)
        self.assertFalse(self.cahandler.password)
        self.assertEqual(
            {
                "signing_script": "signing_script",
                "signing_interpreter": "signing_interpreter",
            },
            self.cahandler.signing_script_dic,
        )
        error_buffer = [
            "ERROR:test_a2c:SOAP server URL (soap_srv) is missing in configuration file.",
            "ERROR:test_a2c:Profile name (profilename) is missing in configuration file.",
            "ERROR:test_a2c:Email option is missing in configuration file.",
            "ERROR:test_a2c:signing_alias option is missing in configuration file.",
            "ERROR:test_a2c:signing_csr_path option is missing in configuration file.",
            "ERROR:test_a2c:signing_config_variant option is missing in configuration file.",
        ]
        self.assertEqual(error_buffer, lcm.output)

    @patch("acme2certifier.cahandlers.pkcs7_soap_ca_handler.CAhandler._config_load")
    def test_021_enter(self, mock_cfgload):
        """enter - no soap server configured"""
        self.cahandler.__enter__()
        self.assertTrue(mock_cfgload.called)

    @patch("acme2certifier.cahandlers.pkcs7_soap_ca_handler.CAhandler._config_load")
    def test_022_enter(self, mock_cfgload):
        """enter soap server configured"""
        self.cahandler.soap_srv = "mock_srv"
        self.cahandler.__enter__()
        self.assertFalse(mock_cfgload.called)

    def test_023_exit(self):
        """enter - no soap server configured"""
        self.cahandler.__exit__()

    @patch("pyasn1.codec.der.decoder.decode")
    def test_024_cert_decode(self, mock_der):
        """test _cert_decode()"""
        mock_der.return_value = "decode"
        cert = Mock()
        cert.public_bytes = Mock()
        self.assertEqual("decode", self.cahandler._cert_decode(cert))

    def test_025_poll(self):
        """test poll"""
        self.assertEqual(
            (None, None, None, "poll_identifier", False),
            self.cahandler.poll("cert_name", "poll_identifier", "csr"),
        )

    def test_026_revoke(self):
        """test revoke"""
        self.assertEqual(
            (
                500,
                "urn:ietf:params:acme:error:serverInternal",
                "Revocation is not supported.",
            ),
            self.cahandler.revoke("cert_name", "reason", "date"),
        )

    def test_027_trigger(self):
        """test revoke"""
        self.assertEqual((None, None, None), self.cahandler.trigger("identifier"))

    def test_028_soaprequest_build(self):
        """test soap request build"""
        self.cahandler.profilename = "profilename"
        self.cahandler.email = "email"
        pkcs7 = "pkcs7"
        result = """
<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:aur="http://monetplus.cz/services/kb/aurora">
<soapenv:Header/>
<soapenv:Body>
    <aur:RequestCertificate>
        <aur:request>
            <aur:ProfileName>profilename</aur:ProfileName>
            <aur:CertificateRequestRaw>pkcs7</aur:CertificateRequestRaw>
            <aur:Email>email</aur:Email>
            <aur:ReturnCertificateCaChain>true</aur:ReturnCertificateCaChain>
        </aur:request>
    </aur:RequestCertificate>
</soapenv:Body>
</soapenv:Envelope>\n"""
        self.assertEqual(result, self.cahandler._soaprequest_build(pkcs7))

    @patch("os.path.isfile")
    @patch("builtins.open", mock_open(read_data="foo"), create=True)
    def test_029_binary_read(self, mock_isfile):
        """test read binary file"""
        mock_isfile.return_value = True
        self.assertEqual("foo", self.binary_read(self.logger, "filename"))

    @patch("os.path.isdir")
    @patch("builtins.open", mock_open(read_data="foo"), create=True)
    def test_030_binary_write(self, mock_isdir):
        """test wrote binary file"""
        mock_isdir.return_value = True
        self.assertFalse(self.binary_write(self.logger, "filename", "content"))

    def test_031_sign(self):
        """test _sign unkown key format"""
        key = "key"
        payload = "foo"
        self.assertEqual((None, None), self.cahandler._sign(key, payload))

    def test_032_sign(self):
        """test _sign rsa key against live sub-ca material"""
        keyph = b"Test1234"
        with open(self.dir_path + "/ca/sub-ca-key.pem", "rb") as open_file:
            key = serialization.load_pem_private_key(
                open_file.read(), password=keyph, backend=default_backend()
            )
        payload = b"foo"
        signature, alg = self.cahandler._sign(key, payload)
        expected_alg = (
            "AlgorithmIdentifier:\n"
            " algorithm=1.2.840.113549.1.1.11\n"
            " parameters=0x0500\n"
        )
        self.assertEqual(expected_alg, str(alg))
        key.public_key().verify(signature, payload, padding.PKCS1v15(), hashes.SHA256())

    def test_033_sign(self):
        """test _sign ecc key"""
        ecc_key = b"-----BEGIN EC PRIVATE KEY-----\nMHcCAQEEIGCu1fYGkqMdPtsNH7xVc8QBjCWCkcUTVKX6f8vLhtkvoAoGCCqGSM49\nAwEHoUQDQgAEan72++swi7J5B1HVYp1CjXPqckkQquiMIQhz5xYesv9f4KK/ouKS\n1uJ3ZYwPbWUsDd8/03vf9VdlfZzL3W3ZQw==\n-----END EC PRIVATE KEY-----"
        key = serialization.load_pem_private_key(
            ecc_key, password=None, backend=default_backend()
        )
        payload = b"foo"
        result = self.cahandler._sign(key, payload)
        alg = """AlgorithmIdentifier:\n algorithm=1.2.840.10045.4.3.2\n"""
        self.assertEqual(alg, str(result[1]))

    def test_034_certraw_get(self):
        """test _certraw_get against live sub-ca-client.pem"""
        with open(self.dir_path + "/ca/sub-ca-client.pem", "rb") as fso:
            pem_data = fso.read()
        cert = x509.load_pem_x509_certificate(pem_data, default_backend())
        expected = base64.b64encode(
            cert.public_bytes(serialization.Encoding.DER)
        ).decode()
        self.assertEqual(expected, self.cahandler._certraw_get(pem_data))

    def test_035_pkcs7_create(self):
        """test pkcs7_create embeds CSR and verifies with live sub-ca key"""
        keyph = b"Test1234"
        with open(self.dir_path + "/ca/csr.der", "rb") as open_file:
            csr_der = open_file.read()
        with open(self.dir_path + "/ca/sub-ca-key.pem", "rb") as open_file:
            signing_key = serialization.load_pem_private_key(
                open_file.read(), password=keyph, backend=default_backend()
            )
        with open(self.dir_path + "/ca/sub-ca-cert.pem", "rb") as open_file:
            signing_cert = x509.load_pem_x509_certificate(
                open_file.read(), default_backend()
            )

        decoded_cert = self.cahandler._cert_decode(signing_cert)
        error, result = self.cahandler._pkcs7_create(decoded_cert, csr_der, signing_key)
        self.assertIsNone(error)
        self.assertTrue(result)

        content_info, _ = der_decoder.decode(result, asn1Spec=rfc2315.ContentInfo())
        self.assertEqual(rfc2315.signedData, content_info["contentType"])
        signed_data, _ = der_decoder.decode(
            bytes(content_info["content"]), asn1Spec=rfc2315.SignedData()
        )
        self.assertEqual(rfc2315.data, signed_data["contentInfo"]["contentType"])
        encrypted_digest = bytes(signed_data["signerInfos"][0]["encryptedDigest"])
        signing_key.public_key().verify(
            encrypted_digest, csr_der, padding.PKCS1v15(), hashes.SHA256()
        )

    @patch("requests.post")
    def test_036_soaprequest_send(self, mock_post):
        """soaprequest_send() - request exception"""
        mock_post.side_effect = Exception("exc_api_post")
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(
                ("Connection error", None), self.cahandler._soaprequest_send("payload")
            )
        self.assertIn(
            "ERROR:test_a2c:SOAP request to CA failed: exc_api_post", lcm.output
        )

    @patch("xmltodict.parse")
    @patch("requests.post")
    def test_037_soaprequest_send(self, mock_post, mock_xml_parse):
        """soaprequest_send() - 200 xml-parsing error"""
        mock_post.return_value = Mock(status_code=200)
        mock_xml_parse.return_value = {"foo": "bar"}
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(
                ("Parsing error", None), self.cahandler._soaprequest_send("payload")
            )
        self.assertIn(
            "ERROR:test_a2c:XML parsing error in SOAP response from CA.",
            lcm.output,
        )

    @patch("xmltodict.parse")
    @patch("requests.post")
    def test_038_soaprequest_send(self, mock_post, mock_xml_parse):
        """soaprequest_send() - 200 xml-parsing successful"""
        mock_post.return_value = Mock(status_code=200)
        mock_xml_parse.return_value = {
            "s:Envelope": {
                "s:Body": {
                    "RequestCertificateResponse": {
                        "RequestCertificateResult": {"IssuedCertificate": "foo"}
                    }
                }
            }
        }
        self.assertEqual((None, "foo"), self.cahandler._soaprequest_send("payload"))

    @patch("xmltodict.parse")
    @patch("requests.post")
    def test_039_soaprequest_send(self, mock_post, mock_xml_parse):
        """soaprequest_send() - 400 xml-parsing error"""
        mock_post.return_value = Mock(status_code=400)
        mock_xml_parse.return_value = {"foo": "bar"}
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(
                ("Server error", None), self.cahandler._soaprequest_send("payload")
            )
        self.assertIn(
            "ERROR:test_a2c:CA server returned HTTP error status: 400",
            lcm.output,
        )
        self.assertIn(
            "ERROR:test_a2c:Unknown error while parsing SOAP response from CA.",
            lcm.output,
        )

    @patch("xmltodict.parse")
    @patch("requests.post")
    def test_040_soaprequest_send(self, mock_post, mock_xml_parse):
        """soaprequest_send() - 400 xml-parsing successful"""
        mock_post.return_value = Mock(status_code=400)
        mock_xml_parse.return_value = {
            "s:Envelope": {
                "s:Body": {
                    "s:Fault": {"faultcode": "faultcode", "faultstring": "faultstring"}
                }
            }
        }
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(
                ("Server error", None), self.cahandler._soaprequest_send("payload")
            )
        self.assertIn(
            "ERROR:test_a2c:CA server returned HTTP error status: 400",
            lcm.output,
        )
        self.assertIn(
            "ERROR:test_a2c:SOAP response contains faultcode: faultcode",
            lcm.output,
        )
        self.assertIn(
            "ERROR:test_a2c:SOAP response contains faultstring: faultstring",
            lcm.output,
        )

    def test_041_get_certificates(self):
        """test pkcs7_create"""
        with open(self.dir_path + "/ca/certs_der.p7b", "rb") as open_file:
            pkcs7_bundle = open_file.read()
        result = [
            "-----BEGIN CERTIFICATE-----\nMIIFTzCCAzegAwIBAgIIAzHyhSyrXfMwDQYJKoZIhvcNAQELBQAwKzEXMBUGA1UE\nCxMOYWNtZTJjZXJ0aWZpZXIxEDAOBgNVBAMTB3Jvb3QtY2EwHhcNMjAwNTI3MTM1\nNDAwWhcNMzAwNTI2MjM1OTAwWjAqMRcwFQYDVQQLEw5hY21lMmNlcnRpZmllcjEP\nMA0GA1UEAxMGc3ViLWNhMIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEA\nxXHaGZsolXe+PBdUryngHP9VbBC1mehqeTtYI+hqsqGNH7q9a7bSrxMwFuF1kYL8\njqqxkJdtl0L94xcxJg/ZdMx7Nt0vGI+BaAuTpEpUEHeN4tqS6NhB/m/0LGkAELc/\nqkzmoO4B1FDwEEj/3IXtZcupqG80oDt7jWSGXdtF7NTjzcumznMeRXidCdhxRxT/\n/WrsChaytXo0xWZ56oeNwd6x6Dr8/39PBOWtj4fldyDcg+Q+alci2tx9pxmu2bCV\nXcB9ftCLKhDk2WEHE88bgKSp7fV2RCmq9po+Tx8JJ7qecLunUsK/F0XN4kpoQLm9\nhcymqchnMSncSiyin1dQHGHWgXDtBDdq6A2Z6rx26Qk5H9HTYvcNSe1YwFEDoGLB\nZQjbCPWiaqoaH4agBQTclPvrrSCRaVmhUSO+pBtSXDkmN4t3MDZxfgRkp8ixwkB1\n5Y5f0LTpCyAJsdQDw8+Ea0aDqO30eskh4CErnm9+Fejd9Ew2cwpdwfBXzVSbYilM\nGueQihZHvJmVRxAwU69aO2Qs8B0tQ60CfWKVlmWPiakrvYYlPp0FBsM61G6LZEN8\nhH2CKnS8hHv5IWEXZvp0Pk8V3P5h6bWN0Tl+x/V1Prt7Wp8NoiPETE8XyDDxe6dm\nKxztWBH/mTsJyMGb6ZiUoXdPU9TFUKqHxTRLHaxfsPsCAwEAAaN4MHYwEgYDVR0T\nAQH/BAgwBgEB/wIBATAdBgNVHQ4EFgQUv96OjgYiIqutQ8jd1E+oq0hBPtUwDgYD\nVR0PAQH/BAQDAgGGMBEGCWCGSAGG+EIBAQQEAwIABzAeBglghkgBhvhCAQ0EERYP\neGNhIGNlcnRpZmljYXRlMA0GCSqGSIb3DQEBCwUAA4ICAQBbHLEVyg4f9uEujroc\n31UVyDRLMdPgEPLjOenSBCBmH0N81whDmxNI/7JAAB6J14WMX8OLF0HkZnb7G77W\nvDhy1aFvQFbXHBz3/zUO9Mw9J4L2XEW6ond3Nsh1m2oXeBde3R3ANxuIzHqZDlP9\n6YrRcHjnf4+1/5AKDJAvJD+gFb5YnYUKH2iSvHUvG17xcZx98Rf2eo8LealG4JqH\nJh4sKRy0VjDQD7jXSCbweTHEb8wz+6OfNGrIo+BhTFP5vPcwE4nlJwYBoaOJ5cVa\n7gdQJ7WkLSxvwHxuxzvSVK73u3jl3I9SqTrbMLG/jeJyV0P8EvdljOaGnCtQVRwC\nzM4ptXUvKhKOHy7/nyTF/Bc35ZwwL/2xWvNK1+NibgE/6CFxupwWpdmxQbVVuoQ3\n2tUil9ty0yC6m5GKE8+t1lrZuxyA+b/TBnYNO5xo8UEMbkpxaNYSwmw+f/loxXP/\nM7sIBcLvy2ugHEBxwd9o/kLXeXT2DaRvxPjp4yk8MpJRpNmz3aB5HJwaUnaRLVo5\nZ3XWWXmjMGZ6/m0AAoDbDz/pXtOoJZT8BJdD1DuDdszVsQnLVn4B/LtIXL6FbXsF\nzfv6ERP9a5gpKUZ+4NjgrnlGtdccNZpwyWF0IXcvaq3b8hXIRO4hMjzHeHfzJN4t\njX1vlY35Ofonc4+6dRVamBiF9A==\n-----END CERTIFICATE-----\n",
            "-----BEGIN CERTIFICATE-----\nMIIFcDCCA1igAwIBAgIIevLTTxOMoZgwDQYJKoZIhvcNAQELBQAwKzEXMBUGA1UE\nCxMOYWNtZTJjZXJ0aWZpZXIxEDAOBgNVBAMTB3Jvb3QtY2EwHhcNMjAwNTI3MDAw\nMDAwWhcNMzAwNTI2MjM1OTU5WjArMRcwFQYDVQQLEw5hY21lMmNlcnRpZmllcjEQ\nMA4GA1UEAxMHcm9vdC1jYTCCAiIwDQYJKoZIhvcNAQEBBQADggIPADCCAgoCggIB\nAJy4UZHdZgYt64k/rFamoC676tYvtabeuiqVw1c6oVZI897cFLG6BYwyr2Eaj7tF\nrqTJDeMN4vZSudLsmLDq6m8KwX/riPzUTIlcjM5aIMANZr9rLEs3NWtcivolB5aQ\n1slhdVitUPLuxsFnYeQTyxFyP7lng9M/Z403KLG8phdmKjM0vJkaj4OuKOXf3UsW\nqWQYyRl/ms07xVj02uq08LkoeO+jtQisvyVXURdaCceZtyK/ZBQ7NFCsbK112cVR\n1e2aJol7NJAA6Wm6iBzAdkAA2l3kh40SLoEbaiaVMixLN2vilIZOOAoDXX4+T6ir\n+KnDVSJ2yu5c/OJMwuXwHrh7Lgg1vsFR5TNehknhjUuWOUO+0TkKPg2A7KTg72OZ\n2mOcLZIbxzr1P5RRvdmLQLPrTF2EJvpQPNmbXqN3ZVWEvfHTjkkTFY/dsOTvFTgS\nri15zYKch8votcU7z+BQhgmMtwO2JhPMmZ6ABd9skI7ijWpwOltAhxtdoBO6T6CB\nCrE2yXc6V/PyyAKcFglNmIght5oXsnE+ub/dtx8f9Iea/xNPdo5aGy8fdaitolDK\n16kd3Kb7OE4HMHIwOxxF1BEAqerxxhbLMRBr8hRSZI5cvLzWLvpAQ5zuhjD6V3b9\nBYFd4ujAu3zl3mbzdbYjFoGOX6aBZaGDxlc4O2W7HxntAgMBAAGjgZcwgZQwDwYD\nVR0TAQH/BAUwAwEB/zAdBgNVHQ4EFgQUDGVvuTFYZtEAkz3af9wRKDDvAswwHwYD\nVR0jBBgwFoAUDGVvuTFYZtEAkz3af9wRKDDvAswwDgYDVR0PAQH/BAQDAgGGMBEG\nCWCGSAGG+EIBAQQEAwIABzAeBglghkgBhvhCAQ0EERYPeGNhIGNlcnRpZmljYXRl\nMA0GCSqGSIb3DQEBCwUAA4ICAQAjko7dX+iCgT+m3Iy1Vg6j7MRevPAzq1lqHRRN\nNdt2ct530pIut7Fv5V2xYk35ka+i/G+XyOvTXa9vAUKiBtiRnUPsXu4UcS7CcrCX\nEzHx4eOtHnp5wDhO0Fx5/OUZTaP+L7Pd1GD/j953ibx5bMa/M9Rj+S486nst57tu\nDRmEAavFDiMd6L3jH4YSckjmIH2uSeDIaRa9k6ag077XmWhvVYQ9tuR7RGbSuuV3\nFc6pqcFbbWpoLhNRcFc+hbUKOsKl2cP+QEKP/H2s3WMllqgAKKZeO+1KOsGo1CDs\n475bIXyCBpFbH2HOPatmu3yZRQ9fj9ta9EW46n33DFRNLinFWa4WJs4yLVP1juge\n2TCOyA1t61iy++RRXSG3e7NFYrEZuCht1EdDAdzIUY89m9NCPwoDYS4CahgnfkkO\n7YQe6f6yqK6isyf8ZFcp1uF58eERDiF/FDqS8nLmCdURuI56DDoNvDpig5J/9RNW\nG8vEvt2p7QrjeZ3EAatx5JuYty/NKTHZwJWk51CgzEgzDwzE2JIiqeldtL5d0Sl6\neVuv0G04BEyuXxEWpgVVzBS4qEFIBSnTJzgu1PXmId3yLvg2Nr8NKvwyZmN5xKFp\n0A9BWo15zW1PXDaD+l39oTYD7agjXkzTAjYIcfNJ7ATIYFD0xAvNAOf70s7aNupF\nfvkG2Q==\n-----END CERTIFICATE-----\n",
        ]
        self.assertEqual(result, self.cahandler._get_certificate(pkcs7_bundle))

    def test_042_pkcs7_signing_config_verify(self):
        """test _pkcs7_signing_config_verify()"""
        self.cahandler.signing_script_dic = {}
        self.assertEqual(
            "signing config incomplete: option signing_script is missing",
            self.cahandler._pkcs7_signing_config_verify(),
        )

    def test_043_pkcs7_signing_config_verify(self):
        """test _pkcs7_signing_config_verify()"""
        self.cahandler.signing_script_dic = {"signing_script": "signing_script"}
        self.assertEqual(
            "signing config incomplete: option signing_alias is missing",
            self.cahandler._pkcs7_signing_config_verify(),
        )

    def test_044_pkcs7_signing_config_verify(self):
        """test _pkcs7_signing_config_verify()"""
        self.cahandler.signing_script_dic = {
            "signing_script": "signing_script",
            "signing_alias": "signing_alias",
        }
        self.assertEqual(
            "signing config incomplete: option signing_csr_path is missing",
            self.cahandler._pkcs7_signing_config_verify(),
        )

    @patch("os.path.isdir")
    def test_045_pkcs7_signing_config_verify(self, mock_path):
        """test _pkcs7_signing_config_verify()"""
        mock_path.return_value = False
        self.cahandler.signing_script_dic = {
            "signing_script": "signing_script",
            "signing_alias": "signing_alias",
            "signing_csr_path": "signing_csr_path",
        }
        self.assertEqual(
            "signing_csr_path signing_csr_path does not exist or is not a directory",
            self.cahandler._pkcs7_signing_config_verify(),
        )

    @patch("os.path.isdir")
    def test_046_pkcs7_signing_config_verify(self, mock_path):
        """test _pkcs7_signing_config_verify()"""
        mock_path.return_value = True
        self.cahandler.signing_script_dic = {
            "signing_script": "signing_script",
            "signing_alias": "signing_alias",
            "signing_csr_path": "signing_csr_path",
        }
        self.assertEqual(
            "signing config incomplete: option signing_config_variant is missing",
            self.cahandler._pkcs7_signing_config_verify(),
        )

    @patch("os.path.isdir")
    def test_047_pkcs7_signing_config_verify(self, mock_path):
        """test _pkcs7_signing_config_verify()"""
        mock_path.return_value = True
        self.cahandler.signing_script_dic = {
            "signing_script": "signing_script",
            "signing_alias": "signing_alias",
            "signing_csr_path": "signing_csr_path",
            "signing_config_variant": "signing_config_variant",
        }
        self.assertEqual(None, self.cahandler._pkcs7_signing_config_verify())

    def test_048_signing_command_build(self):
        """test _signing_command_build()"""
        self.cahandler.signing_script_dic = {}
        self.assertEqual(
            [], self.cahandler._signing_command_build("csr_unsigned", "csr_signed")
        )

    def test_049_signing_command_build(self):
        """test _signing_command_build()"""
        self.cahandler.signing_script_dic = {}
        self.assertEqual(
            [], self.cahandler._signing_command_build("csr_unsigned", "csr_signed")
        )

    def test_050_signing_command_build(self):
        """test _signing_command_build()"""
        self.cahandler.signing_script_dic = {"signing_user": "signing_user"}
        self.assertEqual(
            [], self.cahandler._signing_command_build("csr_unsigned", "csr_signed")
        )

    def test_051_signing_command_build(self):
        """test _signing_command_build()"""
        self.cahandler.signing_script_dic = {
            "signing_user": "signing_user",
            "signing_script": "signing_script",
        }
        self.assertEqual(
            ["sudo", "signing_user", "signing_script", "csr_unsigned", "csr_signed"],
            self.cahandler._signing_command_build("csr_unsigned", "csr_signed"),
        )

    def test_052_signing_command_build(self):
        """test _signing_command_build()"""
        self.cahandler.signing_script_dic = {
            "signing_user": "signing_user",
            "signing_script": "signing_script",
            "signing_interpreter": "signing_interpreter",
        }
        self.assertEqual(
            [
                "sudo",
                "signing_user",
                "signing_interpreter",
                "signing_script",
                "csr_unsigned",
                "csr_signed",
            ],
            self.cahandler._signing_command_build("csr_unsigned", "csr_signed"),
        )

    def test_053_signing_command_build(self):
        """test _signing_command_build()"""
        self.cahandler.signing_script_dic = {
            "signing_script": "signing_script",
            "signing_interpreter": "signing_interpreter",
        }
        self.assertEqual(
            ["signing_interpreter", "signing_script", "csr_unsigned", "csr_signed"],
            self.cahandler._signing_command_build("csr_unsigned", "csr_signed"),
        )

    def test_054_signing_command_build(self):
        """test _signing_command_build()"""
        self.cahandler.signing_script_dic = {
            "signing_script": "signing_script",
            "signing_interpreter": "signing_interpreter",
            "signing_alias": "signing_alias",
        }
        self.assertEqual(
            ["signing_interpreter", "signing_script", "csr_unsigned", "csr_signed"],
            self.cahandler._signing_command_build("csr_unsigned", "csr_signed"),
        )

    def test_055_signing_command_build(self):
        """test _signing_command_build()"""
        self.cahandler.signing_script_dic = {
            "signing_script": "signing_script",
            "signing_interpreter": "signing_interpreter",
            "signing_alias": "signing_alias",
            "signing_config_variant": "signing_config_variant",
        }
        self.assertEqual(
            [
                "signing_interpreter",
                "signing_script",
                "csr_unsigned",
                "csr_signed",
                "signing_alias",
                "signing_config_variant",
            ],
            self.cahandler._signing_command_build("csr_unsigned", "csr_signed"),
        )

    @patch("os.remove")
    @patch("os.path.isfile")
    @patch("acme2certifier.cahandlers.pkcs7_soap_ca_handler.binary_read")
    @patch("subprocess.call")
    @patch("acme2certifier.cahandlers.pkcs7_soap_ca_handler.binary_write")
    @patch(
        "acme2certifier.cahandlers.pkcs7_soap_ca_handler.CAhandler._signing_command_build"
    )
    @patch("acme2certifier.cahandlers.pkcs7_soap_ca_handler.generate_random_string")
    @patch(
        "acme2certifier.cahandlers.pkcs7_soap_ca_handler.CAhandler._pkcs7_signing_config_verify"
    )
    def test_056_pkcs7_sign_external(
        self,
        mock_vrf,
        mock_rand,
        mock_build,
        mock_write,
        mock_call,
        mock_read,
        mock_file,
        mock_rm,
    ):
        """test _pkcs7_sign_external()"""
        mock_vrf.return_value = True
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(
                ("Configuration error", None),
                self.cahandler._pkcs7_sign_external("csr"),
            )
        self.assertIn(
            "ERROR:test_a2c:External signing configuration is incomplete: True",
            lcm.output,
        )
        self.assertFalse(mock_rand.called)
        self.assertFalse(mock_build.called)
        self.assertFalse(mock_write.called)
        self.assertFalse(mock_call.called)
        self.assertFalse(mock_read.called)
        self.assertFalse(mock_file.called)
        self.assertFalse(mock_rm.called)

    @patch("os.remove")
    @patch("os.path.isfile")
    @patch("acme2certifier.cahandlers.pkcs7_soap_ca_handler.binary_read")
    @patch("subprocess.call")
    @patch("acme2certifier.cahandlers.pkcs7_soap_ca_handler.binary_write")
    @patch(
        "acme2certifier.cahandlers.pkcs7_soap_ca_handler.CAhandler._signing_command_build"
    )
    @patch("acme2certifier.cahandlers.pkcs7_soap_ca_handler.generate_random_string")
    @patch(
        "acme2certifier.cahandlers.pkcs7_soap_ca_handler.CAhandler._pkcs7_signing_config_verify"
    )
    def test_057_pkcs7_sign_external(
        self,
        mock_vrf,
        mock_rand,
        mock_build,
        mock_write,
        mock_call,
        mock_read,
        mock_file,
        mock_rm,
    ):
        """test _pkcs7_sign_external() all good"""
        mock_vrf.return_value = False
        mock_read.return_value = "foo"
        mock_call.return_value = None
        mock_file.return_value = True
        self.cahandler.signing_script_dic = {"signing_csr_path": "signing_csr_path"}
        # with self.assertLogs('test_a2c', level='INFO') as lcm:
        self.assertEqual((None, "foo"), self.cahandler._pkcs7_sign_external("csr"))
        # self.assertIn('ERROR:test_a2c:CAhandler._pkcs7_sign_external(): config incomplete: True', lcm.output)
        self.assertTrue(mock_rand.called)
        self.assertTrue(mock_build.called)
        self.assertTrue(mock_write.called)
        self.assertTrue(mock_call.called)
        self.assertTrue(mock_read.called)
        self.assertTrue(mock_file.called)
        self.assertTrue(mock_rm.called)

    @patch("os.remove")
    @patch("os.path.isfile")
    @patch("acme2certifier.cahandlers.pkcs7_soap_ca_handler.binary_read")
    @patch("subprocess.call")
    @patch("acme2certifier.cahandlers.pkcs7_soap_ca_handler.binary_write")
    @patch(
        "acme2certifier.cahandlers.pkcs7_soap_ca_handler.CAhandler._signing_command_build"
    )
    @patch("acme2certifier.cahandlers.pkcs7_soap_ca_handler.generate_random_string")
    @patch(
        "acme2certifier.cahandlers.pkcs7_soap_ca_handler.CAhandler._pkcs7_signing_config_verify"
    )
    def test_058_pkcs7_sign_external(
        self,
        mock_vrf,
        mock_rand,
        mock_build,
        mock_write,
        mock_call,
        mock_read,
        mock_file,
        mock_rm,
    ):
        """test _pkcs7_sign_external() no delete"""
        mock_vrf.return_value = False
        mock_read.return_value = "foo"
        mock_call.return_value = None
        mock_file.return_value = False
        self.cahandler.signing_script_dic = {"signing_csr_path": "signing_csr_path"}
        self.assertEqual((None, "foo"), self.cahandler._pkcs7_sign_external("csr"))
        self.assertTrue(mock_rand.called)
        self.assertTrue(mock_build.called)
        self.assertTrue(mock_write.called)
        self.assertTrue(mock_call.called)
        self.assertTrue(mock_read.called)
        self.assertTrue(mock_file.called)
        self.assertFalse(mock_rm.called)

    @patch("os.remove")
    @patch("os.path.isfile")
    @patch("acme2certifier.cahandlers.pkcs7_soap_ca_handler.binary_read")
    @patch("subprocess.call")
    @patch("acme2certifier.cahandlers.pkcs7_soap_ca_handler.binary_write")
    @patch(
        "acme2certifier.cahandlers.pkcs7_soap_ca_handler.CAhandler._signing_command_build"
    )
    @patch("acme2certifier.cahandlers.pkcs7_soap_ca_handler.generate_random_string")
    @patch(
        "acme2certifier.cahandlers.pkcs7_soap_ca_handler.CAhandler._pkcs7_signing_config_verify"
    )
    def test_059_pkcs7_sign_external(
        self,
        mock_vrf,
        mock_rand,
        mock_build,
        mock_write,
        mock_call,
        mock_read,
        mock_file,
        mock_rm,
    ):
        """test _pkcs7_sign_external() subprocess call returns something"""
        mock_vrf.return_value = False
        mock_read.return_value = "foo"
        mock_call.return_value = 1
        mock_file.return_value = True
        self.cahandler.signing_script_dic = {"signing_csr_path": "signing_csr_path"}
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual((1, None), self.cahandler._pkcs7_sign_external("csr"))
        self.assertIn(
            "ERROR:test_a2c:Certificate enrollment aborted: 1",
            lcm.output,
        )
        self.assertTrue(mock_rand.called)
        self.assertTrue(mock_build.called)
        self.assertTrue(mock_write.called)
        self.assertTrue(mock_call.called)
        self.assertFalse(mock_read.called)
        self.assertTrue(mock_file.called)
        self.assertTrue(mock_rm.called)

    @patch("acme2certifier.cahandlers.pkcs7_soap_ca_handler.CAhandler._certraw_get")
    @patch("acme2certifier.cahandlers.pkcs7_soap_ca_handler.CAhandler._get_certificate")
    @patch(
        "acme2certifier.cahandlers.pkcs7_soap_ca_handler.CAhandler._soaprequest_send"
    )
    @patch(
        "acme2certifier.cahandlers.pkcs7_soap_ca_handler.CAhandler._soaprequest_build"
    )
    @patch("acme2certifier.cahandlers.pkcs7_soap_ca_handler.b64_encode")
    @patch("acme2certifier.cahandlers.pkcs7_soap_ca_handler.CAhandler._pkcs7_create")
    @patch("acme2certifier.cahandlers.pkcs7_soap_ca_handler.CAhandler._cert_decode")
    @patch(
        "acme2certifier.cahandlers.pkcs7_soap_ca_handler.CAhandler._pkcs7_sign_external"
    )
    @patch("acme2certifier.cahandlers.pkcs7_soap_ca_handler.b64_decode")
    @patch("acme2certifier.cahandlers.pkcs7_soap_ca_handler.b64_url_recode")
    def test_060_enroll(
        self,
        mock_recode,
        mock_decode,
        mock_sigext,
        mock_cert_decode,
        mock_pkcs7_cr,
        mock_encode,
        mock_sbuild,
        mock_ssend,
        mock_cert_get,
        mock_cert_raw,
    ):
        """test enroll() external signature script returning an error"""
        self.cahandler.signing_script_dic = {"foo": "bar"}
        mock_sigext.return_value = ("error", None)
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(("error", None, None, None), self.cahandler.enroll("csr"))
        self.assertIn(
            "ERROR:test_a2c:CAhandler.enroll() aborted with error: error", lcm.output
        )
        self.assertTrue(mock_recode.called)
        self.assertTrue(mock_decode.called)
        self.assertTrue(mock_sigext.called)
        self.assertFalse(mock_cert_decode.called)
        self.assertFalse(mock_pkcs7_cr.called)
        self.assertFalse(mock_encode.called)
        self.assertFalse(mock_sbuild.called)
        self.assertFalse(mock_ssend.called)
        self.assertFalse(mock_cert_get.called)
        self.assertFalse(mock_cert_raw.called)

    @patch("acme2certifier.cahandlers.pkcs7_soap_ca_handler.CAhandler._certraw_get")
    @patch("acme2certifier.cahandlers.pkcs7_soap_ca_handler.CAhandler._get_certificate")
    @patch(
        "acme2certifier.cahandlers.pkcs7_soap_ca_handler.CAhandler._soaprequest_send"
    )
    @patch(
        "acme2certifier.cahandlers.pkcs7_soap_ca_handler.CAhandler._soaprequest_build"
    )
    @patch("acme2certifier.cahandlers.pkcs7_soap_ca_handler.b64_encode")
    @patch("acme2certifier.cahandlers.pkcs7_soap_ca_handler.CAhandler._pkcs7_create")
    @patch("acme2certifier.cahandlers.pkcs7_soap_ca_handler.CAhandler._cert_decode")
    @patch(
        "acme2certifier.cahandlers.pkcs7_soap_ca_handler.CAhandler._pkcs7_sign_external"
    )
    @patch("acme2certifier.cahandlers.pkcs7_soap_ca_handler.b64_decode")
    @patch("acme2certifier.cahandlers.pkcs7_soap_ca_handler.b64_url_recode")
    def test_061_enroll(
        self,
        mock_recode,
        mock_decode,
        mock_sigext,
        mock_cert_decode,
        mock_pkcs7_cr,
        mock_encode,
        mock_sbuild,
        mock_ssend,
        mock_cert_get,
        mock_cert_raw,
    ):
        """test enroll() internal signer returns error"""
        self.cahandler.signing_script_dic = {}
        mock_pkcs7_cr.return_value = ("error", None)
        mock_cert_decode.return_value = "decoded_cert"
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(("error", None, None, None), self.cahandler.enroll("csr"))
        self.assertIn(
            "ERROR:test_a2c:CAhandler.enroll() aborted with error: error", lcm.output
        )
        self.assertTrue(mock_recode.called)
        self.assertTrue(mock_decode.called)
        self.assertFalse(mock_sigext.called)
        self.assertTrue(mock_cert_decode.called)
        self.assertTrue(mock_pkcs7_cr.called)
        self.assertFalse(mock_encode.called)
        self.assertFalse(mock_sbuild.called)
        self.assertFalse(mock_ssend.called)
        self.assertFalse(mock_cert_get.called)
        self.assertFalse(mock_cert_raw.called)

    @patch("acme2certifier.cahandlers.pkcs7_soap_ca_handler.CAhandler._certraw_get")
    @patch("acme2certifier.cahandlers.pkcs7_soap_ca_handler.CAhandler._get_certificate")
    @patch(
        "acme2certifier.cahandlers.pkcs7_soap_ca_handler.CAhandler._soaprequest_send"
    )
    @patch(
        "acme2certifier.cahandlers.pkcs7_soap_ca_handler.CAhandler._soaprequest_build"
    )
    @patch("acme2certifier.cahandlers.pkcs7_soap_ca_handler.b64_encode")
    @patch("acme2certifier.cahandlers.pkcs7_soap_ca_handler.CAhandler._pkcs7_create")
    @patch("acme2certifier.cahandlers.pkcs7_soap_ca_handler.CAhandler._cert_decode")
    @patch(
        "acme2certifier.cahandlers.pkcs7_soap_ca_handler.CAhandler._pkcs7_sign_external"
    )
    @patch("acme2certifier.cahandlers.pkcs7_soap_ca_handler.b64_decode")
    @patch("acme2certifier.cahandlers.pkcs7_soap_ca_handler.b64_url_recode")
    def test_062_enroll(
        self,
        mock_recode,
        mock_decode,
        mock_sigext,
        mock_cert_decode,
        mock_pkcs7_cr,
        mock_encode,
        mock_sbuild,
        mock_ssend,
        mock_cert_get,
        mock_cert_raw,
    ):
        """test enroll() - soap_request_send returns error"""
        self.cahandler.signing_script_dic = {}
        mock_cert_decode.return_value = "decoded_cert"
        mock_pkcs7_cr.return_value = (None, "pkcs_7")
        mock_ssend.return_value = ("error", None)
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(("error", None, None, None), self.cahandler.enroll("csr"))
        self.assertIn(
            "ERROR:test_a2c:SOAP request to CA failed: error",
            lcm.output,
        )
        self.assertTrue(mock_recode.called)
        self.assertTrue(mock_decode.called)
        self.assertFalse(mock_sigext.called)
        self.assertTrue(mock_cert_decode.called)
        self.assertTrue(mock_pkcs7_cr.called)
        self.assertTrue(mock_encode.called)
        self.assertTrue(mock_sbuild.called)
        self.assertTrue(mock_ssend.called)
        self.assertFalse(mock_cert_get.called)
        self.assertFalse(mock_cert_raw.called)

    @patch("acme2certifier.cahandlers.pkcs7_soap_ca_handler.CAhandler._certraw_get")
    @patch("acme2certifier.cahandlers.pkcs7_soap_ca_handler.CAhandler._get_certificate")
    @patch(
        "acme2certifier.cahandlers.pkcs7_soap_ca_handler.CAhandler._soaprequest_send"
    )
    @patch(
        "acme2certifier.cahandlers.pkcs7_soap_ca_handler.CAhandler._soaprequest_build"
    )
    @patch("acme2certifier.cahandlers.pkcs7_soap_ca_handler.b64_encode")
    @patch("acme2certifier.cahandlers.pkcs7_soap_ca_handler.CAhandler._pkcs7_create")
    @patch("acme2certifier.cahandlers.pkcs7_soap_ca_handler.CAhandler._cert_decode")
    @patch(
        "acme2certifier.cahandlers.pkcs7_soap_ca_handler.CAhandler._pkcs7_sign_external"
    )
    @patch("acme2certifier.cahandlers.pkcs7_soap_ca_handler.b64_decode")
    @patch("acme2certifier.cahandlers.pkcs7_soap_ca_handler.b64_url_recode")
    def test_063_enroll(
        self,
        mock_recode,
        mock_decode,
        mock_sigext,
        mock_cert_decode,
        mock_pkcs7_cr,
        mock_encode,
        mock_sbuild,
        mock_ssend,
        mock_cert_get,
        mock_cert_raw,
    ):
        """test enroll() - soap_request_send returns no error but no bundle"""
        self.cahandler.signing_script_dic = {}
        mock_cert_decode.return_value = "decoded_cert"
        mock_pkcs7_cr.return_value = (None, "pkcs_7")
        mock_ssend.return_value = (None, None)
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual((None, None, None, None), self.cahandler.enroll("csr"))
        self.assertIn(
            "ERROR:test_a2c:SOAP request to CA did not return a certificate bundle.",
            lcm.output,
        )
        self.assertTrue(mock_recode.called)
        self.assertTrue(mock_decode.called)
        self.assertFalse(mock_sigext.called)
        self.assertTrue(mock_cert_decode.called)
        self.assertTrue(mock_pkcs7_cr.called)
        self.assertTrue(mock_encode.called)
        self.assertTrue(mock_sbuild.called)
        self.assertTrue(mock_ssend.called)
        self.assertFalse(mock_cert_get.called)
        self.assertFalse(mock_cert_raw.called)

    @patch("acme2certifier.cahandlers.pkcs7_soap_ca_handler.CAhandler._certraw_get")
    @patch("acme2certifier.cahandlers.pkcs7_soap_ca_handler.CAhandler._get_certificate")
    @patch(
        "acme2certifier.cahandlers.pkcs7_soap_ca_handler.CAhandler._soaprequest_send"
    )
    @patch(
        "acme2certifier.cahandlers.pkcs7_soap_ca_handler.CAhandler._soaprequest_build"
    )
    @patch("acme2certifier.cahandlers.pkcs7_soap_ca_handler.b64_encode")
    @patch("acme2certifier.cahandlers.pkcs7_soap_ca_handler.CAhandler._pkcs7_create")
    @patch("acme2certifier.cahandlers.pkcs7_soap_ca_handler.CAhandler._cert_decode")
    @patch(
        "acme2certifier.cahandlers.pkcs7_soap_ca_handler.CAhandler._pkcs7_sign_external"
    )
    @patch("acme2certifier.cahandlers.pkcs7_soap_ca_handler.b64_decode")
    @patch("acme2certifier.cahandlers.pkcs7_soap_ca_handler.b64_url_recode")
    def test_064_enroll(
        self,
        mock_recode,
        mock_decode,
        mock_sigext,
        mock_cert_decode,
        mock_pkcs7_cr,
        mock_encode,
        mock_sbuild,
        mock_ssend,
        mock_cert_get,
        mock_cert_raw,
    ):
        """The internal signer returns the matched certificate and chain."""
        from test.issuer_first_fixture import issuer_first_fixture

        self.cahandler.signing_script_dic = {}
        mock_cert_decode.return_value = "decoded_cert"
        mock_pkcs7_cr.return_value = (None, "pkcs_7")
        mock_ssend.return_value = (None, "pkcs7_bundle")
        csr, _, bundle, _ = issuer_first_fixture()
        mock_decode.return_value = base64.urlsafe_b64decode(csr + "==")
        mock_cert_get.return_value = [
            cert.public_bytes(serialization.Encoding.PEM).decode()
            for cert in x509.load_pem_x509_certificates(bundle.encode())
        ]
        mock_cert_raw.return_value = "cert_raw"
        self.assertEqual((None, bundle, "cert_raw", None), self.cahandler.enroll("csr"))
        self.assertTrue(mock_recode.called)
        self.assertTrue(mock_decode.called)
        self.assertFalse(mock_sigext.called)
        self.assertTrue(mock_cert_decode.called)
        self.assertTrue(mock_pkcs7_cr.called)
        self.assertTrue(mock_encode.called)
        self.assertTrue(mock_sbuild.called)
        self.assertTrue(mock_ssend.called)
        self.assertTrue(mock_cert_get.called)
        self.assertTrue(mock_cert_raw.called)

    def test_065_validate_binary_path_invalid_input(self):
        """_validate_binary_path rejects empty, null-byte, and traversal paths"""
        from acme2certifier.cahandlers.pkcs7_soap_ca_handler import (
            _validate_binary_path,
            INVALID_FILE_PATH_ERROR,
        )

        with self.assertRaises(ValueError) as err:
            _validate_binary_path(None)
        self.assertEqual(INVALID_FILE_PATH_ERROR, str(err.exception))

        with self.assertRaises(ValueError) as err:
            _validate_binary_path("bad\x00name")
        self.assertEqual(INVALID_FILE_PATH_ERROR, str(err.exception))

        with self.assertRaises(ValueError) as err:
            _validate_binary_path("../etc/passwd")
        self.assertEqual("Path traversal detected", str(err.exception))

    @patch("os.path.isdir", return_value=False)
    def test_066_validate_binary_path_write_missing_dir(self, _mock_isdir):
        """_validate_binary_path rejects write targets with missing directories"""
        from acme2certifier.cahandlers.pkcs7_soap_ca_handler import (
            _validate_binary_path,
        )

        with self.assertRaises(ValueError) as err:
            _validate_binary_path("/tmp/missing-dir/file.bin", for_write=True)
        self.assertEqual("Target directory does not exist", str(err.exception))

    def test_067_sanitize_config_file_path_invalid_input(self):
        """_sanitize_config_file_path rejects empty, null-byte, and traversal paths"""
        from acme2certifier.cahandlers.pkcs7_soap_ca_handler import (
            _sanitize_config_file_path,
            INVALID_FILE_PATH_ERROR,
        )

        with self.assertRaises(ValueError) as err:
            _sanitize_config_file_path("")
        self.assertEqual(INVALID_FILE_PATH_ERROR, str(err.exception))

        with self.assertRaises(ValueError) as err:
            _sanitize_config_file_path("bad\x00name")
        self.assertEqual(INVALID_FILE_PATH_ERROR, str(err.exception))

        with self.assertRaises(ValueError) as err:
            _sanitize_config_file_path("..")
        self.assertEqual("Path traversal detected", str(err.exception))

    def test_068_sanitize_signing_path_logs_error(self):
        """_sanitize_signing_path returns None and logs on invalid path"""
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertIsNone(
                self.cahandler._sanitize_signing_path(
                    None, "Invalid signing certificate path: %s"
                )
            )
        self.assertIn(
            "ERROR:test_a2c:Invalid signing certificate path: Invalid file path",
            lcm.output,
        )

    def test_069_validated_signing_file_path_sanitize_failure(self):
        """_validated_signing_file_path returns None when sanitize fails"""
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertIsNone(
                self.cahandler._validated_signing_file_path(
                    "../secret",
                    "Invalid signing certificate path: %s",
                    "Signing certificate file not found: %s",
                )
            )
        self.assertIn(
            "ERROR:test_a2c:Invalid signing certificate path: Path traversal detected",
            lcm.output,
        )

    @patch(
        "acme2certifier.cahandlers.pkcs7_soap_ca_handler._validate_binary_path",
        side_effect=ValueError("Path traversal detected"),
    )
    @patch(
        "acme2certifier.cahandlers.pkcs7_soap_ca_handler._sanitize_config_file_path",
        return_value="/abs/path",
    )
    def test_070_validated_signing_file_path_validate_failure(
        self, _mock_sanitize, _mock_validate
    ):
        """_validated_signing_file_path logs non-missing validation errors"""
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertIsNone(
                self.cahandler._validated_signing_file_path(
                    "path",
                    "Invalid signing certificate path: %s",
                    "Signing certificate file not found: %s",
                )
            )
        self.assertIn(
            "ERROR:test_a2c:Invalid signing certificate path: Path traversal detected",
            lcm.output,
        )

    @patch("acme2certifier.cahandlers.pkcs7_soap_ca_handler.load_config")
    def test_071_config_load_ca_bundle_string_false(self, mock_load_cfg):
        """ca_bundle string 'False' disables TLS verify and warns"""
        mock_load_cfg.return_value = {"CAhandler": {"ca_bundle": "False"}}
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertFalse(self.cahandler.ca_bundle)
        self.assertIn(
            "WARNING:test_a2c:SOAP server certificate validation is disabled.",
            lcm.output,
        )

    @patch("acme2certifier.cahandlers.pkcs7_soap_ca_handler.load_config")
    def test_072_config_load_ca_bundle_string_true(self, mock_load_cfg):
        """ca_bundle string 'True' enables system trust without warning"""
        mock_load_cfg.return_value = {"CAhandler": {"ca_bundle": "True"}}
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertTrue(self.cahandler.ca_bundle)
        self.assertNotIn(
            "WARNING:test_a2c:SOAP server certificate validation is disabled.",
            lcm.output,
        )

    def test_073_issuer_first_response(self) -> None:
        """Return the requested certificate first even when PKCS#7 puts the CA first."""
        from test.issuer_first_fixture import issuer_first_fixture

        csr, token, bundle, raw = issuer_first_fixture()
        handler = self.cahandler
        handler.signing_script_dic = {"enabled": True}
        handler._pkcs7_sign_external = Mock(return_value=(None, b"signed"))
        handler._soaprequest_build = Mock(return_value="request")
        handler._soaprequest_send = Mock(return_value=(None, token))
        self.assertEqual((None, bundle, raw, None), handler.enroll(csr))
        other_csr = issuer_first_fixture()[0]
        self.assertEqual(
            ("Invalid SOAP certificate response", None, None, None),
            handler.enroll(other_csr),
        )
        handler._get_certificate = Mock(return_value=[])
        self.assertEqual(
            ("Invalid SOAP certificate response", None, None, None), handler.enroll(csr)
        )


if __name__ == "__main__":

    unittest.main()
