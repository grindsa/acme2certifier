#!/usr/bin/python
# -*- coding: utf-8 -*-
"""unittests for openxpki_ca_handler"""

# pylint: disable=C0415, R0904, W0212
import sys
import os
import unittest
from unittest.mock import patch, Mock, MagicMock
import requests
import base64
from OpenSSL import crypto
import configparser

sys.path.insert(0, ".")
sys.path.insert(1, "..")


class FakeDBStore(object):
    """face DBStore class needed for mocking"""

    # pylint: disable=W0107, R0903
    pass


class TestACMEHandler(unittest.TestCase):
    """test class for cgi_handler"""

    def setUp(self):
        """setup unittest"""
        models_mock = MagicMock()
        modules = {"acme2certifier.acme_srv.db_handler": models_mock}
        patch.dict("sys.modules", modules).start()
        import logging
        from acme2certifier.cahandlers.openxpki_ca_handler import CAhandler

        logging.basicConfig(level=logging.CRITICAL)
        self.logger = logging.getLogger("test_a2c")
        self.cahandler = CAhandler(False, self.logger)
        self.dir_path = os.path.dirname(os.path.realpath(__file__))

    def test_001_default(self):
        """default test which always passes"""
        self.assertEqual("foo", "foo")

    @patch("acme2certifier.cahandlers.openxpki_ca_handler.CAhandler._config_load")
    def test_002__enter__(self, mock_cfg):
        """test enter  called"""
        mock_cfg.return_value = True
        self.cahandler.__enter__()
        self.assertTrue(mock_cfg.called)

    @patch("acme2certifier.cahandlers.openxpki_ca_handler.CAhandler._config_load")
    def test_003__enter__(self, mock_cfg):
        """test enter api hosts defined"""
        mock_cfg.return_value = True
        self.cahandler.host = "host"
        self.cahandler.__enter__()
        self.assertFalse(mock_cfg.called)

    @patch("acme2certifier.cahandlers.openxpki_ca_handler.cert_pem2der")
    @patch("acme2certifier.cahandlers.openxpki_ca_handler.b64_encode")
    def test_004_cert_bundle_create(self, mock_enc, mock_p2d):
        """test _cert_bundle_create()"""
        response_dic = {}
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(
                ("Malformed response", None, None),
                self.cahandler._cert_bundle_create(response_dic),
            )
        self.assertFalse(mock_enc.called)
        self.assertFalse(mock_p2d.called)
        self.assertIn(
            "ERROR:test_a2c:Certificate bundle creation failed: malformed response from CA: {}",
            lcm.output,
        )

    @patch("acme2certifier.cahandlers.openxpki_ca_handler.cert_pem2der")
    @patch("acme2certifier.cahandlers.openxpki_ca_handler.b64_encode")
    def test_005_cert_bundle_create(self, mock_enc, mock_p2d):
        """test _cert_bundle_create()"""
        response_dic = {"data": {"certificate": "certificate", "chain": "chain"}}
        mock_enc.return_value = "mock_enc"
        self.assertEqual(
            (None, "certificate\nchain", "mock_enc"),
            self.cahandler._cert_bundle_create(response_dic),
        )
        self.assertTrue(mock_enc.called)
        self.assertTrue(mock_p2d.called)

    @patch("acme2certifier.cahandlers.openxpki_ca_handler.cert_pem2der")
    @patch("acme2certifier.cahandlers.openxpki_ca_handler.b64_encode")
    def test_006_cert_bundle_create(self, mock_enc, mock_p2d):
        """test _cert_bundle_create()"""
        response_dic = {"foo": "bar"}
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(
                ("Malformed response", None, None),
                self.cahandler._cert_bundle_create(response_dic),
            )
        self.assertFalse(mock_enc.called)
        self.assertFalse(mock_p2d.called)
        self.assertIn(
            "ERROR:test_a2c:Certificate bundle creation failed: malformed response from CA: {'foo': 'bar'}",
            lcm.output,
        )

    @patch("acme2certifier.cahandlers.openxpki_ca_handler.cert_pem2der")
    @patch("acme2certifier.cahandlers.openxpki_ca_handler.b64_encode")
    def test_007_cert_bundle_create(self, mock_enc, mock_p2d):
        """test _cert_bundle_create()"""
        response_dic = {"data": {"certificate": "certificate"}}
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(
                ("Malformed response", None, None),
                self.cahandler._cert_bundle_create(response_dic),
            )
        self.assertFalse(mock_enc.called)
        self.assertFalse(mock_p2d.called)
        self.assertIn(
            "ERROR:test_a2c:Certificate bundle creation failed: malformed response from CA: {'data': {'certificate': 'certificate'}}",
            lcm.output,
        )

    @patch("acme2certifier.cahandlers.openxpki_ca_handler.cert_pem2der")
    @patch("acme2certifier.cahandlers.openxpki_ca_handler.b64_encode")
    def test_008_cert_bundle_create(self, mock_enc, mock_p2d):
        """test _cert_bundle_create()"""
        response_dic = {"data": {"chain": "chain"}}
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(
                ("Malformed response", None, None),
                self.cahandler._cert_bundle_create(response_dic),
            )
        self.assertFalse(mock_enc.called)
        self.assertFalse(mock_p2d.called)
        self.assertIn(
            "ERROR:test_a2c:Certificate bundle creation failed: malformed response from CA: {'data': {'chain': 'chain'}}",
            lcm.output,
        )

    def test_009__config_server_load(self):
        """test _config_server_load()"""
        parser = configparser.ConfigParser()
        self.cahandler._config_server_load(parser)
        self.assertFalse(self.cahandler.host)
        self.assertEqual(5, self.cahandler.request_timeout)
        self.assertFalse(self.cahandler.endpoint_name)
        self.assertEqual("/rpc/", self.cahandler.rpc_path)

    def test_010__config_server_load(self):
        """test _config_server_load()"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"foo": "bar"}
        self.cahandler._config_server_load(parser)
        self.assertFalse(self.cahandler.host)
        self.assertEqual(5, self.cahandler.request_timeout)
        self.assertFalse(self.cahandler.endpoint_name)
        self.assertEqual("/rpc/", self.cahandler.rpc_path)

    def test_011__config_server_load(self):
        """test _config_server_load()"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"endpoint_name": "endpoint_name"}
        self.cahandler._config_server_load(parser)
        self.assertFalse(self.cahandler.host)
        self.assertEqual(5, self.cahandler.request_timeout)
        self.assertEqual("endpoint_name", self.cahandler.endpoint_name)
        self.assertEqual("/rpc/", self.cahandler.rpc_path)

    def test_012__config_server_load(self):
        """test _config_server_load()"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"host": "host"}
        self.cahandler._config_server_load(parser)
        self.assertEqual("host", self.cahandler.host)
        self.assertEqual(5, self.cahandler.request_timeout)
        self.assertFalse(self.cahandler.endpoint_name)
        self.assertEqual("/rpc/", self.cahandler.rpc_path)

    def test_013__config_server_load(self):
        """test _config_server_load()"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"rpc_path": "rpc_path"}
        self.cahandler._config_server_load(parser)
        self.assertFalse(self.cahandler.host)
        self.assertEqual(5, self.cahandler.request_timeout)
        self.assertFalse(self.cahandler.endpoint_name)
        self.assertEqual("rpc_path", self.cahandler.rpc_path)

    def test_014__config_ca_load(self):
        """test _config_server_load()"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"cert_profile_name": "cert_profile_name"}
        self.cahandler._config_ca_load(parser)
        self.assertTrue(self.cahandler.ca_bundle)
        self.assertEqual("cert_profile_name", self.cahandler.cert_profile_name)
        self.assertEqual(0, self.cahandler.polling_timeout)

    def test_015__config_server_load(self):
        """test _config_server_load()"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"request_timeout": 10}
        self.cahandler._config_server_load(parser)
        self.assertFalse(self.cahandler.host)
        self.assertEqual(10, self.cahandler.request_timeout)
        self.assertFalse(self.cahandler.endpoint_name)
        self.assertEqual("/rpc/", self.cahandler.rpc_path)

    def test_016__config_server_load(self):
        """test _config_server_load()"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"request_timeout": "20"}
        self.cahandler._config_server_load(parser)
        self.assertFalse(self.cahandler.host)
        self.assertEqual(20, self.cahandler.request_timeout)
        self.assertFalse(self.cahandler.endpoint_name)
        self.assertEqual("/rpc/", self.cahandler.rpc_path)

    def test_017__config_server_load(self):
        """test _config_server_load()"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"request_timeout": "aaa"}
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_server_load(parser)
        self.assertFalse(self.cahandler.host)
        self.assertIn(
            "ERROR:test_a2c:Failed to parse request_timeout parameter: invalid literal for int() with base 10: 'aaa'",
            lcm.output,
        )
        self.assertEqual(5, self.cahandler.request_timeout)
        self.assertFalse(self.cahandler.endpoint_name)
        self.assertEqual("/rpc/", self.cahandler.rpc_path)

    def test_018__config_ca_load(self):
        """test _config_server_load()"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"ca_bundle": False}
        self.cahandler._config_ca_load(parser)
        self.assertFalse(self.cahandler.ca_bundle)
        self.assertFalse(self.cahandler.cert_profile_name)
        self.assertEqual(0, self.cahandler.polling_timeout)

    def test_019__config_ca_load(self):
        """test _config_server_load()"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"ca_bundle": ""}
        self.cahandler._config_ca_load(parser)
        self.assertTrue(self.cahandler.ca_bundle)
        self.assertFalse(self.cahandler.cert_profile_name)
        self.assertEqual(0, self.cahandler.polling_timeout)

    def test_020__config_ca_load(self):
        """test _config_server_load()"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"ca_bundle": "ca_bundle"}
        self.cahandler._config_ca_load(parser)
        self.assertEqual("ca_bundle", self.cahandler.ca_bundle)
        self.assertFalse(self.cahandler.cert_profile_name)
        self.assertEqual(0, self.cahandler.polling_timeout)

    def test_021__config_ca_load(self):
        """test _config_server_load()"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"polling_timeout": 10}
        self.cahandler._config_ca_load(parser)
        self.assertEqual(10, self.cahandler.polling_timeout)
        self.assertTrue(self.cahandler.ca_bundle)
        self.assertFalse(self.cahandler.cert_profile_name)

    def test_022__config_ca_load(self):
        """test _config_server_load()"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"polling_timeout": "polling_timeout"}
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_ca_load(parser)
        self.assertIn(
            "ERROR:test_a2c:Failed to parse polling_timeout parameter: invalid literal for int() with base 10: 'polling_timeout'",
            lcm.output,
        )
        self.assertEqual(0, self.cahandler.polling_timeout)
        self.assertTrue(self.cahandler.ca_bundle)
        self.assertFalse(self.cahandler.cert_profile_name)

    def test_023__config_session_load(self):
        """test _config_server_load()"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"foo": "bar"}
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_session_load(parser)
        self.assertFalse(self.cahandler.client_cert)
        self.assertIn(
            'ERROR:test_a2c:Configuration error: missing "client_cert", "client_key", or "client_passphrase variable" in config file.',
            lcm.output,
        )

    @patch(
        "acme2certifier.cahandlers.openxpki_ca_handler.CAhandler._config_passphrase_load"
    )
    def test_024__config_session_load(self, mock_pass):
        """test _config_server_load()"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"client_cert": "client_cert", "client_key": "client_key"}
        self.cahandler._config_session_load(parser)
        self.assertEqual(("client_cert", "client_key"), self.cahandler.session.cert)
        self.assertFalse(mock_pass.called)

    @patch(
        "acme2certifier.cahandlers.openxpki_ca_handler.CAhandler._config_passphrase_load"
    )
    def test_025__config_session_load(self, mock_pass):
        """test _config_server_load()"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {
            "client_cert": "client_cert",
            "cert_passphrase": "cert_passphrase",
        }
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_session_load(parser)
        self.assertIn(
            'ERROR:test_a2c:Configuration error: missing "client_cert", "client_key", or "client_passphrase variable" in config file.',
            lcm.output,
        )
        self.assertTrue(mock_pass.called)

    @patch("requests.Session")
    @patch("acme2certifier.cahandlers.openxpki_ca_handler.Pkcs12Adapter")
    @patch(
        "acme2certifier.cahandlers.openxpki_ca_handler.CAhandler._config_passphrase_load"
    )
    def test_026__config_session_load(self, mock_pass, mock_req, mock_session):
        """test _config_server_load()"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {
            "client_cert": "client_cert",
            "cert_passphrase": "cert_passphrase",
        }
        mock_session.return_value.__enter__.return_value = Mock()
        self.cahandler.cert_passphrase = "cert_passphrase"
        self.cahandler._config_session_load(parser)
        self.assertTrue(mock_pass.called)
        self.assertTrue(mock_req.called)

    def test_027__config_passphrase_load(self):
        """test _config_passphrase_load()"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"foo": "bar"}
        self.cahandler._config_passphrase_load(parser)
        self.assertFalse(self.cahandler.cert_passphrase)

    def test_028__config_passphrase_load(self):
        """test _config_passphrase_load()"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"cert_passphrase": "cert_passphrase"}
        self.cahandler._config_passphrase_load(parser)
        self.assertEqual("cert_passphrase", self.cahandler.cert_passphrase)

    @patch.dict("os.environ", {"cert_passphrase_variable": "cert_passphrase_variable"})
    def test_029__config_passphrase_load(self):
        """test _config_passphrase_load()"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"cert_passphrase_variable": "cert_passphrase_variable"}
        self.cahandler._config_passphrase_load(parser)
        self.assertEqual("cert_passphrase_variable", self.cahandler.cert_passphrase)

    @patch.dict("os.environ", {"foo": "bar"})
    def test_030__config_passphrase_load(self):
        """test _config_passphrase_load()"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"cert_passphrase_variable": "cert_passphrase_variable"}
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_passphrase_load(parser)
        self.assertIn(
            "ERROR:test_a2c:Could not load cert_passphrase_variable:'cert_passphrase_variable'",
            lcm.output,
        )
        self.assertFalse(self.cahandler.cert_passphrase)

    @patch.dict("os.environ", {"cert_passphrase_variable": "cert_passphrase_variable"})
    def test_031__config_passphrase_load(self):
        """test _config_passphrase_load()"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {
            "cert_passphrase_variable": "cert_passphrase_variable",
            "cert_passphrase": "cert_passphrase",
        }
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_passphrase_load(parser)
        self.assertIn(
            "INFO:test_a2c:Overwrite cert_passphrase",
            lcm.output,
        )
        self.assertEqual("cert_passphrase", self.cahandler.cert_passphrase)

    @patch(
        "acme2certifier.cahandlers.openxpki_ca_handler.CAhandler._config_server_load"
    )
    @patch(
        "acme2certifier.cahandlers.openxpki_ca_handler.CAhandler._config_session_load"
    )
    @patch("acme2certifier.cahandlers.openxpki_ca_handler.load_config")
    def test_032_config_load(self, mock_load_cfg, mock_auth_load, mock_server_load):
        """load config"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"foo": "bar"}
        mock_load_cfg.return_value = parser
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertTrue(mock_auth_load.called)
        self.assertTrue(mock_server_load.called)
        self.assertIn(
            'ERROR:test_a2c:Configuration error: parameter "host" is missing in configuration file.',
            lcm.output,
        )
        self.assertIn(
            'ERROR:test_a2c:Configuration error: parameter "cert_profile_name" is missing in configuration file.',
            lcm.output,
        )
        self.assertIn(
            'ERROR:test_a2c:Configuration error: parameter "endpoint_name" is missing in configuration file.',
            lcm.output,
        )

    @patch("acme2certifier.cahandlers.openxpki_ca_handler.load_config")
    def test_033_config_load(self, mock_load_cfg):
        """load config"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"client_cert": "client_cert", "ca_bundle": False}
        mock_load_cfg.return_value = parser
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertIn(
            "ERROR:test_a2c:Client authentication requires ca_bundle to be enabled in configuration.",
            lcm.output,
        )

    @patch(
        "acme2certifier.cahandlers.openxpki_ca_handler.CAhandler._config_server_load"
    )
    @patch(
        "acme2certifier.cahandlers.openxpki_ca_handler.CAhandler._config_session_load"
    )
    @patch("acme2certifier.cahandlers.openxpki_ca_handler.load_config")
    def test_034_config_load(self, mock_load_cfg, mock_auth_load, mock_server_load):
        """load config"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"foo": "bar"}
        mock_load_cfg.return_value = parser
        self.cahandler.host = "host"
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertTrue(mock_auth_load.called)
        self.assertTrue(mock_server_load.called)
        self.assertIn(
            'ERROR:test_a2c:Configuration error: parameter "cert_profile_name" is missing in configuration file.',
            lcm.output,
            lcm.output,
        )
        self.assertIn(
            'ERROR:test_a2c:Configuration error: parameter "endpoint_name" is missing in configuration file.',
            lcm.output,
        )

    @patch(
        "acme2certifier.cahandlers.openxpki_ca_handler.CAhandler._config_server_load"
    )
    @patch(
        "acme2certifier.cahandlers.openxpki_ca_handler.CAhandler._config_session_load"
    )
    @patch("acme2certifier.cahandlers.openxpki_ca_handler.load_config")
    def test_035_config_load(self, mock_load_cfg, mock_auth_load, mock_server_load):
        """load config"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"foo": "bar"}
        mock_load_cfg.return_value = parser
        self.cahandler.cert_profile_name = "cert_profile_name"
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertTrue(mock_auth_load.called)
        self.assertTrue(mock_server_load.called)
        self.assertIn(
            'ERROR:test_a2c:Configuration error: parameter "host" is missing in configuration file.',
            lcm.output,
            lcm.output,
        )
        self.assertIn(
            'ERROR:test_a2c:Configuration error: parameter "endpoint_name" is missing in configuration file.',
            lcm.output,
        )

    @patch(
        "acme2certifier.cahandlers.openxpki_ca_handler.CAhandler._config_server_load"
    )
    @patch(
        "acme2certifier.cahandlers.openxpki_ca_handler.CAhandler._config_session_load"
    )
    @patch("acme2certifier.cahandlers.openxpki_ca_handler.load_config")
    def test_036_config_load(self, mock_load_cfg, mock_auth_load, mock_server_load):
        """load config"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"foo": "bar"}
        mock_load_cfg.return_value = parser
        self.cahandler.endpoint_name = "endpoint_name"
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertTrue(mock_auth_load.called)
        self.assertTrue(mock_server_load.called)
        self.assertIn(
            'ERROR:test_a2c:Configuration error: parameter "host" is missing in configuration file.',
            lcm.output,
        )
        self.assertIn(
            'ERROR:test_a2c:Configuration error: parameter "cert_profile_name" is missing in configuration file.',
            lcm.output,
        )

    def test_037_poll(self):
        """test polling"""
        self.assertEqual(
            ("Method not implemented.", None, None, "poll_identifier", False),
            self.cahandler.poll("cert_name", "poll_identifier", "csr"),
        )

    def test_038_trigger(self):
        """test polling"""
        self.assertEqual(
            ("Method not implemented.", None, None), self.cahandler.trigger("payload")
        )

    @patch.object(requests, "post")
    def test_039__rpc_post(self, mock_req):
        """test _api_post successful run"""
        mockresponse2 = Mock()
        mockresponse2.json = lambda: {"foo": "bar"}
        mockresponse = Mock()
        mockresponse.post.side_effect = [mockresponse2]
        self.cahandler.session = mockresponse
        self.cahandler.host = "host"
        self.assertEqual({"foo": "bar"}, self.cahandler._rpc_post("url", "data"))

    @patch("requests.post")
    def test_040__rpc_post(self, mock_post):
        """CAhandler.get_ca() returns an http error"""
        self.cahandler.host = "api_host"
        self.cahandler.request_retries = 0
        mockresponse = Mock()
        mockresponse.post.side_effect = [Exception("exc_api_post")]
        self.cahandler.session = mockresponse
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertFalse(self.cahandler._rpc_post("url", "data"))
        self.assertIn(
            "ERROR:test_a2c:RPC POST request failed: exc_api_post",
            lcm.output,
        )

    @patch("acme2certifier.cahandlers.openxpki_ca_handler.CAhandler._enroll")
    @patch("acme2certifier.cahandlers.openxpki_ca_handler.build_pem_file")
    @patch("acme2certifier.cahandlers.openxpki_ca_handler.b64_url_recode")
    def test_041_enroll(self, mock_recode, mock_pem, mock_enroll):
        """test ernoll"""
        csr = "csr"
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(
                ("Configuration error", None, None, None),
                self.cahandler.enroll(csr),
            )
        self.assertIn(
            "ERROR:test_a2c:Configuration error: host variable is missing",
            lcm.output,
        )
        self.assertFalse(mock_recode.called)
        self.assertFalse(mock_pem.called)
        self.assertFalse(mock_enroll.called)

    @patch("acme2certifier.cahandlers.openxpki_ca_handler.CAhandler._enroll")
    @patch("acme2certifier.cahandlers.openxpki_ca_handler.build_pem_file")
    @patch("acme2certifier.cahandlers.openxpki_ca_handler.b64_url_recode")
    def test_042_enroll(self, mock_recode, mock_pem, mock_enroll):
        """test ernoll"""
        csr = "csr"
        self.cahandler.host = "host"
        mock_recode.return_value = "mock_recode"
        mock_pem.return_value = "mock_pem"
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(
                ("Configuration error", None, None, None),
                self.cahandler.enroll(csr),
            )
        self.assertIn(
            "ERROR:test_a2c:Configuration error: client authentication is missing",
            lcm.output,
        )
        self.assertTrue(mock_recode.called)
        self.assertTrue(mock_pem.called)
        self.assertFalse(mock_enroll.called)

    @patch("acme2certifier.cahandlers.openxpki_ca_handler.CAhandler._enroll")
    @patch("acme2certifier.cahandlers.openxpki_ca_handler.build_pem_file")
    @patch("acme2certifier.cahandlers.openxpki_ca_handler.b64_url_recode")
    def test_043_enroll(self, mock_recode, mock_pem, mock_enroll):
        """test ernoll"""
        csr = "csr"
        self.cahandler.host = "host"
        self.cahandler.endpoint_name = "endpoint_name"
        self.cahandler.session = "session"
        mock_enroll.return_value = (
            "error",
            "cert_bundle",
            "cert_raw",
            "poll_indentifier",
        )
        self.assertEqual(
            ("error", "cert_bundle", "cert_raw", "poll_indentifier"),
            self.cahandler.enroll(csr),
        )
        self.assertTrue(mock_recode.called)
        self.assertTrue(mock_pem.called)
        self.assertTrue(mock_enroll.called)

    @patch(
        "acme2certifier.cahandlers.openxpki_ca_handler.CAhandler._cert_bundle_create"
    )
    @patch("acme2certifier.cahandlers.openxpki_ca_handler.CAhandler._rpc_post")
    def test_044__enroll(self, mock_post, mock_create):
        """test _enroll()"""
        mock_post.return_value = {"foo": "bar"}
        self.cahandler.endpoint_name = "endpoint_name"
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(
                ("Malformed response", None, None, None),
                self.cahandler._enroll({"foo": "bar"}),
            )
        self.assertIn(
            "ERROR:test_a2c:Malformed response from CA during enrollment: {'foo': 'bar'}",
            lcm.output,
        )
        self.assertFalse(mock_create.called)

    @patch(
        "acme2certifier.cahandlers.openxpki_ca_handler.CAhandler._cert_bundle_create"
    )
    @patch("acme2certifier.cahandlers.openxpki_ca_handler.CAhandler._rpc_post")
    def test_045__enroll(self, mock_post, mock_create):
        """test _enroll()"""
        mock_post.return_value = {
            "result": {
                "id": "id",
                "state": "pending",
                "data": {"transaction_id": "transaction_id"},
            }
        }
        self.cahandler.endpoint_name = "endpoint_name"
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(
                (None, None, None, "transaction_id"),
                self.cahandler._enroll({"foo": "bar"}),
            )
        self.assertIn(
            "INFO:test_a2c:Request pending. Transaction_id: transaction_id Workflow_id: id",
            lcm.output,
        )
        self.assertFalse(mock_create.called)

    @patch("acme2certifier.cahandlers.openxpki_ca_handler.enrollment_config_log")
    @patch(
        "acme2certifier.cahandlers.openxpki_ca_handler.CAhandler._cert_bundle_create"
    )
    @patch("acme2certifier.cahandlers.openxpki_ca_handler.CAhandler._rpc_post")
    def test_046__enroll(self, mock_post, mock_create, mock_log):
        """test _enroll()"""
        mock_post.return_value = {
            "result": {
                "id": "id",
                "state": "SUCCESS",
                "data": {"cert_identifier": "cert_identifier"},
            }
        }
        self.cahandler.endpoint_name = "endpoint_name"
        mock_create.return_value = ("error", "cert_bundle", "cert_raw")
        self.assertEqual(
            ("error", "cert_bundle", "cert_raw", None),
            self.cahandler._enroll({"foo": "bar"}),
        )
        self.assertTrue(mock_create.called)
        self.assertFalse(mock_log.called)

    @patch(
        "acme2certifier.cahandlers.openxpki_ca_handler.CAhandler._cert_bundle_create"
    )
    @patch("acme2certifier.cahandlers.openxpki_ca_handler.CAhandler._rpc_post")
    def test_047__enroll(self, mock_post, mock_create):
        """test _enroll()"""
        mock_post.side_effect = [
            {
                "result": {
                    "id": "id",
                    "state": "pending",
                    "data": {"transaction_id": "transaction_id"},
                }
            },
            {
                "result": {
                    "id": "id",
                    "state": "SUCCESS",
                    "data": {"transaction_id": "transaction_id"},
                }
            },
        ]
        self.cahandler.endpoint_name = "endpoint_name"
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(
                (None, None, None, "transaction_id"),
                self.cahandler._enroll({"foo": "bar"}),
            )
        self.assertIn(
            "INFO:test_a2c:Request pending. Transaction_id: transaction_id Workflow_id: id",
            lcm.output,
        )
        self.assertFalse(mock_create.called)

    @patch("time.sleep")
    @patch(
        "acme2certifier.cahandlers.openxpki_ca_handler.CAhandler._cert_bundle_create"
    )
    @patch("acme2certifier.cahandlers.openxpki_ca_handler.CAhandler._rpc_post")
    def test_048__enroll(self, mock_post, mock_create, mock_sleep):
        """test _enroll()"""
        mock_post.side_effect = [
            {
                "result": {
                    "id": "id",
                    "state": "pending",
                    "data": {"transaction_id": "transaction_id"},
                }
            },
            {
                "result": {
                    "id": "id",
                    "state": "SUCCESS",
                    "data": {"cert_identifier": "cert_identifier"},
                }
            },
        ]
        self.cahandler.endpoint_name = "endpoint_name"
        self.cahandler.polling_timeout = 60
        mock_sleep.return_value = Mock()
        mock_create.return_value = ("error", "cert_bundle", "cert_raw")
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(
                ("error", "cert_bundle", "cert_raw", None),
                self.cahandler._enroll({"foo": "bar"}),
            )
        self.assertIn(
            "INFO:test_a2c:Request pending. Transaction_id: transaction_id Workflow_id: id",
            lcm.output,
        )
        self.assertTrue(mock_create.called)

    @patch("acme2certifier.cahandlers.openxpki_ca_handler.enrollment_config_log")
    @patch(
        "acme2certifier.cahandlers.openxpki_ca_handler.CAhandler._cert_bundle_create"
    )
    @patch("acme2certifier.cahandlers.openxpki_ca_handler.CAhandler._rpc_post")
    def test_049__enroll(self, mock_post, mock_create, mock_log):
        """test _enroll()"""
        mock_post.return_value = {
            "result": {
                "id": "id",
                "state": "SUCCESS",
                "data": {"cert_identifier": "cert_identifier"},
            }
        }
        self.cahandler.endpoint_name = "endpoint_name"
        self.cahandler.enrollment_config_log = True
        mock_create.return_value = ("error", "cert_bundle", "cert_raw")
        self.assertEqual(
            ("error", "cert_bundle", "cert_raw", None),
            self.cahandler._enroll({"foo": "bar"}),
        )
        self.assertTrue(mock_create.called)
        self.assertTrue(mock_log.called)

    def test_050__cert_identifier_get(self):
        """test _cert_identifier_get()"""
        self.cahandler.endpoint_name = "endpoint_name"
        self.cahandler.dbstore.certificate_lookup.return_value = {
            "poll_identifier": "cert_identifier"
        }
        self.assertEqual(
            "cert_identifier", self.cahandler._cert_identifier_get("certcn")
        )

    def test_051__cert_identifier_get(self):
        """test _cert_identifier_get()"""
        self.cahandler.endpoint_name = "endpoint_name"
        self.cahandler.dbstore.certificate_lookup.return_value = {"poll_identifier": ""}
        self.assertFalse(self.cahandler._cert_identifier_get("certcn"))

    def test_052__cert_identifier_get(self):
        """test _cert_identifier_get()"""
        self.cahandler.endpoint_name = "endpoint_name"
        self.cahandler.dbstore.certificate_lookup.return_value = {
            "poll_identifier": None
        }
        self.assertFalse(self.cahandler._cert_identifier_get("certcn"))

    def test_053__cert_identifier_get(self):
        """test _cert_identifier_get()"""
        self.cahandler.endpoint_name = "endpoint_name"
        self.cahandler.dbstore.certificate_lookup.return_value = {"foo": "bar"}
        self.assertFalse(self.cahandler._cert_identifier_get("certcn"))

    def test_054__cert_identifier_get(self):
        """test _cert_identifier_get()"""
        self.cahandler.endpoint_name = "endpoint_name"
        self.cahandler.dbstore.certificate_lookup.return_value = {"poll_identifier": ""}
        self.assertFalse(self.cahandler._cert_identifier_get("certcn"))

    @patch("acme2certifier.cahandlers.openxpki_ca_handler.CAhandler._rpc_post")
    def test_055__revoke(self, mock_post):
        """test _revoke()"""
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(
                (
                    400,
                    "urn:ietf:params:acme:error:serverInternal",
                    "Configuration error",
                ),
                self.cahandler._revoke("cert_identifier", "rev_reason"),
            )
        self.assertIn(
            "WARNING:test_a2c:Certificate revoke failed: Configuration error host not configured",
            lcm.output,
        )
        self.assertFalse(mock_post.called)

    @patch("acme2certifier.cahandlers.openxpki_ca_handler.CAhandler._rpc_post")
    def test_056__revoke(self, mock_post):
        """test _revoke()"""
        self.cahandler.host = "host"
        self.cahandler.endpoint_name = "endpoint_name"
        mock_post.return_value = {"result": {"state": "failure"}}
        self.assertEqual(
            (400, "urn:ietf:params:acme:error:serverInternal", "Revocation failed"),
            self.cahandler._revoke("cert_identifier", "rev_reason"),
        )

    @patch("acme2certifier.cahandlers.openxpki_ca_handler.CAhandler._rpc_post")
    def test_057__revoke(self, mock_post):
        """test _revoke()"""
        self.cahandler.host = "host"
        self.cahandler.endpoint_name = "endpoint_name"
        mock_post.return_value = {"result": {"state": "success"}}
        self.assertEqual(
            (200, None, None), self.cahandler._revoke("cert_identifier", "rev_reason")
        )

    @patch("acme2certifier.cahandlers.openxpki_ca_handler.CAhandler._revoke")
    @patch(
        "acme2certifier.cahandlers.openxpki_ca_handler.CAhandler._cert_identifier_get"
    )
    def test_058_revoke(self, mock_certid, mock_revoke):
        """test revoke"""
        mock_certid.return_value = None
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(
                (400, "urn:ietf:params:acme:error:serverInternal", "Unknown status"),
                self.cahandler.revoke("cert", "reason", "date"),
            )
        self.assertIn(
            "WARNING:test_a2c:Certificate revoke failed: certificate identifier not found",
            lcm.output,
        )
        self.assertTrue(mock_certid.called)
        self.assertFalse(mock_revoke.called)

    @patch("acme2certifier.cahandlers.openxpki_ca_handler.eab_profile_revocation_check")
    @patch("acme2certifier.cahandlers.openxpki_ca_handler.CAhandler._revoke")
    @patch(
        "acme2certifier.cahandlers.openxpki_ca_handler.CAhandler._cert_identifier_get"
    )
    def test_059_revoke(self, mock_certid, mock_revoke, mock_eab):
        """test revoke"""
        mock_certid.return_value = "cert_identifier"
        mock_revoke.return_value = ("code", "error", "detail")
        self.assertEqual(
            ("code", "error", "detail"), self.cahandler.revoke("cert", "reason", "date")
        )
        self.assertTrue(mock_certid.called)
        self.assertTrue(mock_revoke.called)
        self.assertFalse(mock_eab.called)

    @patch("acme2certifier.cahandlers.openxpki_ca_handler.eab_profile_revocation_check")
    @patch("acme2certifier.cahandlers.openxpki_ca_handler.CAhandler._revoke")
    @patch(
        "acme2certifier.cahandlers.openxpki_ca_handler.CAhandler._cert_identifier_get"
    )
    def test_060_revoke(self, mock_certid, mock_revoke, mock_eab):
        """test revoke"""
        mock_certid.return_value = "cert_identifier"
        mock_revoke.return_value = ("code", "error", "detail")
        self.cahandler.eab_profiling = True
        self.assertEqual(
            ("code", "error", "detail"), self.cahandler.revoke("cert", "reason", "date")
        )
        self.assertTrue(mock_certid.called)
        self.assertTrue(mock_revoke.called)
        self.assertTrue(mock_eab.called)

    @patch("acme2certifier.cahandlers.openxpki_ca_handler.handler_config_check")
    def test_061_handler_check(self, mock_handler_check):
        """test handler_check"""
        mock_handler_check.return_value = "mock_handler_check"
        self.assertEqual("mock_handler_check", self.cahandler.handler_check())

    def test_062__config_server_load_invalid_request_retries(self):
        """test _config_server_load() with invalid request_retries"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"host": "host", "request_retries": "invalid"}
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_server_load(parser)
        self.assertIn(
            "ERROR:test_a2c:Failed to parse request_retries parameter: invalid literal for int() with base 10: 'invalid'",
            lcm.output,
        )

    def test_063__config_server_load_invalid_request_retry_backoff(self):
        """test _config_server_load() with invalid request_retry_backoff"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"host": "host", "request_retry_backoff": "invalid"}
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_server_load(parser)
        self.assertIn(
            "ERROR:test_a2c:Failed to parse request_retry_backoff parameter: could not convert string to float: 'invalid'",
            lcm.output,
        )

    @patch(
        "acme2certifier.cahandlers.openxpki_ca_handler.eab_profile_header_info_check"
    )
    @patch("acme2certifier.cahandlers.openxpki_ca_handler.CAhandler._enroll")
    @patch("acme2certifier.cahandlers.openxpki_ca_handler.build_pem_file")
    @patch("acme2certifier.cahandlers.openxpki_ca_handler.b64_url_recode")
    def test_064_enroll_csr_check_failed(
        self, mock_recode, mock_pem, mock_enroll, mock_eab
    ):
        """enroll logs WARNING when CSR/eab profile check fails"""
        self.cahandler.host = "host"
        self.cahandler.session = "session"
        mock_eab.return_value = "eab profile mismatch"
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(
                ("eab profile mismatch", None, None, None),
                self.cahandler.enroll("csr"),
            )
        self.assertIn(
            "WARNING:test_a2c:CSR check failed: eab profile mismatch",
            lcm.output,
        )
        self.assertFalse(mock_recode.called)
        self.assertFalse(mock_pem.called)
        self.assertFalse(mock_enroll.called)

    @patch(
        "acme2certifier.cahandlers.openxpki_ca_handler.eab_profile_header_info_check"
    )
    def test_065_enroll_rebuilds_session_from_profile(self, mock_eab):
        """enroll rebuilds the client-cert session from profile attributes"""

        def _apply_profile(_logger, cahandler, _csr, _field):
            cahandler.client_cert = "kid-cert"
            cahandler.client_key = "kid-key"
            return "stop"

        mock_eab.side_effect = _apply_profile
        self.cahandler.host = "https://openxpki.example"
        self.cahandler.eab_profiling = True
        self.cahandler.client_cert = "server-cert"
        self.cahandler.client_key = "server-key"
        self.assertEqual(("stop", None, None, None), self.cahandler.enroll("csr"))
        self.assertEqual(("kid-cert", "kid-key"), self.cahandler.session.cert)

    @patch(
        "acme2certifier.cahandlers.openxpki_ca_handler.CAhandler._cert_bundle_create"
    )
    @patch("acme2certifier.cahandlers.openxpki_ca_handler.CAhandler._rpc_post")
    def test_066__enroll(self, mock_post, mock_create):
        """test _enroll() - bundle creation error drops the poll_identifier"""
        mock_post.return_value = {
            "result": {
                "id": "id",
                "state": "SUCCESS",
                "data": {"cert_identifier": "cert_identifier"},
            }
        }
        self.cahandler.endpoint_name = "endpoint_name"
        mock_create.return_value = ("Malformed response", None, None)
        self.assertEqual(
            ("Malformed response", None, None, None),
            self.cahandler._enroll({"foo": "bar"}),
        )
        self.assertTrue(mock_create.called)

    @patch("time.sleep")
    @patch(
        "acme2certifier.cahandlers.openxpki_ca_handler.CAhandler._cert_bundle_create"
    )
    @patch("acme2certifier.cahandlers.openxpki_ca_handler.CAhandler._rpc_post")
    def test_067__enroll(self, mock_post, mock_create, mock_sleep):
        """test _enroll() - pending request refused later drops the poll_identifier"""
        mock_post.side_effect = [
            {
                "result": {
                    "id": "id",
                    "state": "PENDING",
                    "data": {"transaction_id": "transaction_id"},
                }
            },
            {"result": {"id": "id", "state": "FAILURE", "data": {}}},
        ]
        self.cahandler.endpoint_name = "endpoint_name"
        self.cahandler.polling_timeout = 60
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(
                ("Malformed response", None, None, None),
                self.cahandler._enroll({"foo": "bar"}),
            )
        self.assertIn(
            "INFO:test_a2c:Request pending. Transaction_id: transaction_id Workflow_id: id",
            lcm.output,
        )
        self.assertIn(
            "ERROR:test_a2c:Malformed response from CA during enrollment: {'result': {'id': 'id', 'state': 'FAILURE', 'data': {}}}",
            lcm.output,
        )
        self.assertTrue(mock_sleep.called)
        self.assertFalse(mock_create.called)

    @patch("time.sleep")
    @patch(
        "acme2certifier.cahandlers.openxpki_ca_handler.CAhandler._cert_bundle_create"
    )
    @patch("acme2certifier.cahandlers.openxpki_ca_handler.CAhandler._rpc_post")
    def test_068__enroll(self, mock_post, mock_create, mock_sleep):
        """test _enroll() - unreadable poll answer drops the poll_identifier"""
        mock_post.side_effect = [
            {
                "result": {
                    "id": "id",
                    "state": "PENDING",
                    "data": {"transaction_id": "transaction_id"},
                }
            },
            {},
        ]
        self.cahandler.endpoint_name = "endpoint_name"
        self.cahandler.polling_timeout = 60
        self.assertEqual(
            ("Malformed response", None, None, None),
            self.cahandler._enroll({"foo": "bar"}),
        )
        self.assertTrue(mock_sleep.called)
        self.assertFalse(mock_create.called)


if __name__ == "__main__":

    unittest.main()
