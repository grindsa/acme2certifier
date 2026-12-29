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


ORDER_RESPONSE = (200, {"orders": [{"id": 123, "certificate": {"id": 456}}]})


class TestACMEHandler(unittest.TestCase):
    """test class for cgi_handler"""

    def setUp(self):
        """setup unittest"""
        models_mock = MagicMock()
        modules = {"acme2certifier.acme_srv.db_handler": models_mock}
        patch.dict("sys.modules", modules).start()
        import logging
        from acme2certifier.cahandlers.digicert_ca_handler import CAhandler

        logging.basicConfig(level=logging.CRITICAL)
        self.logger = logging.getLogger("test_a2c")
        self.cahandler = CAhandler(False, self.logger)
        self.dir_path = os.path.dirname(os.path.realpath(__file__))

    def test_001_default(self):
        """default test which always passes"""
        self.assertEqual("foo", "foo")

    @patch("acme2certifier.cahandlers.digicert_ca_handler.CAhandler._config_load")
    def test_002__enter__(self, mock_cfg):
        """test enter  called"""
        mock_cfg.return_value = True
        self.cahandler.__enter__()
        self.assertTrue(mock_cfg.called)

    @patch("acme2certifier.cahandlers.digicert_ca_handler.CAhandler._config_load")
    def test_003__enter__(self, mock_cfg):
        """test enter api hosts defined"""
        mock_cfg.return_value = True
        self.cahandler.api_key = "api_key"
        self.cahandler.__enter__()
        self.assertFalse(mock_cfg.called)

    def test_004_poll(self):
        """test polling"""
        self.assertEqual(
            ("Method not implemented.", None, None, "poll_identifier", False),
            self.cahandler.poll("cert_name", "poll_identifier", "csr"),
        )

    def test_005_trigger(self):
        """test polling"""
        self.assertEqual(
            ("Method not implemented.", None, None), self.cahandler.trigger("payload")
        )

    @patch.object(requests, "post")
    def test_006__api_post(self, mock_req):
        """test _api_post()"""
        mockresponse = Mock()
        mockresponse.status_code = "status_code"
        mockresponse.json = lambda: {"foo": "bar"}
        mock_req.return_value = mockresponse
        self.assertEqual(
            ("status_code", {"foo": "bar"}), self.cahandler._api_post("url", "data")
        )

    @patch("requests.post")
    def test_007__api_post(self, mock_req):
        """test _api_post()"""
        mockresponse = Mock()
        mockresponse.status_code = "status_code"
        mockresponse.json = "aaaa"
        mock_req.return_value = mockresponse
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(
                ("status_code", "'str' object is not callable"),
                self.cahandler._api_post("url", "data"),
            )
        self.assertIn(
            "ERROR:test_a2c:Request_operation returned error during json parsing: 'str' object is not callable",
            lcm.output,
        )

    @patch("requests.post")
    def test_008__api_post(self, mock_req):
        """test _api_post()"""
        mockresponse = Mock()
        mockresponse.status_code = "status_code"
        mockresponse.text = None
        mock_req.return_value = mockresponse
        self.assertEqual(("status_code", None), self.cahandler._api_post("url", "data"))

    @patch("requests.post")
    def test_009__api_post(self, mock_req):
        """test _api_post(="""
        self.cahandler.api_host = "api_host"
        self.cahandler.auth = "auth"
        self.cahandler.request_retries = 0
        mock_req.side_effect = Exception("exc_api_post")
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(
                (500, "exc_api_post"), self.cahandler._api_post("url", "data")
            )
        self.assertIn(
            "ERROR:test_a2c:Request_operation returned error: exc_api_post", lcm.output
        )

    @patch.object(requests, "get")
    def test_010__api_get(self, mock_req):
        """test _api_get()"""
        mockresponse = Mock()
        mockresponse.status_code = "status_code"
        mockresponse.json = lambda: {"foo": "bar"}
        mock_req.return_value = mockresponse
        self.assertEqual(
            ("status_code", {"foo": "bar"}), self.cahandler._api_get("url")
        )

    @patch("requests.get")
    def test_011__api_get(self, mock_req):
        """test _api_get()"""
        mockresponse = Mock()
        mockresponse.status_code = "status_code"
        mockresponse.json = "aaaa"
        mock_req.return_value = mockresponse
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(
                ("status_code", "'str' object is not callable"),
                self.cahandler._api_get("url"),
            )
        self.assertIn(
            "ERROR:test_a2c:Request_operation returned error during json parsing: 'str' object is not callable",
            lcm.output,
        )

    @patch("requests.get")
    def test_012__api_get(self, mock_req):
        """test _api_get()"""
        self.cahandler.api_host = "api_host"
        self.cahandler.auth = "auth"
        self.cahandler.request_retries = 0
        mock_req.side_effect = Exception("exc_api_get")
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual((500, "exc_api_get"), self.cahandler._api_get("url"))
        self.assertIn(
            "ERROR:test_a2c:Request_operation returned error: exc_api_get", lcm.output
        )

    @patch.object(requests, "put")
    def test_013__api_put(self, mock_req):
        """test _api_put()"""
        mockresponse = Mock()
        mockresponse.status_code = "status_code"
        mockresponse.json = lambda: {"foo": "bar"}
        mock_req.return_value = mockresponse
        self.assertEqual(
            ("status_code", {"foo": "bar"}), self.cahandler._api_put("url", "data")
        )

    @patch("requests.put")
    def test_014__api_put(self, mock_req):
        """test _api_put()"""
        mockresponse = Mock()
        mockresponse.status_code = "status_code"
        mockresponse.json = "aaaa"
        mock_req.return_value = mockresponse
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(
                ("status_code", "'str' object is not callable"),
                self.cahandler._api_put("url", "data"),
            )
        self.assertIn(
            "ERROR:test_a2c:Request_operation returned error during json parsing: 'str' object is not callable",
            lcm.output,
        )

    @patch("requests.put")
    def test_015__api_put(self, mock_req):
        """test _api_put()"""
        mockresponse = Mock()
        mockresponse.status_code = "status_code"
        mockresponse.text = None
        mock_req.return_value = mockresponse
        self.assertEqual(("status_code", None), self.cahandler._api_put("url", "data"))

    @patch("requests.put")
    def test_016__api_put(self, mock_req):
        """test _api_put()"""
        self.cahandler.api_host = "api_host"
        self.cahandler.auth = "auth"
        self.cahandler.request_retries = 0
        mock_req.side_effect = Exception("exc_api_put")
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(
                (500, "exc_api_put"), self.cahandler._api_put("url", "data")
            )
        self.assertIn(
            "ERROR:test_a2c:Request_operation returned error: exc_api_put", lcm.output
        )

    def test_017__config_check(self):
        """test _config_check()"""
        self.cahandler.api_url = "api_url"
        self.assertEqual(
            "api_key parameter is missing in config file",
            self.cahandler._config_check(),
        )

    def test_018__config_check(self):
        """test _config_check()"""
        self.cahandler.api_url = "api_url"
        self.cahandler.api_key = "api_key"
        self.assertEqual(
            "organization_name parameter is missing in config file",
            self.cahandler._config_check(),
        )

    def test_019__config_check(self):
        """test _config_check()"""
        self.cahandler.api_url = "api_url"
        self.cahandler.api_key = "api_key"
        self.cahandler.organization_name = "organization_name"
        self.assertFalse(self.cahandler._config_check())

    @patch("acme2certifier.cahandlers.digicert_ca_handler.config_headerinfo_load")
    @patch("acme2certifier.cahandlers.digicert_ca_handler.config_eab_profile_load")
    @patch("acme2certifier.cahandlers.digicert_ca_handler.load_config")
    def test_020_config_load(self, mock_load, mock_eab, mock_hdl):
        """test _config_load()"""
        parser = configparser.ConfigParser()
        # parser['CAhandler'] = {'foo': 'bar'}
        mock_load.return_value = parser
        mock_eab.return_value = True, "eab"
        mock_hdl.return_value = "hdl"
        self.cahandler._config_load()
        self.assertTrue(mock_load.called)
        self.assertEqual(
            "https://www.digicert.com/services/v2/", self.cahandler.api_url
        )
        self.assertFalse(self.cahandler.api_key)
        self.assertEqual("ssl_basic", self.cahandler.cert_type)
        self.assertEqual("sha256", self.cahandler.signature_hash)
        self.assertEqual(1, self.cahandler.order_validity)
        self.assertEqual(10, self.cahandler.request_timeout)
        self.assertFalse(self.cahandler.organization_name)
        self.assertFalse(self.cahandler.organization_id)
        self.assertTrue(self.cahandler.eab_profiling)
        self.assertEqual("eab", self.cahandler.eab_handler)
        self.assertEqual("hdl", self.cahandler.header_info_field)

    @patch("acme2certifier.cahandlers.digicert_ca_handler.config_headerinfo_load")
    @patch("acme2certifier.cahandlers.digicert_ca_handler.config_eab_profile_load")
    @patch("acme2certifier.cahandlers.digicert_ca_handler.load_config")
    def test_021_config_load(self, mock_load, mock_eab, mock_hdl):
        """test _config_load()"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"api_url": "api_url"}
        mock_load.return_value = parser
        mock_eab.return_value = True, "eab"
        mock_hdl.return_value = "hdl"
        self.cahandler._config_load()
        self.assertTrue(mock_load.called)
        self.assertEqual("api_url", self.cahandler.api_url)
        self.assertFalse(self.cahandler.api_key)
        self.assertEqual("ssl_basic", self.cahandler.cert_type)
        self.assertEqual("sha256", self.cahandler.signature_hash)
        self.assertEqual(1, self.cahandler.order_validity)
        self.assertEqual(10, self.cahandler.request_timeout)
        self.assertFalse(self.cahandler.organization_name)
        self.assertFalse(self.cahandler.organization_id)
        self.assertTrue(self.cahandler.eab_profiling)
        self.assertEqual("eab", self.cahandler.eab_handler)
        self.assertEqual("hdl", self.cahandler.header_info_field)

    @patch("acme2certifier.cahandlers.digicert_ca_handler.config_headerinfo_load")
    @patch("acme2certifier.cahandlers.digicert_ca_handler.config_eab_profile_load")
    @patch("acme2certifier.cahandlers.digicert_ca_handler.load_config")
    def test_022_config_load(self, mock_load, mock_eab, mock_hdl):
        """test _config_load()"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"api_key": "api_key"}
        mock_load.return_value = parser
        mock_eab.return_value = True, "eab"
        mock_hdl.return_value = "hdl"
        self.cahandler._config_load()
        self.assertTrue(mock_load.called)
        self.assertEqual(
            "https://www.digicert.com/services/v2/", self.cahandler.api_url
        )
        self.assertEqual("api_key", self.cahandler.api_key)
        self.assertEqual("ssl_basic", self.cahandler.cert_type)
        self.assertEqual("sha256", self.cahandler.signature_hash)
        self.assertEqual(1, self.cahandler.order_validity)
        self.assertEqual(10, self.cahandler.request_timeout)
        self.assertFalse(self.cahandler.organization_name)
        self.assertFalse(self.cahandler.organization_id)
        self.assertTrue(self.cahandler.eab_profiling)
        self.assertEqual("eab", self.cahandler.eab_handler)
        self.assertEqual("hdl", self.cahandler.header_info_field)

    @patch("acme2certifier.cahandlers.digicert_ca_handler.config_headerinfo_load")
    @patch("acme2certifier.cahandlers.digicert_ca_handler.config_eab_profile_load")
    @patch("acme2certifier.cahandlers.digicert_ca_handler.load_config")
    def test_023_config_load(self, mock_load, mock_eab, mock_hdl):
        """test _config_load()"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"signature_hash": "signature_hash"}
        mock_load.return_value = parser
        mock_eab.return_value = True, "eab"
        mock_hdl.return_value = "hdl"
        self.cahandler._config_load()
        self.assertTrue(mock_load.called)
        self.assertEqual(
            "https://www.digicert.com/services/v2/", self.cahandler.api_url
        )
        self.assertFalse(self.cahandler.api_key)
        self.assertEqual("ssl_basic", self.cahandler.cert_type)
        self.assertEqual("signature_hash", self.cahandler.signature_hash)
        self.assertEqual(1, self.cahandler.order_validity)
        self.assertEqual(10, self.cahandler.request_timeout)
        self.assertFalse(self.cahandler.organization_name)
        self.assertFalse(self.cahandler.organization_id)
        self.assertTrue(self.cahandler.eab_profiling)
        self.assertEqual("eab", self.cahandler.eab_handler)
        self.assertEqual("hdl", self.cahandler.header_info_field)

    @patch("acme2certifier.cahandlers.digicert_ca_handler.config_headerinfo_load")
    @patch("acme2certifier.cahandlers.digicert_ca_handler.config_eab_profile_load")
    @patch("acme2certifier.cahandlers.digicert_ca_handler.load_config")
    def test_024_config_load(self, mock_load, mock_eab, mock_hdl):
        """test _config_load()"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"cert_type": "cert_type"}
        mock_load.return_value = parser
        mock_eab.return_value = True, "eab"
        mock_hdl.return_value = "hdl"
        self.cahandler._config_load()
        self.assertTrue(mock_load.called)
        self.assertEqual(
            "https://www.digicert.com/services/v2/", self.cahandler.api_url
        )
        self.assertFalse(self.cahandler.api_key)
        self.assertEqual("cert_type", self.cahandler.cert_type)
        self.assertEqual("sha256", self.cahandler.signature_hash)
        self.assertEqual(1, self.cahandler.order_validity)
        self.assertEqual(10, self.cahandler.request_timeout)
        self.assertFalse(self.cahandler.organization_name)
        self.assertFalse(self.cahandler.organization_id)
        self.assertTrue(self.cahandler.eab_profiling)
        self.assertEqual("eab", self.cahandler.eab_handler)
        self.assertEqual("hdl", self.cahandler.header_info_field)

    @patch("acme2certifier.cahandlers.digicert_ca_handler.config_headerinfo_load")
    @patch("acme2certifier.cahandlers.digicert_ca_handler.config_eab_profile_load")
    @patch("acme2certifier.cahandlers.digicert_ca_handler.load_config")
    def test_025_config_load(self, mock_load, mock_eab, mock_hdl):
        """test _config_load()"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"order_validity": "2"}
        mock_load.return_value = parser
        mock_eab.return_value = True, "eab"
        mock_hdl.return_value = "hdl"
        self.cahandler._config_load()
        self.assertTrue(mock_load.called)
        self.assertEqual(
            "https://www.digicert.com/services/v2/", self.cahandler.api_url
        )
        self.assertFalse(self.cahandler.api_key)
        self.assertEqual("ssl_basic", self.cahandler.cert_type)
        self.assertEqual("sha256", self.cahandler.signature_hash)
        self.assertEqual(2, self.cahandler.order_validity)
        self.assertEqual(10, self.cahandler.request_timeout)
        self.assertFalse(self.cahandler.organization_name)
        self.assertFalse(self.cahandler.organization_id)
        self.assertTrue(self.cahandler.eab_profiling)
        self.assertEqual("eab", self.cahandler.eab_handler)
        self.assertEqual("hdl", self.cahandler.header_info_field)

    @patch("acme2certifier.cahandlers.digicert_ca_handler.config_headerinfo_load")
    @patch("acme2certifier.cahandlers.digicert_ca_handler.config_eab_profile_load")
    @patch("acme2certifier.cahandlers.digicert_ca_handler.load_config")
    def test_026_config_load(self, mock_load, mock_eab, mock_hdl):
        """test _config_load()"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"order_validity": "aa"}
        mock_load.return_value = parser
        mock_eab.return_value = True, "eab"
        mock_hdl.return_value = "hdl"
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertIn(
            "ERROR:test_a2c:Failed to parse order_validity parameter: invalid literal for int() with base 10: 'aa'",
            lcm.output,
        )
        self.assertTrue(mock_load.called)
        self.assertEqual(
            "https://www.digicert.com/services/v2/", self.cahandler.api_url
        )
        self.assertFalse(self.cahandler.api_key)
        self.assertEqual("ssl_basic", self.cahandler.cert_type)
        self.assertEqual("sha256", self.cahandler.signature_hash)
        self.assertEqual(1, self.cahandler.order_validity)
        self.assertEqual(10, self.cahandler.request_timeout)
        self.assertFalse(self.cahandler.organization_name)
        self.assertFalse(self.cahandler.organization_id)
        self.assertTrue(self.cahandler.eab_profiling)
        self.assertEqual("eab", self.cahandler.eab_handler)
        self.assertEqual("hdl", self.cahandler.header_info_field)

    @patch("acme2certifier.cahandlers.digicert_ca_handler.config_headerinfo_load")
    @patch("acme2certifier.cahandlers.digicert_ca_handler.config_eab_profile_load")
    @patch("acme2certifier.cahandlers.digicert_ca_handler.load_config")
    def test_027_config_load(self, mock_load, mock_eab, mock_hdl):
        """test _config_load()"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"request_timeout": 20}
        mock_load.return_value = parser
        mock_eab.return_value = True, "eab"
        mock_hdl.return_value = "hdl"
        self.cahandler._config_load()
        self.assertTrue(mock_load.called)
        self.assertEqual(
            "https://www.digicert.com/services/v2/", self.cahandler.api_url
        )
        self.assertFalse(self.cahandler.api_key)
        self.assertEqual("ssl_basic", self.cahandler.cert_type)
        self.assertEqual("sha256", self.cahandler.signature_hash)
        self.assertEqual(1, self.cahandler.order_validity)
        self.assertEqual(20, self.cahandler.request_timeout)
        self.assertFalse(self.cahandler.organization_name)
        self.assertFalse(self.cahandler.organization_id)
        self.assertTrue(self.cahandler.eab_profiling)
        self.assertEqual("eab", self.cahandler.eab_handler)
        self.assertEqual("hdl", self.cahandler.header_info_field)

    @patch("acme2certifier.cahandlers.digicert_ca_handler.config_headerinfo_load")
    @patch("acme2certifier.cahandlers.digicert_ca_handler.config_eab_profile_load")
    @patch("acme2certifier.cahandlers.digicert_ca_handler.load_config")
    def test_028_config_load(self, mock_load, mock_eab, mock_hdl):
        """test _config_load()"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"request_timeout": "30"}
        mock_load.return_value = parser
        mock_eab.return_value = True, "eab"
        mock_hdl.return_value = "hdl"
        self.cahandler._config_load()
        self.assertTrue(mock_load.called)
        self.assertEqual(
            "https://www.digicert.com/services/v2/", self.cahandler.api_url
        )
        self.assertFalse(self.cahandler.api_key)
        self.assertEqual("ssl_basic", self.cahandler.cert_type)
        self.assertEqual("sha256", self.cahandler.signature_hash)
        self.assertEqual(1, self.cahandler.order_validity)
        self.assertEqual(30, self.cahandler.request_timeout)
        self.assertFalse(self.cahandler.organization_name)
        self.assertFalse(self.cahandler.organization_id)
        self.assertTrue(self.cahandler.eab_profiling)
        self.assertEqual("eab", self.cahandler.eab_handler)
        self.assertEqual("hdl", self.cahandler.header_info_field)

    @patch("acme2certifier.cahandlers.digicert_ca_handler.config_headerinfo_load")
    @patch("acme2certifier.cahandlers.digicert_ca_handler.config_eab_profile_load")
    @patch("acme2certifier.cahandlers.digicert_ca_handler.load_config")
    def test_029_config_load(self, mock_load, mock_eab, mock_hdl):
        """test _config_load()"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"request_timeout": "aa"}
        mock_load.return_value = parser
        mock_eab.return_value = True, "eab"
        mock_hdl.return_value = "hdl"
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertIn(
            "ERROR:test_a2c:Failed to parse request_timeout parameter: invalid literal for int() with base 10: 'aa'",
            lcm.output,
        )
        self.assertTrue(mock_load.called)
        self.assertEqual(
            "https://www.digicert.com/services/v2/", self.cahandler.api_url
        )
        self.assertFalse(self.cahandler.api_key)
        self.assertEqual("ssl_basic", self.cahandler.cert_type)
        self.assertEqual("sha256", self.cahandler.signature_hash)
        self.assertEqual(1, self.cahandler.order_validity)
        self.assertEqual(10, self.cahandler.request_timeout)
        self.assertFalse(self.cahandler.organization_name)
        self.assertFalse(self.cahandler.organization_id)
        self.assertTrue(self.cahandler.eab_profiling)
        self.assertEqual("eab", self.cahandler.eab_handler)
        self.assertEqual("hdl", self.cahandler.header_info_field)

    @patch("acme2certifier.cahandlers.digicert_ca_handler.config_headerinfo_load")
    @patch("acme2certifier.cahandlers.digicert_ca_handler.config_eab_profile_load")
    @patch("acme2certifier.cahandlers.digicert_ca_handler.load_config")
    def test_030_config_load(self, mock_load, mock_eab, mock_hdl):
        """test _config_load()"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"organization_name": "organization_name"}
        mock_load.return_value = parser
        mock_eab.return_value = True, "eab"
        mock_hdl.return_value = "hdl"
        self.cahandler._config_load()
        self.assertTrue(mock_load.called)
        self.assertEqual(
            "https://www.digicert.com/services/v2/", self.cahandler.api_url
        )
        self.assertFalse(self.cahandler.api_key)
        self.assertEqual("ssl_basic", self.cahandler.cert_type)
        self.assertEqual("sha256", self.cahandler.signature_hash)
        self.assertEqual(1, self.cahandler.order_validity)
        self.assertEqual(10, self.cahandler.request_timeout)
        self.assertEqual("organization_name", self.cahandler.organization_name)
        self.assertFalse(self.cahandler.organization_id)
        self.assertTrue(self.cahandler.eab_profiling)
        self.assertEqual("eab", self.cahandler.eab_handler)
        self.assertEqual("hdl", self.cahandler.header_info_field)

    @patch("acme2certifier.cahandlers.digicert_ca_handler.config_headerinfo_load")
    @patch("acme2certifier.cahandlers.digicert_ca_handler.config_eab_profile_load")
    @patch("acme2certifier.cahandlers.digicert_ca_handler.load_config")
    def test_031_config_load(self, mock_load, mock_eab, mock_hdl):
        """test _config_load()"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"organization_id": "organization_id"}
        mock_load.return_value = parser
        mock_eab.return_value = True, "eab"
        mock_hdl.return_value = "hdl"
        self.cahandler._config_load()
        self.assertTrue(mock_load.called)
        self.assertEqual(
            "https://www.digicert.com/services/v2/", self.cahandler.api_url
        )
        self.assertFalse(self.cahandler.api_key)
        self.assertEqual("ssl_basic", self.cahandler.cert_type)
        self.assertEqual("sha256", self.cahandler.signature_hash)
        self.assertEqual(1, self.cahandler.order_validity)
        self.assertEqual(10, self.cahandler.request_timeout)
        self.assertFalse(self.cahandler.organization_name)
        self.assertEqual("organization_id", self.cahandler.organization_id)
        self.assertTrue(self.cahandler.eab_profiling)
        self.assertEqual("eab", self.cahandler.eab_handler)
        self.assertEqual("hdl", self.cahandler.header_info_field)

    @patch("acme2certifier.cahandlers.digicert_ca_handler.config_headerinfo_load")
    @patch("acme2certifier.cahandlers.digicert_ca_handler.config_eab_profile_load")
    @patch("acme2certifier.cahandlers.digicert_ca_handler.load_config")
    def test_032_config_load(self, mock_load, mock_eab, mock_hdl):
        """test _config_load()"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"allowed_domainlist": '["foo", "bar"]'}
        mock_load.return_value = parser
        mock_eab.return_value = True, "eab"
        mock_hdl.return_value = "hdl"
        self.cahandler._config_load()
        self.assertTrue(mock_load.called)
        self.assertEqual(
            "https://www.digicert.com/services/v2/", self.cahandler.api_url
        )
        self.assertFalse(self.cahandler.api_key)
        self.assertEqual("ssl_basic", self.cahandler.cert_type)
        self.assertEqual("sha256", self.cahandler.signature_hash)
        self.assertEqual(1, self.cahandler.order_validity)
        self.assertEqual(10, self.cahandler.request_timeout)
        self.assertFalse(self.cahandler.organization_name)
        self.assertFalse(self.cahandler.organization_id)
        self.assertTrue(self.cahandler.eab_profiling)
        self.assertEqual("eab", self.cahandler.eab_handler)
        self.assertEqual("hdl", self.cahandler.header_info_field)

    @patch("acme2certifier.cahandlers.digicert_ca_handler.config_headerinfo_load")
    @patch("acme2certifier.cahandlers.digicert_ca_handler.config_eab_profile_load")
    @patch("acme2certifier.cahandlers.digicert_ca_handler.load_config")
    def test_033_config_load(self, mock_load, mock_eab, mock_hdl):
        """test _config_load()"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"allowed_domainlist": '["foo"]'}
        mock_load.return_value = parser
        mock_eab.return_value = True, "eab"
        mock_hdl.return_value = "hdl"
        self.cahandler._config_load()
        self.assertTrue(mock_load.called)
        self.assertEqual(
            "https://www.digicert.com/services/v2/", self.cahandler.api_url
        )
        self.assertFalse(self.cahandler.api_key)
        self.assertEqual("ssl_basic", self.cahandler.cert_type)
        self.assertEqual("sha256", self.cahandler.signature_hash)
        self.assertEqual(1, self.cahandler.order_validity)
        self.assertEqual(10, self.cahandler.request_timeout)
        self.assertFalse(self.cahandler.organization_name)
        self.assertFalse(self.cahandler.organization_id)
        self.assertTrue(self.cahandler.eab_profiling)
        self.assertEqual("eab", self.cahandler.eab_handler)
        self.assertEqual("hdl", self.cahandler.header_info_field)

    @patch("acme2certifier.cahandlers.digicert_ca_handler.config_headerinfo_load")
    @patch("acme2certifier.cahandlers.digicert_ca_handler.config_eab_profile_load")
    @patch("acme2certifier.cahandlers.digicert_ca_handler.load_config")
    def test_034_config_load(self, mock_load, mock_eab, mock_hdl):
        """test _config_load()"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"allowed_domainlist": "foo"}
        mock_load.return_value = parser
        mock_eab.return_value = True, "eab"
        mock_hdl.return_value = "hdl"
        self.cahandler._config_load()
        self.assertTrue(mock_load.called)
        self.assertEqual(
            "https://www.digicert.com/services/v2/", self.cahandler.api_url
        )
        self.assertFalse(self.cahandler.api_key)
        self.assertEqual("ssl_basic", self.cahandler.cert_type)
        self.assertEqual("sha256", self.cahandler.signature_hash)
        self.assertEqual(1, self.cahandler.order_validity)
        self.assertEqual(10, self.cahandler.request_timeout)
        self.assertFalse(self.cahandler.organization_name)
        self.assertFalse(self.cahandler.organization_id)
        self.assertTrue(self.cahandler.eab_profiling)
        self.assertEqual("eab", self.cahandler.eab_handler)
        self.assertEqual("hdl", self.cahandler.header_info_field)

    @patch(
        "acme2certifier.cahandlers.digicert_ca_handler.CAhandler._organiation_id_get"
    )
    @patch("acme2certifier.cahandlers.digicert_ca_handler.CAhandler._api_post")
    def test_035_order_send(self, mock_post, mock_orgid):
        """test _order_send()"""
        mock_post.return_value = ("code", "content")
        self.cahandler.organization_id = "organization_id"
        self.assertEqual(("code", "content"), self.cahandler._order_send("csr", "cn"))
        self.assertFalse(mock_orgid.called)
        data_dic = mock_post.call_args[0][1]
        self.assertNotIn("dns_names", data_dic["certificate"])

    @patch(
        "acme2certifier.cahandlers.digicert_ca_handler.CAhandler._organiation_id_get"
    )
    @patch("acme2certifier.cahandlers.digicert_ca_handler.CAhandler._api_post")
    def test_036_order_send_dns_names(self, mock_post, mock_orgid):
        """test _order_send() posts DNS SANs as certificate.dns_names"""
        mock_post.return_value = ("code", "content")
        self.cahandler.organization_id = "organization_id"
        self.assertEqual(
            ("code", "content"),
            self.cahandler._order_send(
                "csr",
                "cn",
                ["DNS:foo.example", "DNS:bar.example", "IP:1.2.3.4", "EMAIL:a@b.c"],
            ),
        )
        self.assertFalse(mock_orgid.called)
        data_dic = mock_post.call_args[0][1]
        self.assertEqual(
            ["foo.example", "bar.example"], data_dic["certificate"]["dns_names"]
        )

    @patch(
        "acme2certifier.cahandlers.digicert_ca_handler.CAhandler._organiation_id_get"
    )
    @patch("acme2certifier.cahandlers.digicert_ca_handler.CAhandler._api_post")
    def test_037_order_send(self, mock_post, mock_orgid):
        """test _order_send()"""
        mock_post.return_value = ("code", "content")
        self.assertEqual(
            (500, "organisation_id is missing"), self.cahandler._order_send("csr", "cn")
        )
        self.assertFalse(mock_orgid.called)

    @patch(
        "acme2certifier.cahandlers.digicert_ca_handler.CAhandler._organiation_id_get"
    )
    @patch("acme2certifier.cahandlers.digicert_ca_handler.CAhandler._api_post")
    def test_038_order_send(self, mock_post, mock_orgid):
        """test _order_send()"""
        mock_post.return_value = ("code", "content")
        self.cahandler.eab_profiling = True
        self.cahandler.api_key = "api_key"
        self.cahandler.organization_name = "organization_name"
        self.cahandler.organization_id = "organization_id"
        self.assertEqual(("code", "content"), self.cahandler._order_send("csr", "cn"))
        self.assertFalse(mock_orgid.called)
        data_dic = mock_post.call_args[0][1]
        self.assertEqual("organization_id", data_dic["organization"]["id"])

    @patch(
        "acme2certifier.cahandlers.digicert_ca_handler.CAhandler._organiation_id_get"
    )
    @patch("acme2certifier.cahandlers.digicert_ca_handler.CAhandler._api_post")
    def test_039_order_send(self, mock_post, mock_orgid):
        """test _order_send()"""
        mock_post.return_value = ("code", "content")
        self.cahandler.eab_profiling = True
        self.cahandler.api_key = "api_key"
        self.cahandler.organization_name = "organization_name"
        self.cahandler.organization_id = None
        mock_orgid.return_value = 1
        self.assertEqual(("code", "content"), self.cahandler._order_send("csr", "cn"))
        self.assertTrue(mock_orgid.called)

    @patch(
        "acme2certifier.cahandlers.digicert_ca_handler.CAhandler._organiation_id_get"
    )
    @patch("acme2certifier.cahandlers.digicert_ca_handler.CAhandler._api_post")
    def test_040_order_send(self, mock_post, mock_orgid):
        """test _order_send()"""
        mock_post.return_value = ("code", "content")
        self.cahandler.api_key = "api_key"
        self.cahandler.organization_name = "organization_name"
        self.cahandler.organization_id = None
        mock_orgid.return_value = 1
        self.assertEqual(("code", "content"), self.cahandler._order_send("csr", "cn"))
        self.assertTrue(mock_orgid.called)

    @patch(
        "acme2certifier.cahandlers.digicert_ca_handler.CAhandler._organiation_id_get"
    )
    @patch("acme2certifier.cahandlers.digicert_ca_handler.CAhandler._api_post")
    def test_041_order_send(self, mock_post, mock_orgid):
        """test _order_send()"""
        mock_post.return_value = ("code", "content")
        self.cahandler.api_key = "api_key"
        self.cahandler.organization_name = None
        self.cahandler.organization_id = None
        mock_orgid.return_value = 1
        self.assertEqual(
            (500, "organisation_id is missing"), self.cahandler._order_send("csr", "cn")
        )
        self.assertFalse(mock_orgid.called)

    @patch("acme2certifier.cahandlers.digicert_ca_handler.enrollment_config_log")
    @patch(
        "acme2certifier.cahandlers.digicert_ca_handler.CAhandler._organiation_id_get"
    )
    @patch("acme2certifier.cahandlers.digicert_ca_handler.CAhandler._api_post")
    def test_042_order_send(self, mock_post, mock_orgid, mock_ecl):
        """test _order_send()"""
        mock_post.return_value = ("code", "content")
        self.cahandler.api_key = None
        self.cahandler.organization_name = "organization_name"
        self.cahandler.organization_id = None
        mock_orgid.return_value = 1
        self.assertEqual(
            (500, "organisation_id is missing"), self.cahandler._order_send("csr", "cn")
        )
        self.assertFalse(mock_orgid.called)
        self.assertFalse(mock_ecl.called)

    @patch("acme2certifier.cahandlers.digicert_ca_handler.enrollment_config_log")
    @patch(
        "acme2certifier.cahandlers.digicert_ca_handler.CAhandler._organiation_id_get"
    )
    @patch("acme2certifier.cahandlers.digicert_ca_handler.CAhandler._api_post")
    def test_043_order_send(self, mock_post, mock_orgid, mock_ecl):
        """test _order_send()"""
        mock_post.return_value = ("code", "content")
        self.cahandler.api_key = None
        self.cahandler.organization_name = "organization_name"
        self.cahandler.organization_id = None
        self.cahandler.enrollment_config_log = True
        mock_orgid.return_value = 1
        self.assertEqual(
            (500, "organisation_id is missing"), self.cahandler._order_send("csr", "cn")
        )
        self.assertFalse(mock_orgid.called)
        self.assertTrue(mock_ecl.called)

    @patch("acme2certifier.cahandlers.digicert_ca_handler.cert_pem2der")
    @patch("acme2certifier.cahandlers.digicert_ca_handler.b64_encode")
    def test_044_order_response_parse(self, mock_b64, mock_pem2der):
        """test _order_parse()"""
        content_dic = {
            "id": "id",
            "certificate_chain": [{"pem": "pem1"}, {"pem": "pem2"}, {"pem": "pem3"}],
        }
        mock_b64.return_value = "b64"
        self.assertEqual(
            ("pem1\npem2\npem3\n", "b64", "id"),
            self.cahandler._order_response_parse(content_dic),
        )

    @patch("acme2certifier.cahandlers.digicert_ca_handler.cert_pem2der")
    @patch("acme2certifier.cahandlers.digicert_ca_handler.b64_encode")
    def test_045_order_response_parse(self, mock_b64, mock_pem2der):
        """test _order_parse()"""
        content_dic = {
            "id": "id",
            "cert_chain": [{"pem": "pem1"}, {"pem": "pem2"}, {"pem": "pem3"}],
        }
        mock_b64.return_value = "b64"
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(
                (None, None, None), self.cahandler._order_response_parse(content_dic)
            )
        self.assertIn(
            "ERROR:test_a2c:Order response parsing failed: no certificate_chain in response",
            lcm.output,
        )

    @patch("acme2certifier.cahandlers.digicert_ca_handler.cert_pem2der")
    @patch("acme2certifier.cahandlers.digicert_ca_handler.b64_encode")
    def test_046_order_response_parse(self, mock_b64, mock_pem2der):
        """test _order_parse()"""
        content_dic = {
            "id": "id",
            "certificate_chain": [{"pem": "pem1"}, {"_pem": "pem2"}, {"pem": "pem3"}],
        }
        mock_b64.return_value = "b64"
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(
                ("pem1\npem3\n", "b64", "id"),
                self.cahandler._order_response_parse(content_dic),
            )
        self.assertIn(
            "ERROR:test_a2c:Order response parsing failed: no pem in certificate_chain",
            lcm.output,
        )

    @patch("acme2certifier.cahandlers.digicert_ca_handler.cert_pem2der")
    @patch("acme2certifier.cahandlers.digicert_ca_handler.b64_encode")
    def test_047_order_response_parse(self, mock_b64, mock_pem2der):
        """test _order_parse()"""
        content_dic = {
            "_id": "id",
            "certificate_chain": [{"pem": "pem1"}, {"pem": "pem2"}, {"pem": "pem3"}],
        }
        mock_b64.return_value = "b64"
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(
                ("pem1\npem2\npem3\n", "b64", None),
                self.cahandler._order_response_parse(content_dic),
            )
        self.assertIn(
            "ERROR:test_a2c:Polling_identifier generation failed: no id in response",
            lcm.output,
        )

    @patch("acme2certifier.cahandlers.digicert_ca_handler.CAhandler._api_get")
    def test_048_organiation_id_get(self, mock_get):
        """test _organiation_id_get()"""
        mock_get.return_value = (500, {"id": "id"})
        self.cahandler.organization_name = "organization_name"
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._organiation_id_get()
        self.assertIn("ERROR:test_a2c:Could not get organization id.", lcm.output)
        self.assertFalse(self.cahandler.organization_id)

    @patch("acme2certifier.cahandlers.digicert_ca_handler.CAhandler._api_get")
    def test_049_organiation_id_get(self, mock_get):
        """test _organiation_id_get()"""
        mock_get.return_value = (
            200,
            {
                "organizations": [
                    {"name": "name1", "id": "id1"},
                    {"name": "name2", "id": "id2"},
                    {"name": "name3", "id": "id3"},
                ]
            },
        )
        self.cahandler.organization_name = "name1"
        self.assertEqual("id1", self.cahandler._organiation_id_get())

    @patch("acme2certifier.cahandlers.digicert_ca_handler.CAhandler._api_get")
    def test_050_organiation_id_get(self, mock_get):
        """test _organiation_id_get()"""
        mock_get.return_value = (
            200,
            {
                "organizations": [
                    {"name": "name1", "id": "id1"},
                    {"name": "name2", "id": "id2"},
                    {"name": "name3", "id": "id3"},
                ]
            },
        )
        self.cahandler.organization_name = "name2"
        self.assertEqual("id2", self.cahandler._organiation_id_get())

    @patch(
        "acme2certifier.cahandlers.digicert_ca_handler.eab_profile_header_info_check"
    )
    def test_051_csr_check(self, mock_ehichk):
        """test _csr_check()"""
        mock_ehichk.return_value = "mock_hichk"
        self.assertEqual("mock_hichk", self.cahandler._csr_check("csr"))

    @patch(
        "acme2certifier.cahandlers.digicert_ca_handler.eab_profile_header_info_check"
    )
    def test_052_csr_check(self, mock_ehichk):
        """test _csr_check()"""
        mock_ehichk.return_value = False
        self.assertFalse(self.cahandler._csr_check("csr"))

    @patch(
        "acme2certifier.cahandlers.digicert_ca_handler.CAhandler._order_response_parse"
    )
    @patch("acme2certifier.cahandlers.digicert_ca_handler.CAhandler._order_send")
    @patch("acme2certifier.cahandlers.digicert_ca_handler.csr_cn_lookup")
    @patch("acme2certifier.cahandlers.digicert_ca_handler.CAhandler._csr_check")
    @patch("acme2certifier.cahandlers.digicert_ca_handler.CAhandler._config_check")
    def test_053_enroll(
        self, mock_cfgchk, mock_csrchk, mock_cnget, mock_ordersend, mock_orderparse
    ):
        """test enroll()"""
        mock_cfgchk.return_value = "mock_cfgchk"
        mock_csrchk.return_value = "mock_csrchk"
        mock_cnget.return_value = "cn"
        mock_ordersend.return_value = ("code", "content")
        mock_orderparse.return_value = ("pem", "b64", "id")
        self.assertEqual(
            ("mock_cfgchk", None, None, None), self.cahandler.enroll("csr")
        )
        self.assertTrue(mock_cfgchk.called)
        self.assertFalse(mock_csrchk.called)
        self.assertFalse(mock_cnget.called)
        self.assertFalse(mock_ordersend.called)
        self.assertFalse(mock_orderparse.called)

    @patch(
        "acme2certifier.cahandlers.digicert_ca_handler.CAhandler._order_response_parse"
    )
    @patch("acme2certifier.cahandlers.digicert_ca_handler.CAhandler._order_send")
    @patch("acme2certifier.cahandlers.digicert_ca_handler.csr_cn_lookup")
    @patch("acme2certifier.cahandlers.digicert_ca_handler.CAhandler._csr_check")
    @patch("acme2certifier.cahandlers.digicert_ca_handler.CAhandler._config_check")
    def test_054_enroll(
        self, mock_cfgchk, mock_csrchk, mock_cnget, mock_ordersend, mock_orderparse
    ):
        """test enroll()"""
        mock_cfgchk.return_value = False
        mock_csrchk.return_value = "mock_csrchk"
        mock_cnget.return_value = "cn"
        mock_ordersend.return_value = ("code", "content")
        mock_orderparse.return_value = ("pem", "b64", "id")
        self.assertEqual(
            ("mock_csrchk", None, None, None), self.cahandler.enroll("csr")
        )
        self.assertTrue(mock_cfgchk.called)
        self.assertTrue(mock_csrchk.called)
        self.assertFalse(mock_cnget.called)
        self.assertFalse(mock_ordersend.called)
        self.assertFalse(mock_orderparse.called)

    @patch(
        "acme2certifier.cahandlers.digicert_ca_handler.CAhandler._order_response_parse"
    )
    @patch("acme2certifier.cahandlers.digicert_ca_handler.CAhandler._order_send")
    @patch("acme2certifier.cahandlers.digicert_ca_handler.csr_san_get")
    @patch("acme2certifier.cahandlers.digicert_ca_handler.csr_cn_lookup")
    @patch("acme2certifier.cahandlers.digicert_ca_handler.CAhandler._csr_check")
    @patch("acme2certifier.cahandlers.digicert_ca_handler.CAhandler._config_check")
    def test_055_enroll(
        self,
        mock_cfgchk,
        mock_csrchk,
        mock_cnget,
        mock_sanget,
        mock_ordersend,
        mock_orderparse,
    ):
        """test enroll()"""
        mock_cfgchk.return_value = False
        mock_csrchk.return_value = False
        mock_cnget.return_value = "cn"
        mock_sanget.return_value = ["DNS:foo.example"]
        mock_ordersend.return_value = ("code", "content")
        mock_orderparse.return_value = ("pem", "b64", "id")
        self.assertEqual(
            ("Error during order creation: code - content", None, None, None),
            self.cahandler.enroll("csr"),
        )
        self.assertTrue(mock_cfgchk.called)
        self.assertTrue(mock_csrchk.called)
        self.assertTrue(mock_cnget.called)
        self.assertTrue(mock_sanget.called)
        mock_ordersend.assert_called_with("csr", "cn", ["DNS:foo.example"])
        self.assertFalse(mock_orderparse.called)

    @patch(
        "acme2certifier.cahandlers.digicert_ca_handler.CAhandler._order_response_parse"
    )
    @patch("acme2certifier.cahandlers.digicert_ca_handler.CAhandler._order_send")
    @patch("acme2certifier.cahandlers.digicert_ca_handler.csr_san_get")
    @patch("acme2certifier.cahandlers.digicert_ca_handler.csr_cn_lookup")
    @patch("acme2certifier.cahandlers.digicert_ca_handler.CAhandler._csr_check")
    @patch("acme2certifier.cahandlers.digicert_ca_handler.CAhandler._config_check")
    def test_056_enroll(
        self,
        mock_cfgchk,
        mock_csrchk,
        mock_cnget,
        mock_sanget,
        mock_ordersend,
        mock_orderparse,
    ):
        """test enroll()"""
        mock_cfgchk.return_value = False
        mock_csrchk.return_value = False
        mock_cnget.return_value = "cn"
        mock_sanget.return_value = ["DNS:foo.example"]
        mock_ordersend.return_value = (
            "code",
            {"errors": [{"code": "code", "message": "content"}]},
        )
        mock_orderparse.return_value = ("pem", "b64", "id")
        self.assertEqual(
            (
                "Error during order creation: code - [{'code': 'code', 'message': 'content'}]",
                None,
                None,
                None,
            ),
            self.cahandler.enroll("csr"),
        )
        self.assertTrue(mock_cfgchk.called)
        self.assertTrue(mock_csrchk.called)
        self.assertTrue(mock_cnget.called)
        self.assertTrue(mock_sanget.called)
        mock_ordersend.assert_called_with("csr", "cn", ["DNS:foo.example"])
        self.assertFalse(mock_orderparse.called)

    @patch(
        "acme2certifier.cahandlers.digicert_ca_handler.CAhandler._order_response_parse"
    )
    @patch("acme2certifier.cahandlers.digicert_ca_handler.CAhandler._order_send")
    @patch("acme2certifier.cahandlers.digicert_ca_handler.csr_san_get")
    @patch("acme2certifier.cahandlers.digicert_ca_handler.csr_cn_lookup")
    @patch("acme2certifier.cahandlers.digicert_ca_handler.CAhandler._csr_check")
    @patch("acme2certifier.cahandlers.digicert_ca_handler.CAhandler._config_check")
    def test_057_enroll(
        self,
        mock_cfgchk,
        mock_csrchk,
        mock_cnget,
        mock_sanget,
        mock_ordersend,
        mock_orderparse,
    ):
        """test enroll()"""
        mock_cfgchk.return_value = False
        mock_csrchk.return_value = False
        mock_cnget.return_value = "cn"
        mock_sanget.return_value = ["DNS:foo.example", "DNS:bar.example"]
        mock_ordersend.return_value = (200, "content")
        mock_orderparse.return_value = ("pem", "b64", "id")
        self.assertEqual((False, "pem", "b64", "id"), self.cahandler.enroll("csr"))
        self.assertTrue(mock_cfgchk.called)
        self.assertTrue(mock_csrchk.called)
        self.assertTrue(mock_cnget.called)
        self.assertTrue(mock_sanget.called)
        mock_ordersend.assert_called_with(
            "csr", "cn", ["DNS:foo.example", "DNS:bar.example"]
        )
        self.assertTrue(mock_orderparse.called)

    @patch("acme2certifier.cahandlers.digicert_ca_handler.CAhandler._config_check")
    @patch("acme2certifier.cahandlers.digicert_ca_handler.CAhandler._api_put")
    @patch("acme2certifier.cahandlers.digicert_ca_handler.CAhandler._api_get")
    @patch(
        "acme2certifier.cahandlers.digicert_ca_handler.cert_raw_equal",
        return_value=True,
    )
    @patch("acme2certifier.cahandlers.digicert_ca_handler.cert_serial_get")
    def test_058_revoke(self, mock_serial, mock_equal, mock_get, mock_put, mock_cfgchk):
        """test revoke()"""
        mock_serial.return_value = "serial"
        mock_get.side_effect = [ORDER_RESPONSE, (200, "held")]
        mock_put.return_value = ("code", "content")
        self.assertEqual(("code", None, "content"), self.cahandler.revoke("cert"))
        self.assertFalse(mock_cfgchk.called)

    @patch("acme2certifier.cahandlers.digicert_ca_handler.eab_profile_revocation_check")
    @patch("acme2certifier.cahandlers.digicert_ca_handler.CAhandler._api_put")
    @patch("acme2certifier.cahandlers.digicert_ca_handler.CAhandler._api_get")
    @patch(
        "acme2certifier.cahandlers.digicert_ca_handler.cert_raw_equal",
        return_value=True,
    )
    @patch("acme2certifier.cahandlers.digicert_ca_handler.cert_serial_get")
    def test_059_revoke(self, mock_serial, mock_equal, mock_get, mock_put, mock_eab):
        """test revoke()"""
        mock_serial.return_value = "serial"
        mock_get.side_effect = [ORDER_RESPONSE, (200, "held")]
        mock_put.return_value = ("code", "content")
        self.cahandler.eab_profiling = True
        self.assertEqual(("code", None, "content"), self.cahandler.revoke("cert"))
        self.assertTrue(mock_eab.called)

    @patch("acme2certifier.cahandlers.digicert_ca_handler.CAhandler._api_put")
    @patch("acme2certifier.cahandlers.digicert_ca_handler.cert_serial_get")
    def test_060_revoke(self, mock_serial, mock_put):
        """test revoke()"""
        mock_serial.return_value = None
        mock_put.return_value = ("code", "content")
        self.assertEqual(
            (400, None, "Failed to parse certificate serial"),
            self.cahandler.revoke("cert"),
        )

    @patch("acme2certifier.cahandlers.digicert_ca_handler.CAhandler._api_put")
    @patch("acme2certifier.cahandlers.digicert_ca_handler.CAhandler._api_get")
    @patch(
        "acme2certifier.cahandlers.digicert_ca_handler.cert_raw_equal",
        return_value=True,
    )
    @patch("acme2certifier.cahandlers.digicert_ca_handler.cert_serial_get")
    def test_061_revoke(self, mock_serial, mock_equal, mock_get, mock_put):
        """test revoke()"""
        mock_serial.return_value = "serial"
        mock_get.side_effect = [ORDER_RESPONSE, (200, "held")]
        mock_put.return_value = (204, "content")
        self.assertEqual((200, None, "content"), self.cahandler.revoke("cert"))

    @patch("acme2certifier.cahandlers.digicert_ca_handler.handler_config_check")
    def test_062_handler_check(self, mock_handler_check):
        """test handler_check"""
        mock_handler_check.return_value = "mock_handler_check"
        self.assertEqual("mock_handler_check", self.cahandler.handler_check())

    @patch("acme2certifier.cahandlers.digicert_ca_handler.config_headerinfo_load")
    @patch("acme2certifier.cahandlers.digicert_ca_handler.config_eab_profile_load")
    @patch("acme2certifier.cahandlers.digicert_ca_handler.load_config")
    def test_063_config_load_invalid_request_retries(
        self, mock_load, mock_eab, mock_hdl
    ):
        """test _config_load() falls back when request_retries is invalid"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"request_retries": "aa"}
        mock_load.return_value = parser
        mock_eab.return_value = True, "eab"
        mock_hdl.return_value = "hdl"
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertIn(
            "ERROR:test_a2c:Failed to parse request_retries parameter: invalid literal for int() with base 10: 'aa'",
            lcm.output,
        )
        self.assertEqual(3, self.cahandler.request_retries)

    @patch("acme2certifier.cahandlers.digicert_ca_handler.config_headerinfo_load")
    @patch("acme2certifier.cahandlers.digicert_ca_handler.config_eab_profile_load")
    @patch("acme2certifier.cahandlers.digicert_ca_handler.load_config")
    def test_064_config_load_invalid_request_retry_backoff(
        self, mock_load, mock_eab, mock_hdl
    ):
        """test _config_load() falls back when request_retry_backoff is invalid"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"request_retry_backoff": "aa"}
        mock_load.return_value = parser
        mock_eab.return_value = True, "eab"
        mock_hdl.return_value = "hdl"
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertIn(
            "ERROR:test_a2c:Failed to parse request_retry_backoff parameter: could not convert string to float: 'aa'",
            lcm.output,
        )
        self.assertEqual(2.0, self.cahandler.request_retry_backoff)

    def test_065_dns_names_from_san_list_malformed(self):
        """Malformed SAN entries without colon are skipped with ERROR"""
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            result = self.cahandler._dns_names_from_san_list(
                ["DNS:ok.example", "malformed", "IP:192.0.2.1", "DNS:ok.example"]
            )
        self.assertEqual(["ok.example"], result)
        self.assertTrue(
            any("Error while splitting SAN malformed" in line for line in lcm.output)
        )

    @patch("acme2certifier.cahandlers.digicert_ca_handler.CAhandler._api_put")
    @patch("acme2certifier.cahandlers.digicert_ca_handler.CAhandler._api_get")
    @patch(
        "acme2certifier.cahandlers.digicert_ca_handler.cert_raw_equal",
        return_value=False,
    )
    @patch("acme2certifier.cahandlers.digicert_ca_handler.cert_serial_get")
    def test_066_revoke_held_cert_mismatch(
        self, mock_serial, mock_equal, mock_get, mock_put
    ):
        """revoke refuses when DigiCert holds a different certificate under the serial"""
        mock_serial.return_value = "serial"
        mock_get.side_effect = [ORDER_RESPONSE, (200, "other")]
        code, message, detail = self.cahandler.revoke("cert")
        self.assertEqual(400, code)
        self.assertEqual("Certificate was not issued by this CA", detail)
        mock_put.assert_not_called()
        self.assertTrue(message)

    @patch("acme2certifier.cahandlers.digicert_ca_handler.CAhandler._api_put")
    @patch("acme2certifier.cahandlers.digicert_ca_handler.CAhandler._api_get")
    @patch(
        "acme2certifier.cahandlers.digicert_ca_handler.cert_raw_equal",
        return_value=True,
    )
    @patch("acme2certifier.cahandlers.digicert_ca_handler.cert_serial_get")
    def test_067_revoke_held_cert_from_dict(
        self, mock_serial, mock_equal, mock_get, mock_put
    ):
        """revoke reads the held certificate from a DigiCert JSON payload."""
        mock_serial.return_value = "serial"
        mock_get.side_effect = [ORDER_RESPONSE, (200, {"pem": "held"})]
        mock_put.return_value = (204, "content")
        self.assertEqual((200, None, "content"), self.cahandler.revoke("cert"))
        mock_equal.assert_called_once_with(self.cahandler.logger, "cert", "held")

    @patch(
        "acme2certifier.cahandlers.digicert_ca_handler.eab_profile_header_info_check"
    )
    def test_068_csr_check_cert_type(self, mock_ehichk):
        """test _csr_check() with product identifiers as cert_type"""
        mock_ehichk.return_value = None
        for cert_type in ("ssl_basic", "ssl_securesite_pro", "private_ssl_plus"):
            self.cahandler.cert_type = cert_type
            self.assertFalse(self.cahandler._csr_check("csr"))

    @patch(
        "acme2certifier.cahandlers.digicert_ca_handler.eab_profile_header_info_check"
    )
    def test_069_csr_check_cert_type_not_an_identifier(self, mock_ehichk):
        """test _csr_check() rejects a cert_type which is not a product identifier"""
        mock_ehichk.return_value = None
        for cert_type in (
            "../../user",
            "ssl_basic/../../../user",
            "..",
            "ssl_basic/",
            "ssl_basic?foo=bar",
            "%2e%2e%2f%2e%2e%2fuser",
            "ssl_basic\n",
            "",
            None,
        ):
            self.cahandler.cert_type = cert_type
            with self.assertLogs("test_a2c", level="INFO") as lcm:
                self.assertEqual("Invalid cert_type", self.cahandler._csr_check("csr"))
            self.assertIn(
                f"ERROR:test_a2c:Invalid cert_type: {cert_type!r}", lcm.output
            )

    @patch("acme2certifier.cahandlers.digicert_ca_handler.CAhandler._order_send")
    @patch(
        "acme2certifier.cahandlers.digicert_ca_handler.eab_profile_header_info_check"
    )
    @patch("acme2certifier.cahandlers.digicert_ca_handler.CAhandler._config_check")
    def test_070_enroll_cert_type_from_profile_not_an_identifier(
        self, mock_cfgchk, mock_ehichk, mock_send
    ):
        """test enroll() sends nothing to the api if the profile sets a path"""

        def _profile_apply(_logger, cahandler, _csr, handler_hifield):
            setattr(cahandler, handler_hifield, "../../user")

        mock_cfgchk.return_value = None
        mock_ehichk.side_effect = _profile_apply
        with self.assertLogs("test_a2c", level="INFO"):
            self.assertEqual(
                ("Invalid cert_type", None, None, None), self.cahandler.enroll("csr")
            )
        self.assertFalse(mock_send.called)

    @patch(
        "acme2certifier.cahandlers.digicert_ca_handler.eab_profile_header_info_check"
    )
    def test_071_csr_check_configured_organization_survives_unrelated_profile(
        self, mock_ehichk
    ):
        """Configured organization survives a profile that leaves it alone."""
        mock_ehichk.return_value = False
        self.cahandler.organization_name = "organization_name"
        self.cahandler.organization_id = "organization_id"
        self.assertFalse(self.cahandler._csr_check("csr"))
        self.assertEqual("organization_name", self.cahandler.organization_name)
        self.assertEqual("organization_id", self.cahandler.organization_id)

    @patch(
        "acme2certifier.cahandlers.digicert_ca_handler.eab_profile_header_info_check"
    )
    def test_072_csr_check_profile_organization_id_wins(self, mock_ehichk):
        """A profile organization_id wins over the configured id."""

        def _profile_apply(_logger, cahandler, _csr, _field):
            cahandler.organization_id = "profile_id"
            return False

        mock_ehichk.side_effect = _profile_apply
        self.cahandler.organization_name = "organization_name"
        self.cahandler.organization_id = "organization_id"
        self.assertFalse(self.cahandler._csr_check("csr"))
        self.assertEqual("organization_name", self.cahandler.organization_name)
        self.assertEqual("profile_id", self.cahandler.organization_id)

    @patch(
        "acme2certifier.cahandlers.digicert_ca_handler.eab_profile_header_info_check"
    )
    def test_073_csr_check_profile_organization_name_discards_configured_id(
        self, mock_ehichk
    ):
        """A profile organization_name discards the configured id."""

        def _profile_apply(_logger, cahandler, _csr, _field):
            cahandler.organization_name = "profile_name"
            return False

        mock_ehichk.side_effect = _profile_apply
        self.cahandler.organization_name = "organization_name"
        self.cahandler.organization_id = "organization_id"
        self.assertFalse(self.cahandler._csr_check("csr"))
        self.assertEqual("profile_name", self.cahandler.organization_name)
        self.assertIsNone(self.cahandler.organization_id)

    @patch(
        "acme2certifier.cahandlers.digicert_ca_handler.eab_profile_header_info_check"
    )
    def test_074_csr_check_profile_sets_name_and_same_id(self, mock_ehichk):
        """A profile may set organization_name and the same id again."""

        def _profile_apply(_logger, cahandler, _csr, _field):
            cahandler.organization_name = "profile_name"
            cahandler.organization_id = "organization_id"
            return False

        mock_ehichk.side_effect = _profile_apply
        self.cahandler.organization_name = "organization_name"
        self.cahandler.organization_id = "organization_id"
        self.assertFalse(self.cahandler._csr_check("csr"))
        self.assertEqual("profile_name", self.cahandler.organization_name)
        self.assertEqual("organization_id", self.cahandler.organization_id)

    @patch("acme2certifier.cahandlers.digicert_ca_handler.CAhandler._api_get")
    @patch("acme2certifier.cahandlers.digicert_ca_handler.CAhandler._api_post")
    @patch("acme2certifier.cahandlers.digicert_ca_handler.csr_san_get")
    @patch("acme2certifier.cahandlers.digicert_ca_handler.csr_cn_lookup")
    @patch(
        "acme2certifier.cahandlers.digicert_ca_handler.eab_profile_header_info_check"
    )
    def test_075_enroll_order_carries_profile_organization_id(
        self, mock_ehichk, mock_cnget, mock_sanget, mock_post, mock_get
    ):
        """enroll() posts the organization_id from the EAB profile."""

        def _profile_apply(_logger, cahandler, _csr, _field):
            cahandler.organization_id = "222"
            return False

        mock_ehichk.side_effect = _profile_apply
        mock_cnget.return_value = "cn"
        mock_sanget.return_value = ["DNS:cn"]
        mock_post.return_value = (500, "content")
        mock_get.return_value = (
            200,
            {"organizations": [{"name": "organization_name", "id": 111}]},
        )
        self.cahandler.eab_profiling = True
        self.cahandler.api_url = "api_url"
        self.cahandler.api_key = "api_key"
        self.cahandler.organization_name = "organization_name"
        with self.assertLogs("test_a2c", level="INFO"):
            self.cahandler.enroll("csr")
        self.assertFalse(mock_get.called)
        data_dic = mock_post.call_args[0][1]
        self.assertEqual("222", data_dic["organization"]["id"])

    @patch("acme2certifier.cahandlers.digicert_ca_handler.CAhandler._api_get")
    @patch("acme2certifier.cahandlers.digicert_ca_handler.CAhandler._api_post")
    @patch("acme2certifier.cahandlers.digicert_ca_handler.csr_san_get")
    @patch("acme2certifier.cahandlers.digicert_ca_handler.csr_cn_lookup")
    @patch(
        "acme2certifier.cahandlers.digicert_ca_handler.eab_profile_header_info_check"
    )
    def test_076_enroll_order_carries_integer_profile_organization_id(
        self, mock_ehichk, mock_cnget, mock_sanget, mock_post, mock_get
    ):
        """An unquoted integer organization_id from the profile is kept."""

        def _profile_apply(_logger, cahandler, _csr, _field):
            cahandler.organization_id = 222
            return False

        mock_ehichk.side_effect = _profile_apply
        mock_cnget.return_value = "cn"
        mock_sanget.return_value = ["DNS:cn"]
        mock_post.return_value = (500, "content")
        mock_get.return_value = (
            200,
            {"organizations": [{"name": "organization_name", "id": 111}]},
        )
        self.cahandler.eab_profiling = True
        self.cahandler.api_url = "api_url"
        self.cahandler.api_key = "api_key"
        self.cahandler.organization_name = "organization_name"
        with self.assertLogs("test_a2c", level="INFO"):
            self.cahandler.enroll("csr")
        self.assertFalse(mock_get.called)
        data_dic = mock_post.call_args[0][1]
        self.assertEqual(222, data_dic["organization"]["id"])


    @patch("acme2certifier.cahandlers.digicert_ca_handler.CAhandler._api_put")
    @patch("requests.get")
    def test_077_revoke_by_certificate_id(self, mock_get, mock_put):
        """Use the verified leaf ID for both download and revocation."""
        from test.issuer_first_fixture import issuer_first_fixture

        _, _, bundle, leaf = issuer_first_fixture()
        pem = bundle.split("-----END CERTIFICATE-----")[0] + "-----END CERTIFICATE-----"
        orders = Mock(status_code=200, text="json")
        orders.json.return_value = ORDER_RESPONSE[1]
        mock_get.side_effect = [orders, Mock(status_code=200, text=pem)]
        mock_put.return_value = (204, None)
        self.assertEqual(200, self.cahandler.revoke(leaf)[0])
        base = self.cahandler.api_url
        urls = [call.kwargs.get("url") or call.args[0] for call in mock_get.call_args_list]
        self.assertTrue(urls[0].startswith(base + "order/certificate?filters[serial_number]="))
        self.assertEqual(base + "certificate/456/download/format/pem_nointermediate", urls[1])
        mock_put.assert_called_once_with(
            base + "certificate/456/revoke", {"skip_approval": True}
        )

    @patch("acme2certifier.cahandlers.digicert_ca_handler.CAhandler._api_put")
    @patch("acme2certifier.cahandlers.digicert_ca_handler.CAhandler._api_get")
    @patch("acme2certifier.cahandlers.digicert_ca_handler.cert_serial_get", return_value="ab")
    def test_078_revoke_lookup_failures(self, mock_serial, mock_get, mock_put):
        """Missing, ambiguous or failed lookups must never issue a PUT."""
        for responses in (
            [(503, None)],
            [(200, {"orders": []})],
            [(200, {"orders": [{}, {}]})],
            [(200, {"orders": [{"id": 123}]})],
            [(200, {"orders": [{"certificate": {"id": -1}}]})],
            [ORDER_RESPONSE, (404, None)],
        ):
            with self.subTest(responses=responses):
                mock_get.side_effect = responses
                with self.assertLogs("test_a2c", level="ERROR"):
                    self.assertEqual(400, self.cahandler.revoke("cert")[0])
                mock_put.assert_not_called()


if __name__ == "__main__":

    unittest.main()
