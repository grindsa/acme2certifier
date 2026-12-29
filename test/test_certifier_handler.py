#!/usr/bin/python
# -*- coding: utf-8 -*-
"""unittests for acme2certifier"""

# pylint: disable= C0415, W0212
import unittest
import sys
import os
from unittest.mock import patch, Mock, MagicMock
import requests
import configparser

sys.path.insert(0, ".")
sys.path.insert(1, "..")


class TestACMEHandler(unittest.TestCase):
    """test class for certifier_ca_handler"""

    def setUp(self):
        """setup unittest"""
        import logging

        logging.basicConfig(level=logging.CRITICAL)
        self.logger = logging.getLogger("test_a2c")
        from acme2certifier.cahandlers.certifier_ca_handler import CAhandler

        self.cahandler = CAhandler(False, self.logger)
        # self.cahandler.api_host = 'api_host'
        # self.cahandler.auth = 'auth'

    def test_001_default(self):
        """default test which always passes"""
        self.assertEqual("foo", "foo")

    @patch("requests.get")
    def test_002_ca_get(self, mock_get):
        """CAhandler.get_ca() returns an http error"""
        self.cahandler.api_host = "api_host"
        self.cahandler.auth = "auth"
        self.cahandler.session = requests
        self.cahandler.request_retries = 0
        mock_get.side_effect = requests.exceptions.HTTPError
        self.assertEqual(
            {"status": 500, "message": "", "statusMessage": "Internal Server Error"},
            self.cahandler._ca_get("foo", "bar"),
        )

    @patch("requests.get")
    def test_003_ca_get(self, mock_get):
        """CAhandler.get_ca() returns no json file"""
        self.cahandler.api_host = "api_host"
        self.cahandler.auth = "auth"
        self.cahandler.session = requests
        mock_get.status_code = 200
        mock_get.return_value.json = {"bbs": "hahha"}
        self.assertEqual(
            {
                "status": 500,
                "message": "'dict' object is not callable",
                "statusMessage": "Internal Server Error",
            },
            self.cahandler._ca_get("foo", "bar"),
        )

    @patch("acme2certifier.cahandlers.certifier_ca_handler.load_config")
    def test_004_config_load(self, mock_load_cfg):
        """test _config_load no cahandler section"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {}
        mock_load_cfg.return_value = parser
        self.cahandler._config_load()
        self.assertFalse(self.cahandler.api_host)
        self.assertFalse(self.cahandler.api_user)
        self.assertFalse(self.cahandler.api_password)
        self.assertTrue(self.cahandler.ca_bundle)
        self.assertFalse(self.cahandler.ca_name)
        self.assertEqual(60, self.cahandler.polling_timeout)
        self.assertEqual(20, self.cahandler.request_timeout)
        self.assertFalse(self.cahandler.profile_id)

    @patch("acme2certifier.cahandlers.certifier_ca_handler.load_config")
    def test_005_config_load(self, mock_load_cfg):
        """test _config_load no api_host parameter"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"foo": "bar"}
        mock_load_cfg.return_value = parser
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertFalse(self.cahandler.api_host)
        self.assertFalse(self.cahandler.api_user)
        self.assertFalse(self.cahandler.api_password)
        self.assertTrue(self.cahandler.ca_bundle)
        self.assertFalse(self.cahandler.ca_name)
        self.assertEqual(60, self.cahandler.polling_timeout)
        self.assertEqual(20, self.cahandler.request_timeout)
        self.assertIn(
            'ERROR:test_a2c:Configuration error: "api_host" parameter is missing in config file',
            lcm.output,
        )
        self.assertFalse(self.cahandler.profile_id)

    @patch("acme2certifier.cahandlers.certifier_ca_handler.load_config")
    def test_006_config_load(self, mock_load_cfg):
        """test _config_load no api_user parameter"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"api_host": "api_host", "foo": "bar"}
        mock_load_cfg.return_value = parser
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertEqual("api_host", self.cahandler.api_host)
        self.assertFalse(self.cahandler.api_user)
        self.assertFalse(self.cahandler.api_password)
        self.assertTrue(self.cahandler.ca_bundle)
        self.assertFalse(self.cahandler.ca_name)
        self.assertEqual(60, self.cahandler.polling_timeout)
        self.assertEqual(20, self.cahandler.request_timeout)
        self.assertIn(
            'ERROR:test_a2c:Configuration error: "api_user" parameter is missing in config file',
            lcm.output,
        )
        self.assertFalse(self.cahandler.profile_id)

    @patch("acme2certifier.cahandlers.certifier_ca_handler.load_config")
    def test_007_config_load(self, mock_load_cfg):
        """test _config_load no api_password parameter"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {
            "api_host": "api_host",
            "api_user": "api_user",
            "foo": "bar",
        }
        mock_load_cfg.return_value = parser
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertEqual("api_host", self.cahandler.api_host)
        self.assertEqual("api_user", self.cahandler.api_user)
        self.assertFalse(self.cahandler.api_password)
        self.assertTrue(self.cahandler.ca_bundle)
        self.assertFalse(self.cahandler.ca_name)
        self.assertEqual(60, self.cahandler.polling_timeout)
        self.assertEqual(20, self.cahandler.request_timeout)
        self.assertIn(
            'ERROR:test_a2c:Configuration error: "api_password" parameter is missing in config file',
            lcm.output,
        )
        self.assertFalse(self.cahandler.profile_id)

    @patch("acme2certifier.cahandlers.certifier_ca_handler.load_config")
    def test_008_config_load(self, mock_load_cfg):
        """test _config_load no ca_name parameter"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {
            "api_host": "api_host",
            "api_user": "api_user",
            "api_password": "api_password",
            "foo": "bar",
        }
        mock_load_cfg.return_value = parser
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertEqual("api_host", self.cahandler.api_host)
        self.assertEqual("api_user", self.cahandler.api_user)
        self.assertEqual("api_password", self.cahandler.api_password)
        self.assertTrue(self.cahandler.ca_bundle)
        self.assertFalse(self.cahandler.ca_name)
        self.assertEqual(60, self.cahandler.polling_timeout)
        self.assertEqual(20, self.cahandler.request_timeout)
        self.assertIn(
            'ERROR:test_a2c:Configuration error: "ca_name" parameter is missing in config file',
            lcm.output,
        )
        self.assertFalse(self.cahandler.profile_id)

    @patch("acme2certifier.cahandlers.certifier_ca_handler.load_config")
    def test_009_config_load(self, mock_load_cfg):
        """test _config_load standard polling interval"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {
            "api_host": "api_host",
            "api_user": "api_user",
            "api_password": "api_password",
            "ca_name": "ca_name",
            "foo": "bar",
        }
        mock_load_cfg.return_value = parser
        self.cahandler._config_load()
        self.assertEqual("api_host", self.cahandler.api_host)
        self.assertEqual("api_user", self.cahandler.api_user)
        self.assertEqual("api_password", self.cahandler.api_password)
        self.assertTrue(self.cahandler.ca_bundle)
        self.assertEqual("ca_name", self.cahandler.ca_name)
        self.assertEqual(60, self.cahandler.polling_timeout)
        self.assertEqual(20, self.cahandler.request_timeout)
        self.assertFalse(self.cahandler.profile_id)

    @patch("acme2certifier.cahandlers.certifier_ca_handler.load_config")
    def test_010_config_load(self, mock_load_cfg):
        """test _config_load custom polling interval"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {
            "api_host": "api_host",
            "api_user": "api_user",
            "api_password": "api_password",
            "ca_name": "ca_name",
            "foo": "bar",
            "polling_timeout": 120,
        }
        mock_load_cfg.return_value = parser
        self.cahandler._config_load()
        self.assertEqual("api_host", self.cahandler.api_host)
        self.assertEqual("api_user", self.cahandler.api_user)
        self.assertEqual("api_password", self.cahandler.api_password)
        self.assertTrue(self.cahandler.ca_bundle)
        self.assertEqual("ca_name", self.cahandler.ca_name)
        self.assertEqual(120, self.cahandler.polling_timeout)
        self.assertEqual(20, self.cahandler.request_timeout)
        self.assertFalse(self.cahandler.profile_id)

    @patch("acme2certifier.cahandlers.certifier_ca_handler.load_config")
    def test_011_config_load(self, mock_load_cfg):
        """test _config_load custom polling interval"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {
            "api_host": "api_host",
            "api_user": "api_user",
            "api_password": "api_password",
            "ca_name": "ca_name",
            "foo": "bar",
            "polling_timeout": "aa",
        }
        mock_load_cfg.return_value = parser
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertIn(
            "WARNING:test_a2c:Failed to parse polling_timeout parameter: invalid literal for int() with base 10: 'aa'",
            lcm.output,
        )
        self.assertEqual("api_host", self.cahandler.api_host)
        self.assertEqual("api_user", self.cahandler.api_user)
        self.assertEqual("api_password", self.cahandler.api_password)
        self.assertTrue(self.cahandler.ca_bundle)
        self.assertEqual("ca_name", self.cahandler.ca_name)
        self.assertEqual(60, self.cahandler.polling_timeout)
        self.assertEqual(20, self.cahandler.request_timeout)
        self.assertFalse(self.cahandler.profile_id)

    @patch("acme2certifier.cahandlers.certifier_ca_handler.load_config")
    def test_012_config_load(self, mock_load_cfg):
        """test _config_load ca_handler True"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {
            "api_host": "api_host",
            "api_user": "api_user",
            "api_password": "api_password",
            "ca_name": "ca_name",
            "foo": "bar",
            "polling_timeout": 120,
            "ca_bundle": True,
        }
        mock_load_cfg.return_value = parser
        self.cahandler._config_load()
        self.assertEqual("api_host", self.cahandler.api_host)
        self.assertEqual("api_user", self.cahandler.api_user)
        self.assertEqual("api_password", self.cahandler.api_password)
        self.assertTrue(self.cahandler.ca_bundle)
        self.assertEqual("ca_name", self.cahandler.ca_name)
        self.assertEqual(120, self.cahandler.polling_timeout)
        self.assertEqual(20, self.cahandler.request_timeout)
        self.assertFalse(self.cahandler.profile_id)

    @patch("acme2certifier.cahandlers.certifier_ca_handler.load_config")
    def test_013_config_load(self, mock_load_cfg):
        """test _config_load ca_handler False"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {
            "api_host": "api_host",
            "api_user": "api_user",
            "api_password": "api_password",
            "ca_name": "ca_name",
            "foo": "bar",
            "polling_timeout": 120,
            "ca_bundle": False,
        }
        mock_load_cfg.return_value = parser
        self.cahandler._config_load()
        self.assertEqual("api_host", self.cahandler.api_host)
        self.assertEqual("api_user", self.cahandler.api_user)
        self.assertEqual("api_password", self.cahandler.api_password)
        self.assertFalse(self.cahandler.ca_bundle)
        self.assertEqual("ca_name", self.cahandler.ca_name)
        self.assertEqual(120, self.cahandler.polling_timeout)
        self.assertEqual(20, self.cahandler.request_timeout)
        self.assertFalse(self.cahandler.profile_id)

    @patch("acme2certifier.cahandlers.certifier_ca_handler.load_config")
    def test_014_config_load(self, mock_load_cfg):
        """test _config_load ca_handler configured"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {
            "api_host": "api_host",
            "api_user": "api_user",
            "api_password": "api_password",
            "ca_name": "ca_name",
            "foo": "bar",
            "polling_timeout": 120,
            "ca_bundle": "foo",
        }
        mock_load_cfg.return_value = parser
        self.cahandler._config_load()
        self.assertEqual("api_host", self.cahandler.api_host)
        self.assertEqual("api_user", self.cahandler.api_user)
        self.assertEqual("api_password", self.cahandler.api_password)
        self.assertEqual("foo", self.cahandler.ca_bundle)
        self.assertEqual("ca_name", self.cahandler.ca_name)
        self.assertEqual(120, self.cahandler.polling_timeout)
        self.assertEqual(20, self.cahandler.request_timeout)
        self.assertFalse(self.cahandler.profile_id)

    @patch.dict("os.environ", {"api_user_var": "user_var"})
    @patch("acme2certifier.cahandlers.certifier_ca_handler.load_config")
    def test_015_config_load(self, mock_load_cfg):
        """test _config_load - load template with user variable"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"api_user_variable": "api_user_var"}
        mock_load_cfg.return_value = parser
        self.cahandler._config_load()
        self.assertEqual("user_var", self.cahandler.api_user)
        self.assertFalse(self.cahandler.profile_id)

    @patch.dict("os.environ", {"api_user_var": "user_var"})
    @patch("acme2certifier.cahandlers.certifier_ca_handler.load_config")
    def test_016_config_load(self, mock_load_cfg):
        """test _config_load - load template with user variable"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"api_user_variable": "does_not_exist"}
        mock_load_cfg.return_value = parser
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertFalse(self.cahandler.api_user)
        self.assertIn(
            "ERROR:test_a2c:Could not load api_user_variable:'does_not_exist'",
            lcm.output,
        )
        self.assertFalse(self.cahandler.profile_id)

    @patch.dict("os.environ", {"api_user_var": "user_var"})
    @patch("acme2certifier.cahandlers.certifier_ca_handler.load_config")
    def test_017_config_load(self, mock_load_cfg):
        """test _config_load - load template with user variable"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {
            "api_user_variable": "api_user_var",
            "api_user": "api_user",
        }
        mock_load_cfg.return_value = parser
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertEqual("api_user", self.cahandler.api_user)
        self.assertIn(
            "INFO:test_a2c:Overwrite api_user",
            lcm.output,
        )
        self.assertFalse(self.cahandler.profile_id)

    @patch.dict("os.environ", {"api_password_var": "password_var"})
    @patch("acme2certifier.cahandlers.certifier_ca_handler.load_config")
    def test_018_config_load(self, mock_load_cfg):
        """test _config_load - load template with password variable"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"api_password_variable": "api_password_var"}
        mock_load_cfg.return_value = parser
        self.cahandler._config_load()
        self.assertEqual("password_var", self.cahandler.api_password)
        self.assertFalse(self.cahandler.profile_id)

    @patch.dict("os.environ", {"api_password_var": "password_var"})
    @patch("acme2certifier.cahandlers.certifier_ca_handler.load_config")
    def test_019_config_load(self, mock_load_cfg):
        """test _config_load - load template with password variable which does not exist"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"api_password_variable": "does_not_exist"}
        mock_load_cfg.return_value = parser
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertFalse(self.cahandler.api_password)
        self.assertIn(
            "ERROR:test_a2c:Could not load api_password_variable:'does_not_exist'",
            lcm.output,
        )
        self.assertFalse(self.cahandler.profile_id)

    @patch.dict("os.environ", {"api_password_var": "password_var"})
    @patch("acme2certifier.cahandlers.certifier_ca_handler.load_config")
    def test_020_config_load(self, mock_load_cfg):
        """test _config_load - load template override password variable"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {
            "api_password_variable": "api_password_var",
            "api_password": "api_password",
        }
        mock_load_cfg.return_value = parser
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertEqual("api_password", self.cahandler.api_password)
        self.assertIn(
            "INFO:test_a2c:Overwrite api_password",
            lcm.output,
        )
        self.assertFalse(self.cahandler.profile_id)

    @patch("acme2certifier.cahandlers.certifier_ca_handler.config_proxy_load")
    @patch("acme2certifier.cahandlers.certifier_ca_handler.load_config")
    def test_021_config_load(self, mock_load_cfg, mock_proxy):
        """test _config_load ca_handler configured load proxies"""
        parser = configparser.ConfigParser()
        parser["DEFAULT"] = {"proxy_server_list": "foo"}
        mock_load_cfg.return_value = parser
        mock_proxy.return_value = {}
        self.cahandler._config_load()
        self.assertTrue(mock_proxy.called)
        self.assertFalse(self.cahandler.profile_id)

    @patch("acme2certifier.cahandlers.certifier_ca_handler.config_proxy_load")
    @patch("acme2certifier.cahandlers.certifier_ca_handler.load_config")
    def test_022_config_load(self, mock_load_cfg, mock_proxy):
        """test _config_load ca_handler configured load proxies"""
        parser = configparser.ConfigParser()
        parser["DEFAULT"] = {"proxy_server_list": "foo"}
        mock_load_cfg.return_value = parser
        mock_proxy.return_value = {
            "http": "proxy.bar.local",
            "https": "proxy.bar.local",
        }
        self.cahandler._config_load()
        self.assertTrue(mock_proxy.called)
        self.assertEqual(
            {"http": "proxy.bar.local", "https": "proxy.bar.local"},
            self.cahandler.proxy,
        )
        self.assertFalse(self.cahandler.profile_id)

    @patch("acme2certifier.cahandlers.certifier_ca_handler.config_proxy_load")
    @patch("acme2certifier.cahandlers.certifier_ca_handler.load_config")
    def test_023_config_load(self, mock_load_cfg, mock_proxy):
        """test _config_load ca_handler configured load proxies with empty result"""
        parser = configparser.ConfigParser()
        parser["DEFAULT"] = {"proxy_server_list": "foo"}
        mock_load_cfg.return_value = parser
        mock_proxy.return_value = {}
        self.cahandler._config_load()
        self.assertTrue(mock_proxy.called)
        self.assertFalse(self.cahandler.proxy)
        self.assertFalse(self.cahandler.profile_id)

    @patch.dict("os.environ", {"api_user_var": "user_var"})
    @patch("acme2certifier.cahandlers.certifier_ca_handler.load_config")
    def test_024_config_load(self, mock_load_cfg):
        """test _config_load - load template with timeout variable"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"request_timeout": 10}
        mock_load_cfg.return_value = parser
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertEqual(10, self.cahandler.request_timeout)
        self.assertFalse(self.cahandler.profile_id)

    @patch.dict("os.environ", {"api_user_var": "user_var"})
    @patch("acme2certifier.cahandlers.certifier_ca_handler.load_config")
    def test_025_config_load(self, mock_load_cfg):
        """test _config_load - load template with timeout variable"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"request_timeout": "aa"}
        mock_load_cfg.return_value = parser
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertIn(
            "WARNING:test_a2c:Failed to parse request_timeout parameter: invalid literal for int() with base 10: 'aa'",
            lcm.output,
        )
        self.assertEqual(20, self.cahandler.request_timeout)
        self.assertFalse(self.cahandler.profile_id)

    @patch.dict("os.environ", {"api_user_var": "user_var"})
    @patch("acme2certifier.cahandlers.certifier_ca_handler.load_config")
    def test_026_config_load(self, mock_load_cfg):
        """test _config_load - load template with timeout variable"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"request_timeout": "aa"}
        mock_load_cfg.return_value = parser
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertEqual(20, self.cahandler.request_timeout)
        self.assertFalse(self.cahandler.profile_id)

    @patch.dict("os.environ", {"api_user_var": "user_var"})
    @patch("acme2certifier.cahandlers.certifier_ca_handler.load_config")
    def test_027_config_load(self, mock_load_cfg):
        """test _config_load - load template with user variable"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"profile_id": "profile_id"}
        mock_load_cfg.return_value = parser
        self.cahandler._config_load()
        self.assertEqual("profile_id", self.cahandler.profile_id)

    def test_028_auth_set(self):
        """test _auth_set"""
        self.cahandler.api_user = "api_user"
        self.cahandler.api_password = "api_password"
        self.cahandler._auth_set()
        self.assertIsNotNone(self.cahandler.session)
        self.assertIsNotNone(self.cahandler.session.auth)

    def test_029_auth_set(self):
        """test _auth_set without api_user"""
        self.cahandler.api_user = None
        self.cahandler.api_password = "api_password"
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._auth_set()
        self.assertIsNone(self.cahandler.session.auth)
        self.assertIn(
            'ERROR:test_a2c:Auth information incomplete. Either "api_user" or "api_password" parameter is missing in config file',
            lcm.output,
        )

    def test_030_auth_set(self):
        """test _auth_set without api_user"""
        self.cahandler.api_user = "api_user"
        self.cahandler.api_password = None
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._auth_set()
        self.assertIsNone(self.cahandler.session.auth)
        self.assertIn(
            'ERROR:test_a2c:Auth information incomplete. Either "api_user" or "api_password" parameter is missing in config file',
            lcm.output,
        )

    @patch.object(requests, "post")
    def test_031__api_post(self, mock_req):
        """test _api_post successful run"""
        self.cahandler.session = requests
        mockresponse = Mock()
        mock_req.return_value = mockresponse
        mockresponse.status_code = 200
        mockresponse.text = '{"foo": "bar"}'
        mockresponse.json = lambda: {"foo": "bar"}
        self.assertEqual((200, {"foo": "bar"}), self.cahandler._api_post("url", "data"))

    @patch("requests.post")
    def test_032__api_post(self, mock_post):
        """CAhandler.get_ca() returns an http error"""
        self.cahandler.api_host = "api_host"
        self.cahandler.auth = "auth"
        self.cahandler.session = requests
        self.cahandler.request_retries = 0
        mock_post.side_effect = Exception("exc_api_post")
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(
                (500, "exc_api_post"), self.cahandler._api_post("url", "data")
            )
        self.assertIn(
            "ERROR:test_a2c:Request_operation returned error: exc_api_post",
            lcm.output,
        )

    @patch.object(requests, "get")
    def test_033__ca_get(self, mock_req):
        """test _ca_get successful run"""
        self.cahandler.api_host = "api_host"
        self.cahandler.auth = "auth"
        self.cahandler.session = requests
        mockresponse = Mock()
        mock_req.return_value = mockresponse
        mockresponse.json = lambda: {"foo": "bar"}
        self.assertEqual({"foo": "bar"}, self.cahandler._ca_get())

    def test_034__api_post(self):
        """test _ca_get no api_host"""
        self.cahandler.auth = "auth"
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual({}, self.cahandler._ca_get())
        self.assertIn(
            "ERROR:test_a2c:api_host parameter is misisng in configuration",
            lcm.output,
        )

    @patch.object(requests, "get")
    def test_035__ca_get(self, mock_req):
        """test _ca_get auth none"""
        self.cahandler.api_host = "api_host"
        self.cahandler.session = requests
        mockresponse = Mock()
        mock_req.return_value = mockresponse
        mockresponse.json = lambda: {"foo": "bar"}
        self.assertEqual({"foo": "bar"}, self.cahandler._ca_get())

    @patch("requests.get")
    def test_036__api_post(self, mock_get):
        """CAhandler.get_ca() returns an http error"""
        self.cahandler.api_host = "api_host"
        self.cahandler.auth = "auth"
        self.cahandler.session = requests
        self.cahandler.request_retries = 0
        mock_get.side_effect = Exception("exc_ca_get")
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(
                {
                    "status": 500,
                    "message": "exc_ca_get",
                    "statusMessage": "Internal Server Error",
                },
                self.cahandler._ca_get(),
            )
        self.assertIn(
            "ERROR:test_a2c:Request_operation returned error: exc_ca_get", lcm.output
        )

    @patch("acme2certifier.cahandlers.certifier_ca_handler.CAhandler._ca_get")
    def test_037__ca_get_properties(self, mock_caget):
        """CAhandler._ca_get_properties() ca_get returns nothing"""
        mock_caget.return_value = []
        self.assertEqual(
            {"status": 404, "message": "CA not found", "statusMessage": "Not Found"},
            self.cahandler._ca_get_properties("filterkey", "filtervalue"),
        )

    @patch("acme2certifier.cahandlers.certifier_ca_handler.CAhandler._ca_get")
    def test_038__ca_get_properties(self, mock_caget):
        """CAhandler._ca_get_properties() ca_get returns wrong information"""
        mock_caget.return_value = "foo"
        self.assertEqual(
            {"status": 404, "message": "CA not found", "statusMessage": "Not Found"},
            self.cahandler._ca_get_properties("filterkey", "filtervalue"),
        )

    @patch("acme2certifier.cahandlers.certifier_ca_handler.CAhandler._ca_get")
    def test_039__ca_get_properties(self, mock_caget):
        """CAhandler._ca_get_properties() ca_get returns error message"""
        mock_caget.return_value = {"status": "status", "message": "message"}
        self.assertEqual(
            {"message": "message", "status": "status"},
            self.cahandler._ca_get_properties("filterkey", "filtervalue"),
        )

    @patch("acme2certifier.cahandlers.certifier_ca_handler.CAhandler._ca_get")
    def test_040__ca_get_properties(self, mock_caget):
        """CAhandler._ca_get_properties() ca_get returns empty ca_list"""
        mock_caget.return_value = {"cas": None}
        self.assertEqual(
            {"status": 404, "message": "CA not found", "statusMessage": "Not Found"},
            self.cahandler._ca_get_properties("filterkey", "filtervalue"),
        )

    @patch("acme2certifier.cahandlers.certifier_ca_handler.CAhandler._ca_get")
    def test_041__ca_get_properties(self, mock_caget):
        """CAhandler._ca_get_properties() ca_get returns ca_list but filter does not match"""
        mock_caget.return_value = {"cas": [{"foo": "bar"}]}
        self.assertEqual(
            {"status": 404, "message": "CA not found", "statusMessage": "Not Found"},
            self.cahandler._ca_get_properties("filterkey", "filtervalue"),
        )

    @patch("acme2certifier.cahandlers.certifier_ca_handler.CAhandler._ca_get")
    def test_042__ca_get_properties(self, mock_caget):
        """CAhandler._ca_get_properties() ca_get returns ca_list but filter matches"""
        mock_caget.return_value = {
            "cas": [{"foo": "bar"}, {"filterkey": "filtervalue"}, {"foo1": "bar1"}]
        }
        self.assertEqual(
            {"filterkey": "filtervalue"},
            self.cahandler._ca_get_properties("filterkey", "filtervalue"),
        )

    @patch("acme2certifier.cahandlers.certifier_ca_handler.CAhandler._ca_get")
    def test_043__ca_get_properties(self, mock_caget):
        """CAhandler._ca_get_properties() ca_get returns ca_list another filterkey"""
        mock_caget.return_value = {
            "cas": [{"foo": "bar"}, {"filterkey": "filtervalue"}, {"foo1": "bar1"}]
        }
        self.assertEqual(
            {"foo": "bar"}, self.cahandler._ca_get_properties("foo", "bar")
        )

    @patch("acme2certifier.cahandlers.certifier_ca_handler.CAhandler._ca_get")
    def test_044__ca_get_properties(self, mock_caget):
        """CAhandler._ca_get_properties() ca_get returns ca_list filterkey check first match"""
        mock_caget.return_value = {
            "cas": [
                {"foo": "bar_bogus"},
                {"foo": "bar"},
                {"foo": "bar1"},
                {"foo": "bar2"},
            ]
        }
        self.assertEqual(
            {"foo": "bar"}, self.cahandler._ca_get_properties("foo", "bar")
        )

    @patch(
        "acme2certifier.cahandlers.certifier_ca_handler.CAhandler._ca_get_properties"
    )
    def test_045__cert_get(self, mock_caget):
        """CAhandler._ca_get_properties() _ca_get_properties returns empty dic"""
        mock_caget.return_value = {}
        self.assertEqual({}, self.cahandler._cert_get("csr"))

    @patch("acme2certifier.cahandlers.certifier_ca_handler.CAhandler._api_post")
    @patch(
        "acme2certifier.cahandlers.certifier_ca_handler.CAhandler._ca_get_properties"
    )
    def test_046__cert_get(self, mock_caget, mock_post):
        """CAhandler._ca_get_properties() _ca_get_properties does returns "href" key"""
        self.cahandler.api_host = "api_host"
        mock_caget.return_value = {"href": "href"}
        mock_post.return_value = (200, {"mock": "post"})
        self.assertEqual({"mock": "post"}, self.cahandler._cert_get("csr"))

    @patch("acme2certifier.cahandlers.certifier_ca_handler.CAhandler._api_post")
    @patch(
        "acme2certifier.cahandlers.certifier_ca_handler.CAhandler._ca_get_properties"
    )
    def test_047__cert_get(self, mock_caget, mock_post):
        """CAhandler._ca_get_properties() _ca_get_properties returns "href" key but cert_dic is empty"""
        self.cahandler.api_host = "api_host"
        mock_caget.return_value = {"href": "href"}
        mock_post.return_value = (200, {})
        self.assertEqual({"href": "href"}, self.cahandler._cert_get("csr"))

    @patch("acme2certifier.cahandlers.certifier_ca_handler.CAhandler._api_post")
    @patch(
        "acme2certifier.cahandlers.certifier_ca_handler.CAhandler._ca_get_properties"
    )
    def test_048__cert_get(self, mock_caget, mock_post):
        """CAhandler._ca_get_properties() _ca_get_properties does returns "href" key"""
        self.cahandler.api_host = "api_host"
        self.cahandler.profile_id = 100
        mock_caget.return_value = {"href": "href"}
        mock_post.return_value = (200, {"mock": "post"})
        self.assertEqual({"mock": "post"}, self.cahandler._cert_get("csr"))

    @patch("acme2certifier.cahandlers.certifier_ca_handler.CAhandler._api_post")
    @patch(
        "acme2certifier.cahandlers.certifier_ca_handler.CAhandler._ca_get_properties"
    )
    def test_049__cert_get(self, mock_caget, mock_post):
        """CAhandler._ca_get_properties() _ca_get_properties does returns "href" key"""
        self.cahandler.api_host = "api_host"
        self.cahandler.profile_id = 100
        self.cahandler.header_info_field = "header_info_field"
        mock_caget.return_value = {"href": "href"}
        mock_post.return_value = (200, {"mock": "post"})
        self.assertEqual({"mock": "post"}, self.cahandler._cert_get("csr"))
        self.assertEqual(100, self.cahandler.profile_id)

    @patch("acme2certifier.cahandlers.certifier_ca_handler.enrollment_config_log")
    @patch("acme2certifier.cahandlers.certifier_ca_handler.CAhandler._api_post")
    @patch(
        "acme2certifier.cahandlers.certifier_ca_handler.CAhandler._ca_get_properties"
    )
    def test_050__cert_get(self, mock_caget, mock_post, mock_ecl):
        """CAhandler._ca_get_properties() _ca_get_properties does returns "href" key"""
        self.cahandler.api_host = "api_host"
        mock_caget.return_value = {"href": "href"}
        mock_post.return_value = (200, {"mock": "post"})
        self.assertEqual({"mock": "post"}, self.cahandler._cert_get("csr"))
        self.assertFalse(mock_ecl.called)

    @patch("acme2certifier.cahandlers.certifier_ca_handler.enrollment_config_log")
    @patch("acme2certifier.cahandlers.certifier_ca_handler.CAhandler._api_post")
    @patch(
        "acme2certifier.cahandlers.certifier_ca_handler.CAhandler._ca_get_properties"
    )
    def test_051__cert_get(self, mock_caget, mock_post, mock_ecl):
        """CAhandler._ca_get_properties() _ca_get_properties does returns "href" key"""
        self.cahandler.api_host = "api_host"
        self.cahandler.enrollment_config_log = True
        mock_caget.return_value = {"href": "href"}
        mock_post.return_value = (200, {"mock": "post"})
        self.assertEqual({"mock": "post"}, self.cahandler._cert_get("csr"))
        self.assertTrue(mock_ecl.called)

    @patch("requests.get")
    def test_052__cert_get_properties(self, mock_req):
        """CAhandler._cert_get_properties() all good"""
        self.cahandler.api_host = "api_host"
        self.cahandler.auth = "auth"
        self.cahandler.session = requests
        mockresponse = Mock()
        mock_req.return_value = mockresponse
        mockresponse.json = lambda: {"foo": "bar"}
        self.assertEqual(
            {"foo": "bar"}, self.cahandler._cert_get_properties("serial", "link")
        )

    @patch("requests.get")
    def test_053__cert_get_properties(self, mock_get):
        """CAhandler._cert_get_properties() all good"""
        self.cahandler.api_host = "api_host"
        self.cahandler.auth = "auth"
        self.cahandler.session = requests
        self.cahandler.request_retries = 0
        mock_get.side_effect = Exception("exc_api_get")
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(
                {
                    "status": 500,
                    "message": "exc_api_get",
                    "statusMessage": "Internal Server Error",
                },
                self.cahandler._cert_get_properties("serial", "link"),
            )
        self.assertIn(
            "ERROR:test_a2c:Could not get certificate properties. Error: exc_api_get",
            lcm.output,
        )

    def test_054_poll(self):
        """CAhandler.poll() poll_identifier is none"""
        self.assertEqual(
            (None, None, None, None, False),
            self.cahandler.poll("cert_name", None, "csr"),
        )

    @patch("acme2certifier.cahandlers.certifier_ca_handler.CAhandler._request_poll")
    def test_055_poll(self, mock_poll):
        """CAhandler.poll() poll_identifier is none"""
        mock_poll.return_value = (
            "error",
            "cert_bundle",
            "cert_raw",
            "poll_identifier",
            "rejected",
        )
        self.assertEqual(
            ("error", "cert_bundle", "cert_raw", "poll_identifier", "rejected"),
            self.cahandler.poll("cert_name", "poll_identifier", "csr"),
        )

    def test_056__loop_poll(self):
        """CAhandler._loop_poll() - no request url"""
        request_url = None
        self.assertEqual(
            (None, None, None, None), self.cahandler._loop_poll(request_url)
        )

    @patch("time.sleep")
    @patch("requests.get")
    def test_057__loop_poll(self, mock_get, mock_sleep):
        """CAhandler._loop_poll() - nothing come back from request get"""
        self.cahandler.polling_timeout = 5
        self.cahandler.timeout = 0
        self.cahandler.session = requests
        self.cahandler.api_host = "request_url"
        request_url = "request_url"
        mockresponse = Mock()
        mock_get.return_value = mockresponse
        mock_sleep.return_value = mockresponse
        mockresponse.json = lambda: {}
        self.assertEqual(
            (None, None, None, "request_url"), self.cahandler._loop_poll(request_url)
        )

    @patch("time.sleep")
    @patch("requests.get")
    def test_058__loop_poll(self, mock_get, mock_sleep):
        """CAhandler._loop_poll() - no status returned from  request get"""
        self.cahandler.polling_timeout = 5
        self.cahandler.timeout = 0
        self.cahandler.session = requests
        self.cahandler.api_host = "request_url"
        request_url = "request_url"
        mockresponse = Mock()
        mock_get.return_value = mockresponse
        mock_sleep.return_value = mockresponse
        mockresponse.json = lambda: {"foo": "bar"}
        self.assertEqual(
            (None, None, None, "request_url"), self.cahandler._loop_poll(request_url)
        )

    @patch("requests.get")
    def test_059__loop_poll(self, mock_get):
        """CAhandler._loop_poll() - status "rejected" returned from  request get"""
        self.cahandler.polling_timeout = 6
        self.cahandler.timeout = 0
        self.cahandler.session = requests
        self.cahandler.api_host = "request_url"
        request_url = "request_url"
        mockresponse = Mock()
        mock_get.return_value = mockresponse
        mockresponse.json = lambda: {"status": "rejected", "foo": "bar"}
        self.assertEqual(
            ("Request rejected by operator", None, None, None),
            self.cahandler._loop_poll(request_url),
        )

    @patch("time.sleep")
    @patch("requests.get")
    def test_060__loop_poll(self, mock_get, mock_sleep):
        """CAhandler._loop_poll() - status "accepted" returned from  request get but no certificate in"""
        self.cahandler.polling_timeout = 6
        self.cahandler.timeout = 0
        self.cahandler.session = requests
        self.cahandler.api_host = "request_url"
        request_url = "request_url"
        mockresponse = Mock()
        mock_get.return_value = mockresponse
        mock_sleep.return_value = mockresponse
        mockresponse.json = lambda: {"status": "accepted", "foo": "bar"}
        self.assertEqual(
            ("Request accepted but no certificate returned", None, None, "request_url"),
            self.cahandler._loop_poll(request_url),
        )

    @patch("time.sleep")
    @patch("requests.get")
    def test_061__loop_poll(self, mock_get, mock_sleep):
        """CAhandler._loop_poll() - status "accepted" returned from  request "certifiate" in but no "certificateBase64" in 2dn request"""
        self.cahandler.polling_timeout = 6
        self.cahandler.timeout = 0
        self.cahandler.session = requests
        self.cahandler.api_host = "request_url"
        request_url = "request_url"
        mockresponse = Mock()
        mock_get.return_value = mockresponse
        mock_sleep.return_value = mockresponse
        mockresponse.json = lambda: {
            "status": "accepted",
            "foo": "bar",
            "certificate": "request_url/certificate",
        }
        self.assertEqual(
            (
                "Request accepted but no certificateBase64 returned",
                None,
                None,
                "request_url",
            ),
            self.cahandler._loop_poll(request_url),
        )

    @patch(
        "acme2certifier.cahandlers.certifier_ca_handler.CAhandler._pem_cert_chain_generate"
    )
    @patch("requests.get")
    def test_062__loop_poll(self, mock_get, mock_chain):
        """CAhandler._loop_poll() - status "accepted" returned from  request "certifiate" in but no "certificateBase64" in 2dn request"""
        self.cahandler.polling_timeout = 6
        self.cahandler.timeout = 0
        self.cahandler.session = requests
        self.cahandler.api_host = "request_url"
        request_url = "request_url"
        mockresponse = Mock()
        mock_get.return_value = mockresponse
        mockresponse.json = lambda: {
            "status": "accepted",
            "foo": "bar",
            "certificate": "request_url/certificate",
            "certificateBase64": "certificateBase64",
        }
        mock_chain.return_value = "foo"
        self.assertEqual(
            (None, "foo", "certificateBase64", None),
            self.cahandler._loop_poll(request_url),
        )

    @patch("acme2certifier.cahandlers.certifier_ca_handler.CAhandler._cert_get")
    def test_063_enroll(self, mock_certget):
        """CAhandler.enroll() _cert_get returns None"""
        mock_certget.return_value = {}
        self.assertEqual(
            ("internal error", None, None, None), self.cahandler.enroll("csr")
        )

    @patch("acme2certifier.cahandlers.certifier_ca_handler.CAhandler._cert_get")
    def test_064_enroll(self, mock_certget):
        """CAhandler.enroll() _cert_get returns wrong information"""
        mock_certget.return_value = {"foo": "bar"}
        self.assertEqual(
            ("no certificate information found", None, None, None),
            self.cahandler.enroll("csr"),
        )

    @patch("acme2certifier.cahandlers.certifier_ca_handler.CAhandler._cert_get")
    def test_065_enroll(self, mock_certget):
        """CAhandler.enroll() _cert_get returns status without error message"""
        mock_certget.return_value = {"foo": "bar", "status": "foo"}
        self.assertEqual(
            ("unknown error", None, None, None), self.cahandler.enroll("csr")
        )

    @patch("acme2certifier.cahandlers.certifier_ca_handler.CAhandler._cert_get")
    def test_066_enroll(self, mock_certget):
        """CAhandler.enroll() _cert_get returns status with error message"""
        mock_certget.return_value = {
            "foo": "bar",
            "status": "foo",
            "message": "message",
        }
        self.assertEqual(("message", None, None, None), self.cahandler.enroll("csr"))

    @patch(
        "acme2certifier.cahandlers.certifier_ca_handler.CAhandler._pem_cert_chain_generate"
    )
    @patch("acme2certifier.cahandlers.certifier_ca_handler.CAhandler._cert_get")
    def test_067_enroll(self, mock_certget, mock_chain):
        """CAhandler.enroll() _cert_get returns certb64"""
        mock_certget.return_value = {
            "foo": "bar",
            "certificateBase64": "certificateBase64",
        }
        mock_chain.return_value = "mock_chain"
        self.assertEqual(
            (None, "mock_chain", "certificateBase64", None),
            self.cahandler.enroll("csr"),
        )

    @patch("acme2certifier.cahandlers.certifier_ca_handler.CAhandler._loop_poll")
    @patch("acme2certifier.cahandlers.certifier_ca_handler.CAhandler._cert_get")
    def test_068_enroll(self, mock_certget, mock_loop):
        """CAhandler.enroll() _cert_get returns certb64"""
        mock_certget.return_value = {"foo": "bar", "href": "href"}
        mock_loop.return_value = ("error", "cert_bundle", "cert_raw", "poll_identifier")
        self.assertEqual(
            ("error", "cert_bundle", "cert_raw", "poll_identifier"),
            self.cahandler.enroll("csr"),
        )

    @patch(
        "acme2certifier.cahandlers.certifier_ca_handler.eab_profile_header_info_check"
    )
    @patch("acme2certifier.cahandlers.certifier_ca_handler.CAhandler._loop_poll")
    @patch("acme2certifier.cahandlers.certifier_ca_handler.CAhandler._cert_get")
    def test_069_enroll(self, mock_certget, mock_loop, mock_prof):
        """CAhandler.enroll() _cert_get returns certb64"""
        mock_certget.return_value = {"foo": "bar", "href": "href"}
        mock_loop.return_value = ("error", "cert_bundle", "cert_raw", "poll_identifier")
        mock_prof.return_value = None
        self.assertEqual(
            ("error", "cert_bundle", "cert_raw", "poll_identifier"),
            self.cahandler.enroll("csr"),
        )
        self.assertTrue(mock_prof.called)

    @patch(
        "acme2certifier.cahandlers.certifier_ca_handler.eab_profile_header_info_check"
    )
    @patch("acme2certifier.cahandlers.certifier_ca_handler.CAhandler._loop_poll")
    @patch("acme2certifier.cahandlers.certifier_ca_handler.CAhandler._cert_get")
    def test_070_enroll(self, mock_certget, mock_loop, mock_prof):
        """CAhandler.enroll() _cert_get returns certb64"""
        mock_certget.return_value = {"foo": "bar", "href": "href"}
        mock_loop.return_value = ("error", "cert_bundle", "cert_raw", "poll_identifier")
        mock_prof.return_value = None
        self.cahandler.eab_profiling = True
        self.cahandler.header_info_field = "header_info_field"
        self.assertEqual(
            ("error", "cert_bundle", "cert_raw", "poll_identifier"),
            self.cahandler.enroll("csr"),
        )
        self.assertTrue(mock_prof.called)

    @patch(
        "acme2certifier.cahandlers.certifier_ca_handler.eab_profile_header_info_check"
    )
    @patch("acme2certifier.cahandlers.certifier_ca_handler.CAhandler._loop_poll")
    @patch("acme2certifier.cahandlers.certifier_ca_handler.CAhandler._cert_get")
    def test_071_enroll(self, mock_certget, mock_loop, mock_prof):
        """CAhandler.enroll() _cert_get returns certb64"""
        mock_certget.return_value = {"foo": "bar", "href": "href"}
        mock_loop.return_value = ("error", "cert_bundle", "cert_raw", "poll_identifier")
        self.cahandler.eab_profiling = True
        self.cahandler.header_info_field = "header_info_field"
        mock_prof.return_value = "prof_error"
        self.assertEqual(("prof_error", None, None, None), self.cahandler.enroll("csr"))
        self.assertTrue(mock_prof.called)
        self.assertFalse(mock_certget.called)

    @patch(
        "acme2certifier.cahandlers.certifier_ca_handler.eab_profile_header_info_check"
    )
    @patch("acme2certifier.cahandlers.certifier_ca_handler.CAhandler._loop_poll")
    @patch("acme2certifier.cahandlers.certifier_ca_handler.CAhandler._cert_get")
    def test_072_enroll(self, mock_certget, mock_loop, mock_prof):
        """CAhandler.enroll() _cert_get returns certb64"""
        mock_certget.return_value = {"foo": "bar", "href": "href"}
        mock_loop.return_value = ("error", "cert_bundle", "cert_raw", "poll_identifier")
        self.cahandler.eab_profiling = False
        self.cahandler.header_info_field = "header_info_field"
        mock_prof.return_value = None
        self.assertEqual(
            ("error", "cert_bundle", "cert_raw", "poll_identifier"),
            self.cahandler.enroll("csr"),
        )
        self.assertTrue(mock_prof.called)
        self.assertTrue(mock_certget.called)
        self.assertEqual(self.cahandler.profile_id, None)

    @patch(
        "acme2certifier.cahandlers.certifier_ca_handler.CAhandler._ca_get_properties"
    )
    def test_073_revoke(self, mock_getca):
        """CAhandler.revoke() _ca_get_properties returns nothing"""
        mock_getca.return_value = {}
        self.assertEqual(
            (404, "urn:ietf:params:acme:error:serverInternal", "CA could not be found"),
            self.cahandler.revoke("cert"),
        )

    @patch(
        "acme2certifier.cahandlers.certifier_ca_handler.CAhandler._ca_get_properties"
    )
    def test_074_revoke(self, mock_getca):
        """CAhandler.revoke() _ca_get_properties returns wrong information"""
        mock_getca.return_value = {"foo": "bar"}
        self.assertEqual(
            (404, "urn:ietf:params:acme:error:serverInternal", "CA could not be found"),
            self.cahandler.revoke("cert"),
        )

    @patch("acme2certifier.cahandlers.certifier_ca_handler.cert_serial_get")
    @patch(
        "acme2certifier.cahandlers.certifier_ca_handler.CAhandler._ca_get_properties"
    )
    def test_075_revoke(self, mock_getca, mock_serial):
        """CAhandler.revoke() _ca_get_properties cert_serial_get failed"""
        mock_getca.return_value = {"foo": "bar", "href": "href"}
        mock_serial.return_value = None
        self.assertEqual(
            (
                404,
                "urn:ietf:params:acme:error:serverInternal",
                "failed to get serial number from cert",
            ),
            self.cahandler.revoke("cert"),
        )

    @patch(
        "acme2certifier.cahandlers.certifier_ca_handler.CAhandler._cert_get_properties"
    )
    @patch("acme2certifier.cahandlers.certifier_ca_handler.cert_serial_get")
    @patch(
        "acme2certifier.cahandlers.certifier_ca_handler.CAhandler._ca_get_properties"
    )
    def test_076_revoke(self, mock_getca, mock_serial, mock_getcert):
        """CAhandler.revoke() _ca_get_properties get_cert_properties failed"""
        mock_getca.return_value = {"foo": "bar", "href": "href"}
        mock_serial.return_value = 123
        mock_getcert.return_value = {}
        self.assertEqual(
            (
                404,
                "urn:ietf:params:acme:error:serverInternal",
                "Cert could not be found",
            ),
            self.cahandler.revoke("cert"),
        )

    @patch(
        "acme2certifier.cahandlers.certifier_ca_handler.CAhandler._cert_get_properties"
    )
    @patch("acme2certifier.cahandlers.certifier_ca_handler.cert_serial_get")
    @patch(
        "acme2certifier.cahandlers.certifier_ca_handler.CAhandler._ca_get_properties"
    )
    def test_077_revoke(self, mock_getca, mock_serial, mock_getcert):
        """CAhandler.revoke() _ca_get_properties get_cert_properties returns wrong information"""
        mock_getca.return_value = {"foo": "bar", "href": "href"}
        mock_serial.return_value = 123
        mock_getcert.return_value = {"foo": "bar"}
        self.assertEqual(
            (
                404,
                "urn:ietf:params:acme:error:serverInternal",
                "Cert could not be found",
            ),
            self.cahandler.revoke("cert"),
        )

    @patch(
        "acme2certifier.cahandlers.certifier_ca_handler.CAhandler._cert_get_properties"
    )
    @patch("acme2certifier.cahandlers.certifier_ca_handler.cert_serial_get")
    @patch(
        "acme2certifier.cahandlers.certifier_ca_handler.CAhandler._ca_get_properties"
    )
    def test_078_revoke(self, mock_getca, mock_serial, mock_getcert):
        """CAhandler.revoke() _ca_get_properties get_cert_properties empty cert_list"""
        mock_getca.return_value = {"foo": "bar", "href": "href"}
        mock_serial.return_value = 123
        mock_getcert.return_value = {"foo": "bar", "certificates": []}
        self.assertEqual(
            (
                404,
                "urn:ietf:params:acme:error:serverInternal",
                "Cert path could not be found",
            ),
            self.cahandler.revoke("cert"),
        )

    @patch(
        "acme2certifier.cahandlers.certifier_ca_handler.CAhandler._cert_get_properties"
    )
    @patch("acme2certifier.cahandlers.certifier_ca_handler.cert_serial_get")
    @patch(
        "acme2certifier.cahandlers.certifier_ca_handler.CAhandler._ca_get_properties"
    )
    def test_079_revoke(self, mock_getca, mock_serial, mock_getcert):
        """CAhandler.revoke() _ca_get_properties get_cert_properties returns cert_list with wrong information"""
        mock_getca.return_value = {"foo": "bar", "href": "href"}
        mock_serial.return_value = 123
        mock_getcert.return_value = {"foo": "bar", "certificates": [{"foo": "bar"}]}
        self.assertEqual(
            (
                404,
                "urn:ietf:params:acme:error:serverInternal",
                "Cert path could not be found",
            ),
            self.cahandler.revoke("cert"),
        )

    @patch(
        "acme2certifier.cahandlers.certifier_ca_handler.eab_profile_revocation_check"
    )
    @patch("acme2certifier.cahandlers.certifier_ca_handler.CAhandler._api_post")
    @patch("acme2certifier.cahandlers.certifier_ca_handler.CAhandler._api_get_json")
    @patch(
        "acme2certifier.cahandlers.certifier_ca_handler.cert_raw_equal",
        return_value=True,
    )
    @patch(
        "acme2certifier.cahandlers.certifier_ca_handler.CAhandler._cert_get_properties"
    )
    @patch("acme2certifier.cahandlers.certifier_ca_handler.cert_serial_get")
    @patch(
        "acme2certifier.cahandlers.certifier_ca_handler.CAhandler._ca_get_properties"
    )
    def test_080_revoke(
        self,
        mock_getca,
        mock_serial,
        mock_getcert,
        mock_equal,
        mock_getjson,
        mock_post,
        mock_eab,
    ):
        """CAhandler.revoke() _ca_get_properties get_cert_properties returns cert_list revocation successful"""
        mock_getca.return_value = {"foo": "bar", "href": "href"}
        mock_serial.return_value = 123
        self.cahandler.api_host = "https://ca.example.com"
        mock_getcert.return_value = {
            "foo": "bar",
            "certificates": [
                {"foo": "bar", "href": "https://ca.example.com/v1/certificates/1"}
            ],
        }
        mock_getjson.return_value = (None, {"certificate": "held"})
        mock_post.return_value = (200, {})
        self.assertEqual((200, None, None), self.cahandler.revoke("cert"))
        self.assertFalse(mock_eab.called)

    @patch(
        "acme2certifier.cahandlers.certifier_ca_handler.eab_profile_revocation_check"
    )
    @patch("acme2certifier.cahandlers.certifier_ca_handler.CAhandler._api_post")
    @patch("acme2certifier.cahandlers.certifier_ca_handler.CAhandler._api_get_json")
    @patch(
        "acme2certifier.cahandlers.certifier_ca_handler.cert_raw_equal",
        return_value=True,
    )
    @patch(
        "acme2certifier.cahandlers.certifier_ca_handler.CAhandler._cert_get_properties"
    )
    @patch("acme2certifier.cahandlers.certifier_ca_handler.cert_serial_get")
    @patch(
        "acme2certifier.cahandlers.certifier_ca_handler.CAhandler._ca_get_properties"
    )
    def test_081_revoke(
        self,
        mock_getca,
        mock_serial,
        mock_getcert,
        mock_equal,
        mock_getjson,
        mock_post,
        mock_eab,
    ):
        """CAhandler.revoke() _ca_get_properties get_cert_properties returns cert_list revocation successful"""
        mock_getca.return_value = {"foo": "bar", "href": "href"}
        self.cahandler.eab_profiling = True
        mock_serial.return_value = 123
        self.cahandler.api_host = "https://ca.example.com"
        mock_getcert.return_value = {
            "foo": "bar",
            "certificates": [
                {"foo": "bar", "href": "https://ca.example.com/v1/certificates/1"}
            ],
        }
        mock_getjson.return_value = (None, {"certificate": "held"})
        mock_post.return_value = (200, {})
        self.assertEqual((200, None, None), self.cahandler.revoke("cert"))
        self.assertTrue(mock_eab.called)

    @patch("acme2certifier.cahandlers.certifier_ca_handler.CAhandler._api_post")
    @patch("acme2certifier.cahandlers.certifier_ca_handler.CAhandler._api_get_json")
    @patch(
        "acme2certifier.cahandlers.certifier_ca_handler.cert_raw_equal",
        return_value=True,
    )
    @patch(
        "acme2certifier.cahandlers.certifier_ca_handler.CAhandler._cert_get_properties"
    )
    @patch("acme2certifier.cahandlers.certifier_ca_handler.cert_serial_get")
    @patch(
        "acme2certifier.cahandlers.certifier_ca_handler.CAhandler._ca_get_properties"
    )
    def test_082_revoke(
        self, mock_getca, mock_serial, mock_getcert, mock_equal, mock_getjson, mock_post
    ):
        """CAhandler.revoke() _ca_get_properties get_cert_properties returns href. revocation returns status without message"""
        mock_getca.return_value = {"foo": "bar", "href": "href"}
        mock_serial.return_value = 123
        self.cahandler.api_host = "https://ca.example.com"
        mock_getcert.return_value = {
            "foo": "bar",
            "certificates": [
                {"foo": "bar", "href": "https://ca.example.com/v1/certificates/1"}
            ],
        }
        mock_getjson.return_value = (None, {"certificate": "held"})
        mock_post.return_value = (403, {"foo": "bar", "status": "status"})
        self.assertEqual(
            (400, "urn:ietf:params:acme:error:alreadyRevoked", "no details"),
            self.cahandler.revoke("cert"),
        )

    @patch("acme2certifier.cahandlers.certifier_ca_handler.CAhandler._api_post")
    @patch("acme2certifier.cahandlers.certifier_ca_handler.CAhandler._api_get_json")
    @patch(
        "acme2certifier.cahandlers.certifier_ca_handler.cert_raw_equal",
        return_value=True,
    )
    @patch(
        "acme2certifier.cahandlers.certifier_ca_handler.CAhandler._cert_get_properties"
    )
    @patch("acme2certifier.cahandlers.certifier_ca_handler.cert_serial_get")
    @patch(
        "acme2certifier.cahandlers.certifier_ca_handler.CAhandler._ca_get_properties"
    )
    def test_083_revoke(
        self, mock_getca, mock_serial, mock_getcert, mock_equal, mock_getjson, mock_post
    ):
        """CAhandler.revoke() _ca_get_properties get_cert_properties returns href. revocation returns status with message"""
        mock_getca.return_value = {"foo": "bar", "href": "href"}
        mock_serial.return_value = 123
        self.cahandler.api_host = "https://ca.example.com"
        mock_getcert.return_value = {
            "foo": "bar",
            "certificates": [
                {"foo": "bar", "href": "https://ca.example.com/v1/certificates/1"}
            ],
        }
        mock_getjson.return_value = (None, {"certificate": "held"})
        mock_post.return_value = (
            403,
            {
                "foo": "bar",
                "status": "status",
                "message": "message",
            },
        )
        self.assertEqual(
            (400, "urn:ietf:params:acme:error:alreadyRevoked", "message"),
            self.cahandler.revoke("cert"),
        )

    def test_084_trigger(self):
        """CAhandler.trigger() - no payload given"""
        payload = None
        self.assertEqual(
            ("No payload given", None, None), self.cahandler.trigger(payload)
        )

    @patch(
        "acme2certifier.cahandlers.certifier_ca_handler.CAhandler._ca_get_properties"
    )
    @patch("acme2certifier.cahandlers.certifier_ca_handler.cert_pem2der")
    @patch("acme2certifier.cahandlers.certifier_ca_handler.b64_decode")
    @patch("acme2certifier.cahandlers.certifier_ca_handler.b64_encode")
    def test_085_trigger(self, mock_b64dec, mock_b64enc, mock_p2d, mock_caprop):
        """CAhandler.trigger() - payload  but ca_lookup failed"""
        payload = "foo"
        mock_b64dec.return_value = "foodecode"
        mock_p2d.return_value = "p2d"
        mock_caprop.return_value = {}
        self.assertEqual(
            ("Cannot find CA", None, "foodecode"), self.cahandler.trigger(payload)
        )

    @patch("acme2certifier.cahandlers.certifier_ca_handler.cert_serial_get")
    @patch(
        "acme2certifier.cahandlers.certifier_ca_handler.CAhandler._ca_get_properties"
    )
    @patch("acme2certifier.cahandlers.certifier_ca_handler.cert_pem2der")
    @patch("acme2certifier.cahandlers.certifier_ca_handler.b64_decode")
    @patch("acme2certifier.cahandlers.certifier_ca_handler.b64_encode")
    def test_086_trigger(
        self, mock_b64dec, mock_b64enc, mock_p2d, mock_caprop, mock_serial
    ):
        """CAhandler.trigger() - payload serial number lookup failed"""
        payload = "foo"
        mock_b64dec.return_value = "foodecode"
        mock_serial.return_value = None
        mock_p2d.return_value = "p2d"
        mock_caprop.return_value = {"href": "href"}
        self.assertEqual(
            ("serial number lookup via rest failed", None, "foodecode"),
            self.cahandler.trigger(payload),
        )

    @patch(
        "acme2certifier.cahandlers.certifier_ca_handler.CAhandler._cert_get_properties"
    )
    @patch("acme2certifier.cahandlers.certifier_ca_handler.cert_serial_get")
    @patch(
        "acme2certifier.cahandlers.certifier_ca_handler.CAhandler._ca_get_properties"
    )
    @patch("acme2certifier.cahandlers.certifier_ca_handler.cert_pem2der")
    @patch("acme2certifier.cahandlers.certifier_ca_handler.b64_decode")
    @patch("acme2certifier.cahandlers.certifier_ca_handler.b64_encode")
    def test_087_trigger(
        self,
        mock_b64dec,
        mock_b64enc,
        mock_p2d,
        mock_caprop,
        mock_serial,
        mock_certprop,
    ):
        """CAhandler.trigger() - payload serial number lookup failed"""
        payload = "foo"
        mock_b64dec.return_value = "foodecode"
        mock_serial.return_value = 123
        mock_p2d.return_value = "p2d"
        mock_caprop.return_value = {"href": "href"}
        mock_certprop.return_value = {}
        self.assertEqual(
            ("no certifcates found in rest query", None, "foodecode"),
            self.cahandler.trigger(payload),
        )

    @patch(
        "acme2certifier.cahandlers.certifier_ca_handler.CAhandler._pem_cert_chain_generate"
    )
    @patch(
        "acme2certifier.cahandlers.certifier_ca_handler.CAhandler._cert_get_properties"
    )
    @patch("acme2certifier.cahandlers.certifier_ca_handler.cert_serial_get")
    @patch(
        "acme2certifier.cahandlers.certifier_ca_handler.CAhandler._ca_get_properties"
    )
    @patch("acme2certifier.cahandlers.certifier_ca_handler.cert_pem2der")
    @patch("acme2certifier.cahandlers.certifier_ca_handler.b64_decode")
    @patch("acme2certifier.cahandlers.certifier_ca_handler.b64_encode")
    def test_088_trigger(
        self,
        mock_b64dec,
        mock_b64enc,
        mock_p2d,
        mock_caprop,
        mock_serial,
        mock_certprop,
        mock_chain,
    ):
        """CAhandler.trigger() - payload serial number lookup failed"""
        payload = "foo"
        mock_b64dec.return_value = "foodecode"
        mock_serial.return_value = 123
        mock_p2d.return_value = "p2d"
        mock_caprop.return_value = {"href": "href"}
        mock_certprop.return_value = {"certificates": [{"foo": "bar"}]}
        mock_chain.return_value = "chain"
        self.assertEqual((None, "chain", "foodecode"), self.cahandler.trigger(payload))

    @patch(
        "acme2certifier.cahandlers.certifier_ca_handler.CAhandler._pem_cert_chain_generate"
    )
    @patch(
        "acme2certifier.cahandlers.certifier_ca_handler.CAhandler._cert_get_properties"
    )
    @patch("acme2certifier.cahandlers.certifier_ca_handler.cert_serial_get")
    @patch(
        "acme2certifier.cahandlers.certifier_ca_handler.CAhandler._ca_get_properties"
    )
    @patch("acme2certifier.cahandlers.certifier_ca_handler.cert_pem2der")
    @patch("acme2certifier.cahandlers.certifier_ca_handler.b64_decode")
    @patch("acme2certifier.cahandlers.certifier_ca_handler.b64_encode")
    def test_089_trigger(
        self,
        mock_b64dec,
        mock_b64enc,
        mock_p2d,
        mock_caprop,
        mock_serial,
        mock_certprop,
        mock_chain,
    ):
        """CAhandler.trigger() - payload serial number lookup failed"""
        payload = "foo"
        mock_b64dec.return_value = "foodecode"
        mock_serial.return_value = 123
        mock_p2d.side_effect = Exception("p2d")
        mock_caprop.return_value = {"href": "href"}
        mock_certprop.return_value = {"certificates": [{"foo": "bar"}]}
        mock_chain.return_value = "chain"
        self.assertEqual((None, "chain", "foodecode"), self.cahandler.trigger(payload))

    def test_090__pem_cert_chain_generate(self):
        """_pem_cert_chain_generate - empty cert_dic"""
        cert_dic = {}
        self.assertFalse(self.cahandler._pem_cert_chain_generate(cert_dic))

    def test_091__pem_cert_chain_generate(self):
        """_pem_cert_chain_generate - wrong dic"""
        cert_dic = {"foo": "bar"}
        self.assertFalse(self.cahandler._pem_cert_chain_generate(cert_dic))

    def test_092__pem_cert_chain_generate(self):
        """_pem_cert_chain_generate - certificateBase64 in dict"""
        cert_dic = {"certificateBase64": "certificateBase64"}
        self.assertEqual(
            "-----BEGIN CERTIFICATE-----\ncertificateBase64\n-----END CERTIFICATE-----\n",
            self.cahandler._pem_cert_chain_generate(cert_dic),
        )

    @patch("requests.get")
    def test_093__pem_cert_chain_generate(self, mock_get):
        """_pem_cert_chain_generate - issuer in dict without certificateBase64"""
        self.cahandler.session = requests
        self.cahandler.api_host = "https://ca.example.com"
        cert_dic = {"issuer": "https://ca.example.com/issuer"}
        mockresponse = Mock()
        mock_get.return_value = mockresponse
        mockresponse.json = lambda: {"foo": "bar"}
        self.assertFalse(self.cahandler._pem_cert_chain_generate(cert_dic))

    @patch("requests.get")
    def test_094__pem_cert_chain_generate(self, mock_get):
        """_pem_cert_chain_generate - request returns "certificates" but no active"""
        self.cahandler.session = requests
        self.cahandler.api_host = "https://ca.example.com"
        cert_dic = {
            "issuer": "https://ca.example.com/issuer",
            "certificateBase64": "certificateBase641",
        }
        mockresponse1 = Mock()
        mockresponse1.json = lambda: {"certificates": "certificates"}
        mockresponse2 = Mock()
        mockresponse2.json = lambda: {"foo": "bar"}
        mock_get.side_effect = [mockresponse1, mockresponse2]
        self.assertEqual(
            "-----BEGIN CERTIFICATE-----\ncertificateBase641\n-----END CERTIFICATE-----\n",
            self.cahandler._pem_cert_chain_generate(cert_dic),
        )

    @patch("requests.get")
    def test_095__pem_cert_chain_generate(self, mock_get):
        """_pem_cert_chain_generate - request returns certificate and active, 2nd request is bogus"""
        self.cahandler.session = requests
        self.cahandler.api_host = "https://ca.example.com"
        cert_dic = {
            "issuer": "https://ca.example.com/issuer",
            "certificateBase64": "certificateBase641",
        }
        mockresponse1 = Mock()
        mockresponse1.json = lambda: {
            "certificates": {"active": "https://ca.example.com/active"}
        }
        mockresponse2 = Mock()
        mockresponse2.json = lambda: {"foo": "bar"}
        mock_get.side_effect = [mockresponse1, mockresponse2]
        self.assertEqual(
            "-----BEGIN CERTIFICATE-----\ncertificateBase641\n-----END CERTIFICATE-----\n",
            self.cahandler._pem_cert_chain_generate(cert_dic),
        )

    @patch("requests.get")
    def test_096__pem_cert_chain_generate(self, mock_get):
        """_pem_cert_chain_generate - request returns certificate two certs"""
        self.cahandler.session = requests
        self.cahandler.api_host = "https://ca.example.com"
        cert_dic = {
            "issuer": "https://ca.example.com/issuer",
            "certificateBase64": "certificateBase641",
        }
        mockresponse1 = Mock()
        mockresponse1.json = lambda: {
            "certificates": {"active": "https://ca.example.com/active"}
        }
        mockresponse2 = Mock()
        mockresponse2.json = lambda: {
            "certificateBase64": "certificateBase642",
            "issuer": "https://ca.example.com/issuer2",
        }
        mockresponse3 = Mock()
        mockresponse3.json = lambda: {"foo": "bar"}
        mock_get.side_effect = [mockresponse1, mockresponse2, mockresponse3]
        self.assertEqual(
            "-----BEGIN CERTIFICATE-----\ncertificateBase641\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\ncertificateBase642\n-----END CERTIFICATE-----\n",
            self.cahandler._pem_cert_chain_generate(cert_dic),
        )

    @patch("requests.get")
    def test_097__pem_cert_chain_generate(self, mock_get):
        """_pem_cert_chain_generate - request returns certificate three certs"""
        self.cahandler.session = requests
        self.cahandler.api_host = "https://ca.example.com"
        cert_dic = {
            "issuer": "https://ca.example.com/issuer",
            "certificateBase64": "certificateBase641",
        }
        mockresponse1 = Mock()
        mockresponse1.json = lambda: {
            "certificates": {"active": "https://ca.example.com/active"}
        }
        mockresponse2 = Mock()
        mockresponse2.json = lambda: {
            "certificateBase64": "certificateBase642",
            "issuer": "https://ca.example.com/issuer2",
        }
        mockresponse3 = Mock()
        mockresponse3.json = lambda: {
            "certificates": {"active": "https://ca.example.com/active2"}
        }
        mockresponse4 = Mock()
        mockresponse4.json = lambda: {
            "certificateBase64": "certificateBase643",
            "issuer": "https://ca.example.com/issuer3",
        }
        mockresponse5 = Mock()
        mockresponse5.json = lambda: {"foo": "bar"}
        mock_get.side_effect = [
            mockresponse1,
            mockresponse2,
            mockresponse3,
            mockresponse4,
            mockresponse5,
        ]
        self.assertEqual(
            "-----BEGIN CERTIFICATE-----\ncertificateBase641\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\ncertificateBase642\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\ncertificateBase643\n-----END CERTIFICATE-----\n",
            self.cahandler._pem_cert_chain_generate(cert_dic),
        )

    @patch("requests.get")
    def test_098__pem_cert_chain_generate(self, mock_get):
        """_pem_cert_chain_generate - issuerCa in"""
        self.cahandler.session = requests
        self.cahandler.api_host = "https://ca.example.com"
        cert_dic = {
            "issuerCa": "https://ca.example.com/issuerCa",
            "certificateBase64": "certificateBase641",
        }
        mockresponse1 = Mock()
        mockresponse1.json = lambda: {"certificates": "certificates"}
        mockresponse2 = Mock()
        mockresponse2.json = lambda: {"foo": "bar"}
        mock_get.side_effect = [mockresponse1, mockresponse2]
        self.assertEqual(
            "-----BEGIN CERTIFICATE-----\ncertificateBase641\n-----END CERTIFICATE-----\n",
            self.cahandler._pem_cert_chain_generate(cert_dic),
        )

    def test_099__enter__(self):
        """test __enter__"""
        self.cahandler.__enter__()

    @patch("requests.get")
    def test_100_request_poll(self, mock_get):
        """test request poll request returned exception"""
        self.cahandler.session = requests
        self.cahandler.api_host = "url"
        self.cahandler.request_retries = 0
        mock_get.side_effect = Exception("exc_api_get")
        result = ('"status" field not found in response.', None, None, "url", False)
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(result, self.cahandler._request_poll("url"))
        self.assertIn(
            "ERROR:test_a2c:Polling request returned an error: exc_api_get", lcm.output
        )

    @patch("requests.get")
    def test_101_request_poll(self, mock_get):
        """test request poll request returned unknown status"""
        self.cahandler.session = requests
        self.cahandler.api_host = "url"
        mockresponse = Mock()
        mockresponse.json = lambda: {"status": "unknown"}
        mock_get.return_value = mockresponse
        result = ("Unknown request status: unknown", None, None, "url", False)
        self.assertEqual(result, self.cahandler._request_poll("url"))

    @patch("requests.get")
    def test_102_request_poll(self, mock_get):
        """test request poll request returned status rejected"""
        self.cahandler.session = requests
        self.cahandler.api_host = "url"
        mockresponse = Mock()
        mockresponse.json = lambda: {"status": "rejected"}
        mock_get.return_value = mockresponse
        result = ("Request rejected by operator", None, None, "url", True)
        self.assertEqual(result, self.cahandler._request_poll("url"))

    @patch("requests.get")
    def test_103_request_poll(self, mock_get):
        """test request poll request returned status accepted but no certinformation in"""
        self.cahandler.session = requests
        self.cahandler.api_host = "url"
        mockresponse = Mock()
        mockresponse.json = lambda: {"status": "accepted", "foo": "bar"}
        mock_get.return_value = mockresponse
        result = (
            "No certificate structure in request response",
            None,
            None,
            "url",
            False,
        )
        self.assertEqual(result, self.cahandler._request_poll("url"))

    @patch("requests.get")
    def test_104_request_poll(self, mock_get):
        """test request poll request returned status accepted but no certinformation in"""
        self.cahandler.session = requests
        self.cahandler.api_host = "url"
        mockresponse = Mock()
        mockresponse.json = lambda: {
            "status": "accepted",
            "certificate": "url/certificate",
        }
        mock_get.return_value = mockresponse
        result = (
            "certificateBase64 is missing in cert request response",
            None,
            None,
            "url",
            False,
        )
        self.assertEqual(result, self.cahandler._request_poll("url"))

    @patch(
        "acme2certifier.cahandlers.certifier_ca_handler.CAhandler._pem_cert_chain_generate"
    )
    @patch("requests.get")
    def test_105_request_poll(self, mock_get, mock_pemgen):
        """test request poll request returned status accepted but no certinformation in"""
        self.cahandler.session = requests
        self.cahandler.api_host = "url"
        mockresponse = Mock()
        mockresponse.json = lambda: {
            "status": "accepted",
            "certificate": "url/certificate",
            "certificateBase64": "certificateBase64",
        }
        mock_get.return_value = mockresponse
        mock_pemgen.return_value = "bundle"
        result = (None, "bundle", "certificateBase64", "url", False)
        self.assertEqual(result, self.cahandler._request_poll("url"))

    @patch(
        "acme2certifier.cahandlers.certifier_ca_handler.eab_profile_header_info_check"
    )
    def test_106_csr_check(self, mock_eab):
        """test csr_check"""
        csr = "csr"
        mock_eab.return_value = None
        self.assertEqual(None, self.cahandler._csr_check(csr))
        self.assertTrue(mock_eab.called)

    @patch(
        "acme2certifier.cahandlers.certifier_ca_handler.eab_profile_header_info_check"
    )
    def test_107_csr_check(self, mock_eab):
        """test csr_check"""
        csr = "csr"
        mock_eab.return_value = "mock_eab"
        self.assertEqual("mock_eab", self.cahandler._csr_check(csr))
        self.assertTrue(mock_eab.called)

    @patch("acme2certifier.cahandlers.certifier_ca_handler.handler_config_check")
    def test_108_handler_check(self, mock_handler_check):
        """test handler_check"""
        mock_handler_check.return_value = "mock_handler_check"
        self.assertEqual("mock_handler_check", self.cahandler.handler_check())

    @patch("acme2certifier.cahandlers.certifier_ca_handler.load_config")
    def test_109_config_load(self, mock_load_cfg):
        """test _config_load invalid request_retries value"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {
            "api_host": "api_host",
            "api_user": "api_user",
            "api_password": "api_password",
            "ca_name": "ca_name",
            "request_retries": "invalid",
        }
        mock_load_cfg.return_value = parser
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertIn(
            "WARNING:test_a2c:Failed to parse request_retries parameter: invalid literal for int() with base 10: 'invalid'",
            lcm.output,
        )

    @patch("acme2certifier.cahandlers.certifier_ca_handler.load_config")
    def test_110_config_load(self, mock_load_cfg):
        """test _config_load invalid request_retry_backoff value"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {
            "api_host": "api_host",
            "api_user": "api_user",
            "api_password": "api_password",
            "ca_name": "ca_name",
            "request_retry_backoff": "invalid",
        }
        mock_load_cfg.return_value = parser
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertIn(
            "WARNING:test_a2c:Failed to parse request_retry_backoff parameter: could not convert string to float: 'invalid'",
            lcm.output,
        )

    @patch("acme2certifier.cahandlers.certifier_ca_handler.request_operation")
    @patch("time.sleep")
    def test_111__loop_poll(self, mock_sleep, mock_req_op):
        """CAhandler._loop_poll() - request_operation returns non-dict"""
        self.cahandler.polling_timeout = 5
        self.cahandler.session = requests
        self.cahandler.api_host = "request_url"
        mock_req_op.return_value = (200, "not_a_dict")
        result = self.cahandler._loop_poll("request_url")
        self.assertEqual((None, None, None, "request_url"), result)

    def test_112_poll_url_allowed(self):
        """poll URL must be under configured api_host"""
        self.cahandler.api_host = "https://ca.example.com"
        self.assertTrue(
            self.cahandler._poll_url_allowed("https://ca.example.com/v1/requests/1")
        )
        self.assertTrue(self.cahandler._poll_url_allowed("https://ca.example.com"))
        self.assertFalse(
            self.cahandler._poll_url_allowed("https://evil.example.com/v1/requests/1")
        )
        self.assertFalse(
            self.cahandler._poll_url_allowed("https://ca.example.com.evil/x")
        )
        self.assertFalse(self.cahandler._poll_url_allowed("file:///etc/passwd"))

    def test_113_request_poll_rejects_foreign_host(self):
        """_request_poll refuses URLs outside api_host"""
        self.cahandler.api_host = "https://ca.example.com"
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            result = self.cahandler._request_poll("https://evil.example.com/x")
        self.assertEqual(
            (
                "poll URL host does not match configured api_host",
                None,
                None,
                "https://evil.example.com/x",
                False,
            ),
            result,
        )
        self.assertTrue(any("Rejecting poll URL" in line for line in lcm.output))

    def test_114_poll_url_allowed_missing_api_host_or_url(self):
        """_poll_url_allowed fails closed when api_host or URL is empty"""
        self.cahandler.api_host = None
        self.assertFalse(
            self.cahandler._poll_url_allowed("https://ca.example.com/v1/x")
        )
        self.cahandler.api_host = "https://ca.example.com"
        self.assertFalse(self.cahandler._poll_url_allowed(""))
        self.assertFalse(self.cahandler._poll_url_allowed(None))

    def test_115_loop_poll_rejects_foreign_host(self):
        """_loop_poll refuses URLs outside api_host"""
        self.cahandler.api_host = "https://ca.example.com"
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            result = self.cahandler._loop_poll("https://evil.example.com/x")
        self.assertEqual(
            (
                "poll URL host does not match configured api_host",
                None,
                None,
                "https://evil.example.com/x",
            ),
            result,
        )
        self.assertTrue(any("Rejecting poll URL" in line for line in lcm.output))

    @patch("acme2certifier.cahandlers.certifier_ca_handler.request_operation")
    def test_116__pem_list_cert_get(self, mock_req_op):
        """CAhandler._pem_list_cert_get() - second request_operation returns non-dict"""
        self.cahandler.session = requests
        self.cahandler.api_host = "https://ca.example.com"
        cert_dic = {"issuerCa": "https://ca.example.com/issuer"}
        mock_req_op.side_effect = [
            (200, {"certificates": {"active": "https://ca.example.com/active"}}),
            (200, "not_a_dict"),
        ]
        result = self.cahandler._pem_list_cert_get(cert_dic)
        self.assertEqual({}, result)

    @patch("acme2certifier.cahandlers.certifier_ca_handler.request_operation")
    def test_117_pem_list_cert_get_rejects_foreign_issuer(self, mock_req_op):
        """Nested issuer URL outside api_host is not fetched"""
        self.cahandler.session = requests
        self.cahandler.api_host = "https://ca.example.com"
        with self.assertLogs("test_a2c", level="WARNING") as lcm:
            result = self.cahandler._pem_list_cert_get(
                {"issuer": "https://evil.example.com/issuer"}
            )
        self.assertEqual({}, result)
        mock_req_op.assert_not_called()
        self.assertTrue(any("Rejecting CA-provided URL" in line for line in lcm.output))

    @patch("acme2certifier.cahandlers.certifier_ca_handler.request_operation")
    def test_118_pem_list_cert_get_rejects_foreign_active(self, mock_req_op):
        """Nested certificates.active URL outside api_host is not fetched"""
        self.cahandler.session = requests
        self.cahandler.api_host = "https://ca.example.com"
        mock_req_op.return_value = (
            200,
            {"certificates": {"active": "https://evil.example.com/active"}},
        )
        with self.assertLogs("test_a2c", level="WARNING") as lcm:
            result = self.cahandler._pem_list_cert_get(
                {"issuer": "https://ca.example.com/issuer"}
            )
        self.assertEqual({}, result)
        self.assertEqual(1, mock_req_op.call_count)
        self.assertTrue(any("Rejecting CA-provided URL" in line for line in lcm.output))

    @patch("acme2certifier.cahandlers.certifier_ca_handler.request_operation")
    def test_119_api_poll_rejects_foreign_certificate(self, mock_req_op):
        """_api_poll refuses certificate href outside api_host"""
        self.cahandler.session = requests
        self.cahandler.api_host = "https://ca.example.com"
        with self.assertLogs("test_a2c", level="WARNING") as lcm:
            error, bundle, raw = self.cahandler._api_poll(
                {"certificate": "https://evil.example.com/cert"}
            )
        self.assertEqual(
            "CA-provided URL host does not match configured api_host", error
        )
        self.assertIsNone(bundle)
        self.assertIsNone(raw)
        mock_req_op.assert_not_called()
        self.assertTrue(any("Rejecting CA-provided URL" in line for line in lcm.output))

    @patch("acme2certifier.cahandlers.certifier_ca_handler.request_operation")
    def test_120_poll_cert_get_rejects_foreign_certificate(self, mock_req_op):
        """_poll_cert_get refuses nested certificate URL outside api_host"""
        self.cahandler.session = requests
        self.cahandler.api_host = "https://ca.example.com"
        with self.assertLogs("test_a2c", level="WARNING"):
            error, bundle, raw, poll_id, break_loop = self.cahandler._poll_cert_get(
                {
                    "status": "accepted",
                    "certificate": "https://evil.example.com/cert",
                },
                "poll-id",
                None,
            )
        self.assertEqual(
            "CA-provided URL host does not match configured api_host", error
        )
        self.assertIsNone(bundle)
        self.assertIsNone(raw)
        self.assertEqual("poll-id", poll_id)
        self.assertTrue(break_loop)
        mock_req_op.assert_not_called()

    @patch(
        "acme2certifier.cahandlers.certifier_ca_handler.eab_profile_header_info_check"
    )
    def test_121_csr_check_rebinds_auth_after_profile(self, mock_eab):
        """_csr_check rebuilds Basic auth from profile credentials"""

        def _apply_profile(_logger, cahandler, _csr, _field):
            cahandler.api_user = "tenant"
            cahandler.api_password = "tenant-password"
            return None

        mock_eab.side_effect = _apply_profile
        self.cahandler.eab_profiling = True
        self.cahandler.api_user = "admin"
        self.cahandler.api_password = "admin-password"
        self.cahandler._auth_set()
        self.assertIsNone(self.cahandler._csr_check("csr"))
        self.assertEqual("tenant", self.cahandler.session.auth.username)
        self.assertEqual("tenant-password", self.cahandler.session.auth.password)

    @patch("acme2certifier.cahandlers.certifier_ca_handler.CAhandler._request_poll")
    @patch("acme2certifier.cahandlers.certifier_ca_handler.CAhandler._csr_check")
    def test_122_poll_applies_profile(self, mock_csr, mock_poll):
        """poll applies the EAB profile before talking to the CA"""
        mock_csr.return_value = None
        mock_poll.return_value = (
            "error",
            "cert_bundle",
            "cert_raw",
            "poll_identifier",
            "rejected",
        )
        self.cahandler.eab_profiling = True
        self.assertEqual(
            ("error", "cert_bundle", "cert_raw", "poll_identifier", "rejected"),
            self.cahandler.poll("cert_name", "poll_identifier", "csr"),
        )
        mock_csr.assert_called_once_with("csr")
        self.assertTrue(mock_poll.called)

    @patch(
        "acme2certifier.cahandlers.certifier_ca_handler.eab_profile_revocation_check"
    )
    @patch(
        "acme2certifier.cahandlers.certifier_ca_handler.CAhandler._ca_get_properties"
    )
    def test_123_revoke_rebinds_auth_after_profile(self, mock_getca, mock_eab):
        """revoke rebuilds Basic auth from profile credentials"""

        def _apply_profile(_logger, cahandler, _cert):
            cahandler.api_user = "tenant"
            cahandler.api_password = "tenant-password"

        mock_eab.side_effect = _apply_profile
        mock_getca.return_value = {}
        self.cahandler.eab_profiling = True
        self.cahandler.api_user = "admin"
        self.cahandler.api_password = "admin-password"
        self.cahandler._auth_set()
        self.cahandler.revoke("cert")
        self.assertEqual("tenant", self.cahandler.session.auth.username)

    @patch(
        "acme2certifier.cahandlers.certifier_ca_handler.eab_profile_revocation_check"
    )
    @patch(
        "acme2certifier.cahandlers.certifier_ca_handler.CAhandler._ca_get_properties"
    )
    @patch("acme2certifier.cahandlers.certifier_ca_handler.b64_encode")
    @patch("acme2certifier.cahandlers.certifier_ca_handler.cert_pem2der")
    @patch("acme2certifier.cahandlers.certifier_ca_handler.b64_decode")
    def test_124_trigger_applies_profile(
        self, mock_b64dec, mock_p2d, mock_b64enc, mock_getca, mock_eab
    ):
        """trigger applies the EAB profile before talking to the CA"""
        mock_b64dec.return_value = b"cert"
        mock_p2d.return_value = b"der"
        mock_b64enc.return_value = "cert_raw"
        mock_getca.return_value = {}
        self.cahandler.eab_profiling = True
        self.cahandler.api_user = "admin"
        self.cahandler.api_password = "admin-password"
        self.cahandler.trigger("payload")
        mock_eab.assert_called_once()
        self.assertTrue(mock_getca.called)

    @patch("acme2certifier.cahandlers.certifier_ca_handler.CAhandler._api_post")
    @patch("acme2certifier.cahandlers.certifier_ca_handler.CAhandler._api_get_json")
    @patch(
        "acme2certifier.cahandlers.certifier_ca_handler.cert_raw_equal",
        return_value=False,
    )
    @patch(
        "acme2certifier.cahandlers.certifier_ca_handler.CAhandler._cert_get_properties"
    )
    @patch("acme2certifier.cahandlers.certifier_ca_handler.cert_serial_get")
    @patch(
        "acme2certifier.cahandlers.certifier_ca_handler.CAhandler._ca_get_properties"
    )
    def test_125_revoke_held_cert_mismatch(
        self, mock_getca, mock_serial, mock_getcert, mock_equal, mock_getjson, mock_post
    ):
        """revoke refuses a Certifier-held certificate that does not match"""
        mock_getca.return_value = {"foo": "bar", "href": "href"}
        mock_serial.return_value = 123
        mock_getcert.return_value = {
            "foo": "bar",
            "certificates": [{"foo": "bar", "href": "href"}],
        }
        mock_getjson.return_value = (None, {"certificate": "other"})
        code, message, detail = self.cahandler.revoke("cert")
        self.assertEqual(400, code)
        self.assertEqual("Certificate was not issued by this CA", detail)
        mock_post.assert_not_called()
        self.assertTrue(message)

    @patch("acme2certifier.cahandlers.certifier_ca_handler.CAhandler._api_post")
    @patch("acme2certifier.cahandlers.certifier_ca_handler.CAhandler._api_get_json")
    @patch(
        "acme2certifier.cahandlers.certifier_ca_handler.cert_raw_equal",
        return_value=True,
    )
    @patch(
        "acme2certifier.cahandlers.certifier_ca_handler.CAhandler._cert_get_properties"
    )
    def test_126_certificate_revoke_rejects_foreign_href(
        self, mock_getcert, mock_equal, mock_getjson, mock_post
    ):
        """_certificate_revoke does not post to a certificate href outside api_host"""
        self.cahandler.api_host = "https://ca.example.com"
        mock_getcert.return_value = {
            "certificates": [{"href": "https://evil.example.com/v1/certificates/1"}]
        }
        mock_getjson.return_value = (None, {"certificate": "held"})
        with self.assertLogs("test_a2c", level="WARNING") as lcm:
            result = self.cahandler._certificate_revoke(
                "123", {"href": "href"}, "unspecified", "rev_date", "cert"
            )
        self.assertEqual(
            (
                500,
                "urn:ietf:params:acme:error:serverInternal",
                "CA-provided URL host does not match configured api_host",
            ),
            result,
        )
        mock_post.assert_not_called()
        self.assertTrue(any("Rejecting CA-provided URL" in line for line in lcm.output))

    @patch("acme2certifier.cahandlers.certifier_ca_handler.CAhandler._api_post")
    @patch("acme2certifier.cahandlers.certifier_ca_handler.CAhandler._api_get_json")
    @patch(
        "acme2certifier.cahandlers.certifier_ca_handler.cert_raw_equal",
        return_value=True,
    )
    @patch(
        "acme2certifier.cahandlers.certifier_ca_handler.CAhandler._cert_get_properties"
    )
    def test_127_certificate_revoke_posts_below_api_host(
        self, mock_getcert, mock_equal, mock_getjson, mock_post
    ):
        """_certificate_revoke posts the status change to a href below api_host"""
        self.cahandler.api_host = "https://ca.example.com"
        mock_getcert.return_value = {
            "certificates": [{"href": "https://ca.example.com/v1/certificates/1"}]
        }
        mock_getjson.return_value = (None, {"certificate": "held"})
        mock_post.return_value = (200, {})
        self.assertEqual(
            (200, None, None),
            self.cahandler._certificate_revoke(
                "123", {"href": "href"}, "unspecified", "rev_date", "cert"
            ),
        )
        mock_post.assert_called_once_with(
            "https://ca.example.com/v1/certificates/1/status",
            {
                "newStatus": "revoked",
                "crlReason": "unspecified",
                "invalidityDate": "rev_date",
            },
        )

    @patch("acme2certifier.cahandlers.certifier_ca_handler.CAhandler._api_post")
    @patch("acme2certifier.cahandlers.certifier_ca_handler.CAhandler._api_get_json")
    @patch(
        "acme2certifier.cahandlers.certifier_ca_handler.cert_raw_equal",
        return_value=True,
    )
    @patch(
        "acme2certifier.cahandlers.certifier_ca_handler.CAhandler._cert_get_properties"
    )
    def test_128_certificate_revoke_rejects_non_dict_response(
        self, mock_getcert, mock_equal, mock_getjson, mock_post
    ):
        """_certificate_revoke fails when the status POST does not return a dict"""
        self.cahandler.api_host = "https://ca.example.com"
        mock_getcert.return_value = {
            "certificates": [{"href": "https://ca.example.com/v1/certificates/1"}]
        }
        mock_getjson.return_value = (None, {"certificate": "held"})
        mock_post.return_value = (200, "Redirect refused")
        with self.assertLogs("test_a2c", level="ERROR") as lcm:
            self.assertEqual(
                (
                    500,
                    "urn:ietf:params:acme:error:serverInternal",
                    "CA revocation failed",
                ),
                self.cahandler._certificate_revoke(
                    "123", {"href": "href"}, "unspecified", "rev_date", "cert"
                ),
            )
        self.assertIn(
            "Revocation request failed with http status 200: Redirect refused",
            lcm.output[0],
        )

    @patch("acme2certifier.cahandlers.certifier_ca_handler.CAhandler._api_post")
    @patch("acme2certifier.cahandlers.certifier_ca_handler.CAhandler._api_get_json")
    @patch(
        "acme2certifier.cahandlers.certifier_ca_handler.cert_raw_equal",
        return_value=True,
    )
    @patch(
        "acme2certifier.cahandlers.certifier_ca_handler.CAhandler._cert_get_properties"
    )
    def test_129_certificate_revoke_rejects_empty_response(
        self, mock_getcert, mock_equal, mock_getjson, mock_post
    ):
        """_certificate_revoke fails when the status POST returns no body"""
        self.cahandler.api_host = "https://ca.example.com"
        mock_getcert.return_value = {
            "certificates": [{"href": "https://ca.example.com/v1/certificates/1"}]
        }
        mock_getjson.return_value = (None, {"certificate": "held"})
        mock_post.return_value = (200, None)
        self.assertEqual(
            (500, "urn:ietf:params:acme:error:serverInternal", "CA revocation failed"),
            self.cahandler._certificate_revoke(
                "123", {"href": "href"}, "unspecified", "rev_date", "cert"
            ),
        )

    @patch(
        "acme2certifier.cahandlers.certifier_ca_handler.CAhandler._ca_get_properties"
    )
    @patch(
        "acme2certifier.cahandlers.certifier_ca_handler.eab_profile_revocation_check"
    )
    @patch(
        "acme2certifier.cahandlers.certifier_ca_handler.eab_profile_header_info_check"
    )
    @patch("acme2certifier.cahandlers.certifier_ca_handler.load_config")
    def test_130_proxy_follows_eab_profile(
        self, mock_cfg, mock_enr, mock_rev, mock_caprop
    ):
        """an api_host set by the eab profile gets the proxy of that host"""
        parser = configparser.ConfigParser()
        parser["DEFAULT"]["proxy_server_list"] = '{"lab.local": "http://labproxy:3128"}'
        mock_cfg.return_value = parser

        def _profile_apply(_logger, cahandler, *_args, **_kwargs):
            cahandler.api_host = "https://certifier.lab.local"

        mock_enr.side_effect = _profile_apply
        mock_rev.side_effect = _profile_apply
        mock_caprop.return_value = {}
        self.cahandler.eab_profiling = True
        for action in (self.cahandler._csr_check, self.cahandler.revoke):
            self.cahandler.api_host = "https://certifier.example.com"
            self.cahandler.proxy = {"http": "http://proxy:3128"}
            action("foo")
            self.assertEqual(
                {"http": "http://labproxy:3128", "https": "http://labproxy:3128"},
                self.cahandler.proxy,
            )

    @patch("acme2certifier.cahandlers.certifier_ca_handler.CAhandler._api_post")
    @patch("acme2certifier.cahandlers.certifier_ca_handler.CAhandler._api_get_json")
    @patch(
        "acme2certifier.cahandlers.certifier_ca_handler.cert_raw_equal",
        return_value=True,
    )
    @patch(
        "acme2certifier.cahandlers.certifier_ca_handler.CAhandler._cert_get_properties"
    )
    def test_131_certificate_revoke_rejects_non_2xx_json(
        self, mock_getcert, mock_equal, mock_getjson, mock_post
    ):
        """_certificate_revoke fails when the CA returns JSON without confirming revocation"""
        self.cahandler.api_host = "https://ca.example.com"
        mock_getcert.return_value = {
            "certificates": [{"href": "https://ca.example.com/v1/certificates/1"}]
        }
        mock_getjson.return_value = (None, {"certificate": "held"})
        mock_post.return_value = (403, {"error": "forbidden"})
        with self.assertLogs("test_a2c", level="ERROR") as lcm:
            self.assertEqual(
                (
                    500,
                    "urn:ietf:params:acme:error:serverInternal",
                    "CA revocation failed",
                ),
                self.cahandler._certificate_revoke(
                    "123", {"href": "href"}, "unspecified", "rev_date", "cert"
                ),
            )
        self.assertIn(
            "Revocation request failed with http status 403: {'error': 'forbidden'}",
            lcm.output[0],
        )

    @patch("acme2certifier.cahandlers.certifier_ca_handler.CAhandler._api_post")
    @patch("acme2certifier.cahandlers.certifier_ca_handler.CAhandler._api_get_json")
    @patch(
        "acme2certifier.cahandlers.certifier_ca_handler.cert_raw_equal",
        return_value=True,
    )
    @patch(
        "acme2certifier.cahandlers.certifier_ca_handler.CAhandler._cert_get_properties"
    )
    def test_132_certificate_revoke_rejects_2xx_non_object(
        self, mock_getcert, mock_equal, mock_getjson, mock_post
    ):
        """_certificate_revoke fails when a 2xx reply is not a JSON object"""
        self.cahandler.api_host = "https://ca.example.com"
        mock_getcert.return_value = {
            "certificates": [{"href": "https://ca.example.com/v1/certificates/1"}]
        }
        mock_getjson.return_value = (None, {"certificate": "held"})
        mock_post.return_value = (200, [])
        self.assertEqual(
            (500, "urn:ietf:params:acme:error:serverInternal", "CA revocation failed"),
            self.cahandler._certificate_revoke(
                "123", {"href": "href"}, "unspecified", "rev_date", "cert"
            ),
        )

    @patch(
        "acme2certifier.cahandlers.certifier_ca_handler.CAhandler._pem_list_cert_get"
    )
    def test_133__pem_list_build(self, mock_get):
        """_pem_list_build - CA certificate refers to itself as issuer"""
        cert_dic = {"issuer": "issuer", "certificateBase64": "certificateBase640"}
        mock_get.return_value = {
            "issuer": "issuer",
            "certificateBase64": "certificateBase640",
        }
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(
                ["certificateBase640"], self.cahandler._pem_list_build(cert_dic)
            )
        self.assertIn(
            "WARNING:test_a2c:Circular issuer reference in CA response. "
            "Stop building certificate chain.",
            lcm.output,
        )
        self.assertEqual(1, mock_get.call_count)

    @patch(
        "acme2certifier.cahandlers.certifier_ca_handler.CAhandler._pem_list_cert_get"
    )
    def test_134__pem_list_build(self, mock_get):
        """_pem_list_build - issuer links never end"""
        cert_dic = {"issuer": "issuer", "certificateBase64": "certificateBase640"}
        mock_get.side_effect = [
            {"issuer": "issuer", "certificateBase64": f"certificateBase64{cnt}"}
            for cnt in range(1, 50)
        ]
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(
                [f"certificateBase64{cnt}" for cnt in range(0, 10)],
                self.cahandler._pem_list_build(cert_dic),
            )
        self.assertIn(
            "ERROR:test_a2c:Certificate chain exceeds 10 certificates. "
            "Stop building certificate chain.",
            lcm.output,
        )
        self.assertEqual(9, mock_get.call_count)


    @patch("acme2certifier.cahandlers.certifier_ca_handler.CAhandler._api_post")
    @patch("acme2certifier.cahandlers.certifier_ca_handler.CAhandler._api_get_json")
    @patch(
        "acme2certifier.cahandlers.certifier_ca_handler.CAhandler._cert_get_properties"
    )
    def test_135_certificate_revoke_checks_certificate_base64(
        self, mock_getcert, mock_getjson, mock_post
    ):
        """Only revoke when Certifier's certificateBase64 matches the ACME leaf."""
        from test.issuer_first_fixture import issuer_first_fixture

        leaf = issuer_first_fixture()[3]
        other = issuer_first_fixture()[3]
        submitted = leaf.translate(str.maketrans("+/", "-_")).rstrip("=")
        self.cahandler.api_host = "https://ca.example.com"
        href = "https://ca.example.com/v1/certificates/1"
        mock_getcert.return_value = {"certificates": [{"href": href}]}
        args = ("123", {"href": "href"}, "unspecified", "rev_date", submitted)

        mock_getjson.return_value = (None, {"certificateBase64": other, "cert": leaf})
        with self.assertLogs("test_a2c", level="ERROR") as logs:
            self.assertEqual(400, self.cahandler._certificate_revoke(*args)[0])
        self.assertIn("ERROR:test_a2c:Certificate was not issued by this CA", logs.output)
        mock_post.assert_not_called()

        mock_getjson.return_value = (None, {"certificateBase64": leaf})
        mock_post.return_value = (200, {})
        self.assertEqual((200, None, None), self.cahandler._certificate_revoke(*args))
        mock_post.assert_called_once()


if __name__ == "__main__":

    if os.path.exists("acme_test.db"):
        os.remove("acme_test.db")
    unittest.main()
