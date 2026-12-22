#!/usr/bin/python
# -*- coding: utf-8 -*-
"""unittests for ejbca rest handler"""

# pylint: disable= C0415, W0212
import unittest
import sys
import os
from unittest.mock import patch, Mock
import configparser

sys.path.insert(0, ".")
sys.path.insert(1, "..")


class TestACMEHandler(unittest.TestCase):
    """test class for ejbca_ca_handler"""

    def setUp(self):
        """setup unittest"""
        import logging

        logging.basicConfig(level=logging.CRITICAL)
        self.logger = logging.getLogger("test_a2c")
        from acme2certifier.cahandlers.ejbca_ca_handler import CAhandler

        self.cahandler = CAhandler(False, self.logger)

    def test_001_default(self):
        """default test which always passes"""
        self.assertEqual("foo", "foo")

    def test_002__config_server_load(self):
        """test _config_server_load()"""
        parser = configparser.ConfigParser()
        parser["foo"] = {"foo": "bar"}
        self.cahandler._config_server_load(parser)
        self.assertFalse(self.cahandler.api_host)
        self.assertEqual(5, self.cahandler.request_timeout)
        self.assertTrue(self.cahandler.ca_bundle)

    def test_003__config_server_load(self):
        """test _config_server_load()"""
        config_dic = {"foo": "bar"}
        self.cahandler._config_server_load(config_dic)
        self.assertFalse(self.cahandler.api_host)
        self.assertEqual(5, self.cahandler.request_timeout)
        self.assertTrue(self.cahandler.ca_bundle)

    def test_004__config_server_load(self):
        """test _config_server_load()"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"foo": "bar"}
        self.cahandler._config_server_load(parser)
        self.assertFalse(self.cahandler.api_host)
        self.assertEqual(5, self.cahandler.request_timeout)
        self.assertTrue(self.cahandler.ca_bundle)

    def test_005__config_server_load(self):
        """test _config_server_load()"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"api_host": "api_host"}
        self.cahandler._config_server_load(parser)
        self.assertEqual("api_host", self.cahandler.api_host)
        self.assertEqual(5, self.cahandler.request_timeout)
        self.assertTrue(self.cahandler.ca_bundle)

    def test_006__config_server_load(self):
        """test _config_server_load()"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"request_timeout": 10}
        self.cahandler._config_server_load(parser)
        self.assertFalse(self.cahandler.api_host)
        self.assertEqual(10, self.cahandler.request_timeout)
        self.assertTrue(self.cahandler.ca_bundle)

    def test_007__config_server_load(self):
        """test _config_server_load()"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"request_timeout": "20"}
        self.cahandler._config_server_load(parser)
        self.assertFalse(self.cahandler.api_host)
        self.assertEqual(20, self.cahandler.request_timeout)
        self.assertTrue(self.cahandler.ca_bundle)

    def test_008__config_server_load(self):
        """test _config_server_load()"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"request_timeout": "aa"}
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_server_load(parser)
        self.assertIn(
            "ERROR:test_a2c:Failed to parse request_timeout parameter: invalid literal for int() with base 10: 'aa'",
            lcm.output,
        )
        self.assertFalse(self.cahandler.api_host)
        self.assertEqual(5, self.cahandler.request_timeout)
        self.assertTrue(self.cahandler.ca_bundle)

    def test_009__config_server_load(self):
        """test _config_server_load()"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"ca_bundle": "ca_bundle"}
        self.cahandler._config_server_load(parser)
        self.assertFalse(self.cahandler.api_host)
        self.assertEqual(5, self.cahandler.request_timeout)
        self.assertEqual("ca_bundle", self.cahandler.ca_bundle)

    def test_010__config_server_load(self):
        """test _config_server_load()"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"ca_bundle": False}
        self.cahandler._config_server_load(parser)
        self.assertFalse(self.cahandler.api_host)
        self.assertEqual(5, self.cahandler.request_timeout)
        self.assertFalse(self.cahandler.ca_bundle)

    def test_011__config_auth_load(self):
        """test _config_server_load()"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"foo": "bar"}
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_auth_load(parser)
        self.assertFalse(self.cahandler.username)
        self.assertFalse(self.cahandler.enrollment_code)
        self.assertFalse(self.cahandler.session)
        self.assertFalse(self.cahandler.username_append_cn)
        self.assertIn(
            'ERROR:test_a2c:Configuration error: "cert_file"/"cert_passphrase" parameter is missing in configuration file',
            lcm.output,
        )

    def test_012__config_auth_load(self):
        """test _config_server_load()"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"username": "username"}
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_auth_load(parser)
        self.assertEqual("username", self.cahandler.username)
        self.assertFalse(self.cahandler.enrollment_code)
        self.assertFalse(self.cahandler.session)
        self.assertFalse(self.cahandler.username_append_cn)
        self.assertIn(
            'ERROR:test_a2c:Configuration error: "cert_file"/"cert_passphrase" parameter is missing in configuration file',
            lcm.output,
        )

    def test_013__config_auth_load(self):
        """test _config_server_load()"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"enrollment_code": "enrollment_code"}
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_auth_load(parser)
        self.assertEqual("enrollment_code", self.cahandler.enrollment_code)
        self.assertFalse(self.cahandler.username)
        self.assertFalse(self.cahandler.session)
        self.assertFalse(self.cahandler.username_append_cn)
        self.assertIn(
            'ERROR:test_a2c:Configuration error: "cert_file"/"cert_passphrase" parameter is missing in configuration file',
            lcm.output,
        )

    def test_014__config_auth_load(self):
        """test _config_server_load()"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"username_append_cn": True}
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_auth_load(parser)
        self.assertFalse(self.cahandler.username)
        self.assertFalse(self.cahandler.session)
        self.assertTrue(self.cahandler.username_append_cn)
        self.assertNotIn(
            'ERROR:test_a2c:Configuration error: "username" parameter is missing in config file',
            lcm.output,
        )
        self.assertIn(
            'ERROR:test_a2c:Configuration error: "cert_file"/"cert_passphrase" parameter is missing in configuration file',
            lcm.output,
        )

    def test_015__config_auth_load(self):
        """test _config_server_load()"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"username_append_cn": False}
        self.cahandler._config_auth_load(parser)
        self.assertFalse(self.cahandler.username)
        self.assertFalse(self.cahandler.session)
        self.assertFalse(self.cahandler.username_append_cn)

    def test_016__config_auth_load(self):
        """test _config_server_load()"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"username_append_cn": "aa"}
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_auth_load(parser)
        self.assertFalse(self.cahandler.username)
        self.assertFalse(self.cahandler.session)
        self.assertFalse(self.cahandler.username_append_cn)
        self.assertIn(
            "ERROR:test_a2c:Could not load username_append_cn parameter, using default value: False",
            lcm.output,
        )

    def test_017__config_auth_load(self):
        """test _config_server_load()"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"cert_passphrase": "cert_passphrase"}
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_auth_load(parser)
        self.assertFalse(self.cahandler.username)
        self.assertFalse(self.cahandler.enrollment_code)
        self.assertFalse(self.cahandler.session)
        self.assertFalse(self.cahandler.username_append_cn)
        self.assertIn(
            'ERROR:test_a2c:Configuration error: "cert_file"/"cert_passphrase" parameter is missing in configuration file',
            lcm.output,
        )

    def test_018__config_auth_load(self):
        """test _config_server_load()"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"cert_file": "cert_file"}
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_auth_load(parser)
        self.assertFalse(self.cahandler.username)
        self.assertFalse(self.cahandler.enrollment_code)
        self.assertFalse(self.cahandler.session)
        self.assertFalse(self.cahandler.username_append_cn)
        self.assertIn(
            'ERROR:test_a2c:Configuration error: "cert_file"/"cert_passphrase" parameter is missing in configuration file',
            lcm.output,
        )

    @patch("acme2certifier.cahandlers.ejbca_ca_handler.requests.Session")
    def test_019__config_auth_load(self, mock_sess):
        """test _config_server_load()"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {
            "cert_file": "cert_file",
            "cert_passphrase": "cert_passphrase",
        }
        mock_sess.return_value = Mock()
        mock_sess.return_value.__enter__ = Mock()
        mock_sess.return_value.__exit__ = Mock()
        self.cahandler._config_auth_load(parser)
        self.assertFalse(self.cahandler.username_append_cn)
        self.assertFalse(self.cahandler.username)
        self.assertFalse(self.cahandler.enrollment_code)
        self.assertTrue(self.cahandler.session)

    def test_020__config_cainfo_load(self):
        """test _config_server_load()"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"foo": "bar"}
        self.cahandler._config_cainfo_load(parser)
        self.assertFalse(self.cahandler.ca_name)
        self.assertFalse(self.cahandler.cert_profile_name)
        self.assertFalse(self.cahandler.ee_profile_name)

    def test_021__config_cainfo_load(self):
        """test _config_server_load()"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"ca_name": "ca_name"}
        self.cahandler._config_cainfo_load(parser)
        self.assertEqual("ca_name", self.cahandler.ca_name)
        self.assertFalse(self.cahandler.cert_profile_name)
        self.assertFalse(self.cahandler.ee_profile_name)

    def test_022__config_cainfo_load(self):
        """test _config_server_load()"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"cert_profile_name": "cert_profile_name"}
        self.cahandler._config_cainfo_load(parser)
        self.assertFalse(self.cahandler.ca_name)
        self.assertEqual("cert_profile_name", self.cahandler.cert_profile_name)
        self.assertFalse(self.cahandler.ee_profile_name)

    def test_023__config_cainfo_load(self):
        """test _config_server_load()"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"ee_profile_name": "ee_profile_name"}
        self.cahandler._config_cainfo_load(parser)
        self.assertFalse(self.cahandler.ca_name)
        self.assertFalse(self.cahandler.cert_profile_name)
        self.assertEqual("ee_profile_name", self.cahandler.ee_profile_name)

    @patch("acme2certifier.cahandlers.ejbca_ca_handler.CAhandler._config_server_load")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.CAhandler._config_auth_load")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.CAhandler._config_cainfo_load")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.load_config")
    def test_024_config_load(
        self, mock_load_cfg, mock_cainfo, mock_auth_load, mock_server_load
    ):
        """load config"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"foo": "bar"}
        mock_load_cfg.return_value = parser
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertTrue(mock_cainfo.called)
        self.assertTrue(mock_auth_load.called)
        self.assertTrue(mock_server_load.called)
        self.assertIn(
            'ERROR:test_a2c:Configuration error: parameter "api_host" is missing in configuration file',
            lcm.output,
        )
        self.assertIn(
            'ERROR:test_a2c:Configuration error: parameter "ee_profile_name" is missing in configuration file',
            lcm.output,
        )
        self.assertIn(
            'ERROR:test_a2c:Configuration error: parameter "cert_profile_name" is missing in configuration file',
            lcm.output,
        )
        self.assertIn(
            'ERROR:test_a2c:Configuration error: parameter "ca_name" is missing in configuration file',
            lcm.output,
        )
        self.assertIn(
            'ERROR:test_a2c:Configuration error: parameter "enrollment_code" is missing in configuration file',
            lcm.output,
        )
        self.assertIn(
            'ERROR:test_a2c:Configuration error: parameter "username" is missing in configuration file',
            lcm.output,
        )

    @patch("acme2certifier.cahandlers.ejbca_ca_handler.CAhandler._config_server_load")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.CAhandler._config_auth_load")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.CAhandler._config_cainfo_load")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.load_config")
    def test_025_config_load(
        self, mock_load_cfg, mock_cainfo, mock_auth_load, mock_server_load
    ):
        """load config"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"foo": "bar"}
        mock_load_cfg.return_value = parser
        self.cahandler.api_host = "api_host"
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertTrue(mock_cainfo.called)
        self.assertTrue(mock_auth_load.called)
        self.assertTrue(mock_server_load.called)
        self.assertIn(
            'ERROR:test_a2c:Configuration error: parameter "ee_profile_name" is missing in configuration file',
            lcm.output,
        )
        self.assertIn(
            'ERROR:test_a2c:Configuration error: parameter "cert_profile_name" is missing in configuration file',
            lcm.output,
        )
        self.assertIn(
            'ERROR:test_a2c:Configuration error: parameter "ca_name" is missing in configuration file',
            lcm.output,
        )
        self.assertIn(
            'ERROR:test_a2c:Configuration error: parameter "enrollment_code" is missing in configuration file',
            lcm.output,
        )
        self.assertIn(
            'ERROR:test_a2c:Configuration error: parameter "username" is missing in configuration file',
            lcm.output,
        )

    @patch("acme2certifier.cahandlers.ejbca_ca_handler.CAhandler._config_server_load")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.CAhandler._config_auth_load")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.CAhandler._config_cainfo_load")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.load_config")
    def test_026_config_load(
        self, mock_load_cfg, mock_cainfo, mock_auth_load, mock_server_load
    ):
        """load config"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"foo": "bar"}
        mock_load_cfg.return_value = parser
        self.cahandler.cert_profile_name = "cert_profile_name"
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertTrue(mock_cainfo.called)
        self.assertTrue(mock_auth_load.called)
        self.assertTrue(mock_server_load.called)
        self.assertIn(
            'ERROR:test_a2c:Configuration error: parameter "api_host" is missing in configuration file',
            lcm.output,
        )
        self.assertIn(
            'ERROR:test_a2c:Configuration error: parameter "ee_profile_name" is missing in configuration file',
            lcm.output,
        )
        self.assertIn(
            'ERROR:test_a2c:Configuration error: parameter "ca_name" is missing in configuration file',
            lcm.output,
        )
        self.assertIn(
            'ERROR:test_a2c:Configuration error: parameter "enrollment_code" is missing in configuration file',
            lcm.output,
        )
        self.assertIn(
            'ERROR:test_a2c:Configuration error: parameter "username" is missing in configuration file',
            lcm.output,
        )

    @patch("acme2certifier.cahandlers.ejbca_ca_handler.CAhandler._config_server_load")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.CAhandler._config_auth_load")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.CAhandler._config_cainfo_load")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.load_config")
    def test_027_config_load(
        self, mock_load_cfg, mock_cainfo, mock_auth_load, mock_server_load
    ):
        """load config"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"foo": "bar"}
        mock_load_cfg.return_value = parser
        self.cahandler.ee_profile_name = "ee_profile_name"
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertTrue(mock_cainfo.called)
        self.assertTrue(mock_auth_load.called)
        self.assertTrue(mock_server_load.called)
        self.assertIn(
            'ERROR:test_a2c:Configuration error: parameter "api_host" is missing in configuration file',
            lcm.output,
        )
        self.assertIn(
            'ERROR:test_a2c:Configuration error: parameter "cert_profile_name" is missing in configuration file',
            lcm.output,
        )
        self.assertIn(
            'ERROR:test_a2c:Configuration error: parameter "ca_name" is missing in configuration file',
            lcm.output,
        )
        self.assertIn(
            'ERROR:test_a2c:Configuration error: parameter "enrollment_code" is missing in configuration file',
            lcm.output,
        )
        self.assertIn(
            'ERROR:test_a2c:Configuration error: parameter "username" is missing in configuration file',
            lcm.output,
        )

    @patch("acme2certifier.cahandlers.ejbca_ca_handler.CAhandler._config_server_load")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.CAhandler._config_auth_load")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.CAhandler._config_cainfo_load")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.load_config")
    def test_028_config_load(
        self, mock_load_cfg, mock_cainfo, mock_auth_load, mock_server_load
    ):
        """load config"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"foo": "bar"}
        mock_load_cfg.return_value = parser
        self.cahandler.ca_name = "ca_name"
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertTrue(mock_cainfo.called)
        self.assertTrue(mock_auth_load.called)
        self.assertTrue(mock_server_load.called)
        self.assertIn(
            'ERROR:test_a2c:Configuration error: parameter "api_host" is missing in configuration file',
            lcm.output,
        )
        self.assertIn(
            'ERROR:test_a2c:Configuration error: parameter "cert_profile_name" is missing in configuration file',
            lcm.output,
        )
        self.assertIn(
            'ERROR:test_a2c:Configuration error: parameter "ee_profile_name" is missing in configuration file',
            lcm.output,
        )
        self.assertIn(
            'ERROR:test_a2c:Configuration error: parameter "enrollment_code" is missing in configuration file',
            lcm.output,
        )
        self.assertIn(
            'ERROR:test_a2c:Configuration error: parameter "username" is missing in configuration file',
            lcm.output,
        )

    @patch("acme2certifier.cahandlers.ejbca_ca_handler.CAhandler._config_server_load")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.CAhandler._config_auth_load")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.CAhandler._config_cainfo_load")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.load_config")
    def test_029_config_load(
        self, mock_load_cfg, mock_cainfo, mock_auth_load, mock_server_load
    ):
        """load config"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"foo": "bar"}
        mock_load_cfg.return_value = parser
        self.cahandler.username = "username"
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertTrue(mock_cainfo.called)
        self.assertTrue(mock_auth_load.called)
        self.assertTrue(mock_server_load.called)

    @patch("acme2certifier.cahandlers.ejbca_ca_handler.CAhandler._config_server_load")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.CAhandler._config_auth_load")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.CAhandler._config_cainfo_load")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.load_config")
    def test_030_config_load(
        self, mock_load_cfg, mock_cainfo, mock_auth_load, mock_server_load
    ):
        """load config"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"foo": "bar"}
        mock_load_cfg.return_value = parser
        self.cahandler.enrollment_code = "enrollment_code"
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertTrue(mock_cainfo.called)
        self.assertTrue(mock_auth_load.called)
        self.assertTrue(mock_server_load.called)
        self.assertIn(
            'ERROR:test_a2c:Configuration error: parameter "api_host" is missing in configuration file',
            lcm.output,
        )
        self.assertIn(
            'ERROR:test_a2c:Configuration error: parameter "cert_profile_name" is missing in configuration file',
            lcm.output,
        )
        self.assertIn(
            'ERROR:test_a2c:Configuration error: parameter "ee_profile_name" is missing in configuration file',
            lcm.output,
        )
        self.assertIn(
            'ERROR:test_a2c:Configuration error: parameter "ca_name" is missing in configuration file',
            lcm.output,
        )
        self.assertIn(
            'ERROR:test_a2c:Configuration error: parameter "username" is missing in configuration file',
            lcm.output,
        )

    @patch.dict("os.environ", {"username_var": "user_var"})
    def test_031_config_authuser_load(self):
        """test _config_load - load template with user variable"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"username_variable": "username_var"}
        self.cahandler._config_authuser_load(parser)
        self.assertEqual("user_var", self.cahandler.username)

    @patch.dict("os.environ", {"username_var": "user_var"})
    def test_032_config_authuser_load(self):
        """test _config_load - load template with user variable"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"username_variable": "does_not_exist"}
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_authuser_load(parser)
        self.assertFalse(self.cahandler.username)
        self.assertIn(
            "ERROR:test_a2c:Could not load username_variable:'does_not_exist'",
            lcm.output,
        )

    @patch.dict("os.environ", {"username_var": "user_var"})
    def test_033_config_authuser_load(self):
        """test _config_load - load template with user variable"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {
            "username_variable": "username_var",
            "username": "username",
        }
        self.cahandler._config_authuser_load(parser)
        self.assertEqual("username", self.cahandler.username)

    @patch.dict("os.environ", {"foo": "bar"})
    def test_034_config_authuser_load(self):
        """test _config_load - load template with user variable"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"foo": "bar", "foo1": "bar1"}
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_authuser_load(parser)
        self.assertFalse(self.cahandler.username)
        self.assertIn(
            'ERROR:test_a2c:Configuration error: "username" parameter is missing in config file',
            lcm.output,
        )

    def test_035_config_authuser_load(self):
        """username is optional when username_append_cn is set"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"username_append_cn": True}
        with self.assertLogs("test_a2c", level="DEBUG") as lcm:
            self.cahandler._config_authuser_load(parser)
        self.assertFalse(self.cahandler.username)
        self.assertTrue(self.cahandler.username_append_cn)
        self.assertNotIn(
            'ERROR:test_a2c:Configuration error: "username" parameter is missing in config file',
            lcm.output,
        )

    @patch.dict("os.environ", {"enrollment_code_var": "user_var"})
    def test_036_config_enrollmentcode_load(self):
        """test _config_load - load template with user variable"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"enrollment_code_variable": "enrollment_code_var"}
        self.cahandler._config_enrollmentcode_load(parser)
        self.assertEqual("user_var", self.cahandler.enrollment_code)

    @patch.dict("os.environ", {"enrollment_code_var": "user_var"})
    def test_037_config_enrollmentcode_load(self):
        """test _config_load - load template with user variable"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"enrollment_code_variable": "does_not_exist"}
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_enrollmentcode_load(parser)
        self.assertFalse(self.cahandler.enrollment_code)
        self.assertIn(
            "ERROR:test_a2c:Could not load enrollment_code_variable:'does_not_exist'",
            lcm.output,
        )

    @patch.dict("os.environ", {"enrollment_code_var": "user_var"})
    def test_038_config_enrollmentcode_load(self):
        """test _config_load - load template with user variable"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {
            "enrollment_code_variable": "enrollment_code_var",
            "enrollment_code": "enrollment_code",
        }
        self.cahandler._config_enrollmentcode_load(parser)
        self.assertEqual("enrollment_code", self.cahandler.enrollment_code)

    @patch.dict("os.environ", {"foo": "bar"})
    def test_039_config_enrollmentcode_load(self):
        """test _config_load - load template with user variable"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"foo": "bar", "foo1": "bar1"}
        self.cahandler._config_enrollmentcode_load(parser)
        # with self.assertLogs('test_a2c', level='INFO') as lcm:
        self.assertFalse(self.cahandler.enrollment_code)
        # self.assertIn("foo", lcm.output)

    @patch.dict("os.environ", {"cert_passphrase_var": "user_var"})
    def test_040_config_session_load(self):
        """test _config_load - load template with user variable"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"cert_passphrase_variable": "cert_passphrase_var"}
        self.cahandler._config_session_load(parser)
        self.assertEqual("user_var", self.cahandler.cert_passphrase)

    @patch.dict("os.environ", {"cert_passphrase_var": "user_var"})
    def test_041_config_session_load(self):
        """test _config_load - load template with user variable"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"cert_passphrase_variable": "does_not_exist"}
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_session_load(parser)
        self.assertFalse(self.cahandler.cert_passphrase)
        self.assertIn(
            "ERROR:test_a2c:Could not load cert_passphrase_variable:'does_not_exist'",
            lcm.output,
        )

    @patch.dict("os.environ", {"cert_passphrase_var": "user_var"})
    def test_042_config_session_load(self):
        """test _config_load - load template with user variable"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {
            "cert_passphrase_variable": "cert_passphrase_var",
            "cert_passphrase": "cert_passphrase",
        }
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_session_load(parser)
        self.assertIn(
            "INFO:test_a2c:Overwrite cert_passphrase",
            lcm.output,
        )
        self.assertEqual("cert_passphrase", self.cahandler.cert_passphrase)

    @patch.dict("os.environ", {"foo": "bar"})
    def test_043_config_session_load(self):
        """test _config_load - load template with user variable"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"foo": "bar", "foo1": "bar1"}
        self.cahandler._config_session_load(parser)
        self.assertFalse(self.cahandler.cert_passphrase)

    @patch("requests.Session")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.Pkcs12Adapter")
    def test_044_config_session_load(self, mock_pkcs12, mock_session):
        """test _config_load - load template with user variable"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {
            "cert_file": "cert_file",
            "cert_passphrase": "cert_passphrase",
        }
        mock_session.return_value.__enter__.return_value = Mock()
        self.cahandler._config_session_load(parser)
        self.assertEqual("cert_passphrase", self.cahandler.cert_passphrase)
        self.assertTrue(mock_pkcs12.called)
        self.assertTrue(mock_session.called)

    @patch("requests.Session")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.Pkcs12Adapter")
    def test_045_config_session_load(self, mock_pkcs12, mock_session):
        """test _config_load - load template with user variable"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"cert_passphrase": "cert_passphrase"}
        mock_session.return_value.__enter__.return_value = Mock()
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_session_load(parser)
        self.assertIn(
            'ERROR:test_a2c:Configuration error: "cert_file"/"cert_passphrase" parameter is missing in configuration file',
            lcm.output,
        )
        self.assertEqual("cert_passphrase", self.cahandler.cert_passphrase)
        self.assertFalse(mock_pkcs12.called)
        self.assertFalse(mock_session.called)

    def test_046__api_post(self):
        """test _api_post successful run"""
        mockresponse2 = Mock()
        mockresponse2.json = lambda: {"foo": "bar"}
        mockresponse = Mock()
        mockresponse.post.side_effect = [mockresponse2]
        self.cahandler.session = mockresponse
        self.assertEqual({"foo": "bar"}, self.cahandler._api_post("url", "data"))

    def test_047__api_post(self):
        """CAhandler._api_post() returns an http error"""
        self.cahandler.request_retries = 0
        mockresponse = Mock()
        mockresponse.post.side_effect = [Exception("exc_api_post")]
        self.cahandler.session = mockresponse
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual("exc_api_post", self.cahandler._api_post("url", "data"))
        self.assertIn(
            "ERROR:test_a2c:Request_operation returned error: exc_api_post",
            lcm.output,
        )

    def test_048__api_put(self):
        """test _api_put successful run"""
        mockresponse2 = Mock()
        mockresponse2.json = lambda: {"foo": "bar"}
        mockresponse = Mock()
        mockresponse.put.side_effect = [mockresponse2]
        self.cahandler.session = mockresponse
        self.assertEqual({"foo": "bar"}, self.cahandler._api_put("url"))

    def test_049__api_put(self):
        """CAhandler._api_put() returns an http error"""
        self.cahandler.request_retries = 0
        mockresponse = Mock()
        mockresponse.put.side_effect = [Exception("exc_api_put")]
        self.cahandler.session = mockresponse
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual("exc_api_put", self.cahandler._api_put("url"))
        self.assertIn(
            "ERROR:test_a2c:Request_operation returned error: exc_api_put",
            lcm.output,
        )

    @patch("acme2certifier.cahandlers.ejbca_ca_handler.CAhandler._config_load")
    def test_050__enter(self, mock_cfgload):
        """CAhandler._enter() with config load"""
        self.cahandler.__enter__()
        self.assertTrue(mock_cfgload.called)

    @patch("acme2certifier.cahandlers.ejbca_ca_handler.CAhandler._config_load")
    def test_051__enter(self, mock_cfgload):
        """CAhandler._enter() with config load"""
        self.cahandler.api_host = "api_host"
        self.cahandler.__enter__()
        self.assertFalse(mock_cfgload.called)

    def test_052__cert_status_check(self):
        """test _cert_status_check  successful run"""
        mockresponse = Mock()
        mockresponse.json = lambda: {"foo": "bar"}
        self.cahandler.session = Mock()
        self.cahandler.session.get.return_value = mockresponse
        self.cahandler.api_host = "api_host"
        self.assertEqual(
            {"foo": "bar"},
            self.cahandler._cert_status_check("issuer_dn", "cert_serial"),
        )

    def test_053__cert_status_check(self):
        """test _cert_status_check no api host"""
        mockresponse = Mock()
        mockresponse.json = lambda: {"foo": "bar"}
        self.cahandler.session = Mock()
        self.cahandler.session.get.return_value = mockresponse
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._cert_status_check("issuer_dn", "cert_serial")
        self.assertIn(
            "ERROR:test_a2c:api_host parameter is missing in configuration",
            lcm.output,
        )

    def test_054__cert_status_check(self):
        """test _cert_status_check exception"""
        self.cahandler.request_retries = 0
        mockresponse = Mock()
        mockresponse.get.side_effect = [Exception("exc_cert_chk")]
        self.cahandler.session = mockresponse
        self.cahandler.api_host = "api_host"
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(
                {"error": "exc_cert_chk", "status": "nok"},
                self.cahandler._cert_status_check("issuer_dn", "cert_serial"),
            )
        self.assertIn(
            "ERROR:test_a2c:Request_operation returned error: exc_cert_chk",
            lcm.output,
        )

    def test_055__status_get(self):
        """test _status_get  successful run"""
        mockresponse = Mock()
        mockresponse.json = lambda: {"foo": "bar"}
        self.cahandler.session = Mock()
        self.cahandler.session.get.return_value = mockresponse
        self.cahandler.api_host = "api_host"
        self.assertEqual({"foo": "bar"}, self.cahandler._status_get())

    def test_056__status_get(self):
        """test _status_get  no api host"""
        mockresponse = Mock()
        mockresponse.json = lambda: {"foo": "bar"}
        self.cahandler.session = Mock()
        self.cahandler.session.get.return_value = mockresponse
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._status_get()
        self.assertIn(
            "ERROR:test_a2c:Configuration error: api_host parameter is missing in configuration",
            lcm.output,
        )

    def test_057__status_get(self):
        """test _cert_status_check exception"""
        self.cahandler.request_retries = 0
        mockresponse = Mock()
        mockresponse.get.side_effect = [Exception("exc_status_chk")]
        self.cahandler.session = mockresponse
        self.cahandler.api_host = "api_host"
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(
                {"error": "exc_status_chk", "status": "nok"},
                self.cahandler._status_get(),
            )
        self.assertIn(
            "ERROR:test_a2c:Request_operation returned error: exc_status_chk",
            lcm.output,
        )

    @patch("acme2certifier.cahandlers.ejbca_ca_handler.CAhandler._csr_cn_get")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.CAhandler._api_post")
    def test_058__sign(self, mock_post, mock_cn):
        """test _sign"""
        self.cahandler.api_host = "foo"
        mock_post.return_value = "foo"
        self.assertEqual("foo", self.cahandler._sign("csr"))
        self.assertFalse(mock_cn.called)

    @patch("acme2certifier.cahandlers.ejbca_ca_handler.CAhandler._csr_cn_get")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.CAhandler._api_post")
    def test_059__sign(self, mock_post, mock_cn):
        """test _sign"""
        self.cahandler.api_host = "foo"
        mock_post.return_value = "foo"
        self.cahandler.username_append_cn = True
        self.assertEqual("foo", self.cahandler._sign("csr"))
        self.assertTrue(mock_cn.called)

    @patch("acme2certifier.cahandlers.ejbca_ca_handler.CAhandler._api_post")
    def test_060__sign(self, mock_post):
        """test _sign"""
        mock_post.return_value = "foo"
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertFalse(self.cahandler._sign("csr"))
        self.assertIn(
            "ERROR:test_a2c:Configuration error: api_host is missing in configuration",
            lcm.output,
        )

    def test_061_poll(self):
        """test polling"""
        self.assertEqual(
            ("Method not implemented.", None, None, "poll_identifier", False),
            self.cahandler.poll("cert_name", "poll_identifier", "csr"),
        )

    def test_062_trigger(self):
        """test polling"""
        self.assertEqual(
            ("Method not implemented.", None, None), self.cahandler.trigger("payload")
        )

    @patch("acme2certifier.cahandlers.ejbca_ca_handler.CAhandler._status_get")
    def test_063_enroll(self, mock_status):
        """test enrollment"""
        mock_status.return_value = {"foo": "bar"}
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(
                ("Unknown error", None, None, None), self.cahandler.enroll("csr")
            )
        self.assertIn("ERROR:test_a2c:Enrollment failed: Unknown error", lcm.output)

    @patch("acme2certifier.cahandlers.ejbca_ca_handler.CAhandler._status_get")
    def test_064_enroll(self, mock_status):
        """test enrollment"""
        mock_status.return_value = {"status": "nok"}
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(
                ("Unknown error", None, None, None), self.cahandler.enroll("csr")
            )
        self.assertIn("ERROR:test_a2c:Enrollment failed: Unknown error", lcm.output)

    @patch("acme2certifier.cahandlers.ejbca_ca_handler.CAhandler._status_get")
    def test_065_enroll(self, mock_status):
        """test enrollment"""
        mock_status.return_value = {"status": "nok", "error": "error_msg"}
        self.assertEqual(("error_msg", None, None, None), self.cahandler.enroll("csr"))

    @patch("acme2certifier.cahandlers.ejbca_ca_handler.convert_byte_to_string")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.cert_der2pem")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.b64_decode")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.CAhandler._sign")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.CAhandler._status_get")
    def test_066_enroll(
        self,
        mock_status,
        mock_sign,
        mock_decode,
        mock_d2p,
        mock_b2s,
    ):
        """test enrollment"""
        mock_status.return_value = {"status": "ok"}
        mock_sign.return_value = {}
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(
                ("Malformed response", None, None, None), self.cahandler.enroll("csr")
            )
        self.assertIn(
            "ERROR:test_a2c:Enrollment error. Malformed Rest response: {}", lcm.output
        )
        self.assertTrue(mock_sign.called)
        self.assertFalse(mock_decode.called)
        self.assertFalse(mock_d2p.called)
        self.assertFalse(mock_b2s.called)

    @patch("acme2certifier.cahandlers.ejbca_ca_handler.convert_byte_to_string")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.cert_der2pem")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.b64_decode")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.CAhandler._sign")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.CAhandler._status_get")
    def test_067_enroll(
        self,
        mock_status,
        mock_sign,
        mock_decode,
        mock_d2p,
        mock_b2s,
    ):
        """test enrollment"""
        mock_status.return_value = {"status": "ok"}
        mock_sign.return_value = {"certificate": "certificate"}
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(
                ("Malformed response", None, None, None), self.cahandler.enroll("csr")
            )
        self.assertIn(
            "ERROR:test_a2c:Enrollment error. Malformed Rest response: {'certificate': 'certificate'}",
            lcm.output,
        )
        self.assertTrue(mock_sign.called)
        self.assertFalse(mock_decode.called)
        self.assertFalse(mock_d2p.called)
        self.assertFalse(mock_b2s.called)

    @patch("acme2certifier.cahandlers.ejbca_ca_handler.enrollment_config_log")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.convert_byte_to_string")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.cert_der2pem")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.b64_decode")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.CAhandler._sign")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.CAhandler._status_get")
    def test_068_enroll(
        self,
        mock_status,
        mock_sign,
        mock_decode,
        mock_d2p,
        mock_b2s,
        mock_ecl,
    ):
        """test enrollment"""
        mock_status.return_value = {"status": "ok"}
        mock_sign.return_value = {"certificate_chain": "certificate_chain"}
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(
                ("Malformed response", None, None, None), self.cahandler.enroll("csr")
            )
        self.assertIn(
            "ERROR:test_a2c:Enrollment error. Malformed Rest response: {'certificate_chain': 'certificate_chain'}",
            lcm.output,
        )
        self.assertTrue(mock_sign.called)
        self.assertFalse(mock_decode.called)
        self.assertFalse(mock_d2p.called)
        self.assertFalse(mock_b2s.called)
        self.assertFalse(mock_ecl.called)

    @patch("acme2certifier.cahandlers.ejbca_ca_handler.enrollment_config_log")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.convert_byte_to_string")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.cert_der2pem")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.b64_decode")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.CAhandler._sign")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.CAhandler._status_get")
    def test_069_enroll(
        self,
        mock_status,
        mock_sign,
        mock_decode,
        mock_d2p,
        mock_b2s,
        mock_ecl,
    ):
        """test enrollment"""
        mock_status.return_value = {"status": "ok"}
        mock_sign.return_value = {"certificate_chain": "certificate_chain"}
        self.cahandler.enrollment_config_log = True
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(
                ("Malformed response", None, None, None), self.cahandler.enroll("csr")
            )
        self.assertIn(
            "ERROR:test_a2c:Enrollment error. Malformed Rest response: {'certificate_chain': 'certificate_chain'}",
            lcm.output,
        )
        self.assertTrue(mock_sign.called)
        self.assertFalse(mock_decode.called)
        self.assertFalse(mock_d2p.called)
        self.assertFalse(mock_b2s.called)
        self.assertTrue(mock_ecl.called)

    @patch("acme2certifier.cahandlers.ejbca_ca_handler.eab_profile_header_info_check")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.convert_byte_to_string")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.cert_der2pem")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.b64_decode")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.CAhandler._sign")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.CAhandler._status_get")
    def test_070_enroll(
        self,
        mock_status,
        mock_sign,
        mock_decode,
        mock_d2p,
        mock_b2s,
        profile_header_info_check,
    ):
        """test enrollment one ca-cert"""
        mock_status.return_value = {"status": "ok"}
        mock_sign.return_value = {
            "certificate": "certificate",
            "certificate_chain": ["certificate_chain"],
        }
        mock_b2s.side_effect = [
            "foo1",
            "foo2",
        ]
        profile_header_info_check.return_value = False
        self.assertEqual(
            (None, "foo1foo2", "certificate", None), self.cahandler.enroll("csr")
        )
        self.assertTrue(mock_sign.called)
        self.assertTrue(mock_decode.called)
        self.assertTrue(mock_d2p.called)
        self.assertTrue(mock_b2s.called)

    @patch("acme2certifier.cahandlers.ejbca_ca_handler.eab_profile_header_info_check")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.convert_byte_to_string")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.cert_der2pem")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.b64_decode")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.CAhandler._sign")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.CAhandler._status_get")
    def test_071_enroll(
        self,
        mock_status,
        mock_sign,
        mock_decode,
        mock_d2p,
        mock_b2s,
        profile_header_info_check,
    ):
        """test enrollment one ca-cert"""
        mock_status.return_value = {"status": "ok"}
        mock_sign.return_value = {
            "certificate": "certificate",
            "certificate_chain": ["certificate_chain"],
        }
        mock_b2s.side_effect = [
            "foo1",
            "foo2",
        ]
        profile_header_info_check.return_value = "error"
        self.assertEqual(("error", None, None, None), self.cahandler.enroll("csr"))
        self.assertFalse(mock_sign.called)
        self.assertFalse(mock_decode.called)
        self.assertFalse(mock_d2p.called)
        self.assertFalse(mock_b2s.called)

    @patch("acme2certifier.cahandlers.ejbca_ca_handler.convert_byte_to_string")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.cert_der2pem")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.b64_decode")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.CAhandler._sign")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.CAhandler._status_get")
    def test_072_enroll(
        self,
        mock_status,
        mock_sign,
        mock_decode,
        mock_d2p,
        mock_b2s,
    ):
        """test enrollment two ca-certs"""
        mock_status.return_value = {"status": "ok"}
        mock_sign.return_value = {
            "certificate": "certificate",
            "certificate_chain": ["certificate_chain", "certificate_chain"],
        }
        mock_b2s.side_effect = ["foo1", "foo2", "foo3"]
        self.assertEqual(
            (None, "foo1foo2foo3", "certificate", None), self.cahandler.enroll("csr")
        )
        self.assertTrue(mock_sign.called)
        self.assertTrue(mock_decode.called)
        self.assertTrue(mock_d2p.called)
        self.assertTrue(mock_b2s.called)

    @patch("acme2certifier.cahandlers.ejbca_ca_handler.CAhandler._api_put")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.encode_url")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.CAhandler._cert_status_check")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.cert_issuer_get")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.cert_serial_get")
    def test_073_revoke(
        self, mock_serial, mock_issuer, mock_status, mock_encode, mock_put
    ):
        """test revoke operation malformed api response"""
        mock_status.return_value = {}
        self.assertEqual(
            (400, "urn:ietf:params:acme:error:serverInternal", "Unknown status"),
            self.cahandler.revoke("cert"),
        )
        self.assertTrue(mock_serial.called)
        self.assertTrue(mock_issuer.called)

    @patch("acme2certifier.cahandlers.ejbca_ca_handler.CAhandler._api_put")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.encode_url")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.CAhandler._cert_status_check")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.cert_issuer_get")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.cert_serial_get")
    def test_074_revoke(
        self, mock_serial, mock_issuer, mock_status, mock_encode, mock_put
    ):
        """test revoke operation cert already revoked"""
        mock_status.return_value = {"revoked": True}
        self.assertEqual(
            (
                400,
                "urn:ietf:params:acme:error:alreadyRevoked",
                "Certificate has already been revoked",
            ),
            self.cahandler.revoke("cert"),
        )
        self.assertTrue(mock_serial.called)
        self.assertTrue(mock_issuer.called)

    @patch("acme2certifier.cahandlers.ejbca_ca_handler.CAhandler._api_put")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.encode_url")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.CAhandler._cert_status_check")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.cert_issuer_get")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.cert_serial_get")
    def test_075_revoke(
        self, mock_serial, mock_issuer, mock_status, mock_encode, mock_put
    ):
        """test revoke operation - revocation response malformed"""
        mock_status.return_value = {"revoked": False}
        mock_put.return_value = {"foo": "bar"}
        self.cahandler.api_host = "api_host"
        self.assertEqual(
            (400, "urn:ietf:params:acme:error:serverInternal", "{'foo': 'bar'}"),
            self.cahandler.revoke("cert"),
        )
        self.assertTrue(mock_serial.called)
        self.assertTrue(mock_issuer.called)
        self.assertTrue(mock_encode.called)
        self.assertTrue(mock_put.called)

    @patch("acme2certifier.cahandlers.ejbca_ca_handler.CAhandler._api_put")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.encode_url")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.CAhandler._cert_status_check")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.cert_issuer_get")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.cert_serial_get")
    def test_076_revoke(
        self, mock_serial, mock_issuer, mock_status, mock_encode, mock_put
    ):
        """test revoke operation - revocation unsuccessful"""
        mock_status.return_value = {"revoked": False}
        mock_put.return_value = {"revoked": False}
        self.cahandler.api_host = "api_host"
        self.assertEqual(
            (400, "urn:ietf:params:acme:error:serverInternal", "{'revoked': False}"),
            self.cahandler.revoke("cert"),
        )
        self.assertTrue(mock_serial.called)
        self.assertTrue(mock_issuer.called)
        self.assertTrue(mock_encode.called)
        self.assertTrue(mock_put.called)

    @patch("acme2certifier.cahandlers.ejbca_ca_handler.eab_profile_revocation_check")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.CAhandler._api_put")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.encode_url")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.CAhandler._cert_status_check")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.cert_issuer_get")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.cert_serial_get")
    def test_077_revoke(
        self,
        mock_serial,
        mock_issuer,
        mock_status,
        mock_encode,
        mock_put,
        mock_revcheck,
    ):
        """test revoke operation - revocation successful"""
        mock_status.return_value = {"revoked": False}
        mock_put.return_value = {"revoked": True}
        self.cahandler.api_host = "api_host"
        self.assertEqual((200, None, None), self.cahandler.revoke("cert"))
        self.assertTrue(mock_serial.called)
        self.assertTrue(mock_issuer.called)
        self.assertTrue(mock_encode.called)
        self.assertTrue(mock_put.called)
        self.assertFalse(mock_revcheck.called)

    @patch("acme2certifier.cahandlers.ejbca_ca_handler.eab_profile_revocation_check")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.CAhandler._api_put")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.encode_url")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.CAhandler._cert_status_check")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.cert_issuer_get")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.cert_serial_get")
    def test_078_revoke(
        self,
        mock_serial,
        mock_issuer,
        mock_status,
        mock_encode,
        mock_put,
        mock_revcheck,
    ):
        """test revoke operation - revocation successful"""
        mock_status.return_value = {"revoked": False}
        mock_put.return_value = {"revoked": True}
        self.cahandler.api_host = "api_host"
        self.cahandler.eab_profiling = True
        self.assertEqual((200, None, None), self.cahandler.revoke("cert"))
        self.assertTrue(mock_serial.called)
        self.assertTrue(mock_issuer.called)
        self.assertTrue(mock_encode.called)
        self.assertTrue(mock_put.called)
        self.assertTrue(mock_revcheck.called)

    @patch("acme2certifier.acme_srv.helpers.csr.csr_san_get")
    @patch("acme2certifier.acme_srv.helpers.csr.csr_cn_get")
    def test_079__csr_cn_get(self, mock_cn, mock_san):
        """test _csr_cn_get()"""
        mock_cn.return_value = "cn"
        mock_san.return_value = ["san0", "san1"]
        self.assertEqual("cn", self.cahandler._csr_cn_get("csr"))
        self.assertFalse(mock_san.called)

    @patch("acme2certifier.acme_srv.helpers.csr.csr_san_get")
    @patch("acme2certifier.acme_srv.helpers.csr.csr_cn_get")
    def test_080__csr_cn_get(self, mock_cn, mock_san):
        """test _csr_cn_get()"""
        mock_cn.return_value = None
        mock_san.return_value = ["dns:san0", "dns:san1"]
        self.assertEqual("san0", self.cahandler._csr_cn_get("csr"))
        self.assertTrue(mock_san.called)

    @patch("acme2certifier.acme_srv.helpers.csr.csr_san_get")
    @patch("acme2certifier.acme_srv.helpers.csr.csr_cn_get")
    def test_081__csr_cn_get(self, mock_cn, mock_san):
        """test _csr_cn_get()"""
        mock_cn.return_value = None
        mock_san.return_value = None
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(None, self.cahandler._csr_cn_get("csr"))
        self.assertIn("ERROR:test_a2c:No SANs found in CSR", lcm.output)
        self.assertTrue(mock_san.called)

    @patch("acme2certifier.cahandlers.ejbca_ca_handler.handler_config_check")
    def test_082_handler_check(self, mock_handler_check):
        """test handler_check"""
        mock_handler_check.return_value = "mock_handler_check"
        self.assertEqual("mock_handler_check", self.cahandler.handler_check())

    def test_083__config_server_load_invalid_request_retries(self):
        """test _config_server_load() with invalid request_retries"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"api_host": "api_host", "request_retries": "invalid"}
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_server_load(parser)
        self.assertIn(
            "ERROR:test_a2c:Failed to parse request_retries parameter: invalid literal for int() with base 10: 'invalid'",
            lcm.output,
        )
        self.assertEqual(3, self.cahandler.request_retries)

    def test_084__config_server_load_invalid_request_retry_backoff(self):
        """test _config_server_load() with invalid request_retry_backoff"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {
            "api_host": "api_host",
            "request_retry_backoff": "invalid",
        }
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_server_load(parser)
        self.assertIn(
            "ERROR:test_a2c:Failed to parse request_retry_backoff parameter: could not convert string to float: 'invalid'",
            lcm.output,
        )
        self.assertEqual(2.0, self.cahandler.request_retry_backoff)

    @patch("acme2certifier.cahandlers.ejbca_ca_handler.handler_config_check")
    def test_085_handler_check(self, mock_handler_check):
        """test handler_check() - username is mandatory by default"""
        self.cahandler.handler_check()
        self.assertIn("username", mock_handler_check.call_args[0][2])

    @patch("acme2certifier.cahandlers.ejbca_ca_handler.handler_config_check")
    def test_086_handler_check(self, mock_handler_check):
        """test handler_check() - username_append_cn makes username optional"""
        self.cahandler.username_append_cn = True
        self.cahandler.handler_check()
        self.assertNotIn("username", mock_handler_check.call_args[0][2])

    @patch("acme2certifier.cahandlers.ejbca_ca_handler.CAhandler._config_server_load")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.CAhandler._config_auth_load")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.CAhandler._config_cainfo_load")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.load_config")
    def test_087_config_load(
        self, mock_load_cfg, mock_cainfo, mock_auth_load, mock_server_load
    ):
        """load config - username_append_cn makes username optional"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"foo": "bar"}
        mock_load_cfg.return_value = parser
        self.cahandler.username_append_cn = True
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertIn(
            'ERROR:test_a2c:Configuration error: parameter "enrollment_code" is missing in configuration file',
            lcm.output,
        )
        self.assertNotIn(
            'ERROR:test_a2c:Configuration error: parameter "username" is missing in configuration file',
            lcm.output,
        )

    @patch("acme2certifier.cahandlers.ejbca_ca_handler.CAhandler._csr_cn_get")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.CAhandler._api_post")
    def test_088__sign(self, mock_post, mock_cn):
        """test _sign() - unset username gets appended to rather than stringified"""
        self.cahandler.api_host = "foo"
        self.cahandler.username_append_cn = True
        mock_cn.return_value = "www.example.com"
        self.cahandler._sign("csr")
        self.assertEqual("www.example.com", mock_post.call_args[0][1]["username"])

    @patch("acme2certifier.cahandlers.ejbca_ca_handler.CAhandler._csr_cn_get")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.CAhandler._api_post")
    def test_089__sign(self, mock_post, mock_cn):
        """test _sign() - empty username gets appended to"""
        self.cahandler.api_host = "foo"
        self.cahandler.username = ""
        self.cahandler.username_append_cn = True
        mock_cn.return_value = "www.example.com"
        self.cahandler._sign("csr")
        self.assertEqual("www.example.com", mock_post.call_args[0][1]["username"])

    @patch("requests.Session")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.Pkcs12Adapter")
    def test_090_session_load_uses_cert_file_attribute(self, mock_pkcs12, mock_session):
        """_session_load builds the PKCS12 session from handler attributes"""
        mock_session.return_value.__enter__.return_value = Mock()
        self.cahandler.api_host = "https://ejbca.example"
        self.cahandler.cert_file = "kid.p12"
        self.cahandler.cert_passphrase = "kid-pass"
        self.cahandler._session_load()
        self.assertTrue(mock_pkcs12.called)
        self.assertEqual("kid.p12", mock_pkcs12.call_args.kwargs["pkcs12_filename"])
        self.assertTrue(mock_session.called)

    def test_091_session_load_clears_session_when_incomplete(self):
        """_session_load drops the server-wide session when cert material is missing"""
        self.cahandler.session = Mock()
        self.cahandler.cert_file = None
        self.cahandler.cert_passphrase = None
        self.cahandler._session_load()
        self.assertIsNone(self.cahandler.session)

    @patch("acme2certifier.cahandlers.ejbca_ca_handler.eab_profile_header_info_check")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.convert_byte_to_string")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.cert_der2pem")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.b64_decode")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.CAhandler._sign")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.CAhandler._status_get")
    @patch("acme2certifier.cahandlers.ejbca_ca_handler.CAhandler._session_load")
    def test_092_enroll_reloads_session_when_eab_profiling(
        self,
        mock_session,
        mock_status,
        mock_sign,
        mock_decode,
        mock_d2p,
        mock_b2s,
        mock_eab,
    ):
        """enroll reloads the session after EAB profiling may replace client certs."""
        mock_status.return_value = {"status": "ok"}
        mock_eab.return_value = None
        mock_sign.return_value = {
            "certificate": "certificate",
            "certificate_chain": ["certificate_chain"],
        }
        mock_b2s.side_effect = ["foo1", "foo2"]
        self.cahandler.eab_profiling = True
        self.assertEqual(
            (None, "foo1foo2", "certificate", None), self.cahandler.enroll("csr")
        )
        mock_session.assert_called_once()


if __name__ == "__main__":

    if os.path.exists("acme_test.db"):
        os.remove("acme_test.db")
    unittest.main()
