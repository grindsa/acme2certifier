# -*- coding: utf-8 -*-
"""unittests for vault_ca_handler"""

# pylint: disable=C0415, R0904, W0212
import sys
import os
import unittest
import requests
from unittest.mock import Mock, MagicMock, patch
import configparser

sys.path.insert(0, ".")
sys.path.insert(1, "..")


class TestCAhandler(unittest.TestCase):
    def setUp(self):
        import logging
        from acme2certifier.cahandlers.vault_ca_handler import CAhandler

        logging.basicConfig(level=logging.CRITICAL)
        self.logger = logging.getLogger("test_a2c")
        self.cahandler = CAhandler(False, self.logger)

    def test_001_trigger_not_implemented(self):
        error, cert_bundle, cert_raw = self.cahandler.trigger("payload")
        self.assertEqual(error, "Method not implemented.")
        self.assertIsNone(cert_bundle)
        self.assertIsNone(cert_raw)

    def test_002_poll_not_implemented(self):
        error, cert_bundle, cert_raw, poll_identifier, rejected = self.cahandler.poll(
            "cert_name", "poll_identifier", "csr"
        )
        self.assertEqual(error, "Method not implemented.")
        self.assertIsNone(cert_bundle)
        self.assertIsNone(cert_raw)

    def test_003_config_check_missing_params(self):

        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(
                "vault_url parameter is missing in config file",
                self.cahandler._config_check(),
            )
        self.assertIn(
            "ERROR:test_a2c:Configuration error: vault_url parameter is missing in config file",
            lcm.output,
        )

    def test_004_config_check_all_params_present(self):
        self.cahandler.vault_url = "url"
        self.cahandler.vault_path = "path"
        self.cahandler.vault_role = "role"
        self.cahandler.vault_token = "token"
        error = self.cahandler._config_check()
        self.assertIsNone(error)

    @patch("acme2certifier.cahandlers.vault_ca_handler.CAhandler._config_load")
    def test_005__enter__(self, mock_cfg):
        """test enter  called"""
        mock_cfg.return_value = True
        self.cahandler.__enter__()
        self.assertTrue(mock_cfg.called)

    @patch("acme2certifier.cahandlers.vault_ca_handler.CAhandler._config_load")
    def test_006__enter__(self, mock_cfg):
        """test enter api hosts defined"""
        mock_cfg.return_value = True
        self.cahandler.vault_url = "vault_url"
        self.cahandler.__enter__()
        self.assertFalse(mock_cfg.called)

    @patch.object(requests, "post")
    def test_007__api_post(self, mock_req):
        """test _api_post()"""
        mockresponse = Mock()
        mockresponse.status_code = "status_code"
        mockresponse.json = lambda: {"foo": "bar"}
        mock_req.return_value = mockresponse
        self.assertEqual(
            ("status_code", {"foo": "bar"}), self.cahandler._api_post("url", "data")
        )
        self.assertTrue(mock_req.call_args.kwargs["verify"])

    @patch("requests.post")
    def test_008__api_post(self, mock_req):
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
    def test_009__api_post(self, mock_req):
        """test _api_post()"""
        mockresponse = Mock()
        mockresponse.status_code = "status_code"
        mockresponse.text = None
        mock_req.return_value = mockresponse
        self.assertEqual(("status_code", None), self.cahandler._api_post("url", "data"))

    @patch("requests.post")
    def test_010__api_post(self, mock_req):
        """test _api_post()"""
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
    def test_011__api_get(self, mock_req):
        """test _api_get()"""
        mockresponse = Mock()
        mockresponse.status_code = "status_code"
        mockresponse.json = lambda: {"foo": "bar"}
        mock_req.return_value = mockresponse
        self.assertEqual(
            ("status_code", {"foo": "bar"}), self.cahandler._api_get("url")
        )
        self.assertTrue(mock_req.call_args.kwargs["verify"])

    @patch("requests.get")
    def test_012__api_get(self, mock_req):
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
    def test_013__api_get(self, mock_req):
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
    def test_014__api_put(self, mock_req):
        """test _api_put()"""
        mockresponse = Mock()
        mockresponse.status_code = "status_code"
        mockresponse.json = lambda: {"foo": "bar"}
        mock_req.return_value = mockresponse
        self.assertEqual(
            ("status_code", {"foo": "bar"}), self.cahandler._api_put("url", "data")
        )
        self.assertTrue(mock_req.call_args.kwargs["verify"])

    @patch("requests.put")
    def test_015__api_put(self, mock_req):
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
    def test_016__api_put(self, mock_req):
        """test _api_put()"""
        mockresponse = Mock()
        mockresponse.status_code = "status_code"
        mockresponse.text = None
        mock_req.return_value = mockresponse
        self.assertEqual(("status_code", None), self.cahandler._api_put("url", "data"))

    @patch("requests.put")
    def test_017__api_put(self, mock_req):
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

    @patch("acme2certifier.cahandlers.vault_ca_handler.load_config")
    @patch(
        "acme2certifier.cahandlers.vault_ca_handler.config_eab_profile_load",
        return_value=(True, "handler"),
    )
    @patch(
        "acme2certifier.cahandlers.vault_ca_handler.config_proxy_load",
        return_value={"http": "proxy"},
    )
    @patch(
        "acme2certifier.cahandlers.vault_ca_handler.config_profile_load",
        return_value={"profile": "data"},
    )
    @patch(
        "acme2certifier.cahandlers.vault_ca_handler.config_headerinfo_load",
        return_value=True,
    )
    @patch(
        "acme2certifier.cahandlers.vault_ca_handler.config_enroll_config_log_load",
        return_value=(True, ["skip1", "skip2"]),
    )
    def test_018_config_load_sets_attributes(
        self,
        mock_enroll,
        mock_headerinfo,
        mock_profile,
        mock_proxy,
        mock_eab,
        mock_load_config,
    ):
        # Simulate config_dic with needed structure
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {
            "vault_url": "url",
            "vault_path": "path",
            "vault_role": "role",
            "vault_token": "token",
            "issuer_ref": "issuer",
            "request_timeout": "30",
            "cert_validity_days": "400",
            "ca_bundle": True,
        }

        mock_load_config.return_value = parser
        self.cahandler._config_load()
        self.assertEqual(self.cahandler.vault_url, "url")
        self.assertEqual(self.cahandler.vault_path, "path")
        self.assertEqual(self.cahandler.vault_role, "role")
        self.assertEqual(self.cahandler.vault_token, "token")
        self.assertEqual(self.cahandler.issuer_ref, "issuer")
        self.assertEqual(self.cahandler.request_timeout, 30)
        self.assertEqual(self.cahandler.cert_validity_days, 400)
        self.assertTrue(self.cahandler.ca_bundle)
        self.assertEqual(self.cahandler.eab_profiling, True)
        self.assertEqual(self.cahandler.eab_handler, "handler")
        self.assertEqual(self.cahandler.proxy, {"http": "proxy"})
        self.assertEqual(self.cahandler.profiles, {"profile": "data"})
        self.assertTrue(self.cahandler.header_info_field)
        self.assertTrue(self.cahandler.enrollment_config_log)
        self.assertEqual(
            self.cahandler.enrollment_config_log_skip_list, ["skip1", "skip2"]
        )

    @patch("acme2certifier.cahandlers.vault_ca_handler.load_config")
    @patch(
        "acme2certifier.cahandlers.vault_ca_handler.config_eab_profile_load",
        return_value=(True, "handler"),
    )
    @patch(
        "acme2certifier.cahandlers.vault_ca_handler.config_proxy_load",
        return_value={"http": "proxy"},
    )
    @patch(
        "acme2certifier.cahandlers.vault_ca_handler.config_profile_load",
        return_value={"profile": "data"},
    )
    @patch(
        "acme2certifier.cahandlers.vault_ca_handler.config_headerinfo_load",
        return_value=True,
    )
    @patch(
        "acme2certifier.cahandlers.vault_ca_handler.config_enroll_config_log_load",
        return_value=(True, ["skip1", "skip2"]),
    )
    def test_019_config_load_sets_attributes(
        self,
        mock_enroll,
        mock_headerinfo,
        mock_profile,
        mock_proxy,
        mock_eab,
        mock_load_config,
    ):
        # Simulate config_dic with needed structure
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {
            "cert_validity_days": "aa",
            "request_timeout": "aa",
        }

        mock_load_config.return_value = parser
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertEqual(self.cahandler.cert_validity_days, 0)
        self.assertIn(
            "ERROR:test_a2c:Failed to parse cert_validity_days parameter: invalid literal for int() with base 10: 'aa'",
            lcm.output,
        )
        self.assertEqual(self.cahandler.request_timeout, 20)
        self.assertIn(
            "ERROR:test_a2c:Failed to parse request_timeout parameter: invalid literal for int() with base 10: 'aa'",
            lcm.output,
        )

    @patch(
        "acme2certifier.cahandlers.vault_ca_handler.enrollment_config_log",
        return_value=None,
    )
    @patch(
        "acme2certifier.cahandlers.vault_ca_handler.CAhandler._config_check",
        return_value=None,
    )
    @patch(
        "acme2certifier.cahandlers.vault_ca_handler.CAhandler._csr_check",
        return_value=None,
    )
    @patch(
        "acme2certifier.cahandlers.vault_ca_handler.csr_cn_lookup",
        return_value="test-cn",
    )
    @patch(
        "acme2certifier.cahandlers.vault_ca_handler.build_pem_file",
        return_value="pem-csr",
    )
    @patch(
        "acme2certifier.cahandlers.vault_ca_handler.b64_url_recode",
        return_value="recode-csr",
    )
    @patch("acme2certifier.cahandlers.vault_ca_handler.CAhandler._api_post")
    @patch(
        "acme2certifier.cahandlers.vault_ca_handler.b64_encode",
        return_value="encoded-cert",
    )
    @patch(
        "acme2certifier.cahandlers.vault_ca_handler.cert_pem2der",
        return_value="der-cert",
    )
    def test_020_enroll_success(
        self,
        mock_cert_pem2der,
        mock_b64_encode,
        mock_api_post,
        mock_b64_url_recode,
        mock_build_pem_file,
        mock_csr_cn_lookup,
        mock_csr_check,
        mock_config_check,
        mock_log,
    ):
        # Simulate successful API response
        mock_api_post.return_value = (
            200,
            {"data": {"certificate": "CERT", "ca_chain": ["CA1", "CA2"]}},
        )

        error, cert_bundle, cert_raw, poll_identifier = self.cahandler.enroll(
            "dummy-csr"
        )
        self.assertIsNone(error)
        self.assertIn("CERT", cert_bundle)
        self.assertIn("CA1", cert_bundle)
        self.assertIn("CA2", cert_bundle)
        self.assertEqual(cert_raw, "encoded-cert")
        self.assertIsNone(poll_identifier)
        mock_api_post.assert_called_once_with(
            "None/v1/None/sign/None", {"csr": "pem-csr", "common_name": "test-cn"}
        )
        self.assertFalse(mock_log.called)

    @patch(
        "acme2certifier.cahandlers.vault_ca_handler.enrollment_config_log",
        return_value=None,
    )
    @patch(
        "acme2certifier.cahandlers.vault_ca_handler.CAhandler._config_check",
        return_value=None,
    )
    @patch(
        "acme2certifier.cahandlers.vault_ca_handler.CAhandler._csr_check",
        return_value=None,
    )
    @patch(
        "acme2certifier.cahandlers.vault_ca_handler.csr_cn_lookup",
        return_value="test-cn",
    )
    @patch(
        "acme2certifier.cahandlers.vault_ca_handler.build_pem_file",
        return_value="pem-csr",
    )
    @patch(
        "acme2certifier.cahandlers.vault_ca_handler.b64_url_recode",
        return_value="recode-csr",
    )
    @patch("acme2certifier.cahandlers.vault_ca_handler.CAhandler._api_post")
    @patch(
        "acme2certifier.cahandlers.vault_ca_handler.b64_encode",
        return_value="encoded-cert",
    )
    @patch(
        "acme2certifier.cahandlers.vault_ca_handler.cert_pem2der",
        return_value="der-cert",
    )
    def test_021_enroll_success(
        self,
        mock_cert_pem2der,
        mock_b64_encode,
        mock_api_post,
        mock_b64_url_recode,
        mock_build_pem_file,
        mock_csr_cn_lookup,
        mock_csr_check,
        mock_config_check,
        mock_log,
    ):
        # Simulate successful API response
        mock_api_post.return_value = (
            200,
            {"data": {"certificate": "CERT", "ca_chain": ["CA1", "CA2"]}},
        )
        self.cahandler.enrollment_config_log = True
        error, cert_bundle, cert_raw, poll_identifier = self.cahandler.enroll(
            "dummy-csr"
        )
        self.assertIsNone(error)
        self.assertIn("CERT", cert_bundle)
        self.assertIn("CA1", cert_bundle)
        self.assertIn("CA2", cert_bundle)
        self.assertEqual(cert_raw, "encoded-cert")
        self.assertIsNone(poll_identifier)
        mock_api_post.assert_called_once_with(
            "None/v1/None/sign/None", {"csr": "pem-csr", "common_name": "test-cn"}
        )
        self.assertTrue(mock_log.called)

    @patch(
        "acme2certifier.cahandlers.vault_ca_handler.CAhandler._config_check",
        return_value=None,
    )
    @patch(
        "acme2certifier.cahandlers.vault_ca_handler.CAhandler._csr_check",
        return_value=None,
    )
    @patch(
        "acme2certifier.cahandlers.vault_ca_handler.csr_cn_lookup",
        return_value="test-cn",
    )
    @patch(
        "acme2certifier.cahandlers.vault_ca_handler.build_pem_file",
        return_value="pem-csr",
    )
    @patch(
        "acme2certifier.cahandlers.vault_ca_handler.b64_url_recode",
        return_value="recode-csr",
    )
    @patch("acme2certifier.cahandlers.vault_ca_handler.CAhandler._api_post")
    @patch(
        "acme2certifier.cahandlers.vault_ca_handler.b64_encode",
        return_value="encoded-cert",
    )
    @patch(
        "acme2certifier.cahandlers.vault_ca_handler.cert_pem2der",
        return_value="der-cert",
    )
    def test_022_enroll_success(
        self,
        mock_cert_pem2der,
        mock_b64_encode,
        mock_api_post,
        mock_b64_url_recode,
        mock_build_pem_file,
        mock_csr_cn_lookup,
        mock_csr_check,
        mock_config_check,
    ):
        # Simulate successful API response
        mock_api_post.return_value = (
            200,
            {"data": {"certificate": "CERT", "ca_chain": ["CA1", "CA2"]}},
        )
        self.cahandler.issuer_ref = "test-issuer"
        self.cahandler.vault_path = "path"
        self.cahandler.vault_url = "url"
        error, cert_bundle, cert_raw, poll_identifier = self.cahandler.enroll(
            "dummy-csr"
        )
        self.assertIsNone(error)
        self.assertIn("CERT", cert_bundle)
        self.assertIn("CA1", cert_bundle)
        self.assertIn("CA2", cert_bundle)
        self.assertEqual(cert_raw, "encoded-cert")
        self.assertIsNone(poll_identifier)
        mock_api_post.assert_called_once_with(
            "url/v1/path/issuer/test-issuer/sign/None",
            {"csr": "pem-csr", "common_name": "test-cn"},
        )

    @patch(
        "acme2certifier.cahandlers.vault_ca_handler.CAhandler._config_check",
        return_value="config error",
    )
    def test_023_enroll_config_error(self, mock_config_check):
        error, cert_bundle, cert_raw, poll_identifier = self.cahandler.enroll(
            "dummy-csr"
        )
        self.assertEqual(error, "config error")
        self.assertIsNone(cert_bundle)
        self.assertIsNone(cert_raw)
        self.assertIsNone(poll_identifier)

    @patch(
        "acme2certifier.cahandlers.vault_ca_handler.CAhandler._config_check",
        return_value=None,
    )
    @patch(
        "acme2certifier.cahandlers.vault_ca_handler.CAhandler._csr_check",
        return_value="csr error",
    )
    def test_024_enroll_csr_error(self, mock_csr_check, mock_config_check):
        error, cert_bundle, cert_raw, poll_identifier = self.cahandler.enroll(
            "dummy-csr"
        )
        self.assertEqual(error, "csr error")
        self.assertIsNone(cert_bundle)
        self.assertIsNone(cert_raw)
        self.assertIsNone(poll_identifier)

    @patch(
        "acme2certifier.cahandlers.vault_ca_handler.CAhandler._config_check",
        return_value=None,
    )
    @patch(
        "acme2certifier.cahandlers.vault_ca_handler.CAhandler._csr_check",
        return_value=None,
    )
    @patch(
        "acme2certifier.cahandlers.vault_ca_handler.csr_cn_lookup",
        return_value="test-cn",
    )
    @patch(
        "acme2certifier.cahandlers.vault_ca_handler.build_pem_file",
        return_value="pem-csr",
    )
    @patch(
        "acme2certifier.cahandlers.vault_ca_handler.b64_url_recode",
        return_value="recode-csr",
    )
    @patch("acme2certifier.cahandlers.vault_ca_handler.CAhandler._api_post")
    def test_025_enroll_api_error(
        self,
        mock_api_post,
        mock_b64_url_recode,
        mock_build_pem_file,
        mock_csr_cn_lookup,
        mock_csr_check,
        mock_config_check,
    ):
        # Simulate failed API response
        mock_api_post.return_value = (400, {"errors": ["api error"]})

        error, cert_bundle, cert_raw, poll_identifier = self.cahandler.enroll(
            "dummy-csr"
        )
        self.assertIsNotNone(error)
        self.assertIn("api error", error)
        self.assertIsNone(cert_bundle)
        self.assertIsNone(cert_raw)
        self.assertIsNone(poll_identifier)

    @patch(
        "acme2certifier.cahandlers.vault_ca_handler.enrollment_config_log",
    )
    @patch(
        "acme2certifier.cahandlers.vault_ca_handler.eab_profile_revocation_check",
    )
    @patch(
        "acme2certifier.cahandlers.vault_ca_handler.cert_serial_get",
        return_value="abcdef1234",
    )
    @patch(
        "acme2certifier.cahandlers.vault_ca_handler.cert_raw_equal",
        return_value=True,
    )
    def test_026_revoke_success(
        self, mock_equal, mock_cert_serial_get, mock_eab, mock_log
    ):
        self.cahandler._api_get = MagicMock(
            return_value=(200, {"data": {"certificate": "held"}})
        )
        self.cahandler._api_post = MagicMock(return_value=(200, {}))
        code, message, detail = self.cahandler.revoke("dummy_cert")
        self.cahandler._api_post.assert_called_once()
        self.assertEqual(code, 200)
        self.assertIsNone(message)
        self.assertIsNone(detail)
        self.assertTrue(mock_cert_serial_get.called)
        self.assertFalse(mock_eab.called)
        self.assertFalse(mock_log.called)

    @patch(
        "acme2certifier.cahandlers.vault_ca_handler.enrollment_config_log",
    )
    @patch(
        "acme2certifier.cahandlers.vault_ca_handler.eab_profile_revocation_check",
    )
    @patch(
        "acme2certifier.cahandlers.vault_ca_handler.cert_serial_get",
        return_value="abcdef1234",
    )
    @patch(
        "acme2certifier.cahandlers.vault_ca_handler.cert_raw_equal",
        return_value=True,
    )
    def test_027_revoke_success(
        self, mock_equal, mock_cert_serial_get, mock_eab, mock_log
    ):
        self.cahandler._api_get = MagicMock(
            return_value=(200, {"data": {"certificate": "held"}})
        )
        self.cahandler._api_post = MagicMock(return_value=(200, {}))
        self.cahandler.eab_profiling = True
        code, message, detail = self.cahandler.revoke("dummy_cert")
        self.cahandler._api_post.assert_called_once()
        self.assertEqual(code, 200)
        self.assertIsNone(message)
        self.assertIsNone(detail)
        self.assertTrue(mock_cert_serial_get.called)
        self.assertTrue(mock_eab.called)
        self.assertFalse(mock_log.called)

    @patch(
        "acme2certifier.cahandlers.vault_ca_handler.enrollment_config_log",
    )
    @patch(
        "acme2certifier.cahandlers.vault_ca_handler.eab_profile_revocation_check",
    )
    @patch(
        "acme2certifier.cahandlers.vault_ca_handler.cert_serial_get",
        return_value="abcdef1234",
    )
    @patch(
        "acme2certifier.cahandlers.vault_ca_handler.cert_raw_equal",
        return_value=True,
    )
    def test_028_revoke_success(
        self, mock_equal, mock_cert_serial_get, mock_eab, mock_log
    ):
        self.cahandler._api_get = MagicMock(
            return_value=(200, {"data": {"certificate": "held"}})
        )
        self.cahandler._api_post = MagicMock(return_value=(200, {}))
        self.cahandler.enrollment_config_log = True
        code, message, detail = self.cahandler.revoke("dummy_cert")
        self.cahandler._api_post.assert_called_once()
        self.assertEqual(code, 200)
        self.assertIsNone(message)
        self.assertIsNone(detail)
        self.assertTrue(mock_cert_serial_get.called)
        self.assertFalse(mock_eab.called)
        self.assertTrue(mock_log.called)

    @patch(
        "acme2certifier.cahandlers.vault_ca_handler.cert_serial_get",
        return_value="abcdef1234",
    )
    @patch(
        "acme2certifier.cahandlers.vault_ca_handler.cert_raw_equal",
        return_value=True,
    )
    def test_029_revoke_api_error(self, mock_equal, mock_cert_serial_get):
        self.cahandler._api_get = MagicMock(
            return_value=(200, {"data": {"certificate": "held"}})
        )
        self.cahandler._api_post = MagicMock(return_value=(400, {"errors": ["fail"]}))
        code, message, detail = self.cahandler.revoke("dummy_cert")
        self.cahandler._api_post.assert_called_once()
        self.assertEqual(code, 400)
        self.assertFalse(message)
        self.assertEqual(detail, '["fail"]')

    @patch(
        "acme2certifier.cahandlers.vault_ca_handler.cert_serial_get",
        return_value="abcdef1234",
    )
    @patch(
        "acme2certifier.cahandlers.vault_ca_handler.cert_raw_equal",
        return_value=True,
    )
    def test_030_revoke_api_error(self, mock_equal, mock_cert_serial_get):
        self.cahandler._api_get = MagicMock(
            return_value=(200, {"data": {"certificate": "held"}})
        )
        self.cahandler._api_post = MagicMock(return_value=(400, {"foo": ["fail"]}))
        code, message, detail = self.cahandler.revoke("dummy_cert")
        self.cahandler._api_post.assert_called_once()
        self.assertEqual(code, 400)
        self.assertFalse(message)
        self.assertEqual('{"foo": ["fail"]}', detail)

    @patch(
        "acme2certifier.cahandlers.vault_ca_handler.cert_serial_get", return_value=None
    )
    def test_031_revoke_no_serial(self, mock_cert_serial_get):
        self.cahandler._api_post = MagicMock()
        code, message, detail = self.cahandler.revoke("dummy_cert")
        self.cahandler._api_post.assert_not_called()
        self.assertEqual(code, 500)
        self.assertIsNone(message)
        self.assertEqual(detail, "Failed to parse certificate serial")

    @patch("acme2certifier.cahandlers.vault_ca_handler.CAhandler._config_check")
    def test_032_handler_check(self, mock_config_check):
        mock_config_check.return_value = "foo"
        self.assertEqual("foo", self.cahandler.handler_check())

    @patch("acme2certifier.cahandlers.vault_ca_handler.eab_profile_header_info_check")
    def test_033_csr_check(self, mock_hic):
        mock_hic.return_value = "mock_hlc"
        self.assertEqual("mock_hlc", self.cahandler._csr_check("dummy-csr"))
        self.assertTrue(mock_hic.called)

    @patch("acme2certifier.cahandlers.vault_ca_handler.load_config")
    def test_034_config_load_invalid_request_retries(self, mock_load_cfg):
        """test _config_load with invalid request_retries"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {
            "api_url": "api_url",
            "request_retries": "invalid",
        }
        mock_load_cfg.return_value = parser
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertIn(
            "ERROR:test_a2c:Failed to parse request_retries parameter: invalid literal for int() with base 10: 'invalid'",
            lcm.output,
        )

    @patch("acme2certifier.cahandlers.vault_ca_handler.load_config")
    def test_035_config_load_invalid_request_retry_backoff(self, mock_load_cfg):
        """test _config_load with invalid request_retry_backoff"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {
            "api_url": "api_url",
            "request_retry_backoff": "invalid",
        }
        mock_load_cfg.return_value = parser
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cahandler._config_load()
        self.assertIn(
            "ERROR:test_a2c:Failed to parse request_retry_backoff parameter: could not convert string to float: 'invalid'",
            lcm.output,
        )

    @patch(
        "acme2certifier.cahandlers.vault_ca_handler.cert_serial_get",
        return_value="abcdef1234",
    )
    @patch(
        "acme2certifier.cahandlers.vault_ca_handler.cert_raw_equal",
        return_value=False,
    )
    def test_036_revoke_held_cert_mismatch(self, mock_equal, mock_cert_serial_get):
        """revoke refuses when Vault holds a different certificate under the serial"""
        self.cahandler._api_get = MagicMock(
            return_value=(200, {"data": {"certificate": "other"}})
        )
        self.cahandler._api_post = MagicMock()
        code, message, detail = self.cahandler.revoke("dummy_cert")
        self.assertEqual(code, 400)
        self.assertEqual(detail, "Certificate was not issued by this CA")
        self.cahandler._api_post.assert_not_called()
        self.assertTrue(message)

    @patch("acme2certifier.cahandlers.vault_ca_handler.eab_profile_header_info_check")
    def test_037_csr_check_role_name(self, mock_hic):
        """test _csr_check() with plain vault role names"""
        mock_hic.return_value = None
        for role in ("web", "a", "web-server_01", "example.com"):
            self.cahandler.vault_role = role
            self.assertFalse(self.cahandler._csr_check("dummy-csr"))

    @patch("acme2certifier.cahandlers.vault_ca_handler.eab_profile_header_info_check")
    def test_038_csr_check_role_not_a_name(self, mock_hic):
        """test _csr_check() rejects a vault role which is not a plain name"""
        mock_hic.return_value = None
        for role in (
            "../root/sign-intermediate",
            "../sign-verbatim/web",
            "web/../../root/sign-intermediate",
            "..",
            ".",
            "web/",
            "web?foo=bar",
            "web#foo",
            "%2e%2e%2froot%2fsign-intermediate",
            "web\n",
            "",
            None,
            ["web"],
        ):
            self.cahandler.vault_role = role
            with self.assertLogs("test_a2c", level="INFO") as lcm:
                self.assertEqual(
                    "Invalid vault_role", self.cahandler._csr_check("dummy-csr")
                )
            self.assertIn(f"ERROR:test_a2c:Invalid vault_role: {role!r}", lcm.output)

    @patch("acme2certifier.cahandlers.vault_ca_handler.CAhandler._api_post")
    @patch("acme2certifier.cahandlers.vault_ca_handler.eab_profile_header_info_check")
    def test_039_enroll_role_from_profile_not_a_name(self, mock_hic, mock_api_post):
        """test enroll() sends nothing to vault if the profile sets a path as role"""

        def _profile_apply(_logger, cahandler, _csr, handler_hifield):
            setattr(cahandler, handler_hifield, "../root/sign-intermediate")

        mock_hic.side_effect = _profile_apply
        self.cahandler.vault_url = "url"
        self.cahandler.vault_path = "path"
        self.cahandler.vault_role = "role"
        self.cahandler.vault_token = "token"
        with self.assertLogs("test_a2c", level="INFO"):
            error, cert_bundle, cert_raw, poll_identifier = self.cahandler.enroll(
                "dummy-csr"
            )
        self.assertEqual("Invalid vault_role", error)
        self.assertIsNone(cert_bundle)
        self.assertIsNone(cert_raw)
        self.assertIsNone(poll_identifier)
        self.assertFalse(mock_api_post.called)

    @patch.object(requests, "get")
    def test_040__api_get_forwards_ca_bundle_false(self, mock_req):
        """_api_get() honors ca_bundle False the same way as _api_post()."""
        mockresponse = Mock()
        mockresponse.status_code = 200
        mockresponse.json = lambda: {"data": {}}
        mock_req.return_value = mockresponse
        self.cahandler.ca_bundle = False
        self.assertEqual((200, {"data": {}}), self.cahandler._api_get("url"))
        self.assertFalse(mock_req.call_args.kwargs["verify"])

    @patch.object(requests, "put")
    def test_041__api_put_forwards_ca_bundle_false(self, mock_req):
        """_api_put() honors ca_bundle False the same way as _api_post()."""
        mockresponse = Mock()
        mockresponse.status_code = 200
        mockresponse.json = lambda: {"data": {}}
        mock_req.return_value = mockresponse
        self.cahandler.ca_bundle = False
        self.assertEqual((200, {"data": {}}), self.cahandler._api_put("url", "data"))
        self.assertFalse(mock_req.call_args.kwargs["verify"])

    @patch(
        "acme2certifier.cahandlers.vault_ca_handler.cert_raw_equal",
        return_value=True,
    )
    @patch("acme2certifier.cahandlers.vault_ca_handler.cert_serial_get")
    @patch("acme2certifier.cahandlers.vault_ca_handler.eab_profile_revocation_check")
    @patch("acme2certifier.cahandlers.vault_ca_handler.eab_profile_header_info_check")
    @patch("acme2certifier.cahandlers.vault_ca_handler.load_config")
    def test_042_proxy_follows_eab_profile(
        self, mock_cfg, mock_enr, mock_rev, mock_serial, _mock_equal
    ):
        """a vault_url set by the eab profile gets the proxy of that host"""
        parser = configparser.ConfigParser()
        parser["DEFAULT"]["proxy_server_list"] = '{"lab.local": "http://labproxy:3128"}'
        mock_cfg.return_value = parser

        def _profile_apply(_logger, cahandler, *_args, **_kwargs):
            cahandler.vault_url = "https://vault.lab.local:8200"

        mock_enr.side_effect = _profile_apply
        mock_rev.side_effect = _profile_apply
        mock_serial.return_value = "abcdef1234"
        self.cahandler._api_get = MagicMock(
            return_value=(200, {"data": {"certificate": "held"}})
        )
        self.cahandler._api_post = MagicMock(return_value=(200, {}))
        self.cahandler.eab_profiling = True
        self.cahandler.vault_role = "web"
        for action in (self.cahandler._csr_check, self.cahandler.revoke):
            self.cahandler.vault_url = "https://vault.example.com:8200"
            self.cahandler.proxy = {"http": "http://proxy:3128"}
            action("foo")
            self.assertEqual(
                {"http": "http://labproxy:3128", "https": "http://labproxy:3128"},
                self.cahandler.proxy,
            )

    def _load_signing_config(self, days: str, issuer: str = "") -> None:
        config = configparser.ConfigParser()
        config["CAhandler"] = {
            "vault_url": "https://vault.example",
            "vault_path": "pki",
            "vault_role": "web",
            "vault_token": "dummy",
            "issuer_ref": issuer,
        }
        if days:
            config["CAhandler"]["cert_validity_days"] = days
        with patch(
            "acme2certifier.cahandlers.vault_ca_handler.load_config",
            return_value=config,
        ):
            self.cahandler._config_load()

    def test_043_signing_ttl(self) -> None:
        """Only explicit validity overrides the Vault role on either signing path."""
        handler = self.cahandler
        handler._csr_check = Mock(return_value=None)
        handler._enrollment_request_prepare = Mock(return_value=("example.test", "pem"))
        handler._api_post = Mock(return_value=(400, {"errors": ["mock"]}))
        for issuer in ("", "primary"):
            for days, ttl in (("7", "168h"), ("365", "8760h"), ("", None)):
                with self.subTest(issuer=issuer, days=days):
                    self._load_signing_config(days, issuer)
                    handler._api_post.reset_mock()
                    handler.enroll("csr")
                    path = "issuer/primary/sign/web" if issuer else "sign/web"
                    expected = {"csr": "pem", "common_name": "example.test"}
                    if ttl:
                        expected["ttl"] = ttl
                    handler._api_post.assert_called_once_with(
                        f"https://vault.example/v1/pki/{path}", expected
                    )

    def test_044_invalid_validity_blocks_signing(self) -> None:
        """An invalid configured lifetime must not silently use the role default."""
        self.cahandler._api_post = Mock(return_value=(400, {}))
        self.cahandler._csr_check = Mock(return_value=None)
        self.cahandler._enrollment_request_prepare = Mock(return_value=("cn", "pem"))
        for days in ("0", "-1", "invalid"):
            with self.subTest(days=days):
                self._load_signing_config(days)
                error, *_ = self.cahandler.enroll("csr")
                self.assertIn("cert_validity_days", error)
                self.cahandler._api_post.assert_not_called()


if __name__ == "__main__":
    unittest.main()
