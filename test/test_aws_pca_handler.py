# -*- coding: utf-8 -*-
"""unittests for aws_pca_ca_handler"""

# pylint: disable=C0415, R0904, W0212
import base64
import configparser
import datetime
import hashlib
import os
import sys
import tempfile
import time
import unittest
from unittest.mock import MagicMock, patch

import requests

sys.path.insert(0, ".")
sys.path.insert(1, "..")


class TestAWSPCAHandler(unittest.TestCase):
    """unit tests for REST/SigV4 ACM PCA handler"""

    def setUp(self):
        import logging
        from acme2certifier.cahandlers.aws_pca_ca_handler import CAhandler

        from acme2certifier.cahandlers import aws_pca_ca_handler

        logging.basicConfig(level=logging.CRITICAL)
        self.logger = logging.getLogger("test_a2c")
        self.cahandler = CAhandler(False, self.logger)
        # isolate tests from container env vars and the credentials cache
        env_patch = patch.dict("os.environ", {})
        env_patch.start()
        self.addCleanup(env_patch.stop)
        for name in (
            "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
            "AWS_CONTAINER_CREDENTIALS_FULL_URI",
            "AWS_CONTAINER_AUTHORIZATION_TOKEN",
            "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE",
        ):
            os.environ.pop(name, None)
        self.cache = aws_pca_ca_handler._CONTAINER_CREDENTIALS_CACHE
        self.cache.clear()
        self.addCleanup(self.cache.clear)
        self.region = "eu-central-1"
        self.ca_arn = (
            "arn:aws:acm-pca:eu-central-1:123456789012:certificate-authority/x"
        )

    def _ready(self):
        self.cahandler.aws_region = self.region
        self.cahandler.certificate_authority_arn = self.ca_arn
        self.cahandler.aws_access_key_id = "AKIATEST"
        self.cahandler.aws_secret_access_key = "secret"

    def test_001_trigger_not_implemented(self):
        error, cert_bundle, cert_raw = self.cahandler.trigger("payload")
        self.assertEqual(error, "Method not implemented.")
        self.assertIsNone(cert_bundle)
        self.assertIsNone(cert_raw)

    def test_002_config_check_missing_params(self):
        err = self.cahandler._config_check()
        self.assertIn("aws_region", err)

    def test_003_config_check_missing_credentials(self):
        self.cahandler.aws_region = self.region
        self.cahandler.certificate_authority_arn = self.ca_arn
        err = self.cahandler._config_check()
        self.assertIn("aws_access_key_id", err)

    def test_004_config_check_ok(self):
        self._ready()
        self.assertIsNone(self.cahandler._config_check())

    def test_005_config_check_localstack_placeholder(self):
        self.cahandler.aws_region = self.region
        self.cahandler.certificate_authority_arn = self.ca_arn
        self.cahandler.endpoint_url = "http://localhost:4566"
        self.assertIsNone(self.cahandler._config_check())

    def test_006_revocation_reason_mapping(self):
        self.assertEqual(
            self.cahandler._revocation_reason("keyCompromise"), "KEY_COMPROMISE"
        )
        self.assertEqual(
            self.cahandler._revocation_reason("unspecified"), "UNSPECIFIED"
        )

    def test_007_service_url(self):
        self.cahandler.aws_region = "us-east-1"
        self.assertEqual(
            self.cahandler._service_url(), "https://acm-pca.us-east-1.amazonaws.com"
        )
        self.cahandler.endpoint_url = "http://localhost:4566/"
        self.assertEqual(self.cahandler._service_url(), "http://localhost:4566")

    def test_008_sigv4_stable_hash(self):
        from acme2certifier.cahandlers.aws_pca_ca_handler import _sigv4_sign

        now = datetime.datetime(2024, 1, 2, 3, 4, 5, tzinfo=datetime.timezone.utc)
        body = b'{"Foo":"Bar"}'
        headers = _sigv4_sign(
            method="POST",
            url="https://acm-pca.eu-central-1.amazonaws.com/",
            body=body,
            amz_target="ACMPrivateCA.DescribeCertificateAuthority",
            region="eu-central-1",
            access_key="AKIATEST",
            secret_key="secret",
            now=now,
        )
        self.assertEqual(headers["X-Amz-Date"], "20240102T030405Z")
        self.assertIn("Signature=", headers["Authorization"])
        self.assertEqual(
            headers["X-Amz-Content-Sha256"], hashlib.sha256(body).hexdigest()
        )

    @patch("acme2certifier.cahandlers.aws_pca_ca_handler.requests.post")
    def test_009_api_call_success(self, mock_post):
        self._ready()
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.text = (
            '{"CertificateArn":"arn:aws:acm-pca:eu-central-1:1:certificate/x"}'
        )
        mock_resp.json.return_value = {
            "CertificateArn": "arn:aws:acm-pca:eu-central-1:1:certificate/x"
        }
        mock_post.return_value = mock_resp

        out = self.cahandler._api_call(
            "IssueCertificate", {"CertificateAuthorityArn": self.ca_arn}
        )
        self.assertEqual(
            out["CertificateArn"], "arn:aws:acm-pca:eu-central-1:1:certificate/x"
        )
        self.assertEqual(
            mock_post.call_args.kwargs["headers"]["X-Amz-Target"],
            "ACMPrivateCA.IssueCertificate",
        )
        self.assertIn("Authorization", mock_post.call_args.kwargs["headers"])
        self.assertTrue(mock_post.call_args.kwargs["verify"])

    @patch("acme2certifier.cahandlers.aws_pca_ca_handler.requests.post")
    def test_010_api_call_error(self, mock_post):
        self._ready()
        mock_resp = MagicMock()
        mock_resp.status_code = 400
        mock_resp.text = '{"__type":"ValidationException","message":"bad"}'
        mock_resp.json.return_value = {
            "__type": "ValidationException",
            "message": "bad",
        }
        mock_post.return_value = mock_resp
        with self.assertRaises(RuntimeError) as ctx:
            self.cahandler._api_call("IssueCertificate", {})
        self.assertIn("ValidationException", str(ctx.exception))

    @patch("acme2certifier.cahandlers.aws_pca_ca_handler.CAhandler._api_call")
    def test_011_enroll(self, mock_api):
        self._ready()
        leaf = (
            "-----BEGIN CERTIFICATE-----\n"
            "MIIBkTCB+wIJAKHBf6Xt9x7cMA0GCSqGSIb3DQEBCwUAMBQxEjAQBgNVBAMMCXRl\n"
            "c3QuZXhhbXBsZTAeFw0yNDAxMDEwMDAwMDBaFw0yNTAxMDEwMDAwMDBaMBQxEjAQ\n"
            "BgNVBAMMCXRlc3QuZXhhbXBsZTBcMA0GCSqGSIb3DQEBAQUAA0sAMEgCQQC7\n"
            "-----END CERTIFICATE-----"
        )
        # Use a minimal valid-looking PEM is hard; mock cert_pem2der/b64 path via real helpers
        # Prefer mocking lower layers for enroll return path
        mock_api.side_effect = [
            {"CertificateArn": "arn:aws:acm-pca:eu-central-1:1:certificate/y"},
            {"Certificate": leaf, "CertificateChain": leaf},
            {
                "Certificate": "-----BEGIN CERTIFICATE-----\nICA\n-----END CERTIFICATE-----",
                "CertificateChain": "-----BEGIN CERTIFICATE-----\nROOT\n-----END CERTIFICATE-----",
            },
        ]

        with (
            patch(
                "acme2certifier.cahandlers.aws_pca_ca_handler.build_pem_file",
                return_value="-----BEGIN CERTIFICATE REQUEST-----\nMIIB\n-----END CERTIFICATE REQUEST-----\n",
            ),
            patch(
                "acme2certifier.cahandlers.aws_pca_ca_handler.b64_url_recode",
                return_value="csr",
            ),
            patch(
                "acme2certifier.cahandlers.aws_pca_ca_handler.cert_pem2der",
                return_value=b"der",
            ),
            patch(
                "acme2certifier.cahandlers.aws_pca_ca_handler.b64_encode",
                return_value="Y2VydA==",
            ),
            patch(
                "acme2certifier.cahandlers.aws_pca_ca_handler.eab_profile_header_info_check",
                return_value=None,
            ),
        ):
            error, bundle, cert_raw, poll_id = self.cahandler.enroll("csr-b64")

        self.assertIsNone(error)
        self.assertIn("BEGIN CERTIFICATE", bundle)
        self.assertEqual(cert_raw, "Y2VydA==")
        self.assertTrue(poll_id.startswith("arn:aws:acm-pca:"))
        self.assertEqual(mock_api.call_args_list[0][0][0], "IssueCertificate")
        issue_payload = mock_api.call_args_list[0][0][1]
        self.assertIn("Csr", issue_payload)
        # CSR is base64 of PEM bytes
        self.assertEqual(
            base64.b64decode(issue_payload["Csr"]).decode("utf-8").splitlines()[0],
            "-----BEGIN CERTIFICATE REQUEST-----",
        )

    @patch("acme2certifier.cahandlers.aws_pca_ca_handler.CAhandler._api_call")
    def test_012_get_certificate_polls_in_progress(self, mock_api):
        self._ready()
        self.cahandler.poll_timeout = 5
        self.cahandler.poll_interval = 0.01
        leaf = "-----BEGIN CERTIFICATE-----\nABC\n-----END CERTIFICATE-----"
        ica = "-----BEGIN CERTIFICATE-----\nICA\n-----END CERTIFICATE-----"
        root = "-----BEGIN CERTIFICATE-----\nROOT\n-----END CERTIFICATE-----"
        mock_api.side_effect = [
            RuntimeError("RequestInProgressException: pending"),
            {"Certificate": leaf, "CertificateChain": ""},
            {"Certificate": ica, "CertificateChain": root},
        ]
        cert_pem, chain_pem = self.cahandler._get_certificate("arn:cert")
        self.assertEqual(cert_pem, leaf)
        self.assertIn("ICA", chain_pem)
        self.assertIn("ROOT", chain_pem)
        self.assertEqual(mock_api.call_count, 3)

    @patch("acme2certifier.cahandlers.aws_pca_ca_handler.CAhandler._api_call")
    def test_013_get_certificate_merges_partial_pca_chain(self, mock_api):
        """GetCertificate returns only ICA; CA API supplies ICA+root (deduped)."""
        self._ready()
        leaf = "-----BEGIN CERTIFICATE-----\nLEAF\n-----END CERTIFICATE-----"
        ica = "-----BEGIN CERTIFICATE-----\nICA\n-----END CERTIFICATE-----"
        root = "-----BEGIN CERTIFICATE-----\nROOT\n-----END CERTIFICATE-----"
        mock_api.side_effect = [
            {"Certificate": leaf, "CertificateChain": ica},
            {"Certificate": ica, "CertificateChain": root},
        ]
        cert_pem, chain_pem = self.cahandler._get_certificate("arn:cert")
        self.assertEqual(cert_pem, leaf)
        self.assertEqual(chain_pem.count("BEGIN CERTIFICATE"), 2)
        self.assertIn("ICA", chain_pem)
        self.assertIn("ROOT", chain_pem)
        self.assertEqual(
            mock_api.call_args_list[1][0][0], "GetCertificateAuthorityCertificate"
        )

    @patch("acme2certifier.cahandlers.aws_pca_ca_handler.CAhandler._api_call")
    def test_014_handler_check(self, mock_api):
        self._ready()
        mock_api.return_value = {"CertificateAuthority": {"Status": "ACTIVE"}}
        self.assertIsNone(self.cahandler.handler_check())
        self.assertEqual(mock_api.call_args[0][0], "DescribeCertificateAuthority")

    @patch(
        "acme2certifier.cahandlers.aws_pca_ca_handler.cert_issued_by",
        return_value=True,
    )
    @patch("acme2certifier.cahandlers.aws_pca_ca_handler.cert_load", return_value="ca")
    @patch(
        "acme2certifier.cahandlers.aws_pca_ca_handler.CAhandler._issuing_ca_chain_pems",
        return_value=["-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----"],
    )
    @patch("acme2certifier.cahandlers.aws_pca_ca_handler.CAhandler._api_call")
    @patch("acme2certifier.cahandlers.aws_pca_ca_handler.cert_serial_get")
    def test_015_revoke(
        self, mock_serial, mock_api, _mock_chain, _mock_load, _mock_issued
    ):
        self._ready()
        mock_serial.return_value = "ABCD"
        mock_api.return_value = {}
        code, message, detail = self.cahandler.revoke("certraw", "keyCompromise")
        self.assertEqual(code, 200)
        self.assertIsNone(message)
        self.assertIsNone(detail)
        self.assertEqual(mock_api.call_args[0][0], "RevokeCertificate")
        self.assertEqual(mock_api.call_args[0][1]["RevocationReason"], "KEY_COMPROMISE")
        self.assertEqual(mock_api.call_args[0][1]["CertificateSerial"], "abcd")

    def test_016_sigv4_with_session_token(self):
        """session token is included in SigV4 signed headers"""
        from acme2certifier.cahandlers.aws_pca_ca_handler import _sigv4_sign

        now = datetime.datetime(2024, 1, 2, 3, 4, 5, tzinfo=datetime.timezone.utc)
        headers = _sigv4_sign(
            method="POST",
            url="https://acm-pca.eu-central-1.amazonaws.com/",
            body=b"{}",
            amz_target="ACMPrivateCA.IssueCertificate",
            region="eu-central-1",
            access_key="AKIATEST",
            secret_key="secret",
            session_token="session-token",
            now=now,
        )
        self.assertEqual(headers["X-Amz-Security-Token"], "session-token")
        self.assertIn("x-amz-security-token", headers["Authorization"].lower())

    @patch("acme2certifier.cahandlers.aws_pca_ca_handler.CAhandler._config_load")
    def test_017_enter_loads_config_when_arn_missing(self, mock_load):
        """__enter__ loads config when certificate_authority_arn is unset"""
        with self.cahandler as handler:
            self.assertIs(handler, self.cahandler)
        mock_load.assert_called_once_with()

    def test_018_enter_skips_load_when_arn_set(self):
        """__enter__ skips config load when ARN is already set"""
        self.cahandler.certificate_authority_arn = self.ca_arn
        with patch.object(self.cahandler, "_config_load") as mock_load:
            with self.cahandler:
                pass
            mock_load.assert_not_called()

    @patch(
        "acme2certifier.cahandlers.aws_pca_ca_handler.config_proxy_load",
        return_value={},
    )
    @patch(
        "acme2certifier.cahandlers.aws_pca_ca_handler.config_enroll_config_log_load",
        return_value=(False, []),
    )
    @patch(
        "acme2certifier.cahandlers.aws_pca_ca_handler.config_headerinfo_load",
        return_value=False,
    )
    @patch(
        "acme2certifier.cahandlers.aws_pca_ca_handler.config_profile_load",
        return_value={},
    )
    @patch(
        "acme2certifier.cahandlers.aws_pca_ca_handler.config_eab_profile_load",
        return_value=(False, None),
    )
    @patch("acme2certifier.cahandlers.aws_pca_ca_handler.config_option_load")
    @patch("acme2certifier.cahandlers.aws_pca_ca_handler.load_config")
    def test_019_config_load_full(
        self,
        mock_load_cfg,
        mock_option,
        mock_eab,
        mock_profiles,
        mock_header,
        mock_enroll,
        mock_proxy,
    ):
        """_config_load applies CAhandler options and helpers"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {
            "aws_region": "eu-west-1",
            "certificate_authority_arn": self.ca_arn,
            "signing_algorithm": "SHA384WITHRSA",
            "template_arn": "arn:aws:acm-pca:::template/EndEntity/1",
            "endpoint_url": "http://localhost:4566",
            "validity_days": "90",
            "poll_timeout": "30",
            "request_timeout": "15",
            "request_retries": "2",
            "poll_interval": "0.5",
        }
        mock_load_cfg.return_value = parser
        mock_option.side_effect = ["AKIATEST", "secret", "tok"]
        self.cahandler._config_load()
        self.assertEqual(self.cahandler.aws_region, "eu-west-1")
        self.assertEqual(self.cahandler.certificate_authority_arn, self.ca_arn)
        self.assertEqual(self.cahandler.signing_algorithm, "SHA384WITHRSA")
        self.assertEqual(
            self.cahandler.template_arn, "arn:aws:acm-pca:::template/EndEntity/1"
        )
        self.assertEqual(self.cahandler.endpoint_url, "http://localhost:4566")
        self.assertEqual(self.cahandler.aws_access_key_id, "AKIATEST")
        self.assertEqual(self.cahandler.aws_secret_access_key, "secret")
        self.assertEqual(self.cahandler.aws_session_token, "tok")
        self.assertEqual(self.cahandler.validity_days, 90)
        self.assertEqual(self.cahandler.poll_timeout, 30)
        self.assertEqual(self.cahandler.request_timeout, 15)
        self.assertEqual(self.cahandler.request_retries, 2)
        self.assertEqual(self.cahandler.poll_interval, 0.5)
        mock_eab.assert_called_once()
        mock_profiles.assert_called_once()
        mock_header.assert_called_once()
        mock_enroll.assert_called_once()
        mock_proxy.assert_called_once()

    @patch(
        "acme2certifier.cahandlers.aws_pca_ca_handler.config_proxy_load",
        return_value={},
    )
    @patch(
        "acme2certifier.cahandlers.aws_pca_ca_handler.config_enroll_config_log_load",
        return_value=(False, []),
    )
    @patch(
        "acme2certifier.cahandlers.aws_pca_ca_handler.config_headerinfo_load",
        return_value=False,
    )
    @patch(
        "acme2certifier.cahandlers.aws_pca_ca_handler.config_profile_load",
        return_value={},
    )
    @patch(
        "acme2certifier.cahandlers.aws_pca_ca_handler.config_eab_profile_load",
        return_value=(False, None),
    )
    @patch(
        "acme2certifier.cahandlers.aws_pca_ca_handler.config_option_load",
        return_value=None,
    )
    @patch("acme2certifier.cahandlers.aws_pca_ca_handler.load_config")
    def test_020_config_load_bad_ints_and_env(
        self,
        mock_load_cfg,
        _mock_option,
        _mock_eab,
        _mock_profiles,
        _mock_header,
        _mock_enroll,
        _mock_proxy,
    ):
        """invalid numeric options log errors; AWS env vars fill credentials"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {
            "aws_region": "eu-central-1",
            "certificate_authority_arn": self.ca_arn,
            "validity_days": "nope",
            "poll_interval": "bad",
        }
        mock_load_cfg.return_value = parser
        with (
            patch.dict(
                "os.environ",
                {
                    "AWS_ACCESS_KEY_ID": "env-key",
                    "AWS_SECRET_ACCESS_KEY": "env-secret",
                    "AWS_SESSION_TOKEN": "env-token",
                },
                clear=False,
            ),
            self.assertLogs("test_a2c", level="INFO") as lcm,
        ):
            self.cahandler._config_load()
        self.assertEqual(self.cahandler.aws_access_key_id, "env-key")
        self.assertEqual(self.cahandler.aws_secret_access_key, "env-secret")
        self.assertEqual(self.cahandler.aws_session_token, "env-token")
        self.assertTrue(
            any(
                "Failed to parse validity_days parameter" in line for line in lcm.output
            )
        )
        self.assertTrue(
            any(
                "Failed to parse poll_interval parameter" in line for line in lcm.output
            )
        )

    @patch(
        "acme2certifier.cahandlers.aws_pca_ca_handler.config_proxy_load",
        return_value={},
    )
    @patch(
        "acme2certifier.cahandlers.aws_pca_ca_handler.config_enroll_config_log_load",
        return_value=(False, []),
    )
    @patch(
        "acme2certifier.cahandlers.aws_pca_ca_handler.config_headerinfo_load",
        return_value=False,
    )
    @patch(
        "acme2certifier.cahandlers.aws_pca_ca_handler.config_profile_load",
        return_value={},
    )
    @patch(
        "acme2certifier.cahandlers.aws_pca_ca_handler.config_eab_profile_load",
        return_value=(False, None),
    )
    @patch("acme2certifier.cahandlers.aws_pca_ca_handler.load_config")
    def test_021_config_load_without_cahandler_section(
        self,
        mock_load_cfg,
        _mock_eab,
        _mock_profiles,
        _mock_header,
        _mock_enroll,
        _mock_proxy,
    ):
        """_config_load tolerates missing CAhandler section"""
        mock_load_cfg.return_value = configparser.ConfigParser()
        self.cahandler._config_load()
        self.assertIsNone(self.cahandler.aws_region)

    def test_022_api_error_message_fallback(self):
        """non-dict / empty error bodies fall back to HTTP status text"""
        self.assertEqual(
            self.cahandler._api_error_message(502, "gateway"),
            "HTTP 502: gateway",
        )
        self.assertEqual(
            self.cahandler._api_error_message(400, {}),
            "HTTP 400: {}",
        )

    @patch("acme2certifier.cahandlers.aws_pca_ca_handler.time.sleep")
    @patch("acme2certifier.cahandlers.aws_pca_ca_handler.requests.post")
    def test_023_api_call_json_error_retry_and_non_dict(self, mock_post, mock_sleep):
        """API call retries transient HTTP, handles bad JSON, rejects non-dict"""
        self._ready()
        self.cahandler.request_retries = 1

        bad_json = MagicMock()
        bad_json.status_code = 200
        bad_json.text = "not-json"
        bad_json.json.side_effect = ValueError("nope")

        transient = MagicMock()
        transient.status_code = 503
        transient.text = '{"message":"busy"}'
        transient.json.return_value = {"message": "busy"}

        ok = MagicMock()
        ok.status_code = 200
        ok.text = '{"ok":true}'
        ok.json.return_value = {"ok": True}

        mock_post.side_effect = [transient, ok]
        self.assertEqual(
            self.cahandler._api_call("DescribeCertificateAuthority", {}), {"ok": True}
        )
        mock_sleep.assert_called()

        mock_post.side_effect = [bad_json]
        self.cahandler.request_retries = 0
        with self.assertRaises(RuntimeError) as ctx:
            self.cahandler._api_call("DescribeCertificateAuthority", {})
        self.assertIn("Unexpected ACM PCA response", str(ctx.exception))

    @patch("acme2certifier.cahandlers.aws_pca_ca_handler.time.sleep")
    @patch("acme2certifier.cahandlers.aws_pca_ca_handler.requests.post")
    def test_024_api_call_request_exception_retries(self, mock_post, mock_sleep):
        """RequestException retries then raises RuntimeError"""
        self._ready()
        self.cahandler.request_retries = 1
        mock_post.side_effect = [
            requests.RequestException("net1"),
            requests.RequestException("net2"),
        ]
        with self.assertRaises(RuntimeError) as ctx:
            self.cahandler._api_call("DescribeCertificateAuthority", {})
        self.assertIn("net2", str(ctx.exception))
        mock_sleep.assert_called()

    @patch("acme2certifier.cahandlers.aws_pca_ca_handler.CAhandler._api_call")
    def test_025_issue_certificate_with_template(self, mock_api):
        """template_arn is forwarded to IssueCertificate"""
        self._ready()
        self.cahandler.template_arn = "arn:aws:acm-pca:::template/EndEntity/1"
        mock_api.return_value = {"CertificateArn": "arn:cert"}
        with patch.object(self.cahandler, "_csr_pem", return_value="CSR"):
            arn = self.cahandler._issue_certificate("CSR")
        self.assertEqual(arn, "arn:cert")
        self.assertEqual(
            mock_api.call_args[0][1]["TemplateArn"],
            "arn:aws:acm-pca:::template/EndEntity/1",
        )

    @patch("acme2certifier.cahandlers.aws_pca_ca_handler.time.sleep")
    @patch("acme2certifier.cahandlers.aws_pca_ca_handler.time.time")
    @patch("acme2certifier.cahandlers.aws_pca_ca_handler.CAhandler._api_call")
    def test_026_get_certificate_timeout(self, mock_api, mock_time, mock_sleep):
        """poll timeout raises TimeoutError after RequestInProgress"""
        self._ready()
        self.cahandler.poll_timeout = 1
        self.cahandler.poll_interval = 0.01
        mock_api.side_effect = RuntimeError("RequestInProgressException")
        # Extra leading tick: on Py<=3.12 LogRecord uses time.time() (patched
        # via this module), and pytest DEBUG capture consumes one value.
        mock_time.side_effect = [100.0, 100.0, 100.5, 101.5]
        with self.assertRaises(TimeoutError) as ctx:
            self.cahandler._get_certificate("arn:cert")
        self.assertIn("Timed out waiting for certificate", str(ctx.exception))
        mock_sleep.assert_called()

    @patch("acme2certifier.cahandlers.aws_pca_ca_handler.enrollment_config_log")
    @patch("acme2certifier.cahandlers.aws_pca_ca_handler.CAhandler._api_call")
    def test_027_enroll_logs_config_and_errors(self, mock_api, mock_enroll_log):
        """enrollment_config_log runs; enroll errors are returned"""
        self._ready()
        self.cahandler.enrollment_config_log = True
        leaf = "-----BEGIN CERTIFICATE-----\nABC\n-----END CERTIFICATE-----"
        mock_api.side_effect = [
            {"CertificateArn": "arn:cert"},
            {"Certificate": leaf, "CertificateChain": ""},
            {
                "Certificate": "-----BEGIN CERTIFICATE-----\nICA\n-----END CERTIFICATE-----",
                "CertificateChain": "",
            },
        ]
        with (
            patch(
                "acme2certifier.cahandlers.aws_pca_ca_handler.build_pem_file",
                return_value="-----BEGIN CERTIFICATE REQUEST-----\nx\n-----END CERTIFICATE REQUEST-----\n",
            ),
            patch(
                "acme2certifier.cahandlers.aws_pca_ca_handler.b64_url_recode",
                return_value="csr",
            ),
            patch(
                "acme2certifier.cahandlers.aws_pca_ca_handler.cert_pem2der",
                return_value=b"der",
            ),
            patch(
                "acme2certifier.cahandlers.aws_pca_ca_handler.b64_encode",
                return_value="Y2VydA==",
            ),
            patch(
                "acme2certifier.cahandlers.aws_pca_ca_handler.eab_profile_header_info_check",
                return_value=None,
            ),
        ):
            error, bundle, cert_raw, poll_id = self.cahandler.enroll("csr")
        self.assertIsNone(error)
        self.assertIsNotNone(bundle)
        self.assertEqual(cert_raw, "Y2VydA==")
        self.assertEqual(poll_id, "arn:cert")
        mock_enroll_log.assert_called_once()

        mock_api.side_effect = RuntimeError("issue failed")
        with (
            patch(
                "acme2certifier.cahandlers.aws_pca_ca_handler.build_pem_file",
                return_value="CSR",
            ),
            patch(
                "acme2certifier.cahandlers.aws_pca_ca_handler.b64_url_recode",
                return_value="csr",
            ),
            patch(
                "acme2certifier.cahandlers.aws_pca_ca_handler.eab_profile_header_info_check",
                return_value=None,
            ),
            self.assertLogs("test_a2c", level="INFO") as lcm,
        ):
            error, bundle, cert_raw, poll_id = self.cahandler.enroll("csr")
        self.assertEqual(error, "issue failed")
        self.assertIsNone(bundle)
        self.assertTrue(
            any(
                "Failed to enroll certificate: issue failed" in line
                for line in lcm.output
            )
        )

    @patch("acme2certifier.cahandlers.aws_pca_ca_handler.CAhandler._api_call")
    def test_028_handler_check_api_error(self, mock_api):
        """handler_check surfaces DescribeCertificateAuthority failures"""
        self._ready()
        mock_api.side_effect = RuntimeError("denied")
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            err = self.cahandler.handler_check()
        self.assertEqual(err, "denied")
        self.assertTrue(
            any("AWS PCA handler_check failed: denied" in line for line in lcm.output)
        )

    @patch("acme2certifier.cahandlers.aws_pca_ca_handler.CAhandler._get_certificate")
    def test_029_poll_success_and_errors(self, mock_get):
        """poll downloads by ARN and maps missing/failure cases"""
        self._ready()
        leaf = "-----BEGIN CERTIFICATE-----\nLEAF\n-----END CERTIFICATE-----"
        mock_get.return_value = (leaf, "")
        with (
            patch(
                "acme2certifier.cahandlers.aws_pca_ca_handler.cert_pem2der",
                return_value=b"der",
            ),
            patch(
                "acme2certifier.cahandlers.aws_pca_ca_handler.b64_encode",
                return_value="raw",
            ),
        ):
            error, bundle, cert_raw, poll_id, rejected = self.cahandler.poll(
                "cert", "arn:cert", "csr"
            )
        self.assertIsNone(error)
        self.assertEqual(bundle, leaf)
        self.assertEqual(cert_raw, "raw")
        self.assertEqual(poll_id, "arn:cert")
        self.assertFalse(rejected)

        error, *_rest = self.cahandler.poll("cert", "", "csr")
        self.assertEqual(error, "Missing poll_identifier (certificate ARN).")

        mock_get.side_effect = TimeoutError("slow")
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            error, bundle, cert_raw, poll_id, rejected = self.cahandler.poll(
                "cert", "arn:cert", "csr"
            )
        self.assertEqual(error, "slow")
        self.assertTrue(
            any("Failed to poll certificate: slow" in line for line in lcm.output)
        )

    def test_030_revoke_config_and_serial_errors(self):
        """revoke returns ACME serverInternal on config/serial failures"""
        code, message, detail = self.cahandler.revoke("certraw")
        self.assertEqual(code, 500)
        self.assertEqual(message, "urn:ietf:params:acme:error:serverInternal")
        self.assertIn("aws_region", detail)

        self._ready()
        with (
            patch(
                "acme2certifier.cahandlers.aws_pca_ca_handler.cert_serial_get",
                return_value=None,
            ),
            self.assertLogs("test_a2c", level="INFO") as lcm,
        ):
            code, message, detail = self.cahandler.revoke("certraw")
        self.assertEqual(code, 500)
        self.assertEqual(detail, "Failed to parse certificate serial")
        self.assertTrue(
            any(
                "Failed to get certificate serial number" in line for line in lcm.output
            )
        )

    @patch(
        "acme2certifier.cahandlers.aws_pca_ca_handler.cert_issued_by",
        return_value=True,
    )
    @patch("acme2certifier.cahandlers.aws_pca_ca_handler.cert_load", return_value="ca")
    @patch(
        "acme2certifier.cahandlers.aws_pca_ca_handler.CAhandler._issuing_ca_chain_pems",
        return_value=["-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----"],
    )
    @patch("acme2certifier.cahandlers.aws_pca_ca_handler.eab_profile_revocation_check")
    @patch("acme2certifier.cahandlers.aws_pca_ca_handler.CAhandler._api_call")
    @patch("acme2certifier.cahandlers.aws_pca_ca_handler.cert_serial_get")
    def test_031_revoke_eab_and_api_error(
        self, mock_serial, mock_api, mock_eab, _mock_chain, _mock_load, _mock_issued
    ):
        """revoke runs EAB profiling check and maps API failures"""
        self._ready()
        self.cahandler.eab_profiling = True
        mock_serial.return_value = "ABCD"
        mock_api.side_effect = RuntimeError("revoke denied")
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            code, message, detail = self.cahandler.revoke("certraw", "keyCompromise")
        self.assertEqual(code, 500)
        self.assertEqual(message, "urn:ietf:params:acme:error:serverInternal")
        self.assertEqual(detail, "revoke denied")
        mock_eab.assert_called_once()
        self.assertTrue(
            any(
                "Failed to revoke certificate: revoke denied" in line
                for line in lcm.output
            )
        )

    @patch("acme2certifier.cahandlers.aws_pca_ca_handler.CAhandler._api_call")
    def test_032_get_certificate_non_progress_error(self, mock_api):
        """non-RequestInProgress errors are re-raised immediately"""
        self._ready()
        mock_api.side_effect = RuntimeError("ValidationException: bad arn")
        with self.assertRaises(RuntimeError) as ctx:
            self.cahandler._get_certificate("arn:cert")
        self.assertIn("ValidationException", str(ctx.exception))

    @patch("acme2certifier.cahandlers.aws_pca_ca_handler.requests.post")
    def test_033_api_call_defensive_empty_attempts(self, mock_post):
        """defensive final raise when the retry loop never runs"""
        self._ready()
        with patch("builtins.max", return_value=-1):
            with self.assertRaises(RuntimeError) as ctx:
                self.cahandler._api_call("DescribeCertificateAuthority", {})
        self.assertEqual(str(ctx.exception), "ACM PCA request failed")
        mock_post.assert_not_called()

    def test_034_tls_verify_defaults_and_options(self):
        """_tls_verify maps verify / ca_bundle like mscepces"""
        self.assertTrue(self.cahandler._tls_verify())
        self.cahandler.ca_bundle = "/tmp/custom-ca.pem"
        self.assertEqual(self.cahandler._tls_verify(), "/tmp/custom-ca.pem")
        self.cahandler.ca_bundle = False
        self.assertFalse(self.cahandler._tls_verify())
        self.cahandler.ca_bundle = True
        self.cahandler.verify = False
        self.assertFalse(self.cahandler._tls_verify())

    @patch(
        "acme2certifier.cahandlers.aws_pca_ca_handler.config_proxy_load",
        return_value={},
    )
    @patch(
        "acme2certifier.cahandlers.aws_pca_ca_handler.config_enroll_config_log_load",
        return_value=(False, []),
    )
    @patch(
        "acme2certifier.cahandlers.aws_pca_ca_handler.config_headerinfo_load",
        return_value=False,
    )
    @patch(
        "acme2certifier.cahandlers.aws_pca_ca_handler.config_profile_load",
        return_value={},
    )
    @patch(
        "acme2certifier.cahandlers.aws_pca_ca_handler.config_eab_profile_load",
        return_value=(False, None),
    )
    @patch(
        "acme2certifier.cahandlers.aws_pca_ca_handler.config_option_load",
        return_value=None,
    )
    @patch("acme2certifier.cahandlers.aws_pca_ca_handler.load_config")
    def test_035_config_load_ca_bundle_and_verify(
        self,
        mock_load_cfg,
        _mock_option,
        _mock_eab,
        _mock_profiles,
        _mock_header,
        _mock_enroll,
        _mock_proxy,
    ):
        """ca_bundle path and verify=False load with MITM warning"""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {
            "aws_region": "eu-central-1",
            "certificate_authority_arn": self.ca_arn,
            "ca_bundle": "/etc/ssl/private-ca.pem",
            "verify": "False",
        }
        mock_load_cfg.return_value = parser
        with self.assertLogs("test_a2c", level="WARNING") as lcm:
            self.cahandler._config_load()
        self.assertEqual(self.cahandler.ca_bundle, "/etc/ssl/private-ca.pem")
        self.assertFalse(self.cahandler.verify)
        self.assertFalse(self.cahandler._tls_verify())
        self.assertTrue(
            any(
                "TLS certificate verification is disabled" in line
                for line in lcm.output
            )
        )

    @patch("acme2certifier.cahandlers.aws_pca_ca_handler.requests.post")
    def test_036_api_call_passes_ca_bundle_verify(self, mock_post):
        """API calls forward ca_bundle path as requests verify= argument"""
        self._ready()
        self.cahandler.ca_bundle = "/tmp/ca.pem"
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.text = '{"ok":true}'
        mock_resp.json.return_value = {"ok": True}
        mock_post.return_value = mock_resp
        self.cahandler._api_call("DescribeCertificateAuthority", {})
        self.assertEqual(mock_post.call_args.kwargs["verify"], "/tmp/ca.pem")

    def _container_response(self, expiration="2099-01-01T00:00:00Z", status=200):
        response = MagicMock()
        response.status_code = status
        response.json.return_value = {
            "AccessKeyId": "ASIACONTAINER",
            "SecretAccessKey": "container-secret",
            "Token": "container-token",
            "Expiration": expiration,
        }
        return response

    def _container_ready(self):
        self.cahandler.aws_region = self.region
        self.cahandler.certificate_authority_arn = self.ca_arn

    @patch("acme2certifier.cahandlers.aws_pca_ca_handler.requests.Session.get")
    def test_037_container_credentials_relative_uri(self, mock_get):
        """ECS task role via relative uri"""
        self._container_ready()
        os.environ["AWS_CONTAINER_CREDENTIALS_RELATIVE_URI"] = "/v2/credentials/abc"
        mock_get.return_value = self._container_response()
        self.assertEqual(
            self.cahandler._credentials_resolve(),
            ("ASIACONTAINER", "container-secret", "container-token"),
        )
        self.assertEqual(
            mock_get.call_args.args[0], "http://169.254.170.2/v2/credentials/abc"
        )
        self.assertEqual(mock_get.call_args.kwargs["headers"], {})
        self.assertIs(mock_get.call_args.kwargs["allow_redirects"], False)
        self.assertIsNone(self.cahandler._config_check())

    @patch("acme2certifier.cahandlers.aws_pca_ca_handler.requests.Session.get")
    def test_038_container_credentials_full_uri_token_file(self, mock_get):
        """EKS Pod Identity via full uri and token file"""
        self._container_ready()
        with tempfile.NamedTemporaryFile("w", delete=False) as fh:
            fh.write("file-token\n")
        self.addCleanup(os.remove, fh.name)
        os.environ["AWS_CONTAINER_CREDENTIALS_FULL_URI"] = (
            "http://169.254.170.23/v1/credentials"
        )
        os.environ["AWS_CONTAINER_AUTHORIZATION_TOKEN"] = "env-token"
        os.environ["AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE"] = fh.name
        mock_get.return_value = self._container_response()
        self.assertEqual(self.cahandler._credentials_resolve()[0], "ASIACONTAINER")
        self.assertEqual(
            mock_get.call_args.kwargs["headers"], {"Authorization": "file-token"}
        )

    @patch("acme2certifier.cahandlers.aws_pca_ca_handler.requests.Session.get")
    def test_039_container_credentials_token_env(self, mock_get):
        """authorization token from env"""
        self._container_ready()
        os.environ["AWS_CONTAINER_CREDENTIALS_FULL_URI"] = "https://creds.example/x"
        os.environ["AWS_CONTAINER_AUTHORIZATION_TOKEN"] = "env-token"
        mock_get.return_value = self._container_response()
        self.cahandler._credentials_resolve()
        self.assertEqual(
            mock_get.call_args.kwargs["headers"], {"Authorization": "env-token"}
        )

    @patch("acme2certifier.cahandlers.aws_pca_ca_handler.requests.Session.get")
    def test_040_container_credentials_full_uri_rejected(self, mock_get):
        """full uri to other hosts is rejected"""
        self._container_ready()
        for uri in (
            "http://10.0.0.5/creds",
            "http://example.com/creds",
            "ftp://127.0.0.1/creds",
        ):
            os.environ["AWS_CONTAINER_CREDENTIALS_FULL_URI"] = uri
            err = self.cahandler._config_check()
            self.assertIn("AWS_CONTAINER_CREDENTIALS_FULL_URI", err)
        mock_get.assert_not_called()

    def test_041_container_full_uri_allowed_hosts(self):
        """allowed full uri hosts"""
        from acme2certifier.cahandlers.aws_pca_ca_handler import (
            _container_full_uri_allowed,
        )

        for uri in (
            "http://127.0.0.1:8080/creds",
            "http://localhost/creds",
            "http://[::1]/creds",
            "http://169.254.170.2/creds",
            "http://169.254.170.23/creds",
            "http://[fd00:ec2::23]/creds",
            "https://anything.example/creds",
        ):
            self.assertTrue(_container_full_uri_allowed(uri), uri)

    @patch("acme2certifier.cahandlers.aws_pca_ca_handler.requests.Session.get")
    def test_042_container_credentials_cached(self, mock_get):
        """credentials are cached"""
        self._container_ready()
        os.environ["AWS_CONTAINER_CREDENTIALS_RELATIVE_URI"] = "/v2/credentials/abc"
        mock_get.return_value = self._container_response()
        self.cahandler._credentials_resolve()
        self.cahandler._credentials_resolve()
        self.assertEqual(mock_get.call_count, 1)

    @patch("acme2certifier.cahandlers.aws_pca_ca_handler.requests.Session.get")
    def test_043_container_credentials_refresh_near_expiry(self, mock_get):
        """refresh near expiry or without expiration"""
        self._container_ready()
        os.environ["AWS_CONTAINER_CREDENTIALS_RELATIVE_URI"] = "/v2/credentials/abc"
        soon = datetime.datetime.fromtimestamp(
            time.time() + 60, datetime.timezone.utc
        ).strftime("%Y-%m-%dT%H:%M:%SZ")
        mock_get.return_value = self._container_response(expiration=soon)
        self.cahandler._credentials_resolve()
        self.cahandler._credentials_resolve()
        self.assertEqual(mock_get.call_count, 2)
        mock_get.return_value = self._container_response(expiration=None)
        self.cahandler._credentials_resolve()
        self.cahandler._credentials_resolve()
        self.assertEqual(mock_get.call_count, 4)

    @patch("acme2certifier.cahandlers.aws_pca_ca_handler.requests.Session.get")
    def test_044_static_keys_win_over_container(self, mock_get):
        """static keys take precedence"""
        self._ready()
        os.environ["AWS_CONTAINER_CREDENTIALS_RELATIVE_URI"] = "/v2/credentials/abc"
        self.assertEqual(
            self.cahandler._credentials_resolve(), ("AKIATEST", "secret", None)
        )
        mock_get.assert_not_called()

    @patch("acme2certifier.cahandlers.aws_pca_ca_handler.requests.Session.get")
    def test_045_container_credentials_before_localstack_placeholder(self, mock_get):
        """container credentials before LocalStack placeholder"""
        self._container_ready()
        self.cahandler.endpoint_url = (
            "https://vpce-123.acm-pca.eu-central-1.vpce.amazonaws.com"
        )
        os.environ["AWS_CONTAINER_CREDENTIALS_RELATIVE_URI"] = "/v2/credentials/abc"
        mock_get.return_value = self._container_response()
        self.assertEqual(self.cahandler._credentials_resolve()[0], "ASIACONTAINER")

    @patch("acme2certifier.cahandlers.aws_pca_ca_handler.requests.Session.get")
    def test_046_container_credentials_errors(self, mock_get):
        """container endpoint errors"""
        self._container_ready()
        os.environ["AWS_CONTAINER_CREDENTIALS_RELATIVE_URI"] = "/v2/credentials/abc"

        mock_get.return_value = self._container_response(status=500)
        self.assertIn("HTTP 500", self.cahandler._config_check())

        mock_get.return_value = self._container_response()
        mock_get.return_value.json.return_value = {"AccessKeyId": "only-key"}
        self.assertIn("SecretAccessKey", self.cahandler._config_check())

        mock_get.return_value = self._container_response()
        mock_get.return_value.json.side_effect = ValueError("not json")
        self.assertIn("Unable to fetch", self.cahandler._config_check())

        mock_get.side_effect = requests.ConnectionError("unreachable")
        self.assertIn("unreachable", self.cahandler._config_check())

    def test_047_container_token_errors(self):
        """invalid authorization token"""
        self._container_ready()
        os.environ["AWS_CONTAINER_CREDENTIALS_FULL_URI"] = "http://127.0.0.1/creds"
        os.environ["AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE"] = "/nonexistent/token"
        self.assertIn("TOKEN_FILE", self.cahandler._config_check())
        del os.environ["AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE"]
        os.environ["AWS_CONTAINER_AUTHORIZATION_TOKEN"] = "bad\r\ntoken"
        self.assertIn("line break", self.cahandler._config_check())

    def test_048_partial_static_keys_rejected(self):
        """partial static keys"""
        self._container_ready()
        self.cahandler.aws_access_key_id = "AKIATEST"
        os.environ["AWS_CONTAINER_CREDENTIALS_RELATIVE_URI"] = "/v2/credentials/abc"
        self.assertIn("aws_access_key_id", self.cahandler._config_check())

    def test_049_expiration_parse(self):
        """expiration parsing"""
        from acme2certifier.cahandlers.aws_pca_ca_handler import _expiration_parse

        self.assertEqual(_expiration_parse("1970-01-01T00:01:00Z"), 60.0)
        self.assertEqual(_expiration_parse("1970-01-01T00:01:00"), 60.0)
        self.assertEqual(_expiration_parse("1970-01-01T01:01:00+01:00"), 60.0)
        self.assertIsNone(_expiration_parse("garbage"))
        self.assertIsNone(_expiration_parse(None))

    @patch("acme2certifier.cahandlers.aws_pca_ca_handler.requests.post")
    @patch("acme2certifier.cahandlers.aws_pca_ca_handler.requests.Session.get")
    def test_050_api_call_signs_with_container_credentials(self, mock_get, mock_post):
        """api call signed with container credentials"""
        self._container_ready()
        os.environ["AWS_CONTAINER_CREDENTIALS_RELATIVE_URI"] = "/v2/credentials/abc"
        mock_get.return_value = self._container_response()
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.text = '{"ok":true}'
        mock_resp.json.return_value = {"ok": True}
        mock_post.return_value = mock_resp
        self.cahandler._api_call("DescribeCertificateAuthority", {})
        headers = mock_post.call_args.kwargs["headers"]
        self.assertIn("Credential=ASIACONTAINER/", headers["Authorization"])
        self.assertEqual(headers["X-Amz-Security-Token"], "container-token")

    @patch("acme2certifier.cahandlers.aws_pca_ca_handler.requests.Session.get")
    def test_051_container_credentials_relative_uri_rejected(self, mock_get):
        """relative uri must be a path on the ECS credentials host"""
        self._container_ready()
        for uri in (
            "@evil.example/creds",
            "v2/credentials/abc",
            "http://evil.example/creds",
            "@169.254.170.2/creds",
        ):
            os.environ["AWS_CONTAINER_CREDENTIALS_RELATIVE_URI"] = uri
            err = self.cahandler._config_check()
            self.assertIn("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", err)
        mock_get.assert_not_called()

    @patch("acme2certifier.cahandlers.aws_pca_ca_handler.requests.Session.get")
    def test_052_container_credentials_redirect_rejected(self, mock_get):
        """credentials fetch does not follow redirects"""
        self._container_ready()
        os.environ["AWS_CONTAINER_CREDENTIALS_RELATIVE_URI"] = "/v2/credentials/abc"
        mock_get.return_value = self._container_response(status=302)
        err = self.cahandler._config_check()
        self.assertIn("HTTP 302", err)
        self.assertIs(mock_get.call_args.kwargs["allow_redirects"], False)

    @patch(
        "acme2certifier.cahandlers.aws_pca_ca_handler.cert_issued_by",
        return_value=False,
    )
    @patch("acme2certifier.cahandlers.aws_pca_ca_handler.cert_load", return_value="ca")
    @patch(
        "acme2certifier.cahandlers.aws_pca_ca_handler.CAhandler._issuing_ca_chain_pems",
        return_value=["-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----"],
    )
    @patch("acme2certifier.cahandlers.aws_pca_ca_handler.CAhandler._api_call")
    @patch("acme2certifier.cahandlers.aws_pca_ca_handler.cert_serial_get")
    def test_053_revoke_not_issued_by_ca(
        self, mock_serial, mock_api, _mock_chain, _mock_load, _mock_issued
    ):
        """revoke refuses a certificate the current CA did not issue"""
        self._ready()
        mock_serial.return_value = "ABCD"
        code, message, detail = self.cahandler.revoke("certraw")
        self.assertEqual(code, 400)
        self.assertEqual(detail, "Certificate was not issued by this CA")
        mock_api.assert_not_called()
        self.assertTrue(message)

    @patch("acme2certifier.cahandlers.aws_pca_ca_handler.cert_serial_get")
    @patch("acme2certifier.cahandlers.aws_pca_ca_handler.CAhandler._api_call")
    @patch("acme2certifier.cahandlers.aws_pca_ca_handler.eab_profile_revocation_check")
    @patch("acme2certifier.cahandlers.aws_pca_ca_handler.eab_profile_header_info_check")
    @patch("acme2certifier.cahandlers.aws_pca_ca_handler.load_config")
    def test_054_proxy_follows_eab_profile(
        self, mock_cfg, mock_enr, mock_rev, mock_api, mock_serial
    ):
        """an endpoint set by the eab profile gets the proxy of that host"""
        parser = configparser.ConfigParser()
        parser["DEFAULT"]["proxy_server_list"] = '{"lab.local": "http://labproxy:3128"}'
        mock_cfg.return_value = parser

        def _profile_apply(_logger, cahandler, *_args, **_kwargs):
            cahandler.endpoint_url = "https://acm-pca.lab.local"

        mock_enr.side_effect = _profile_apply
        mock_rev.side_effect = _profile_apply
        mock_api.side_effect = RuntimeError("api error")
        mock_serial.return_value = "ABCD"
        self._ready()
        self.cahandler.eab_profiling = True
        for action in (self.cahandler.enroll, self.cahandler.revoke):
            self.cahandler.endpoint_url = None
            self.cahandler.proxy = {"http": "http://proxy:3128"}
            with self.assertLogs("test_a2c", level="ERROR"):
                action("csr")
            self.assertEqual(
                {"http": "http://labproxy:3128", "https": "http://labproxy:3128"},
                self.cahandler.proxy,
            )

    @patch("acme2certifier.cahandlers.aws_pca_ca_handler.CAhandler._get_certificate")
    @patch("acme2certifier.cahandlers.aws_pca_ca_handler.CAhandler._issue_certificate")
    @patch("acme2certifier.cahandlers.aws_pca_ca_handler.CAhandler._csr_pem")
    def test_055_enroll_request_failed_drops_poll_identifier(
        self, mock_csr, mock_issue, mock_get
    ):
        """enroll returns no poll_identifier once GetCertificate says RequestFailed"""
        self._ready()
        mock_csr.return_value = "csr_pem"
        mock_issue.return_value = "arn:cert"
        mock_get.side_effect = RuntimeError(
            "RequestFailedException: The request has failed"
        )
        with (
            patch(
                "acme2certifier.cahandlers.aws_pca_ca_handler.eab_profile_header_info_check",
                return_value=None,
            ),
            self.assertLogs("test_a2c", level="INFO") as lcm,
        ):
            error, bundle, cert_raw, poll_id = self.cahandler.enroll("csr")
        self.assertEqual(error, "RequestFailedException: The request has failed")
        self.assertIsNone(bundle)
        self.assertIsNone(cert_raw)
        self.assertIsNone(poll_id)
        self.assertTrue(
            any(
                "Failed to enroll certificate: RequestFailed" in line
                for line in lcm.output
            )
        )

    @patch("acme2certifier.cahandlers.aws_pca_ca_handler.CAhandler._get_certificate")
    @patch("acme2certifier.cahandlers.aws_pca_ca_handler.CAhandler._issue_certificate")
    @patch("acme2certifier.cahandlers.aws_pca_ca_handler.CAhandler._csr_pem")
    def test_056_enroll_pending_error_keeps_poll_identifier(
        self, mock_csr, mock_issue, mock_get
    ):
        """enroll keeps the ARN on a timeout or transient error for a later poll"""
        self._ready()
        mock_csr.return_value = "csr_pem"
        mock_issue.return_value = "arn:cert"
        for side_effect in (
            TimeoutError(
                "Timed out waiting for certificate arn:cert: RequestInProgressException: pending"
            ),
            RuntimeError("connection reset"),
        ):
            mock_get.side_effect = side_effect
            with (
                patch(
                    "acme2certifier.cahandlers.aws_pca_ca_handler.eab_profile_header_info_check",
                    return_value=None,
                ),
                self.assertLogs("test_a2c", level="INFO"),
            ):
                error, bundle, cert_raw, poll_id = self.cahandler.enroll("csr")
            self.assertEqual(error, str(side_effect))
            self.assertIsNone(bundle)
            self.assertIsNone(cert_raw)
            self.assertEqual(poll_id, "arn:cert")

    @patch("acme2certifier.cahandlers.aws_pca_ca_handler.CAhandler._get_certificate")
    def test_057_poll_request_failed_is_rejected(self, mock_get):
        """poll sets rejected for RequestFailedException and for nothing else"""
        self._ready()
        mock_get.side_effect = RuntimeError(
            "RequestFailedException: The request has failed"
        )
        with self.assertLogs("test_a2c", level="INFO"):
            error, bundle, cert_raw, poll_id, rejected = self.cahandler.poll(
                "cert", "arn:cert", "csr"
            )
        self.assertEqual(error, "RequestFailedException: The request has failed")
        self.assertIsNone(bundle)
        self.assertIsNone(cert_raw)
        self.assertEqual(poll_id, "arn:cert")
        self.assertTrue(rejected)

        for side_effect in (
            TimeoutError(
                "Timed out waiting for certificate arn:cert: RequestInProgressException: pending"
            ),
            RuntimeError("connection reset"),
        ):
            mock_get.side_effect = side_effect
            with self.assertLogs("test_a2c", level="INFO"):
                error, bundle, cert_raw, poll_id, rejected = self.cahandler.poll(
                    "cert", "arn:cert", "csr"
                )
            self.assertEqual(error, str(side_effect))
            self.assertIsNone(bundle)
            self.assertEqual(poll_id, "arn:cert")
            self.assertFalse(rejected)

    @patch("acme2certifier.cahandlers.aws_pca_ca_handler.CAhandler._api_call")
    def test_058_poll_eab_profile(self, mock_api):
        """poll fetches from the CA and with the access key of the eab profile"""
        self._ready()
        profile_arn = (
            "arn:aws:acm-pca:eu-central-1:123456789012:certificate-authority/y"
        )
        eab_handler = MagicMock()
        eab = eab_handler.return_value.__enter__.return_value
        eab.eab_profile_get.return_value = {
            "certificate_authority_arn": profile_arn,
            "aws_access_key_id": "AKIAPROFILE",
        }
        self.cahandler.eab_profiling = True
        self.cahandler.eab_handler = eab_handler
        leaf = "-----BEGIN CERTIFICATE-----\nLEAF\n-----END CERTIFICATE-----"
        mock_api.return_value = {"Certificate": leaf}
        with (
            patch(
                "acme2certifier.cahandlers.aws_pca_ca_handler.cert_pem2der",
                return_value=b"der",
            ),
            patch(
                "acme2certifier.cahandlers.aws_pca_ca_handler.b64_encode",
                return_value="raw",
            ),
        ):
            error, _bundle, cert_raw, poll_id, rejected = self.cahandler.poll(
                "cert", "arn:cert", "csr"
            )
        self.assertIsNone(error)
        self.assertEqual(cert_raw, "raw")
        self.assertEqual(poll_id, "arn:cert")
        self.assertFalse(rejected)
        eab.eab_profile_get.assert_called_once_with("csr")
        self.assertEqual(self.cahandler.aws_access_key_id, "AKIAPROFILE")
        self.assertEqual(
            [call.args[0] for call in mock_api.call_args_list],
            ["GetCertificate", "GetCertificateAuthorityCertificate"],
        )
        for call in mock_api.call_args_list:
            self.assertEqual(call.args[1]["CertificateAuthorityArn"], profile_arn)

    @patch("acme2certifier.cahandlers.aws_pca_ca_handler.CAhandler._get_certificate")
    @patch(
        "acme2certifier.cahandlers.aws_pca_ca_handler.eab_profile_header_info_check",
        return_value="profile error",
    )
    def test_059_poll_eab_profile_error(self, mock_prof, mock_get):
        """poll hands back an eab profile error and leaves the CA alone"""
        self._ready()
        error, bundle, cert_raw, poll_id, rejected = self.cahandler.poll(
            "cert", "arn:cert", "csr"
        )
        self.assertEqual(error, "profile error")
        self.assertIsNone(bundle)
        self.assertIsNone(cert_raw)
        self.assertEqual(poll_id, "arn:cert")
        self.assertFalse(rejected)
        mock_prof.assert_called_once_with(
            self.logger, self.cahandler, "csr", "template_arn"
        )
        self.assertFalse(mock_get.called)

    def test_060_container_credentials_relative_uri_host_rejected(self):
        """a relative uri is refused when the constructed host is not allowed"""
        os.environ["AWS_CONTAINER_CREDENTIALS_RELATIVE_URI"] = "/v2/credentials/abc"
        with patch(
            "acme2certifier.cahandlers.aws_pca_ca_handler.CONTAINER_CREDENTIALS_HOST",
            "http://evil.example",
        ):
            with self.assertRaises(RuntimeError) as err:
                self.cahandler._container_credentials_url()
        self.assertIn("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", str(err.exception))


if __name__ == "__main__":
    unittest.main()
