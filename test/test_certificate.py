import configparser
import os
import unittest
from unittest.mock import MagicMock, patch
import sys

sys.path.insert(0, ".")
sys.path.insert(1, "..")


class FakeDBStore(object):
    """face DBStore class needed for mocking"""

    # pylint: disable=W0107, R0903
    pass


class TestCertificateLogger(unittest.TestCase):
    def setUp(self):
        models_mock = MagicMock()
        modules = {"acme2certifier.acme_srv.db_handler": models_mock}
        patch.dict("sys.modules", modules).start()
        import logging

        logging.basicConfig(level=logging.CRITICAL)
        self.logger = logging.getLogger("test_a2c")
        self.mock_repository = MagicMock()
        from acme2certifier.acme_srv.certificate import CertificateLogger

        self.certlogger = CertificateLogger(self.logger, "json", self.mock_repository)

    @patch("acme2certifier.acme_srv.certificate.cert_serial_get", return_value="serial")
    @patch("acme2certifier.acme_srv.certificate.cert_cn_get", return_value="CN")
    @patch("acme2certifier.acme_srv.certificate.cert_san_get", return_value=["SAN"])
    @patch(
        "acme2certifier.acme_srv.certificate.cert_dates_get",
        return_value=(0, 1234567890),
    )
    def test_001_log_issuance_success_json(
        self, mock_san, mock_cn, mock_serial, mock_dates
    ):
        self.mock_repository.order_lookup.return_value = {
            "account__name": "acc",
            "account__contact": "contact",
            "account__eab_kid": "kid",
            "profile": "profile",
        }
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.certlogger.log_certificate_issuance(
                "cert_name", "cert_pem", "order_name"
            )
        self.assertIn(
            'INFO:test_a2c:Certificate issued: {"account_contact": "contact", "account_name": "acc", "certificate_name": "cert_name", "common_name": "CN", "eab_kid": "kid", "expires": "2009-02-13T23:31:30Z", "profile": "profile", "san_list": ["SAN"], "serial_number": "serial"}',
            lcm.output,
        )

    @patch("acme2certifier.acme_srv.certificate.cert_serial_get", return_value="serial")
    @patch("acme2certifier.acme_srv.certificate.cert_cn_get", return_value="CN")
    @patch("acme2certifier.acme_srv.certificate.cert_san_get", return_value=["SAN"])
    @patch(
        "acme2certifier.acme_srv.certificate.cert_dates_get",
        return_value=(0, 1234567890),
    )
    def test_002_log_issuance_success_text(
        self, mock_san, mock_cn, mock_serial, mock_dates
    ):
        self.mock_repository.order_lookup.return_value = {
            "account__name": "acc",
            "account__contact": "contact",
            "account__eab_kid": "kid",
            "profile": "profile",
        }
        self.certlogger.cert_operations_log = "xx"
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.certlogger.log_certificate_issuance(
                "cert_name", "cert_pem", "order_name"
            )
        self.assertIn(
            "INFO:test_a2c:Certificate cert_name issued for account acc contact with EAB KID kid with Profile profile, Serial: serial, Common Name: CN, SANs: ['SAN'], Expires: 2009-02-13T23:31:30Z",
            lcm.output,
        )

    @patch("acme2certifier.acme_srv.certificate.cert_serial_get", return_value="serial")
    @patch("acme2certifier.acme_srv.certificate.cert_cn_get", return_value="CN")
    @patch("acme2certifier.acme_srv.certificate.cert_san_get", return_value=["SAN"])
    def test_003_log_revocation_success_json(self, mock_san, mock_cn, mock_serial):
        self.mock_repository.certificate_lookup.return_value = {
            "name": "cert_name",
            "order__account__name": "acc",
            "order__account__contact": "contact",
            "order__account__eab_kid": "kid",
            "order__profile": "profile",
        }
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.certlogger.log_certificate_revocation("cert_pem", 200)
        self.assertIn(
            'INFO:test_a2c:Certificate revoked: {"account_contact": "contact", "account_name": "acc", "certificate_name": "cert_name", "common_name": "CN", "eab_kid": "kid", "profile": "profile", "san_list": ["SAN"], "serial_number": "serial", "status": "successful"}',
            lcm.output,
        )

    @patch("acme2certifier.acme_srv.certificate.cert_serial_get", return_value="serial")
    @patch("acme2certifier.acme_srv.certificate.cert_cn_get", return_value="CN")
    @patch("acme2certifier.acme_srv.certificate.cert_san_get", return_value=["SAN"])
    def test_004_log_revocation_success_text(self, mock_san, mock_cn, mock_serial):
        self.mock_repository.certificate_lookup.return_value = {
            "name": "cert_name",
            "order__account__name": "acc",
            "order__account__contact": "contact",
            "order__account__eab_kid": "kid",
            "order__profile": "profile",
        }
        self.certlogger.cert_operations_log = "xx"
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.certlogger.log_certificate_revocation("cert_pem", 200)
        self.assertIn(
            "INFO:test_a2c:Certificate cert_name revocation successful for account acc contact with EAB KID kid with Profile profile. Serial: serial, Common Name: CN, SANs: ['SAN']",
            lcm.output,
        )

    @patch("acme2certifier.acme_srv.certificate.cert_serial_get", return_value="serial")
    @patch("acme2certifier.acme_srv.certificate.cert_cn_get", return_value="CN")
    @patch("acme2certifier.acme_srv.certificate.cert_san_get", return_value=["SAN"])
    def test_005_log_issuance_db_error(self, mock_san, mock_cn, mock_serial):
        self.mock_repository.order_lookup.side_effect = Exception("DB error")
        with self.assertLogs("test_a2c", level="ERROR") as lcm:
            self.certlogger.log_certificate_issuance(
                "cert_name", "cert_pem", "order_name"
            )
        self.assertIn(
            "ERROR:test_a2c:Database error: failed to get account information for cert issuance log: DB error",
            lcm.output,
        )

    @patch("acme2certifier.acme_srv.certificate.cert_serial_get", return_value="serial")
    @patch("acme2certifier.acme_srv.certificate.cert_cn_get", return_value="CN")
    @patch("acme2certifier.acme_srv.certificate.cert_san_get", return_value=["SAN"])
    def test_006_log_revocation_db_error(self, mock_san, mock_cn, mock_serial):
        self.mock_repository.certificate_lookup.side_effect = Exception("DB error")
        with self.assertLogs("test_a2c", level="ERROR") as lcm:
            self.certlogger.log_certificate_revocation("cert_pem", 400)
        self.assertIn(
            "ERROR:test_a2c:Database error: failed to get account information for cert revocation: DB error",
            lcm.output,
        )

    @patch("acme2certifier.acme_srv.certificate.cert_serial_get", return_value="serial")
    @patch("acme2certifier.acme_srv.certificate.cert_cn_get", return_value="CN")
    @patch("acme2certifier.acme_srv.certificate.cert_san_get", return_value=["SAN"])
    @patch(
        "acme2certifier.acme_srv.certificate.cert_dates_get",
        return_value=(0, 1234567890),
    )
    def test_007_log_issuance_json_format(
        self, mock_san, mock_cn, mock_serial, mock_dates
    ):
        self.mock_repository.order_lookup.return_value = {
            "account__name": "acc",
            "account__contact": "contact",
            "account__eab_kid": "kid",
            "profile": "profile",
        }
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.certlogger.log_certificate_issuance(
                "cert_name", "cert_pem", "order_name"
            )
        self.assertIn(
            'INFO:test_a2c:Certificate issued: {"account_contact": "contact", "account_name": "acc", "certificate_name": "cert_name", "common_name": "CN", "eab_kid": "kid", "expires": "2009-02-13T23:31:30Z", "profile": "profile", "san_list": ["SAN"], "serial_number": "serial"}',
            lcm.output,
        )

    @patch("acme2certifier.acme_srv.certificate.cert_serial_get", return_value="serial")
    @patch("acme2certifier.acme_srv.certificate.cert_cn_get", return_value="CN")
    @patch("acme2certifier.acme_srv.certificate.cert_san_get", return_value=["SAN"])
    @patch(
        "acme2certifier.acme_srv.certificate.cert_dates_get",
        return_value=(0, 1234567890),
    )
    def test_008_log_issuance_with_reusage_and_kid(
        self, mock_san, mock_cn, mock_serial, mock_dates
    ):
        self.mock_repository.order_lookup.return_value = {
            "account__name": "acc",
            "account__contact": "contact",
            "account__eab_kid": "kid",
            "profile": "profile",
        }
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.certlogger.log_certificate_issuance(
                "cert_name", "cert_pem", "order_name", cert_reusage=True
            )
        self.assertIn(
            'INFO:test_a2c:Certificate issued: {"account_contact": "contact", "account_name": "acc", "certificate_name": "cert_name", "common_name": "CN", "eab_kid": "kid", "expires": "2009-02-13T23:31:30Z", "profile": "profile", "reused": true, "san_list": ["SAN"], "serial_number": "serial"}',
            lcm.output,
        )

    @patch("acme2certifier.acme_srv.certificate.cert_serial_get", return_value="serial")
    @patch("acme2certifier.acme_srv.certificate.cert_cn_get", return_value="CN")
    @patch("acme2certifier.acme_srv.certificate.cert_san_get", return_value=["SAN"])
    def test_009_log_revocation_json_format(self, mock_san, mock_cn, mock_serial):
        self.mock_repository.certificate_lookup.return_value = {
            "name": "cert_name",
            "order__account__name": "acc",
            "order__account__contact": "contact",
            "order__account__eab_kid": "kid",
            "order__profile": "profile",
        }
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.certlogger.log_certificate_revocation("cert_pem", 400)
        self.assertIn(
            'INFO:test_a2c:Certificate revoked: {"account_contact": "contact", "account_name": "acc", "certificate_name": "cert_name", "common_name": "CN", "eab_kid": "kid", "profile": "profile", "san_list": ["SAN"], "serial_number": "serial", "status": "failed"}',
            lcm.output,
        )

    def test_010_log_as_json(self):
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.certlogger._log_as_json({"foo": "bar"}, "op")
        self.assertIn('INFO:test_a2c:op: {"foo": "bar"}', lcm.output)

    def test_011_log_issuance_as_text(self):
        data_dic = {
            "account_name": "acc",
            "account_contact": "contact",
            "serial_number": "serial",
            "common_name": "CN",
            "san_list": ["SAN"],
            "reused": True,
            "eab_kid": "kid",
            "profile": "profile",
            "expires": "2025-12-14T00:00:00Z",
        }
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.certlogger._log_issuance_as_text("cert_name", data_dic)
        self.assertIn(
            "INFO:test_a2c:Certificate cert_name issued for account acc contact with EAB KID kid with Profile profile, Serial: serial, Common Name: CN, SANs: ['SAN'], Expires: 2025-12-14T00:00:00Z reused: True",
            lcm.output,
        )

    def test_012_log_revocation_as_text(self):
        data_dic = {
            "certificate_name": "cert_name",
            "account_name": "acc",
            "account_contact": "contact",
            "serial_number": "serial",
            "common_name": "CN",
            "san_list": ["SAN"],
            "status": "successful",
            "eab_kid": "kid",
            "profile": "profile",
        }
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.certlogger._log_revocation_as_text(data_dic)
        self.assertIn(
            "INFO:test_a2c:Certificate cert_name revocation successful for account acc contact with EAB KID kid with Profile profile. Serial: serial, Common Name: CN, SANs: ['SAN']",
            lcm.output,
        )


class TestCertificate(unittest.TestCase):
    def setUp(self):

        models_mock = MagicMock()
        modules = {"acme2certifier.acme_srv.db_handler": models_mock}
        patch.dict("sys.modules", modules).start()
        import logging

        logging.basicConfig(level=logging.CRITICAL)
        self.logger = logging.getLogger("test_a2c")

        self.mock_repository = MagicMock()
        self.mock_cahandler = MagicMock()
        self.mock_certificate_manager = MagicMock()
        self.mock_message = MagicMock()
        self.mock_hook_handler = MagicMock()

        from acme2certifier.acme_srv import certificate

        self.certificate = certificate

        # Only pass valid config fields
        self.config = certificate.CertificateConfiguration()

        # Certificate does not accept config directly, so patch after construction
        self.cert = certificate.Certificate(
            debug=True, srv_name=None, logger=self.logger
        )
        self.cert.repository = self.mock_repository
        self.cert.cahandler = self.mock_cahandler
        self.cert.certificate_manager = self.mock_certificate_manager
        self.cert.logger = self.logger
        self.cert.message = self.mock_message
        self.cert.hook_handler = self.mock_hook_handler
        self.cert.err_msg_dic = {
            "malformed": "malformed",
            "serverinternal": "serverinternal",
        }

    def test_013_load_hooks_configuration_success(self):
        with patch("acme2certifier.acme_srv.certificate.hooks_load") as mock_hooks_load:
            mock_hooks = MagicMock()
            mock_hooks.Hooks.return_value = MagicMock()
            mock_hooks_load.return_value = mock_hooks
            self.cert._load_hooks_configuration({"foo": "bar"})
            mock_hooks.Hooks.assert_called()

    def test_014_load_hooks_configuration_failure(self):
        with patch("acme2certifier.acme_srv.certificate.hooks_load", return_value=None):
            with self.assertLogs("test_a2c", level="DEBUG") as lcm:
                self.cert._load_hooks_configuration({"foo": "bar"})
            self.assertIn(
                "DEBUG:test_a2c:Certificate._load_hooks_configuration() ended",
                lcm.output,
            )

    def test_015_load_hooks_configuration_hooks_exception(self):
        # Simulate hooks_load returns a module, but Hooks raises exception
        mock_hooks = MagicMock()
        mock_hooks.Hooks.side_effect = Exception("fail")
        with patch(
            "acme2certifier.acme_srv.certificate.hooks_load", return_value=mock_hooks
        ):
            with self.assertLogs("test_a2c", level="CRITICAL") as lcm:
                self.cert._load_hooks_configuration({"foo": "bar"})
            self.assertIn(
                "CRITICAL:test_a2c:Enrollment hooks could not be loaded: fail",
                lcm.output,
            )
        self.assertIsInstance(self.cert.hooks, self.certificate.HooksUnavailable)

    def test_016_load_configuration(self):
        parser = configparser.ConfigParser()
        parser["foo1"] = {"foo": "bar"}
        with (
            patch(
                "acme2certifier.acme_srv.certificate.load_config", return_value=parser
            ),
            patch(
                "acme2certifier.acme_srv.certificate.ca_handler_load",
                return_value=MagicMock(),
            ),
        ):
            with self.assertLogs("test_a2c", level="DEBUG") as lcm:
                self.cert._load_configuration()
            self.assertIn(
                "DEBUG:test_a2c:Certificate._load_hooks_configuration()", lcm.output
            )
            self.assertIn(
                "DEBUG:test_a2c:Certificate._load_certificate_parameters() - delegated to CertificateConfig",
                lcm.output,
            )
            self.assertIn("DEBUG:test_a2c:Helper.config_async_mode_load()", lcm.output)
            self.assertIn(
                "DEBUG:test_a2c:Certificate._load_configuration() ended.", lcm.output
            )

    def test_017_load_configuration_no_ca_handler_logs_critical(self):
        """Test that logger.critical is called if ca_handler_load returns None in _load_configuration."""
        parser = configparser.ConfigParser()
        parser["CAhandler"] = {"foo": "bar"}
        with (
            patch(
                "acme2certifier.acme_srv.certificate.load_config", return_value=parser
            ),
            patch(
                "acme2certifier.acme_srv.certificate.ca_handler_load", return_value=None
            ),
        ):
            with self.assertLogs("test_a2c", level="CRITICAL") as lcm:
                self.cert._load_configuration()
            self.assertIn("CRITICAL:test_a2c:No ca_handler loaded", lcm.output)

    def test_018_load_and_validate_identifiers_tnauth(self):
        self.cert.config.tnauthlist_support = True
        with (
            patch.object(self.cert, "_check_for_tnauth_identifiers", return_value=True),
            patch(
                "acme2certifier.acme_srv.certificate.csr_tnauthlist_extension_get",
                return_value="tnauth",
            ),
            patch(
                "acme2certifier.acme_srv.certificate.csr_extra_cn_get",
                return_value=[],
            ),
            patch(
                "acme2certifier.acme_srv.certificate.csr_subject_email_get",
                return_value=[],
            ),
            patch(
                "acme2certifier.acme_srv.certificate.csr_unbound_subject_get",
                return_value=[],
            ),
            patch(
                "acme2certifier.acme_srv.certificate.csr_unbound_content_get",
                return_value=[],
            ),
            patch(
                "acme2certifier.acme_srv.certificate.csr_ca_extensions_get",
                return_value=[],
            ),
            patch.object(self.cert, "_csr_extensions_unreadable", return_value=False),
            patch.object(
                self.cert,
                "_validate_identifiers_against_tnauthlist",
                return_value=["ok"],
            ),
            patch.object(
                self.cert,
                "_validate_csr_name_binding",
                return_value=[True],
            ),
        ):
            result = self.cert._load_and_validate_identifiers(
                {"identifiers": "[]"}, "csr"
            )
            self.assertEqual(result, ["ok", True])

    def test_019_load_and_validate_identifiers_sans(self):
        self.cert.config.tnauthlist_support = False
        with (
            patch(
                "acme2certifier.acme_srv.certificate.csr_bound_names_get",
                return_value={("dns", "foo")},
            ),
            patch(
                "acme2certifier.acme_srv.certificate.csr_extra_cn_get",
                return_value=[],
            ),
            patch(
                "acme2certifier.acme_srv.certificate.csr_subject_email_get",
                return_value=[],
            ),
            patch(
                "acme2certifier.acme_srv.certificate.csr_unbound_subject_get",
                return_value=[],
            ),
            patch(
                "acme2certifier.acme_srv.certificate.csr_unbound_content_get",
                return_value=[],
            ),
            patch(
                "acme2certifier.acme_srv.certificate.csr_ca_extensions_get",
                return_value=[],
            ),
            patch.object(self.cert, "_csr_extensions_unreadable", return_value=False),
            patch.object(
                self.cert, "_validate_identifiers_against_sans", return_value=["ok"]
            ),
        ):
            result = self.cert._load_and_validate_identifiers(
                {"identifiers": "[]"}, "csr"
            )
            self.assertEqual(result, ["ok"])

    def test_020_validate_csr_against_order_success(self):
        with (
            patch.object(
                self.cert, "_get_certificate_info", return_value={"order": "order"}
            ),
            patch.object(
                self.cert.repository, "order_lookup", return_value={"identifiers": "[]"}
            ),
            patch.object(
                self.cert, "_load_and_validate_identifiers", return_value=[True]
            ),
        ):
            self.assertTrue(self.cert._validate_csr_against_order("cert", "csr"))

    def test_021_validate_csr_against_order_failure(self):
        with (
            patch.object(
                self.cert, "_get_certificate_info", return_value={"order": "order"}
            ),
            patch.object(
                self.cert.repository, "order_lookup", return_value={"identifiers": "[]"}
            ),
            patch.object(
                self.cert, "_load_and_validate_identifiers", return_value=[False]
            ),
        ):
            self.assertFalse(self.cert._validate_csr_against_order("cert", "csr"))

    def test_022_process_certificate_enrollment_reuse(self):
        self.cert.config.cert_reusage_timeframe = True
        # _check_certificate_reusability should return 4 values
        with patch.object(
            self.cert,
            "_check_certificate_reusability",
            return_value=(None, "cert", "raw", "poll"),
        ):
            result = self.cert._process_certificate_enrollment("csr")
            # Should return 5 values, last is cert_reusage True
            self.assertEqual(result, (None, "cert", "raw", "poll", True))

    def test_023_process_certificate_enrollment_new(self):
        self.cert.config.cert_reusage_timeframe = False
        mock_ca = MagicMock()
        mock_ca.__enter__.return_value = mock_ca
        mock_ca.enroll.return_value = (None, "cert", "raw", "poll")
        self.cert.cahandler = MagicMock(return_value=mock_ca)
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            result = self.cert._process_certificate_enrollment("csr")
        self.assertEqual(result, (None, "cert", "raw", "poll", False))
        self.assertIn(
            "INFO:test_a2c:Certificate enrollment via CA handler 'unknown'",
            lcm.output,
        )

    def test_024_process_certificate_enrollment_logs_handler_name(self):
        self.cert.config.cert_reusage_timeframe = False
        mock_ca = MagicMock()
        mock_ca.__enter__.return_value = mock_ca
        mock_ca.enroll.return_value = (None, "cert", "raw", "poll")
        factory = MagicMock(return_value=mock_ca)
        factory.name = "openssl"
        factory.section = "CAhandler:openssl"
        self.cert.cahandler_registry = None
        self.cert.cahandler = factory
        with (
            self.assertLogs("test_a2c", level="INFO") as lcm,
            patch("acme2certifier.acme_srv.certificate.tag_current_span") as mock_tag,
        ):
            self.cert._process_certificate_enrollment("csr")
        self.assertIn(
            "INFO:test_a2c:Certificate enrollment via CA handler 'openssl' (CAhandler:openssl)",
            lcm.output,
        )
        mock_tag.assert_called_once_with({"acme.cahandler": "openssl"})

    def test_025_get_certificate_renewal_info(self):
        with (
            patch(
                "acme2certifier.acme_srv.certificate.pembundle_to_list",
                return_value=["a", "b"],
            ),
            patch(
                "acme2certifier.acme_srv.certificate.certid_asn1_get",
                return_value="hex",
            ),
        ):
            result = self.cert._get_certificate_renewal_info("cert")
            self.assertEqual(result, "hex")

    def test_026_get_certificate_renewal_info_single_pem(self):
        with (
            patch(
                "acme2certifier.acme_srv.certificate.pembundle_to_list",
                return_value=["leaf"],
            ),
            patch(
                "acme2certifier.acme_srv.certificate.certid_asn1_get",
            ) as mock_certid,
            self.assertLogs("test_a2c", level="WARNING") as lcm,
        ):
            result = self.cert._get_certificate_renewal_info("cert")
        self.assertIsNone(result)
        mock_certid.assert_not_called()
        self.assertIn(
            "WARNING:test_a2c:Skipping renewal info calculation, less than two certificates found in bundle",
            lcm.output,
        )

    def test_027_get_certificate_renewal_info_empty_bundle(self):
        with (
            patch(
                "acme2certifier.acme_srv.certificate.pembundle_to_list",
                return_value=[],
            ),
            patch(
                "acme2certifier.acme_srv.certificate.certid_asn1_get",
            ) as mock_certid,
            self.assertLogs("test_a2c", level="WARNING") as lcm,
        ):
            result = self.cert._get_certificate_renewal_info("cert")
        self.assertIsNone(result)
        mock_certid.assert_not_called()
        self.assertIn(
            "WARNING:test_a2c:Skipping renewal info calculation, less than two certificates found in bundle",
            lcm.output,
        )

    def test_028_store_certificate_and_update_order_success(self):
        with (
            patch.object(self.cert, "_store_certificate_in_database", return_value=1),
            patch.object(self.cert, "_update_order_status"),
            patch.object(self.cert, "hooks", create=True, new=None),
        ):
            result, error = self.cert._store_certificate_and_update_order(
                "cert", "raw", "poll", "cert_name", "order", "csr"
            )
            self.assertEqual(result, 1)

    def test_029_certificate_and_update_order_error_handling(self):
        with patch.object(
            self.cert,
            "_store_certificate_in_database",
            side_effect=Exception("DB error"),
        ):
            self.cert.err_msg_dic = {
                "serverinternal": "serverinternal"
            }  # Ensure error dictionary is set
            with self.assertLogs("test_a2c", level="CRITICAL") as lcm:
                result, error = self.cert._store_certificate_and_update_order(
                    "cert", "raw", "poll", "cert_name", "order", "csr"
                )
                self.assertIsNone(result)
                self.assertEqual(error, (None, "serverinternal", "enrollment failed"))
            self.assertIn(
                "CRITICAL:test_a2c:Database error: failed to store certificate: DB error",
                lcm.output,
            )
            # the failed enrollment has to end the order
            self.mock_repository.order_update.assert_called_once_with(
                {"name": "order", "status": "invalid"}
            )

    def test_030_check_identifier_match(self):
        identifiers = [{"type": "dns", "value": "foo"}]
        result = self.cert._check_identifier_match("dns", "foo", identifiers, False)
        self.assertTrue(result)

    def test_031_validate_identifiers_against_sans(self):
        self.cert.config.csr_binding_strict = False
        with patch.object(
            self.cert, "_check_identifier_match", return_value=True
        ) as mock_check:
            result = self.cert._validate_identifiers_against_sans(
                [{"type": "dns", "value": "foo"}], ["DNS:foo"]
            )
            self.assertEqual(result, [True])

    def test_032_validate_identifiers_against_sans_strict_match(self):
        self.cert.config.csr_binding_strict = True
        result = self.cert._validate_identifiers_against_sans(
            [{"type": "dns", "value": "foo.example.com"}],
            [],
            bound_names={("dns", "foo.example.com")},
        )
        self.assertEqual(result, [True])

    def test_033_validate_identifiers_against_sans_strict_extra_bound(self):
        self.cert.config.csr_binding_strict = True
        with patch.object(self.cert.logger, "warning") as mock_warning:
            result = self.cert._validate_identifiers_against_sans(
                [{"type": "email", "value": "user@example.com"}],
                [],
                bound_names={
                    ("email", "user@example.com"),
                    ("email", "attacker@evil.com"),
                },
            )
        self.assertEqual(result, [False])
        mock_warning.assert_called_once()

    def test_034_validate_identifiers_against_sans_strict_missing_order_id(self):
        self.cert.config.csr_binding_strict = True
        result = self.cert._validate_identifiers_against_sans(
            [
                {"type": "dns", "value": "a.example.com"},
                {"type": "dns", "value": "b.example.com"},
            ],
            [],
            bound_names={("dns", "a.example.com")},
        )
        self.assertEqual(result, [False])

    def test_035_validate_identifiers_against_sans_unknown(self):
        self.cert.config.csr_binding_strict = False
        with (
            patch.object(
                self.cert, "_check_identifier_match", return_value=True
            ) as mock_check,
            patch.object(self.cert.logger, "error") as mock_logger_error,
        ):
            result = self.cert._validate_identifiers_against_sans(
                [{"type": "dns", "value": "foo"}], ["unkownsan"]
            )
            self.assertEqual(result, [True])
            # Check the logger was called with the expected format string and arguments
            args, kwargs = mock_logger_error.call_args
            self.assertEqual(args[0], "Error while splitting san %s: %s")
            self.assertEqual(args[1], "unkownsan")
            self.assertIsInstance(args[2], ValueError)

    def test_036_validate_identifiers_against_nosans(self):
        self.cert.config.csr_binding_strict = False
        with (
            patch.object(self.cert, "_check_identifier_match") as mock_check,
            patch.object(self.cert.logger, "error") as mock_logger_error,
        ):
            result = self.cert._validate_identifiers_against_sans(
                [{"type": "dns", "value": "foo"}], []
            )
            self.assertEqual(result, [False])
            # Check the logger was called with the expected format string and arguments
            args, kwargs = mock_logger_error.call_args
            self.assertEqual(args[0], "No SANs found in certificate")

    def test_037_check_tnauth_identifier_match(self):
        identifier = {"type": "tnauthlist", "value": "abc"}
        tnauthlist = ["abc"]
        result = self.cert._check_tnauth_identifier_match(identifier, tnauthlist)
        self.assertTrue(result)

    def test_038_validate_identifiers_against_tnauthlist(self):
        identifier_dic = {"identifiers": '[{"type": "tnauthlist", "value": "abc"}]'}
        tnauthlist = ["abc"]
        result = self.cert._validate_identifiers_against_tnauthlist(
            identifier_dic, tnauthlist
        )
        self.assertEqual(result, [True])

    def test_039_validate_identifiers_against_tnauthlist_tnauthlist_and_not_identifier_dic(
        self,
    ):
        # Covers lines 1078-1079: tnauthlist and not identifier_dic
        identifier_dic = {}
        tnauthlist = ["abc"]
        result = self.cert._validate_identifiers_against_tnauthlist(
            identifier_dic, tnauthlist
        )
        self.assertEqual(result, [False])

    def test_040_validate_identifiers_against_tnauthlist_identifiers_and_tnauthlist(
        self,
    ):
        # Covers line 1082: identifiers and tnauthlist
        identifier_dic = {
            "identifiers": '[{"type": "tnauthlist", "value": "abc"}, {"type": "tnauthlist", "value": "def"}]'
        }
        tnauthlist = ["abc"]
        # Only the first matches
        result = self.cert._validate_identifiers_against_tnauthlist(
            identifier_dic, tnauthlist
        )
        self.assertEqual(result, [True, False])

    def test_041_validate_identifiers_against_tnauthlist_else_branch(self):
        # Covers line 1089: else branch (no identifiers, no tnauthlist)
        identifier_dic = {"identifiers": "[]"}
        tnauthlist = []
        result = self.cert._validate_identifiers_against_tnauthlist(
            identifier_dic, tnauthlist
        )
        self.assertEqual(result, [False])

    def test_042_get_certificate_info_success(self):
        self.cert.repository.certificate_lookup.return_value = {"foo": "bar"}
        result = self.cert._get_certificate_info("cert")
        self.assertEqual(result, {"foo": "bar"})

    def test_043_update_order_status(self):
        self.cert._update_order_status({"name": "order", "status": "valid"})
        self.cert.repository.order_update.assert_called()

    def test_044_update_order_status_exception(self):
        # Covers the exception branch in _update_order_status (lines 1118-1119)
        self.cert.repository.order_update.side_effect = Exception("fail")
        with patch.object(self.cert.logger, "critical") as mock_critical:
            self.cert._update_order_status({"name": "order", "status": "invalid"})
            mock_critical.assert_called()
            args, _ = mock_critical.call_args
            self.assertIn("Database error: failed to update order", args[0])

    def test_045_validate_revocation_reason(self):
        result = self.cert._validate_revocation_reason(0)
        self.assertEqual(result, "unspecified")

    def test_046_validate_revocation_request_success(self):
        self.cert.repository.certificate_account_check.return_value = "order"
        self.cert.repository.order_lookup.return_value = {"identifiers": "[]"}
        with patch.object(
            self.cert, "_validate_order_authorization", return_value=True
        ):
            payload = {"reason": 0, "certificate": "cert"}
            code, error = self.cert._validate_revocation_request("acc", payload)
            self.assertEqual(code, 200)

    def test_047_store_certificate_in_database_success(self):
        with (
            patch(
                "acme2certifier.acme_srv.certificate.cert_serial_get",
                return_value="serial",
            ),
            patch(
                "acme2certifier.acme_srv.certificate.cert_aki_get", return_value="aki"
            ),
            patch.object(self.mock_repository, "certificate_add", return_value=1),
            patch.object(
                self.cert, "_get_certificate_renewal_info", return_value="renewal"
            ),
        ):
            result = self.cert._store_certificate_in_database(
                "cert", "cert", "raw", 1, 2, "poll"
            )
            self.assertEqual(result, 1)

    def test_048_store_certificate_error_success(self):
        self.mock_repository.certificate_add.return_value = 1
        result = self.cert._store_certificate_error("cert", "err", "poll")
        self.assertEqual(result, 1)

    def test_049_check_for_tnauth_identifiers(self):
        identifiers = [{"type": "tnauthlist", "value": "abc"}]
        result = self.cert._check_for_tnauth_identifiers(identifiers)
        self.assertTrue(result)

    def test_050_certlist_search(self):
        self.mock_certificate_manager.search_certificates.return_value = {
            "certificates": [{"foo": "bar"}]
        }
        result = self.cert.certlist_search("name", "cert")
        self.assertEqual(result, [{"foo": "bar"}])

    def test_051_cleanup(self):
        self.mock_certificate_manager.cleanup_certificates.return_value = (
            ["field"],
            ["report"],
        )
        result = self.cert.cleanup(123, True)
        self.assertEqual(result, (["field"], ["report"]))

    def test_052_cleanup(self):
        self.mock_certificate_manager.cleanup_certificates.return_value = (
            ["field"],
            ["report"],
        )
        with patch(
            "acme2certifier.acme_srv.certificate.uts_now", return_value=124
        ) as mock_uts_now:
            result = self.cert.cleanup(None, True)
            self.assertEqual(result, (["field"], ["report"]))
            mock_uts_now.assert_called()

    def test_053_update_certificate_dates(self):
        cert = {
            "name": "cert",
            "cert": "cert",
            "cert_raw": "raw",
            "issue_uts": 0,
            "expire_uts": 0,
        }
        with (
            patch(
                "acme2certifier.acme_srv.certificate.cert_dates_get",
                return_value=(1, 2),
            ),
            patch.object(self.cert, "_store_certificate_in_database", return_value=1),
        ):
            with self.assertLogs("test_a2c", level="DEBUG") as lcm:
                self.cert._update_certificate_dates(cert)
            self.assertIn(
                "DEBUG:test_a2c:Certificate._update_certificate_dates() ended",
                lcm.output,
            )

    def test_054_dates_update(self):
        with (
            patch.object(
                self.cert,
                "certlist_search",
                return_value=[
                    {
                        "name": "cert",
                        "cert": "cert",
                        "cert_raw": "raw",
                        "issue_uts": 0,
                        "expire_uts": 0,
                    }
                ],
            ),
            patch.object(self.cert, "_update_certificate_dates") as mock_update,
        ):
            self.cert.dates_update()
            mock_update.assert_called()

    def test_055_validate_input_parameters_all_valid(self):
        params = {"a": "x", "b": "y"}
        result = self.cert._validate_input_parameters(**params)
        self.assertEqual(result, {})

    def test_056_validate_input_parameters_some_invalid(self):
        params = {"a": "", "b": None, "c": "ok"}
        result = self.cert._validate_input_parameters(**params)
        self.assertIn("a", result)
        self.assertIn("b", result)
        self.assertNotIn("c", result)

    def test_057_create_error_response(self):
        resp = self.cert._create_error_response(400, "msg", "detail")
        self.assertEqual(resp, {"code": 400, "data": "msg", "detail": "detail"})

    def test_058_validate_certificate_account_ownership_success(self):
        self.cert.repository.certificate_account_check.return_value = True
        self.assertTrue(
            self.cert._validate_certificate_account_ownership("acc", "cert")
        )

    def test_059_validate_certificate_account_ownership_db_error(self):
        self.cert.repository.certificate_account_check.side_effect = Exception("fail")
        with self.assertLogs("test_a2c", level="CRITICAL") as lcm:
            self.assertIsNone(
                self.cert._validate_certificate_account_ownership("acc", "cert")
            )
        self.assertIn(
            "CRITICAL:test_a2c:Database error: failed to check account for certificate: fail",
            lcm.output,
        )

    def test_060_validate_certificate_authorization_tnauthlist(self):
        self.cert.config.tnauthlist_support = True
        with (
            patch.object(self.cert, "_check_for_tnauth_identifiers", return_value=True),
            patch(
                "acme2certifier.acme_srv.certificate.cert_tnauthlist_extension_get",
                return_value="tnauthlist",
            ),
            patch.object(
                self.cert,
                "_validate_identifiers_against_tnauthlist",
                return_value=["ok"],
            ),
        ):
            result = self.cert._validate_certificate_authorization(
                {"identifiers": "[]"}, "cert"
            )
            self.assertEqual(result, ["ok"])

    def test_061_validate_certificate_authorization_sans(self):
        self.cert.config.tnauthlist_support = False
        with (
            patch(
                "acme2certifier.acme_srv.certificate.cert_bound_names_get",
                return_value={("dns", "foo")},
            ),
            patch.object(
                self.cert, "_validate_identifiers_against_sans", return_value=["ok"]
            ),
        ):
            result = self.cert._validate_certificate_authorization(
                {"identifiers": "[]"}, "cert"
            )
            self.assertEqual(result, ["ok"])

    def test_062_certificate_authorization_json_decode_error(self):
        # Covers exception in json.loads(identifier_dic["identifiers"].lower()) (lines 454-455)
        self.cert.config.tnauthlist_support = False
        with (
            patch(
                "acme2certifier.acme_srv.certificate.cert_bound_names_get",
                return_value={("dns", "foo")},
            ),
            patch.object(
                self.cert, "_validate_identifiers_against_sans", return_value=["ok"]
            ),
            patch(
                "acme2certifier.acme_srv.certificate.json.loads",
                side_effect=Exception("json error"),
            ),
        ):
            result = self.cert._validate_certificate_authorization(
                {"identifiers": "[]"}, "cert"
            )
            self.assertEqual(result, ["ok"])

    def test_063_certificate_authorization_tnauthlist_cert_extensions_get_exception(
        self,
    ):
        # Covers exception in cert_extensions_get (lines 466-469)
        self.cert.config.tnauthlist_support = True
        with (
            patch.object(self.cert, "_check_for_tnauth_identifiers", return_value=True),
            patch(
                "acme2certifier.acme_srv.certificate.cert_tnauthlist_extension_get",
                side_effect=Exception("fail"),
            ),
            patch.object(
                self.cert,
                "_validate_identifiers_against_tnauthlist",
                return_value=["ok"],
            ),
            patch.object(self.cert.logger, "warning") as mock_warning,
        ):
            result = self.cert._validate_certificate_authorization(
                {"identifiers": "[]"}, "cert"
            )
            self.assertEqual(result, [])
            mock_warning.assert_called_with(
                "Error while parsing certificate for TNAuthList identifier check: %s",
                unittest.mock.ANY,
            )

    def test_064_certificate_authorization_debug_log(self):
        # Covers the debug log at the end (lines 479-481)
        self.cert.config.tnauthlist_support = False
        with (
            patch(
                "acme2certifier.acme_srv.certificate.cert_bound_names_get",
                return_value={("dns", "foo")},
            ),
            patch.object(
                self.cert, "_validate_identifiers_against_sans", return_value=["ok"]
            ),
        ):
            result = self.cert._validate_certificate_authorization(
                {"identifiers": "[]"}, "cert"
            )
            self.assertEqual(result, ["ok"])

    def test_065_validate_order_authorization_success(self):
        self.cert.repository.order_lookup.return_value = {"identifiers": "[]"}
        with patch.object(
            self.cert, "_validate_certificate_authorization", return_value=[True]
        ):
            self.assertTrue(self.cert._validate_order_authorization("order", "cert"))

    def test_066_validate_order_authorization_failure(self):
        self.cert.repository.order_lookup.return_value = {"identifiers": "[]"}
        with patch.object(
            self.cert, "_validate_certificate_authorization", return_value=[False]
        ):
            self.assertFalse(self.cert._validate_order_authorization("order", "cert"))

    def test_067_validate_order_authorization_db_error(self):
        self.cert.repository.order_lookup.side_effect = Exception("fail")
        with self.assertLogs("test_a2c", level="CRITICAL") as lcm:
            self.assertFalse(self.cert._validate_order_authorization("order", "cert"))
        self.assertIn(
            "CRITICAL:test_a2c:Database error: failed to check authorization for order 'order': fail",
            lcm.output,
        )

    def test_068_check_certificate_reusability_found(self):
        self.cert.repository.search_certificates.return_value = [
            {
                "expire_uts": 9999999999,
                "issue_uts": 1,
                "cert": "c",
                "cert_raw": "r",
                "created_at": 1,
                "id": 1,
                "order__account__name": "acct1",
            }
        ]
        with patch("acme2certifier.acme_srv.certificate.uts_now", return_value=2):
            result = self.cert._check_certificate_reusability("csr", "acct1")
            self.assertIsInstance(result, tuple)

    def test_069_check_certificate_reusability_db_error(self):
        self.cert.repository.search_certificates.side_effect = Exception("fail")
        with patch("acme2certifier.acme_srv.certificate.uts_now", return_value=2):
            with self.assertLogs("test_a2c", level="CRITICAL") as lcm:
                result = self.cert._check_certificate_reusability("csr", None)
                self.assertIsInstance(result, tuple)
            self.assertIn(
                "CRITICAL:test_a2c:Database error: failed to search for certificate reusage: fail",
                lcm.output,
            )

    def test_070_check_certificate_reusability_none_found(self):
        self.cert.repository.search_certificates.return_value = None
        with patch("acme2certifier.acme_srv.certificate.uts_now", return_value=2):
            result = self.cert._check_certificate_reusability("csr", None)
            self.assertIsInstance(result, tuple)

    def test_071_handle_enrollment_error(self):
        # Error plus a poll id is gated unless ca_error_details_forward is set.
        result = self.cert._handle_enrollment_error("msg", "detail", "order", "cert")
        self.assertEqual(result, (None, "serverinternal", "enrollment failed"))

    def test_072_enrollment_error_poll_identifier(self):
        with patch.object(self.cert, "_store_certificate_error") as mock_store_error:
            result, error, detail = self.cert._handle_enrollment_error(
                "error", "https://ca.example/poll/1", "order", "cert_name"
            )
            self.assertIsNone(result)
            self.assertEqual(error, "serverinternal")
            self.assertEqual(detail, "enrollment failed")
            self.assertNotIn("ca.example", detail)
            mock_store_error.assert_called()

    def test_073_enrollment_pending_keeps_poll_identifier(self):
        with patch.object(self.cert, "_store_certificate_error"):
            result, error, detail = self.cert._handle_enrollment_error(
                None, "https://ca.example/poll/1", "order", "cert_name"
            )
            self.assertIsNone(result)
            self.assertIsNone(error)
            self.assertEqual(detail, "https://ca.example/poll/1")

    def test_074_enrollment_error_with_poll_forwards_ca_text(self):
        self.cert.config.ca_error_details_forward = True
        with patch.object(self.cert, "_store_certificate_error"):
            _result, error, detail = self.cert._handle_enrollment_error(
                "poll URL host does not match configured api_host",
                "https://ca.example/poll/1",
                "order",
                "cert_name",
            )
            self.assertEqual(error, "serverinternal")
            self.assertEqual(detail, "poll URL host does not match configured api_host")
            self.assertNotIn("ca.example", detail)

    def test_075_execute_pre_enrollment_hooks(self):
        self.cert.hook_handler = MagicMock()
        self.cert.hook_handler.execute_pre_enrollment_hooks.return_value = None
        result = self.cert._execute_pre_enrollment_hooks("order", "csr", None)
        self.assertIsNone(result)

    def test_076_pre_enrollment_hooks_with_hooks(self):
        self.cert.hooks = MagicMock()
        self.cert.hooks.execute.side_effect = [None]
        hook_errors = self.cert._execute_pre_enrollment_hooks(
            "cert_name", "order", "csr"
        )
        self.assertIsNone(hook_errors)

    def test_077_execute_post_enrollment_hooks(self):
        # Test normal post_hook execution logs debug (line 915)
        self.cert.hooks = MagicMock()
        self.cert.hooks.post_hook.return_value = True
        self.cert.config.ignore_post_hook_failure = False
        with patch.object(self.cert.logger, "debug") as mock_logger_debug:
            self.cert._execute_post_enrollment_hooks(
                "cert_name", "order", "csr", "error"
            )
            mock_logger_debug.assert_any_call(
                "Certificate._execute_post_enrollment_hooks(): post_hook successful"
            )

    def test_078_post_enrollment_hooks_with_error(self):
        """Test _execute_post_enrollment_hooks with error - checks logger.error call"""
        self.cert.hooks = MagicMock()
        self.cert.hooks.post_hook.side_effect = Exception("Hook error")
        self.cert.config.ignore_post_hook_failure = False
        with patch.object(self.cert.logger, "error") as mock_logger_error:
            hook_errors = self.cert._execute_post_enrollment_hooks(
                "cert_name", "order", "csr", "error"
            )
            mock_logger_error.assert_called_with(
                "Exception during post_hook execution: %s", unittest.mock.ANY
            )
            self.assertIn("Hook error", mock_logger_error.call_args[0][1].args[0])
            self.assertEqual(hook_errors, (None, "post_hook_error", "post-hook failed"))

    def test_079_handle_processing_certificate(self):
        # Ensure 'ratelimited' key exists in err_msg_dic to avoid KeyError
        self.cert.err_msg_dic["ratelimited"] = "ratelimited"
        result = self.cert._handle_processing_certificate()
        self.assertIsInstance(result, dict)

    def test_080_handle_valid_certificate(self):
        cert_info = {
            "certificate": "cert",
            "order_name": "order",
            "certificate_raw": "raw",
        }
        with patch.object(self.cert, "_store_certificate_in_database", return_value=1):
            result = self.cert._handle_valid_certificate(cert_info)
            self.assertIsInstance(result, dict)

    def test_081_handle_valid_certificate_db_error(self):
        cert_info = {
            "certificate": "cert",
            "order_name": "order",
            "certificate_raw": "raw",
        }
        with patch.object(
            self.cert, "_store_certificate_in_database", side_effect=Exception("fail")
        ):
            result = self.cert._handle_valid_certificate(cert_info)
            self.assertIsInstance(result, dict)

    def test_082_determine_certificate_response_valid(self):
        # Patch _handle_valid_certificate to return {'code': 200} for 'valid' status
        with patch.object(
            self.cert, "_handle_valid_certificate", return_value={"code": 200}
        ):
            result = self.cert._determine_certificate_response(
                {"order__status_id": self.cert.ORDER_STATUS_VALID, "cert": "c"}
            )
            self.assertEqual(result, {"code": 200})

    def test_083_determine_certificate_response_processing(self):
        # Patch _handle_processing_certificate to return {'code': 202} for 'processing' status
        with patch.object(
            self.cert, "_handle_processing_certificate", return_value={"code": 202}
        ):
            result = self.cert._determine_certificate_response(
                {"order__status_id": self.cert.ORDER_STATUS_PROCESSING}
            )
            self.assertEqual(result, {"code": 202})

    def test_084_determine_certificate_response_invalid(self):
        self.cert.err_msg_dic["ordernotready"] = "ordernotready"
        result = self.cert._determine_certificate_response({"order__status_id": 99})
        self.assertEqual(result["code"], 403)

    def test_085_validate_input_parameters_invalid(self):
        with patch.object(
            self.cert, "_validate_input_parameters", return_value=["error"]
        ):
            with self.assertLogs(self.cert.logger, level="ERROR") as lcm:
                result = self.cert.poll_certificate_status(
                    "cert", "poll", "csr", "order"
                )
                self.assertIsNone(result)
            self.assertIn(
                "ERROR:test_a2c:Invalid input parameters: ['error']",
                lcm.output,
            )

    def test_086_poll_certificate_status_success(self):
        with (
            patch.object(self.cert, "_validate_input_parameters", return_value=None),
            patch.object(self.cert, "cahandler") as mock_cahandler,
            patch.object(
                self.cert, "_handle_successful_certificate_poll", return_value=123
            ) as mock_success,
        ):
            mock_ca = MagicMock()
            mock_ca.poll.return_value = (None, "cert", "raw", "poll", False)
            mock_cahandler.return_value.__enter__.return_value = mock_ca
            result = self.cert.poll_certificate_status("cert", "poll", "csr", "order")
            self.assertEqual(result, 123)
            mock_success.assert_called()

    def test_087_poll_certificate_status_failure(self):
        with (
            patch.object(self.cert, "_validate_input_parameters", return_value=None),
            patch.object(self.cert, "cahandler") as mock_cahandler,
            patch.object(self.cert, "_handle_failed_certificate_poll") as mock_failed,
        ):
            mock_ca = MagicMock()
            mock_ca.poll.return_value = ("error", None, None, "poll", True)
            mock_cahandler.return_value.__enter__.return_value = mock_ca
            result = self.cert.poll_certificate_status("cert", "poll", "csr", "order")
            self.assertIsNone(result)
            mock_failed.assert_called()

    def test_088_poll_certificate_status_failure(self):
        # Patch logger.error to check the error message from line 1819
        with (
            patch.object(self.cert, "_validate_input_parameters", return_value=None),
            patch.object(self.cert, "cahandler") as mock_cahandler,
            patch.object(self.cert, "_handle_failed_certificate_poll") as mock_failed,
            patch.object(self.cert.logger, "error") as mock_logger_error,
        ):
            mock_ca = MagicMock()
            mock_ca.poll.side_effect = Exception("poll_fail")
            mock_cahandler.return_value.__enter__.return_value = mock_ca
            result = self.cert.poll_certificate_status("cert", "poll", "csr", "order")
            self.assertIsNone(result)
            mock_failed.assert_not_called()
            mock_logger_error.assert_called()
            # Check the error message content
            args, _ = mock_logger_error.call_args
            self.assertIn("Error polling certificate from CA handler", args[0])

    def test_089_store_certificate_signing_request_success(self):
        self.mock_certificate_manager.validate_and_store_csr.return_value = (
            True,
            "cert",
        )
        result = self.cert.store_certificate_signing_request("order", "csr", "header")
        self.assertEqual(result, "cert")

    def test_090_store_certificate_signing_request_failure(self):
        self.mock_certificate_manager.validate_and_store_csr.return_value = (
            False,
            None,
        )
        self.cert.store_certificate_signing_request("order", "csr", "header")

    def test_091_store_certificate_signing_request_exception(self):
        self.mock_certificate_manager.validate_and_store_csr.side_effect = Exception(
            "fail"
        )
        # Should not raise, should log error and return empty string
        with self.assertLogs(self.cert.logger, level="ERROR") as log:
            result = self.cert.store_certificate_signing_request(
                "order", "csr", "header"
            )
            self.assertEqual(result, "")
        self.assertIn(
            "ERROR:test_a2c:Error during CSR validation and storage: fail",
            log.output,
        )

    def test_092_handle_successful_certificate_poll_db_error(self):
        with patch.object(
            self.cert, "_store_certificate_in_database", side_effect=Exception("fail")
        ):
            with self.assertLogs(self.cert.logger, level="ERROR") as log:
                result = self.cert._handle_successful_certificate_poll(
                    "cert", "cert", "raw", "order"
                )
                self.assertIsNone(result)
            self.assertIn(
                "ERROR:test_a2c:Error handling successful certificate poll: fail",
                log.output,
            )

    def test_093_handle_failed_certificate_poll_db_error(self):
        with patch.object(
            self.cert, "_store_certificate_error", side_effect=Exception("fail")
        ):
            with self.assertLogs(self.cert.logger, level="ERROR") as log:
                self.cert._handle_failed_certificate_poll(
                    "cert", "error", "poll", "order", True
                )
            self.assertIn(
                "ERROR:test_a2c:Error handling failed certificate poll: fail",
                log.output,
            )

    def test_094_handle_failed_certificate_poll_order_update_error(self):
        self.cert.repository.order_update.side_effect = Exception("fail")
        with self.assertLogs(self.cert.logger, level="WARNING") as log:
            self.cert._handle_failed_certificate_poll(
                "cert", "error", "poll", "order", True
            )
        self.assertIn(
            "WARNING:test_a2c:Certificate poll failed: error certificate=cert order=order rejected=True",
            log.output,
        )
        self.assertIn(
            "CRITICAL:test_a2c:Database error updating order status to invalid: fail",
            log.output,
        )

    def test_095_enroll_and_store_legacy(self):
        with patch.object(
            self.cert,
            "process_certificate_enrollment_request",
            return_value=("cert", "order"),
        ) as mock_proc:
            result = self.cert.enroll_and_store("cert", "csr", "order")
            self.assertEqual(result, ("cert", "order"))
            mock_proc.assert_called()

    def test_096_new_get_legacy(self):
        with patch.object(
            self.cert, "get_certificate_details", return_value={"foo": "bar"}
        ) as mock_get:
            result = self.cert.new_get("url")
            self.assertEqual(result, {"foo": "bar"})
            mock_get.assert_called()

    def test_097_new_post_legacy(self):
        with patch.object(
            self.cert, "process_certificate_request", return_value={"foo": "bar"}
        ) as mock_post:
            result = self.cert.new_post("content")
            self.assertEqual(result, {"foo": "bar"})
            mock_post.assert_called()

    def test_098_revoke_legacy(self):
        with patch.object(
            self.cert, "revoke_certificate", return_value={"foo": "bar"}
        ) as mock_revoke:
            result = self.cert.revoke("content")
            self.assertEqual(result, {"foo": "bar"})
            mock_revoke.assert_called()

    def test_099_poll_legacy(self):
        with patch.object(
            self.cert, "poll_certificate_status", return_value=123
        ) as mock_poll:
            result = self.cert.poll("cert", "poll", "csr", "order")
            self.assertEqual(result, 123)
            mock_poll.assert_called()

    def test_100_store_csr_legacy(self):
        with patch.object(
            self.cert, "store_certificate_signing_request", return_value="cert"
        ) as mock_store:
            result = self.cert.store_csr("order", "csr", "header")
            self.assertEqual(result, "cert")
            mock_store.assert_called()

    def test_101_validate_certificate_account_ownership_exception(self):
        self.cert.repository.certificate_account_check.side_effect = Exception(
            "Database error"
        )
        with self.assertLogs(self.cert.logger, level="CRITICAL") as log:
            result = self.cert._validate_certificate_account_ownership(
                "account", "certificate"
            )
        self.assertIn(
            "CRITICAL:test_a2c:Database error: failed to check account for certificate: Database error",
            log.output,
        )

    def test_102_validate_certificate_authorization_exception(self):
        with patch(
            "acme2certifier.acme_srv.certificate.cert_bound_names_get",
            side_effect=Exception("SAN error"),
        ):
            with self.assertLogs(self.cert.logger, level="WARNING") as log:
                result = self.cert._validate_certificate_authorization(
                    {"identifiers": "[]"}, "certificate"
                )
                self.assertEqual(result, [])
            self.assertIn(
                "WARNING:test_a2c:Error while parsing certificate for SAN identifier check: SAN error",
                log.output,
            )

    def test_103_validate_order_authorization_exception(self):
        self.cert.repository.order_lookup.side_effect = Exception("Order lookup error")
        with self.assertLogs(self.cert.logger, level="CRITICAL") as log:
            result = self.cert._validate_order_authorization("order", "certificate")
            self.assertFalse(result)
        self.assertIn(
            "CRITICAL:test_a2c:Database error: failed to check authorization for order 'order': Order lookup error",
            log.output,
        )

    def test_104_check_certificate_reusability_exception(self):
        self.cert.repository.search_certificates.side_effect = Exception(
            "Reusability error"
        )
        with self.assertLogs(self.cert.logger, level="CRITICAL") as log:
            result = self.cert._check_certificate_reusability("csr", None)
            self.assertEqual(result, (None, None, None, None))
        self.assertIn(
            "CRITICAL:test_a2c:Database error: failed to search for certificate reusage: Reusability error",
            log.output,
        )

    def test_105_process_certificate_enrollment_exception(self):
        self.cert.config.cert_reusage_timeframe = True
        with patch.object(
            self.cert,
            "_check_certificate_reusability",
            side_effect=Exception("Enrollment error"),
        ):
            with self.assertRaises(Exception) as context:
                self.cert._process_certificate_enrollment("csr")
            self.assertEqual(str(context.exception), "Enrollment error")

    def test_106_store_certificate_and_update_order_exception(self):
        with patch.object(
            self.cert,
            "_store_certificate_in_database",
            side_effect=Exception("Database store error"),
        ):
            with self.assertLogs(self.cert.logger, level="CRITICAL") as log:
                result, error = self.cert._store_certificate_and_update_order(
                    "cert", "raw", "poll", "cert_name", "order", "csr"
                )
                self.assertIsNone(result)
                self.assertEqual(error, (None, "serverinternal", "enrollment failed"))
            self.assertIn(
                "CRITICAL:test_a2c:Database error: failed to store certificate: Database store error",
                log.output,
            )

    # Tests for missing methods
    def test_107_dates_update(self):
        """Test dates_update method"""
        with (
            patch.object(
                self.cert,
                "certlist_search",
                return_value=[
                    {
                        "name": "cert",
                        "cert": "cert",
                        "cert_raw": "raw",
                        "issue_uts": 0,
                        "expire_uts": 0,
                    }
                ],
            ),
            patch.object(self.cert, "_update_certificate_dates") as mock_update,
        ):
            self.cert.dates_update()
            mock_update.assert_called()

    def test_108_update_certificate_dates_with_dates(self):
        """Test _update_certificate_dates with existing dates"""
        cert = {
            "name": "cert",
            "cert": "cert",
            "cert_raw": "raw",
            "issue_uts": 1234567890,
            "expire_uts": 1234567890,
        }
        with self.assertLogs(self.cert.logger, level="DEBUG") as lcm:
            self.cert._update_certificate_dates(cert)
        self.assertIn(
            "DEBUG:test_a2c:Certificate._update_certificate_dates(): certificate cert already has issue and expiry dates - skipping update",
            lcm.output,
        )

    def test_109_update_certificate_dates_zero_dates(self):
        """Test _update_certificate_dates with zero dates"""
        cert = {
            "name": "cert",
            "cert": "cert",
            "cert_raw": "raw",
            "issue_uts": 0,
            "expire_uts": 0,
        }
        with (
            patch(
                "acme2certifier.acme_srv.certificate.cert_dates_get",
                return_value=(1234567890, 1234567890),
            ),
            patch.object(self.cert, "_store_certificate_in_database", return_value=1),
        ):
            with self.assertLogs(self.cert.logger, level="DEBUG") as lcm:
                self.cert._update_certificate_dates(cert)
            self.assertIn(
                "DEBUG:test_a2c:Certificate._update_certificate_dates()",
                lcm.output,
            )

    def test_110_handle_enrollment_thread_execution_success(self):
        """Test _handle_enrollment_thread_execution success case"""
        with patch(
            "acme2certifier.acme_srv.certificate.ThreadWithReturnValue"
        ) as mock_thread:
            mock_thread_instance = MagicMock()
            mock_thread_instance.join.return_value = (1, None, "detail")
            mock_thread.return_value = mock_thread_instance

            result = self.cert._handle_enrollment_thread_execution(
                "cert_name", "csr", "order"
            )
            self.assertEqual(result, (None, "detail"))

    def test_111_handle_enrollment_thread_execution_timeout(self):
        """Test _handle_enrollment_thread_execution timeout case"""
        with patch(
            "acme2certifier.acme_srv.certificate.ThreadWithReturnValue"
        ) as mock_thread:
            mock_thread_instance = MagicMock()
            mock_thread_instance.join.return_value = None
            mock_thread.return_value = mock_thread_instance

            result = self.cert._handle_enrollment_thread_execution(
                "cert_name", "csr", "order"
            )
            self.assertEqual(result, ("timeout", "Enrollment process timed out"))

    def test_112_handle_enrollment_thread_execution_exception(self):
        """Test _handle_enrollment_thread_execution exception case"""
        with patch(
            "acme2certifier.acme_srv.certificate.ThreadWithReturnValue",
            side_effect=Exception("Thread error"),
        ):
            result = self.cert._handle_enrollment_thread_execution(
                "cert_name", "csr", "order"
            )
            self.assertEqual(result[0], "serverinternal")

    def test_113_parse_enrollment_result_valid_tuple(self):
        """Test _parse_enrollment_result with valid tuple"""
        result = self.cert._parse_enrollment_result((1, "error", "detail"))
        self.assertEqual(result, ("error", "detail"))

    def test_114_parse_enrollment_result_invalid_format(self):
        """Test _parse_enrollment_result with invalid format"""
        result = self.cert._parse_enrollment_result("invalid")
        self.assertEqual(result[0], "serverinternal")

    def test_115_process_certificate_enrollment_request_invalid_input(self):
        """Test process_certificate_enrollment_request with invalid input"""
        with patch.object(
            self.cert, "_validate_input_parameters", return_value={"cert": "error"}
        ):
            with self.assertLogs(self.cert.logger, level="ERROR") as log:
                result = self.cert.process_certificate_enrollment_request("", "csr")
                self.assertEqual(
                    result[0], "serverinternal"
                )  # Method attribute access fails
            self.assertIn(
                "ERROR:test_a2c:Invalid input parameters: {'cert': 'error'}",
                log.output,
            )

    def test_116_process_certificate_enrollment_request_csr_validation_error(self):
        """Test process_certificate_enrollment_request with CSR validation error"""
        with (
            patch.object(self.cert, "_validate_input_parameters", return_value={}),
            patch.object(
                self.cert,
                "_validate_csr_against_order",
                side_effect=Exception("CSR error"),
            ),
        ):
            with self.assertLogs(self.cert.logger, level="ERROR") as log:
                result = self.cert.process_certificate_enrollment_request("cert", "csr")
                self.assertEqual(result[0], "serverinternal")
            self.assertIn(
                "ERROR:test_a2c:Error validating CSR against order: CSR error",
                log.output,
            )

    def test_117_process_certificate_enrollment_request_csr_validation_failed(self):
        """Test process_certificate_enrollment_request with failed CSR validation"""
        self.cert.err_msg_dic["badcsr"] = "badcsr"
        with (
            patch.object(self.cert, "_validate_input_parameters", return_value={}),
            patch.object(self.cert, "_validate_csr_against_order", return_value=False),
        ):
            with self.assertLogs(self.cert.logger, level="WARNING") as log:
                result = self.cert.process_certificate_enrollment_request(
                    "cert", "csr", "order"
                )
                self.assertEqual(result, ("badcsr", "CSR validation failed"))
            self.assertIn(
                "WARNING:test_a2c:Certificate enrollment failed: CSR vs order mismatch certificate=cert order=order",
                log.output,
            )

    def test_118_process_certificate_enrollment_request_enrollment_success(self):
        """Test process_certificate_enrollment_request successful enrollment"""
        with (
            patch.object(self.cert, "_validate_input_parameters", return_value={}),
            patch.object(self.cert, "_validate_csr_against_order", return_value=True),
            patch.object(
                self.cert,
                "_handle_enrollment_thread_execution",
                return_value=(None, "detail"),
            ),
        ):
            result = self.cert.process_certificate_enrollment_request("cert", "csr")
            self.assertEqual(result, (None, "detail"))

    def test_119_process_certificate_enrollment_request_unexpected_error(self):
        """Test process_certificate_enrollment_request with unexpected error"""
        with patch.object(
            self.cert, "_validate_input_parameters", side_effect=Exception("Unexpected")
        ):
            with self.assertLogs(self.cert.logger, level="ERROR") as log:
                result = self.cert.process_certificate_enrollment_request("cert", "csr")
                self.assertEqual(result[0], "serverinternal")
            self.assertIn(
                "CRITICAL:test_a2c:Unexpected error in process_certificate_enrollment_request: Unexpected",
                log.output,
            )

    def test_120_determine_certificate_response_no_cert_info(self):
        """Test _determine_certificate_response with no cert info → 404"""
        self.cert.err_msg_dic["malformed"] = "malformed"
        result = self.cert._determine_certificate_response({})
        self.assertEqual(result["code"], 404)
        self.assertEqual(result["data"], "malformed")
        self.assertEqual(result["detail"], "Certificate not found")

    def test_121_determine_certificate_response_valid_order(self):
        """Test _determine_certificate_response with valid order"""
        cert_info = {
            "order__status_id": self.cert.ORDER_STATUS_VALID,
            "cert": "certificate",
        }
        with patch.object(
            self.cert, "_handle_valid_certificate", return_value={"code": 200}
        ) as mock_handle:
            result = self.cert._determine_certificate_response(cert_info)
            mock_handle.assert_called_with(cert_info)

    def test_122_determine_certificate_response_processing_order(self):
        """Test _determine_certificate_response with processing order"""
        cert_info = {"order__status_id": self.cert.ORDER_STATUS_PROCESSING}
        with patch.object(
            self.cert, "_handle_processing_certificate", return_value={"code": 403}
        ) as mock_handle:
            result = self.cert._determine_certificate_response(cert_info)
            mock_handle.assert_called()

    def test_123_determine_certificate_response_invalid_order(self):
        """Test _determine_certificate_response with invalid order"""
        cert_info = {"order__status_id": 99}
        self.cert.err_msg_dic["ordernotready"] = "order not ready"  # Add missing key
        with self.assertLogs(self.cert.logger, level="WARNING") as log:
            result = self.cert._determine_certificate_response(
                cert_info, certificate_name="cert-name"
            )
            self.assertEqual(result["code"], 403)
        self.assertIn(
            "WARNING:test_a2c:Certificate request failed: orderNotReady certificate=cert-name status=99",
            log.output,
        )

    def test_124_handle_valid_certificate_with_cert(self):
        """Test _handle_valid_certificate with certificate present"""
        cert_info = {"cert": "certificate_data"}
        result = self.cert._handle_valid_certificate(cert_info)
        self.assertEqual(result["code"], 200)
        self.assertEqual(result["data"], "certificate_data")

    def test_125_and_validate_identifiers_json_decode_error(self):
        """Covers identifiers JSON decode error (lines 663-664)."""
        identifier_dic = {"identifiers": "not-a-json"}
        csr = "irrelevant"
        with (
            patch(
                "acme2certifier.acme_srv.certificate.csr_bound_names_get",
                return_value=set(),
            ),
            patch(
                "acme2certifier.acme_srv.certificate.csr_extra_cn_get",
                return_value=[],
            ),
            patch(
                "acme2certifier.acme_srv.certificate.csr_subject_email_get",
                return_value=[],
            ),
            patch(
                "acme2certifier.acme_srv.certificate.csr_unbound_subject_get",
                return_value=[],
            ),
            patch(
                "acme2certifier.acme_srv.certificate.csr_unbound_content_get",
                return_value=[],
            ),
            patch(
                "acme2certifier.acme_srv.certificate.csr_ca_extensions_get",
                return_value=[],
            ),
            patch.object(self.cert, "_csr_extensions_unreadable", return_value=False),
        ):
            with self.assertLogs(self.cert.logger, level="ERROR") as lcm:
                result = self.cert._load_and_validate_identifiers(identifier_dic, csr)
                self.assertEqual(result, [False])
            self.assertIn(
                "ERROR:test_a2c:No identifiers or bound names to compare",
                lcm.output,
            )

    def test_126_and_validate_identifiers_tnauthlist_extension_error(self):
        """Covers tnauthlist extension error (lines 676-678)."""

        self.cert.config.tnauthlist_support = True
        identifier_dic = {"identifiers": '[{"type": "tnauthlist", "value": "foo"}]'}
        csr = "irrelevant"
        with (
            patch.object(self.cert, "_check_for_tnauth_identifiers", return_value=True),
            patch(
                "acme2certifier.acme_srv.certificate.csr_tnauthlist_extension_get",
                side_effect=Exception("fail"),
            ),
            patch(
                "acme2certifier.acme_srv.certificate.csr_extra_cn_get",
                return_value=[],
            ),
            patch(
                "acme2certifier.acme_srv.certificate.csr_subject_email_get",
                return_value=[],
            ),
            patch(
                "acme2certifier.acme_srv.certificate.csr_unbound_subject_get",
                return_value=[],
            ),
            patch(
                "acme2certifier.acme_srv.certificate.csr_unbound_content_get",
                return_value=[],
            ),
            patch(
                "acme2certifier.acme_srv.certificate.csr_ca_extensions_get",
                return_value=[],
            ),
            patch.object(self.cert, "_csr_extensions_unreadable", return_value=False),
        ):
            with self.assertLogs(self.cert.logger, level="WARNING") as lcm:
                result = self.cert._load_and_validate_identifiers(identifier_dic, csr)
                self.assertEqual(result, [])
            self.assertIn(
                "WARNING:test_a2c:Error while parsing CSR for TNAuthList identifier check: fail",
                lcm.output,
            )

    def test_127_and_validate_identifiers_san_extraction_error(self):
        """Covers SAN extraction error (lines 688-690)."""
        self.cert.config.tnauthlist_support = False
        identifier_dic = {"identifiers": '[{"type": "dns", "value": "example.com"}]'}
        csr = "irrelevant"
        with (
            patch.object(
                self.cert, "_check_for_tnauth_identifiers", return_value=False
            ),
            patch(
                "acme2certifier.acme_srv.certificate.csr_bound_names_get",
                side_effect=Exception("fail"),
            ),
            patch(
                "acme2certifier.acme_srv.certificate.csr_extra_cn_get",
                return_value=[],
            ),
            patch(
                "acme2certifier.acme_srv.certificate.csr_subject_email_get",
                return_value=[],
            ),
            patch(
                "acme2certifier.acme_srv.certificate.csr_unbound_subject_get",
                return_value=[],
            ),
            patch(
                "acme2certifier.acme_srv.certificate.csr_unbound_content_get",
                return_value=[],
            ),
            patch(
                "acme2certifier.acme_srv.certificate.csr_ca_extensions_get",
                return_value=[],
            ),
            patch.object(self.cert, "_csr_extensions_unreadable", return_value=False),
        ):
            with self.assertLogs(self.cert.logger, level="WARNING") as lcm:
                result = self.cert._load_and_validate_identifiers(identifier_dic, csr)
                self.assertEqual(result, [])
            self.assertIn(
                "WARNING:test_a2c:Error while checking identifiers against SAN: fail",
                lcm.output,
            )

    def test_128_handle_valid_certificate_no_cert(self):
        """Test _handle_valid_certificate with no certificate"""
        cert_info = {}
        result = self.cert._handle_valid_certificate(cert_info)
        self.assertEqual(result["code"], 500)

    def test_129_handle_processing_certificate(self):
        """Test _handle_processing_certificate"""
        self.cert.err_msg_dic["ratelimited"] = "rate_limited"
        result = self.cert._handle_processing_certificate()
        self.assertEqual(result["code"], 403)
        self.assertEqual(result["data"], "rate_limited")
        self.assertIn("Retry-After", result["header"])

    def test_130_get_certificate_details_invalid_url(self):
        """Test get_certificate_details with invalid URL"""
        with patch.object(
            self.cert, "_validate_input_parameters", return_value={"url": "error"}
        ):
            result = self.cert.get_certificate_details("")
            self.assertEqual(result["code"], 400)

    def test_131_get_certificate_details_manager_error(self):
        """Test get_certificate_details with manager error"""
        with (
            patch.object(self.cert, "_validate_input_parameters", return_value={}),
            patch.object(
                self.cert.certificate_manager,
                "get_certificate_info",
                side_effect=Exception("Manager error"),
            ),
        ):
            result = self.cert.get_certificate_details("http://test.com/cert/123")
            self.assertEqual(result["code"], 500)

    def test_132_get_certificate_details_success(self):
        """Test get_certificate_details success case"""
        with (
            patch.object(self.cert, "_validate_input_parameters", return_value={}),
            patch.object(
                self.cert.certificate_manager,
                "get_certificate_info",
                return_value={"order__status_id": 5, "cert": "cert"},
            ),
            patch.object(
                self.cert, "_determine_certificate_response", return_value={"code": 200}
            ) as mock_determine,
        ):
            result = self.cert.get_certificate_details("http://test.com/cert/123")
            mock_determine.assert_called()

    def test_133_get_certificate_details_unexpected_error(self):
        """Test get_certificate_details with unexpected error"""
        with patch.object(
            self.cert, "_validate_input_parameters", side_effect=Exception("Unexpected")
        ):
            with self.assertLogs(self.cert.logger, level="ERROR") as log:
                result = self.cert.get_certificate_details("http://test.com/cert/123")
                self.assertEqual(result["code"], 500)
            self.assertIn(
                "CRITICAL:test_a2c:Unexpected error in get_certificate_details: Unexpected",
                log.output,
            )

    def test_134_validate_certificate_request_message_success(self):
        """Test _validate_certificate_request_message success"""
        with patch.object(
            self.cert.message,
            "check",
            return_value=(200, "msg", "detail", {}, {}, "account"),
        ):
            result = self.cert._validate_certificate_request_message("content")
            self.assertEqual(result[0], 200)

    def test_135_validate_certificate_request_message_error(self):
        """Test _validate_certificate_request_message with error"""
        with patch.object(
            self.cert.message, "check", side_effect=Exception("Message error")
        ):
            result = self.cert._validate_certificate_request_message("content")
            self.assertEqual(result[0], 400)

    def test_136_prepare_certificate_response_success(self):
        """Test _prepare_certificate_response success"""
        with patch.object(
            self.cert.message,
            "prepare_response",
            return_value={"code": 200, "data": "response"},
        ):
            result = self.cert._prepare_certificate_response(
                {}, 200, "message", "detail"
            )
            self.assertEqual(result["code"], 200)

    def test_137_prepare_certificate_response_with_dict_data(self):
        """Test _prepare_certificate_response with dict data"""
        with patch.object(
            self.cert.message,
            "prepare_response",
            return_value={"code": 200, "data": {"key": "value"}},
        ):
            result = self.cert._prepare_certificate_response(
                {}, 200, "message", "detail"
            )
            self.assertIsInstance(result["data"], str)  # Should be JSON string

    def test_138_prepare_certificate_response_error(self):
        """Test _prepare_certificate_response with error"""
        with patch.object(
            self.cert.message,
            "prepare_response",
            side_effect=Exception("Response error"),
        ):
            result = self.cert._prepare_certificate_response(
                {}, 200, "message", "detail"
            )
            self.assertEqual(result["code"], 500)

    def test_139_process_certificate_request_invalid_content(self):
        """Test process_certificate_request with invalid content"""
        with (
            patch.object(
                self.cert,
                "_validate_input_parameters",
                return_value={"content": "error"},
            ),
            patch.object(
                self.cert, "_prepare_certificate_response", return_value={"code": 400}
            ),
        ):
            result = self.cert.process_certificate_request("")
            self.assertEqual(result["code"], 400)

    def test_140_process_certificate_request_message_validation_error(self):
        """Test process_certificate_request with message validation error"""
        with (
            patch.object(self.cert, "_validate_input_parameters", return_value={}),
            patch.object(
                self.cert,
                "_validate_certificate_request_message",
                return_value=(400, "error", "detail", {}, {}, ""),
            ),
            patch.object(
                self.cert, "_prepare_certificate_response", return_value={"code": 400}
            ),
        ):
            result = self.cert.process_certificate_request("content")
            self.assertIn("code", result)

    def test_141_process_certificate_request_success_with_url(self):
        """Test process_certificate_request success with URL in protected header"""
        with (
            patch.object(self.cert, "_validate_input_parameters", return_value={}),
            patch.object(
                self.cert,
                "_validate_certificate_request_message",
                return_value=(200, "ok", "", {"url": "http://test.com"}, {}, ""),
            ),
            patch.object(
                self.cert,
                "get_certificate_details",
                return_value={"code": 200, "data": "cert"},
            ),
            patch.object(
                self.cert, "_prepare_certificate_response", return_value={"code": 200}
            ) as mock_prepare,
        ):
            result = self.cert.process_certificate_request("content")
            mock_prepare.assert_called()

    def test_142_process_certificate_request_success_with_url(self):
        """Test process_certificate_request success with URL in protected header"""
        with (
            patch.object(self.cert, "_validate_input_parameters", return_value={}),
            patch.object(
                self.cert,
                "_validate_certificate_request_message",
                return_value=(200, "ok", "", {"url": "http://test.com"}, {}, "acc"),
            ),
            patch.object(
                self.cert, "_lookup_certificate_owner_account", return_value="acc"
            ),
            patch.object(
                self.cert,
                "get_certificate_details",
                return_value={"code": 400, "data": "data", "detail": "error"},
            ),
            patch.object(
                self.cert, "_prepare_certificate_response", return_value={"code": 109}
            ) as mock_prepare,
        ):
            result = self.cert.process_certificate_request("content")
            mock_prepare.assert_called_with(
                {"code": 400, "data": "data", "detail": "error"},
                400,
                "data",
                "error",
                account_name="acc",
            )

    def test_143_process_certificate_request_missing_url(self):
        """Test process_certificate_request with missing URL in protected header"""
        with (
            patch.object(self.cert, "_validate_input_parameters", return_value={}),
            patch.object(
                self.cert,
                "_validate_certificate_request_message",
                return_value=(200, "ok", "", {}, {}, ""),
            ),
            patch.object(
                self.cert, "_prepare_certificate_response", return_value={"code": 400}
            ) as mock_prepare,
        ):
            result = self.cert.process_certificate_request("content")
            mock_prepare.assert_called()

    def test_144_process_certificate_request_get_details_error(self):
        """Test process_certificate_request with get_certificate_details error"""
        with (
            patch.object(self.cert, "_validate_input_parameters", return_value={}),
            patch.object(
                self.cert,
                "_validate_certificate_request_message",
                return_value=(200, "ok", "", {"url": "http://test.com"}, {}, "acc"),
            ),
            patch.object(
                self.cert, "_lookup_certificate_owner_account", return_value="acc"
            ),
            patch.object(
                self.cert,
                "get_certificate_details",
                side_effect=Exception("Get details error"),
            ),
            patch.object(
                self.cert, "_prepare_certificate_response", return_value={"code": 500}
            ) as mock_prepare,
        ):
            with self.assertLogs(self.cert.logger, level="ERROR") as log:
                result = self.cert.process_certificate_request("content")
                self.assertEqual(result["code"], 500)
            self.assertIn(
                "ERROR:test_a2c:Error getting certificate details: Get details error",
                log.output,
            )
            mock_prepare.assert_called()

    def test_145_process_certificate_request_unexpected_error(self):
        """Test process_certificate_request with unexpected error"""
        with (
            patch.object(
                self.cert,
                "_validate_input_parameters",
                side_effect=Exception("Unexpected"),
            ),
            patch.object(
                self.cert, "_prepare_certificate_response", return_value={"code": 500}
            ),
        ):
            with self.assertLogs(self.cert.logger, level="ERROR") as log:
                result = self.cert.process_certificate_request("content")
                self.assertEqual(result["code"], 500)
            self.assertIn(
                "CRITICAL:test_a2c:Unexpected error in process_certificate_request: Unexpected",
                log.output,
            )

    def test_146_validate_revocation_message_success(self):
        """Test _validate_revocation_message success"""
        with patch.object(
            self.cert.message,
            "check",
            return_value=(200, "msg", "detail", "protected", {}, "account"),
        ):
            result = self.cert._validate_revocation_message("content")
            self.assertEqual(result[0], 200)

    def test_147_validate_revocation_message_error(self):
        """Test _validate_revocation_message with error"""
        with patch.object(
            self.cert.message, "check", side_effect=Exception("Message error")
        ):
            result = self.cert._validate_revocation_message("content")
            self.assertEqual(result[0], 400)

    def test_148_process_certificate_revocation_validation_error(self):
        """Test _process_certificate_revocation with validation error"""
        with patch.object(
            self.cert, "_validate_revocation_request", return_value=(400, "error")
        ):
            result = self.cert._process_certificate_revocation("account", {})
            self.assertEqual(result, (400, "error", None))

    def test_149_process_certificate_revocation_success(self):
        """Test _process_certificate_revocation success"""
        payload = {"certificate": "cert"}
        with (
            patch.object(
                self.cert,
                "_validate_revocation_request",
                return_value=(200, "unspecified"),
            ),
            patch.object(self.cert, "cahandler") as mock_cahandler,
        ):
            mock_ca = MagicMock()
            mock_ca.revoke.return_value = (200, "revoked", "detail")
            mock_cahandler.return_value.__enter__.return_value = mock_ca

            result = self.cert._process_certificate_revocation("account", payload)
            self.assertEqual(result, (200, "revoked", "detail"))

    def test_150_process_certificate_revocation_with_logging(self):
        """Test _process_certificate_revocation with operations logging"""
        payload = {"certificate": "cert"}
        self.cert.config.cert_operations_log = "json"
        with (
            patch.object(
                self.cert,
                "_validate_revocation_request",
                return_value=(200, "unspecified"),
            ),
            patch.object(self.cert, "cahandler") as mock_cahandler,
            patch.object(
                self.cert.certificate_logger, "log_certificate_revocation"
            ) as mock_log,
        ):
            mock_ca = MagicMock()
            mock_ca.revoke.return_value = (200, "revoked", "detail")
            mock_cahandler.return_value.__enter__.return_value = mock_ca

            result = self.cert._process_certificate_revocation("account", payload)
            mock_log.assert_called_with("cert", 200)

    def test_151_process_certificate_revocation_logging_error(self):
        """Test _process_certificate_revocation with logging error"""
        payload = {"certificate": "cert"}
        self.cert.config.cert_operations_log = "json"
        with (
            patch.object(
                self.cert,
                "_validate_revocation_request",
                return_value=(200, "unspecified"),
            ),
            patch.object(self.cert, "cahandler") as mock_cahandler,
            patch.object(
                self.cert.certificate_logger,
                "log_certificate_revocation",
                side_effect=Exception("Log error"),
            ),
        ):
            mock_ca = MagicMock()
            mock_ca.revoke.return_value = (200, "revoked", "detail")
            mock_cahandler.return_value.__enter__.return_value = mock_ca

            result = self.cert._process_certificate_revocation("account", payload)
            self.assertEqual(
                result, (200, "revoked", "detail")
            )  # Should still succeed despite log error

    def test_152_process_certificate_revocation_exception(self):
        """Test _process_certificate_revocation with exception"""
        with patch.object(
            self.cert,
            "_validate_revocation_request",
            side_effect=Exception("Revocation error"),
        ):
            result = self.cert._process_certificate_revocation("account", {})
            self.assertEqual(result[0], 500)

    def test_153_revoke_certificate_invalid_content(self):
        """Test revoke_certificate with invalid content"""
        with (
            patch.object(
                self.cert,
                "_validate_input_parameters",
                return_value={"content": "error"},
            ),
            patch.object(
                self.cert.message, "prepare_response", return_value={"code": 400}
            ),
        ):
            result = self.cert.revoke_certificate("")
            self.assertIn("code", result)

    def test_154_revoke_certificate_message_validation_error(self):
        """Test revoke_certificate with message validation error"""
        with (
            patch.object(self.cert, "_validate_input_parameters", return_value={}),
            patch.object(
                self.cert,
                "_validate_revocation_message",
                return_value=(400, "error", "detail", "", {}, ""),
            ),
            patch.object(
                self.cert.message, "prepare_response", return_value={"code": 400}
            ),
        ):
            result = self.cert.revoke_certificate("content")
            self.assertIn("code", result)

    def test_155_revoke_certificate_success(self):
        """Test revoke_certificate success"""
        with (
            patch.object(self.cert, "_validate_input_parameters", return_value={}),
            patch.object(
                self.cert,
                "_validate_revocation_message",
                return_value=(200, "ok", "", "", {"certificate": "cert"}, "account"),
            ),
            patch.object(
                self.cert,
                "_process_certificate_revocation",
                return_value=(200, "revoked", "detail"),
            ),
            patch.object(
                self.cert.message, "prepare_response", return_value={"code": 200}
            ) as mock_prepare,
        ):
            result = self.cert.revoke_certificate("content")
            mock_prepare.assert_called()

    def test_156_revoke_certificate_unexpected_error(self):
        """Test revoke_certificate with unexpected error"""
        with (
            patch.object(
                self.cert,
                "_validate_input_parameters",
                side_effect=Exception("Unexpected"),
            ),
            patch.object(
                self.cert.message, "prepare_response", return_value={"code": 500}
            ),
        ):
            with self.assertLogs(self.cert.logger, level="ERROR") as log:
                result = self.cert.revoke_certificate("content")
                self.assertIn("code", result)
            self.assertIn(
                "CRITICAL:test_a2c:Unexpected error in revoke_certificate: Unexpected",
                log.output,
            )

    def test_157_process_enrollment_and_store_certificate_success(self):
        # Pre-enrollment hooks return empty (no error)
        with (
            patch.object(self.cert, "_execute_pre_enrollment_hooks", return_value=None),
            patch.object(
                self.cert,
                "_process_certificate_enrollment",
                return_value=(None, "cert", "raw", "poll", False),
            ),
            patch.object(
                self.cert,
                "_store_certificate_and_update_order",
                return_value=("result", None),
            ),
            patch.object(
                self.cert.certificate_logger, "log_certificate_issuance"
            ) as mock_log,
            patch.object(self.cert, "_execute_post_enrollment_hooks", return_value=[]),
        ):
            self.cert.config.cert_operations_log = "json"
            result = self.cert._process_enrollment_and_store_certificate(
                "cert_name", "csr", "order_name"
            )
            self.assertEqual(result, ("result", None, None))
            mock_log.assert_called_with("cert_name", "raw", "order_name", False)

    def test_158_process_enrollment_and_store_certificate_enrollment_error(self):
        # Enrollment returns no certificate, triggers error handling
        with (
            patch.object(self.cert, "_execute_pre_enrollment_hooks", return_value=None),
            patch.object(
                self.cert,
                "_process_certificate_enrollment",
                return_value=("error", None, None, "poll", False),
            ),
            patch.object(
                self.cert,
                "_handle_enrollment_error",
                return_value=("result", "error", "detail"),
            ) as mock_handle,
            patch.object(self.cert, "_execute_post_enrollment_hooks", return_value=[]),
            self.assertLogs(self.cert.logger, level="ERROR") as log,
        ):
            result = self.cert._process_enrollment_and_store_certificate(
                "cert_name", "csr", "order_name"
            )
            self.assertEqual(result, ("result", "error", "detail"))
            mock_handle.assert_called()
        self.assertIn(
            "ERROR:test_a2c:Enrollment error: error order=order_name certificate=cert_name",
            log.output,
        )

    def test_159_process_enrollment_and_store_certificate_pre_hook_error(self):
        # Pre-enrollment hook returns error, should return early
        with patch.object(
            self.cert,
            "_execute_pre_enrollment_hooks",
            return_value=(None, "pre_hook_error", "hook failed"),
        ):
            result = self.cert._process_enrollment_and_store_certificate(
                "cert_name", "csr", "order_name"
            )
            self.assertEqual(result, (None, "pre_hook_error", "hook failed"))

    def test_160_process_enrollment_and_store_certificate_post_hook_error(self):
        # Post-enrollment hook returns error, should return early
        with (
            patch.object(self.cert, "_execute_pre_enrollment_hooks", return_value=None),
            patch.object(
                self.cert,
                "_process_certificate_enrollment",
                return_value=(None, "cert", "raw", "poll", False),
            ),
            patch.object(
                self.cert,
                "_store_certificate_and_update_order",
                return_value=("result", None),
            ),
            patch.object(self.cert.certificate_logger, "log_certificate_issuance"),
            patch.object(
                self.cert,
                "_execute_post_enrollment_hooks",
                return_value=["post_hook_error"],
            ),
        ):
            result = self.cert._process_enrollment_and_store_certificate(
                "cert_name", "csr", "order_name"
            )
            self.assertEqual(result, ["post_hook_error"])

    def test_161_process_enrollment_and_store_certificate_store_error(self):
        # _store_certificate_and_update_order returns error, should return error
        with (
            patch.object(self.cert, "_execute_pre_enrollment_hooks", return_value=None),
            patch.object(
                self.cert,
                "_process_certificate_enrollment",
                return_value=(None, "cert", "raw", "poll", False),
            ),
            patch.object(
                self.cert,
                "_store_certificate_and_update_order",
                return_value=("result", "error"),
            ),
        ):
            result = self.cert._process_enrollment_and_store_certificate(
                "cert_name", "csr", "order_name"
            )
            self.assertEqual(result, "error")

    def test_162_process_enrollment_and_store_certificate_logger_exception(self):
        # Exception in logger should not crash method
        with (
            patch.object(self.cert, "_execute_pre_enrollment_hooks", return_value=None),
            patch.object(
                self.cert,
                "_process_certificate_enrollment",
                return_value=(None, "cert", "raw", "poll", False),
            ),
            patch.object(
                self.cert,
                "_store_certificate_and_update_order",
                return_value=("result", None),
            ),
            patch.object(
                self.cert.certificate_logger,
                "log_certificate_issuance",
                side_effect=Exception("log error"),
            ),
            patch.object(self.cert, "_execute_post_enrollment_hooks", return_value=[]),
        ):
            result = self.cert._process_enrollment_and_store_certificate(
                "cert_name", "csr", "order_name"
            )
            self.assertEqual(result, ("result", None, None))

    def test_163_get_certificate_info_success(self):
        # Covers: _get_certificate_info normal DB lookup (line 1106)
        cert = self.cert
        cert.repository.certificate_lookup.return_value = {"foo": "bar"}
        result = cert._get_certificate_info("cert_name")
        self.assertEqual(result, {"foo": "bar"})
        cert.repository.certificate_lookup.assert_called_with(
            "name", "cert_name", ("name", "csr", "cert", "order__name")
        )

    def test_164_get_certificate_info_db_error(self):
        # Covers: _get_certificate_info exception/critical branch (lines 1118-1119)
        self.cert.repository.certificate_lookup.side_effect = Exception("fail")
        with self.assertLogs(self.cert.logger, level="CRITICAL") as lcm:
            result = self.cert._get_certificate_info("cert_name")
            self.assertIsNone(result)
        self.assertIn(
            "CRITICAL:test_a2c:Database error: failed to get certificate info: fail",
            lcm.output,
        )

    def test_165_process_certificate_request_code_200_no_url(self):
        # Covers: process_certificate_request else branch for missing url in protected
        with patch(
            "acme2certifier.acme_srv.certificate.error_dic_get",
            return_value={"serverinternal": "err", "malformed": "malf"},
        ):
            with patch(
                "acme2certifier.acme_srv.message.Message.__init__", new=MagicMock()
            ):
                self.cert.logger = MagicMock()
                self.cert._validate_input_parameters = MagicMock(return_value=None)
                self.cert._validate_certificate_request_message = MagicMock(
                    return_value=(200, "ok", "detail", {}, {}, "")
                )
                self.cert._prepare_certificate_response = MagicMock(
                    return_value={"code": 400, "data": "error"}
                )
                result = self.cert.process_certificate_request("dummy-content")
                self.cert._prepare_certificate_response.assert_called_with(
                    {},
                    400,
                    "malformed",
                    "url missing in protected header",
                    account_name="",
                )
                self.assertEqual(result, {"code": 400, "data": "error"})

    def test_166_store_certificate_signing_request_unexpected_exception(self):
        # Covers: store_certificate_signing_request exception branch (lines 1824-1826)
        with patch(
            "acme2certifier.acme_srv.certificate.error_dic_get",
            return_value={"serverinternal": "err", "malformed": "malf"},
        ):
            with patch(
                "acme2certifier.acme_srv.message.Message.__init__", new=MagicMock()
            ):
                # Use a real logger mock and ensure it's set on the cert
                self.cert.certificate_manager = MagicMock()
                self.cert.certificate_manager.validate_and_store_csr.side_effect = (
                    Exception("unexpected error")
                )
                with self.assertLogs(self.cert.logger, level="ERROR") as log:
                    result = self.cert.store_certificate_signing_request(
                        "order1", "csrdata", "headerinfo"
                    )
                    # Should return empty string
                    assert result == "", f"Expected empty string, got {result!r}"
                self.assertIn(
                    "ERROR:test_a2c:Error during CSR validation and storage: unexpected error",
                    log.output,
                )
                self.assertIn(
                    "ERROR:test_a2c:Failed to store CSR for order order1",
                    log.output,
                )

    def test_167_poll_certificate_status_unexpected_exception(self):
        # Covers: poll_certificate_status except branch for unexpected exception
        with (
            patch.object(
                self.cert, "_validate_input_parameters", side_effect=Exception("fail")
            ),
            patch.object(self.cert.logger, "critical") as mock_critical,
        ):
            result = self.cert.poll_certificate_status("cert", "poll", "csr", "order")
            self.assertIsNone(result)
            mock_critical.assert_called_with(
                "Unexpected error in poll_certificate_status: %s", unittest.mock.ANY
            )

    def test_168_handle_successful_certificate_poll_order_update_exception(self):
        # Covers: _handle_successful_certificate_poll except branch for order_update
        with (
            patch.object(self.cert, "_store_certificate_in_database", return_value=123),
            patch.object(
                self.cert.repository, "order_update", side_effect=Exception("fail")
            ),
            patch.object(self.cert.logger, "critical") as mock_critical,
        ):
            result = self.cert._handle_successful_certificate_poll(
                "cert", "cert", "raw", "order"
            )
            self.assertEqual(result, 123)
            mock_critical.assert_called_with(
                "Database error updating order status during polling: %s",
                unittest.mock.ANY,
            )

    def test_169_process_certificate_request_get_certificate_details_exception(self):
        # Covers: process_certificate_request except block for get_certificate_details
        with (
            patch.object(self.cert, "_validate_input_parameters", return_value={}),
            patch.object(
                self.cert,
                "_validate_certificate_request_message",
                return_value=(200, "ok", "", {"url": "http://test.com"}, {}, ""),
            ),
            patch.object(
                self.cert, "get_certificate_details", side_effect=Exception("fail")
            ),
            patch.object(
                self.cert, "_prepare_certificate_response", return_value={"code": 500}
            ) as mock_prepare,
        ):
            result = self.cert.process_certificate_request("content")
            mock_prepare.assert_called()
            self.assertEqual(result["code"], 500)

    def test_170_process_certificate_request_outer_exception(self):
        # Covers: process_certificate_request outer except block
        with (
            patch.object(
                self.cert, "_validate_input_parameters", side_effect=Exception("fail")
            ),
            patch.object(
                self.cert, "_prepare_certificate_response", return_value={"code": 500}
            ),
        ):
            with self.assertLogs(self.cert.logger, level="ERROR") as log:
                result = self.cert.process_certificate_request("content")
                self.assertEqual(result["code"], 500)
            self.assertIn(
                "CRITICAL:test_a2c:Unexpected error in process_certificate_request: fail",
                log.output,
            )

    def test_171_process_certificate_request_url_missing(self):
        # Covers: process_certificate_request else branch for missing url in protected
        with (
            patch.object(self.cert, "_validate_input_parameters", return_value={}),
            patch.object(
                self.cert,
                "_validate_certificate_request_message",
                return_value=(200, "ok", "", {}, {}, ""),
            ),
            patch.object(
                self.cert, "_prepare_certificate_response", return_value={"code": 400}
            ) as mock_prepare,
        ):
            result = self.cert.process_certificate_request("content")
            mock_prepare.assert_called()
            self.assertEqual(result["code"], 400)

    def test_172_process_certificate_revocation_logger_warning(self):
        # Covers: _process_certificate_revocation logger.warning branch
        payload = {"certificate": "cert"}
        self.cert.config.cert_operations_log = "json"
        with (
            patch.object(
                self.cert,
                "_validate_revocation_request",
                return_value=(200, "unspecified"),
            ),
            patch.object(self.cert, "cahandler") as mock_cahandler,
            patch.object(
                self.cert.certificate_logger,
                "log_certificate_revocation",
                side_effect=Exception("fail"),
            ),
        ):
            mock_ca = MagicMock()
            mock_ca.revoke.return_value = (200, "revoked", "detail")
            mock_cahandler.return_value.__enter__.return_value = mock_ca
            with self.assertLogs(self.cert.logger, level="WARNING") as log:
                result = self.cert._process_certificate_revocation("account", payload)
                self.assertEqual(result, (200, "revoked", "detail"))
            self.assertIn(
                "WARNING:test_a2c:Failed to log certificate revocation: fail",
                log.output,
            )

    def test_173_revoke_certificate_payload_missing_certificate(self):
        # Covers: revoke_certificate branch where payload is missing 'certificate'
        with (
            patch.object(self.cert, "_validate_input_parameters", return_value={}),
            patch.object(
                self.cert,
                "_validate_revocation_message",
                return_value=(200, "ok", "", "", {}, "acc"),
            ),
            patch.object(
                self.cert.message, "prepare_response", return_value={"code": 400}
            ) as mock_prepare,
            self.assertLogs(self.cert.logger, level="WARNING") as log,
        ):
            result = self.cert.revoke_certificate("content")
            mock_prepare.assert_called()
            self.assertEqual(result["code"], 400)
        self.assertIn(
            "WARNING:test_a2c:Certificate revoke failed: certificate missing in payload account=acc",
            log.output,
        )

    def test_174_revoke_certificate_outer_exception(self):
        # Covers: revoke_certificate outer except block
        with (
            patch.object(
                self.cert, "_validate_input_parameters", side_effect=Exception("fail")
            ),
            patch.object(
                self.cert.message, "prepare_response", return_value={"code": 500}
            ),
        ):
            with self.assertLogs(self.cert.logger, level="ERROR") as log:
                result = self.cert.revoke_certificate("content")
                self.assertEqual(result["code"], 500)
            self.assertIn(
                "CRITICAL:test_a2c:Unexpected error in revoke_certificate: fail",
                log.output,
            )

    def test_175_store_certificate_signing_request_unexpected_exception(self):
        # Covers: store_certificate_signing_request unexpected exception/critical
        # Patch logger.debug after the nested try/except to raise an exception
        self.cert.certificate_manager.validate_and_store_csr.side_effect = Exception(
            "fail"
        )
        with self.assertLogs(self.cert.logger, level="ERROR") as lcm:
            result = self.cert.store_certificate_signing_request(
                "order", "csr", "header"
            )
            self.assertEqual("", result)
        self.assertIn(
            "ERROR:test_a2c:Error during CSR validation and storage: fail", lcm.output
        )
        self.assertIn("ERROR:test_a2c:Failed to store CSR for order order", lcm.output)

    def test_176_poll_certificate_status_unexpected_exception(self):
        # Covers: poll_certificate_status exception/critical branch (line 1825)
        self.cert._validate_input_parameters = MagicMock(side_effect=Exception("fail"))
        with self.assertLogs(self.cert.logger, level="CRITICAL") as lcm:
            result = self.cert.poll_certificate_status(
                "certname", "pollid", "csr", "order"
            )
            self.assertIsNone(result)
        self.assertIn(
            "CRITICAL:test_a2c:Unexpected error in poll_certificate_status: fail",
            lcm.output,
        )

    @patch("acme2certifier.acme_srv.certificate.cert_serial_get", return_value="serial")
    @patch("acme2certifier.acme_srv.certificate.cert_aki_get", return_value="aki")
    def test_177_store_certificate_in_database_exception(
        self, mock_aki_get, mock_serial_get
    ):
        # Covers: _store_certificate_in_database exception/critical branch
        self.cert._get_certificate_renewal_info = MagicMock(return_value="renewal_info")
        self.cert.repository.certificate_add.side_effect = Exception("db error")
        with self.assertLogs(self.cert.logger, level="CRITICAL") as lcm:
            result = self.cert._store_certificate_in_database(
                "certname", "cert", "raw", 1, 2, "pollid"
            )
            self.assertIsNone(result)
            self.assertIn(
                "CRITICAL:test_a2c:acme2certifier database error in Certificate._store_certificate_in_database(): db error",
                lcm.output,
            )

    def test_178_store_certificate_error_exception(self):
        # Covers: _store_certificate_error exception/critical branch
        self.cert.repository.certificate_add.side_effect = Exception("fail")

        with self.assertLogs(self.cert.logger, level="CRITICAL") as lcm:
            result = self.cert._store_certificate_error("cert_name", "error", "poll_id")
            self.assertIsNone(result)
        self.assertIn(
            "CRITICAL:test_a2c:Database error: failed to store certificate error: fail",
            lcm.output,
        )

    def test_179_check_tnauth_identifier_match_true(self):
        # Covers: _check_tnauth_identifier_match type/value match (lines 1245-1246)
        cert = self.cert
        identifier = {"type": "tnauthlist", "value": "abc"}
        tnauthlist = ["abc", "def"]
        result = cert._check_tnauth_identifier_match(identifier, tnauthlist)
        self.assertTrue(result)

    def test_180_check_tnauth_identifier_match_false(self):
        # Covers: _check_tnauth_identifier_match no match (lines 1245-1246)
        cert = self.cert
        identifier = {"type": "tnauthlist", "value": "xyz"}
        tnauthlist = ["abc", "def"]
        result = cert._check_tnauth_identifier_match(identifier, tnauthlist)
        self.assertFalse(result)

    def test_181_check_identifier_match_true(self):
        # Covers: _check_identifier_match for-loop/if-branch (line 1221)
        cert = self.cert
        identifiers = [
            {"type": "dns", "value": "foo"},
            {"type": "email", "value": "bar"},
        ]
        result = cert._check_identifier_match("dns", "foo", identifiers, False)
        self.assertTrue(result)

    def test_182_check_identifier_match_false(self):
        # Covers: _check_identifier_match return (line 1223) when no match
        cert = self.cert
        identifiers = [
            {"type": "dns", "value": "baz"},
            {"type": "email", "value": "bar"},
        ]
        result = cert._check_identifier_match("dns", "foo", identifiers, False)
        self.assertFalse(result)

    def test_183_validate_revocation_request_unauthorized_forced(self):
        # Force coverage for line 1171 by using a custom err_msg_dic with a side effect
        self.cert.err_msg_dic = {
            "badrevocationreason": "badreason",
            "unauthorized": "unauth",
            "serverinternal": "internal",
        }

        payload = {"reason": 0, "certificate": "cert"}
        with (
            patch.object(
                self.cert,
                "_validate_certificate_account_ownership",
                return_value="order",
            ),
            patch.object(
                self.cert, "_validate_order_authorization", return_value=False
            ),
        ):
            with self.assertLogs(self.cert.logger, level="DEBUG") as log:
                code, error = self.cert._validate_revocation_request("acc", payload)
                self.assertEqual(code, 403)
                self.assertEqual(error, "unauth")
            self.assertIn(
                "WARNING:test_a2c:Certificate revoke failed: unauthorized (authorization) account=acc order=order",
                log.output,
            )
            self.assertIn(
                "DEBUG:test_a2c:Certificate._validate_revocation_request() ended with: 403, unauth",
                log.output,
            )

    def test_184_validate_revocation_request_unauthorized_minimal(self):
        # Isolated test to guarantee coverage for line 1171 (unauthorized branch)
        self.cert.err_msg_dic = {
            "badrevocationreason": "badreason",
            "unauthorized": "unauth",
            "serverinternal": "internal",
        }
        payload = {"reason": 0, "certificate": "cert"}
        # Patch only the necessary methods
        with (
            patch.object(
                self.cert,
                "_validate_certificate_account_ownership",
                return_value="order",
            ),
            patch.object(
                self.cert, "_validate_order_authorization", return_value=False
            ),
        ):
            code, error = self.cert._validate_revocation_request("acc", payload)
            self.assertEqual(code, 403)
            self.assertEqual(error, "unauth")

    def test_185_validate_revocation_request_bad_reason(self):
        # Covers line 1159: error = self.err_msg_dic["badrevocationreason"]
        payload = {"reason": 99, "certificate": "cert"}  # 99 is not a valid reason
        self.cert.err_msg_dic = {
            "badrevocationreason": "badreason",
            "unauthorized": "unauth",
            "serverinternal": "internal",
        }
        with self.assertLogs(self.cert.logger, level="WARNING") as log:
            code, error = self.cert._validate_revocation_request("acc", payload)
            self.assertEqual(code, 400)
            self.assertEqual(error, "badreason")
        self.assertIn(
            "WARNING:test_a2c:Certificate revoke failed: badRevocationReason account=acc reason=99",
            log.output,
        )

    def test_186_validate_revocation_request_no_reason(self):
        # Covers line 1162: rev_reason = "unspecified"
        payload = {"certificate": "cert"}
        self.cert.err_msg_dic = {
            "badrevocationreason": "badreason",
            "unauthorized": "unauth",
            "serverinternal": "internal",
        }
        with patch.object(
            self.cert, "_validate_certificate_account_ownership", return_value=None
        ):
            with self.assertLogs(self.cert.logger, level="WARNING") as log:
                code, error = self.cert._validate_revocation_request("acc", payload)
                self.assertEqual(code, 403)
                self.assertEqual(error, "unauth")
            self.assertIn(
                "WARNING:test_a2c:Certificate revoke failed: unauthorized (ownership) account=acc",
                log.output,
            )

    def test_187_validate_revocation_request_unauthorized(self):
        # Explicitly cover line 1171: error = self.err_msg_dic["unauthorized"]
        payload = {"reason": 0, "certificate": "cert"}
        self.cert.err_msg_dic = {
            "badrevocationreason": "badreason",
            "unauthorized": "unauth",
            "serverinternal": "internal",
        }
        # Patch _validate_certificate_account_ownership to return a non-None value (order_name)
        # Patch _validate_order_authorization to return False (unauthorized)
        with (
            patch.object(
                self.cert,
                "_validate_certificate_account_ownership",
                return_value="order",
            ) as mock_own,
            patch.object(
                self.cert, "_validate_order_authorization", return_value=False
            ) as mock_auth,
        ):
            code, error = self.cert._validate_revocation_request("acc", payload)
            self.assertEqual(code, 403)
            self.assertEqual(error, "unauth")
            mock_own.assert_called_once_with("acc", "cert")
            mock_auth.assert_called_once_with("order", "cert")

    def test_188_validate_revocation_request_success(self):
        # Covers line 1183: code = 200
        payload = {"reason": 0, "certificate": "cert"}
        self.cert.err_msg_dic = {
            "badrevocationreason": "badreason",
            "unauthorized": "unauth",
            "serverinternal": "internal",
        }
        with (
            patch.object(
                self.cert,
                "_validate_certificate_account_ownership",
                return_value="order",
            ),
            patch.object(self.cert, "_validate_order_authorization", return_value=True),
        ):
            code, error = self.cert._validate_revocation_request("acc", payload)
            self.assertEqual(code, 200)
            self.assertEqual(error, "unspecified")

    def test_189_validate_revocation_request_nocert(self):
        # Explicitly cover missing certificate field and WARNING logger
        payload = {"reason": 0, "foo": "bar"}
        self.cert.err_msg_dic = {
            "badrevocationreason": "badreason",
            "unauthorized": "unauth",
            "serverinternal": "internal",
            "malformed": "malformed",
        }
        with self.assertLogs(self.cert.logger, level="WARNING") as log:
            code, error = self.cert._validate_revocation_request("acc", payload)
            self.assertEqual(code, 400)
            self.assertEqual(error, "malformed")
        self.assertIn(
            "WARNING:test_a2c:Certificate revoke failed: certificate missing in payload account=acc",
            log.output,
        )

    def test_190_validate_csr_against_order_order_lookup_exception(self):
        # Covers exception branch at line 720 in _validate_csr_against_order
        cert_dic = {"order": "order1"}
        with (
            patch.object(self.cert, "_get_certificate_info", return_value=cert_dic),
            patch.object(
                self.cert.repository,
                "order_lookup",
                side_effect=Exception("lookup failed"),
            ),
            patch.object(self.cert.logger, "critical") as mock_critical,
        ):
            result = self.cert._validate_csr_against_order("cert_name", "csr")
            mock_critical.assert_called_with(
                "Database error in Certificate when checking the CSR identifiers: %s",
                unittest.mock.ANY,
            )
            self.assertFalse(result)

    def test_191_store_certificate_and_update_order_success_hook(self):
        # Covers success_hook execution and debug log
        self.cert.hooks = MagicMock()
        self.cert.hooks.success_hook.return_value = None
        with (
            patch.object(self.cert, "_store_certificate_in_database", return_value=1),
            patch.object(self.cert, "_update_order_status") as mock_update,
            patch.object(self.cert.logger, "debug") as mock_debug,
        ):
            result, error = self.cert._store_certificate_and_update_order(
                "cert", "raw", "poll", "cert_name", "order", "csr"
            )
            self.cert.hooks.success_hook.assert_called_with(
                "cert_name", "order", "csr", "cert", "raw", "poll"
            )
            mock_debug.assert_any_call(
                "Certificate._store_certificate_and_update_order: success_hook successful"
            )
            mock_update.assert_called_once_with({"name": "order", "status": "valid"})
            self.assertEqual(result, 1)
            self.assertIsNone(error)

    def test_192_store_certificate_and_update_order_success_hook_exception(self):
        # Covers exception in success_hook and error logging
        self.cert.hooks = MagicMock()
        self.cert.hooks.success_hook.side_effect = Exception("success_hook failed")
        self.cert.config.ignore_success_hook_failure = False
        with (
            patch.object(self.cert, "_store_certificate_in_database", return_value=1),
            patch.object(self.cert, "_update_order_status") as mock_update,
            patch.object(self.cert.logger, "error") as mock_logger_error,
        ):
            result, error = self.cert._store_certificate_and_update_order(
                "cert", "raw", "poll", "cert_name", "order", "csr"
            )
            mock_logger_error.assert_called_with(
                "Exception during success_hook execution: %s", unittest.mock.ANY
            )
            self.assertEqual(error, (None, "success_hook_error", "success-hook failed"))
            mock_update.assert_called_once_with({"name": "order", "status": "invalid"})

    def test_193_store_certificate_and_update_order_success_hook_exception_ignore(self):
        # Covers exception in success_hook with ignore_success_hook_failure True (no error returned)
        self.cert.hooks = MagicMock()
        self.cert.hooks.success_hook.side_effect = Exception("success_hook failed")
        self.cert.config.ignore_success_hook_failure = True
        with (
            patch.object(self.cert, "_store_certificate_in_database", return_value=1),
            patch.object(self.cert, "_update_order_status") as mock_update,
            patch.object(self.cert.logger, "error") as mock_logger_error,
        ):
            result, error = self.cert._store_certificate_and_update_order(
                "cert", "raw", "poll", "cert_name", "order", "csr"
            )
            mock_logger_error.assert_called_with(
                "Exception during success_hook execution: %s", unittest.mock.ANY
            )
            mock_update.assert_called_once_with({"name": "order", "status": "valid"})
            self.assertEqual(result, 1)
            self.assertIsNone(error)

    def test_194_execute_pre_enrollment_hooks_exception(self):
        # Covers exception branch when pre_hook raises and ignore_pre_hook_failure is False
        mock_hooks = MagicMock()
        mock_hooks.pre_hook.side_effect = Exception("pre_hook failed")
        self.cert.hooks = mock_hooks
        self.cert.config.ignore_pre_hook_failure = False
        with patch.object(self.cert.logger, "error") as mock_logger_error:
            result = self.cert._execute_pre_enrollment_hooks(
                "cert_name", "order_name", "csr"
            )
            mock_logger_error.assert_called_with(
                "Exception during pre_hook execution: %s", unittest.mock.ANY
            )
            self.assertEqual(result, (None, "pre_hook_error", "pre-hook failed"))

    def test_195_execute_pre_enrollment_hooks_forwards_detail(self):
        mock_hooks = MagicMock()
        mock_hooks.pre_hook.side_effect = Exception("pre_hook failed")
        self.cert.hooks = mock_hooks
        self.cert.config.ignore_pre_hook_failure = False
        self.cert.config.hook_error_details_forward = True
        result = self.cert._execute_pre_enrollment_hooks(
            "cert_name", "order_name", "csr"
        )
        self.assertEqual(result, (None, "pre_hook_error", "pre_hook failed"))

    def test_196_handle_enrollment_error_no_poll_identifier(self):
        # Covers branch where poll_identifier is None and error is not special string
        from acme2certifier.acme_srv.helpers.global_variables import (
            ENROLLMENT_FAILED_DETAIL,
        )

        self.cert.err_msg_dic = {
            "serverinternal": "serverinternal",
            "rejectedidentifier": "rejectedidentifier",
        }
        with (
            patch.object(self.cert, "_update_order_status") as mock_update,
            patch.object(self.cert, "_store_certificate_error") as mock_store,
        ):
            result = self.cert._handle_enrollment_error(
                "some_error", None, "order1", "cert1"
            )
            mock_update.assert_called_with({"name": "order1", "status": "invalid"})
            mock_store.assert_called_with("cert1", "some_error", None)
            self.assertEqual(result, (None, "serverinternal", ENROLLMENT_FAILED_DETAIL))

    def test_197_handle_enrollment_error_with_poll_identifier(self):
        # Covers branch where poll_identifier is set
        with (
            patch.object(self.cert, "_update_order_status") as mock_update,
            patch.object(self.cert, "_store_certificate_error") as mock_store,
        ):
            result = self.cert._handle_enrollment_error(
                "some_error", "pollid", "order1", "cert1"
            )
            # Should not call update_order_status
            mock_update.assert_not_called()
            mock_store.assert_called_with("cert1", "some_error", "pollid")
            self.assertEqual(result, (None, "serverinternal", "enrollment failed"))

    def test_198_handle_enrollment_error_rejected_identifier(self):
        # Covers branch where error is 'Either CN or SANs are not allowed by configuration'
        self.cert.err_msg_dic = {
            "serverinternal": "serverinternal",
            "rejectedidentifier": "rejectedidentifier",
        }
        with (
            patch.object(self.cert, "_update_order_status") as mock_update,
            patch.object(self.cert, "_store_certificate_error") as mock_store,
        ):
            result = self.cert._handle_enrollment_error(
                "Either CN or SANs are not allowed by configuration",
                None,
                "order1",
                "cert1",
            )
            mock_update.assert_called_with({"name": "order1", "status": "invalid"})
            mock_store.assert_called_with(
                "cert1", "Either CN or SANs are not allowed by configuration", None
            )
            self.assertEqual(
                result,
                (
                    None,
                    "rejectedidentifier",
                    "CN or SANs are not allowed by configuration",
                ),
            )

    def test_199_handle_enrollment_error_exception(self):
        # Covers exception branch
        from acme2certifier.acme_srv.helpers.global_variables import (
            ENROLLMENT_FAILED_DETAIL,
        )

        self.cert.err_msg_dic = {
            "serverinternal": "serverinternal",
            "rejectedidentifier": "rejectedidentifier",
        }
        with (
            patch.object(
                self.cert, "_update_order_status", side_effect=Exception("fail")
            ),
            patch.object(
                self.cert, "_store_certificate_error", side_effect=Exception("fail")
            ),
            patch.object(self.cert.logger, "critical") as mock_critical,
        ):
            result = self.cert._handle_enrollment_error(
                "some_error", None, "order1", "cert1"
            )
            mock_critical.assert_called()
            self.assertEqual(
                result,
                (None, "serverinternal", ENROLLMENT_FAILED_DETAIL),
            )

    def test_200_handle_enrollment_error_forwards_ca_detail(self):
        from acme2certifier.acme_srv.helpers.global_variables import (
            ENROLLMENT_FAILED_DETAIL,
        )

        self.cert.config.ca_error_details_forward = True
        self.cert.err_msg_dic = {
            "serverinternal": "serverinternal",
            "rejectedidentifier": "rejectedidentifier",
        }
        with (
            patch.object(self.cert, "_update_order_status") as mock_update,
            patch.object(self.cert, "_store_certificate_error") as mock_store,
        ):
            result = self.cert._handle_enrollment_error(
                "upstream CAA policy rejected", None, "order1", "cert1"
            )
            mock_update.assert_called_with({"name": "order1", "status": "invalid"})
            mock_store.assert_called_with("cert1", "upstream CAA policy rejected", None)
            self.assertEqual(
                result,
                (None, "serverinternal", "upstream CAA policy rejected"),
            )

    def test_201_resolve_client_enrollment_error_empty_ca_error(self):
        from acme2certifier.acme_srv.helpers.global_variables import (
            ENROLLMENT_FAILED_DETAIL,
        )

        self.cert.config.ca_error_details_forward = True
        self.cert.err_msg_dic = {"serverinternal": "serverinternal"}
        error, detail = self.cert._resolve_client_enrollment_error("", None)
        self.assertEqual(error, "serverinternal")
        self.assertEqual(detail, ENROLLMENT_FAILED_DETAIL)

    def test_202_validate_certificate_authorization_sans_exception(self):
        # Explicitly covers exception in cert_bound_names_get triggers warning and returns []
        self.cert.config.tnauthlist_support = False
        with (
            patch(
                "acme2certifier.acme_srv.certificate.cert_bound_names_get",
                side_effect=Exception("fail"),
            ),
            patch.object(self.cert.logger, "warning") as mock_warning,
            patch.object(self.cert.logger, "debug") as mock_debug,
        ):
            result = self.cert._validate_certificate_authorization(
                {"identifiers": "[]"}, "cert"
            )
            self.assertEqual(result, [])
            mock_warning.assert_called_with(
                "Error while parsing certificate for SAN identifier check: %s",
                unittest.mock.ANY,
            )
            mock_debug.assert_any_call(
                "Certificate._validate_certificate_authorization() ended"
            )

    def test_203_enter_calls_load_configuration_and_returns_self(self):
        cert = self.cert
        with patch.object(cert, "_load_configuration") as mock_load_config:
            result = cert.__enter__()
            mock_load_config.assert_called_once()
            self.assertIs(result, cert)

    def test_204_validate_certificate_authorization_cn2san_add(self):
        # Covers the branch where tnauthlist_support is False and cn2san_add is True
        self.cert.config.tnauthlist_support = False
        self.cert.config.cn2san_add = True
        self.cert.config.csr_binding_strict = False
        # Simulate no SANs returned, but CN is present
        with (
            patch("acme2certifier.acme_srv.certificate.cert_san_get", return_value=[]),
            patch(
                "acme2certifier.acme_srv.certificate.cert_cn_get", return_value="mycn"
            ) as mock_cn_get,
            patch.object(
                self.cert, "_validate_identifiers_against_sans", return_value=["ok"]
            ) as mock_validate,
        ):
            result = self.cert._validate_certificate_authorization(
                {"identifiers": "[]"}, "cert"
            )
            # The CN should be added to the SANs list as DNS:mycn
            mock_cn_get.assert_called_once()
            mock_validate.assert_called_with([], ["DNS:mycn"])
            self.assertEqual(result, ["ok"])

    def test_205_validate_certificate_authorization_sans_exception(self):
        # Covers exception in cert_bound_names_get triggers warning and returns []
        self.cert.config.tnauthlist_support = False
        with (
            patch(
                "acme2certifier.acme_srv.certificate.cert_bound_names_get",
                side_effect=Exception("fail"),
            ),
            patch.object(self.cert.logger, "warning") as mock_warning,
            patch.object(self.cert.logger, "debug") as mock_debug,
        ):
            result = self.cert._validate_certificate_authorization(
                {"identifiers": "[]"}, "cert"
            )
            self.assertEqual(result, [])
            mock_warning.assert_called_with(
                "Error while parsing certificate for SAN identifier check: %s",
                unittest.mock.ANY,
            )
            mock_debug.assert_any_call(
                "Certificate._validate_certificate_authorization() ended"
            )

    def test_206_handle_enrollment_thread_execution_async_mode(self):
        """Test _handle_enrollment_thread_execution with async_mode True (lines 1305-1306)."""
        self.cert.config.async_mode = True
        self.cert.config.enrollment_timeout = 5
        with patch(
            "acme2certifier.acme_srv.certificate.ThreadWithReturnValue"
        ) as mock_thread:
            mock_thread_instance = MagicMock()
            # join should not be called when async_mode is True
            mock_thread.return_value = mock_thread_instance
            result = self.cert._handle_enrollment_thread_execution(
                "cert_name", "csr", "order"
            )
            self.assertEqual(result, (None, "asynchronous enrollment started"))
            mock_thread_instance.join.assert_not_called()

    def test_207_check_certificate_reusability_reused_values(self):
        """Test _check_certificate_reusability returns correct cert, cert_raw, and message when reused."""
        cert_data = {
            "expire_uts": 9999999999,
            "issue_uts": 1,
            "cert": "cert_value",
            "cert_raw": "raw_value",
            "created_at": 1,
            "id": 42,
            "order__account__name": "acct1",
        }
        self.cert.repository.search_certificates.return_value = [cert_data]
        self.cert.config.cert_reusage_timeframe = 2  # Ensure reuse block is entered
        with patch("acme2certifier.acme_srv.certificate.uts_now", return_value=2):
            _, cert, cert_raw, message = self.cert._check_certificate_reusability(
                "csr", "acct1"
            )
            self.assertEqual(cert, "cert_value")
            self.assertEqual(cert_raw, "raw_value")
            self.assertIn("reused certificate from id: 42", message)

    def test_208_check_certificate_reusability_account_scoped(self):
        """Reuse must be scoped to the requesting account."""
        cert_data = {
            "expire_uts": 9999999999,
            "issue_uts": 1,
            "cert": "cert_value",
            "cert_raw": "raw_value",
            "created_at": 1,
            "id": 43,
            "order__account__name": "other-account",
        }
        self.cert.repository.search_certificates.return_value = [cert_data]
        self.cert.config.cert_reusage_timeframe = 2
        with patch("acme2certifier.acme_srv.certificate.uts_now", return_value=2):
            _, cert, cert_raw, message = self.cert._check_certificate_reusability(
                "csr", "requesting-account"
            )
        self.assertIsNone(cert)
        self.assertIsNone(cert_raw)
        self.assertIsNone(message)

    def test_209_process_enrollment_and_store_certificate_log_exception(self):
        """Test _process_enrollment_and_store_certificate covers log_certificate_issuance exception branch (lines 930-933)."""
        self.cert._execute_pre_enrollment_hooks = MagicMock(return_value=None)
        self.cert._process_certificate_enrollment = MagicMock(
            return_value=(None, "cert", "raw", "poll", True)
        )
        self.cert._store_certificate_and_update_order = MagicMock(
            return_value=(1, None)
        )
        self.cert.config.cert_operations_log = "json"
        self.cert.certificate_logger.log_certificate_issuance = MagicMock(
            side_effect=Exception("log error")
        )
        self.cert._execute_post_enrollment_hooks = MagicMock(return_value=[])
        # Should not raise, but should call logger.error
        with self.assertLogs(self.logger, level="ERROR") as log_cm:
            result = self.cert._process_enrollment_and_store_certificate(
                "cert_name", "csr", "order_name"
            )
        self.assertFalse(result[1])  # No error
        self.assertIn(
            "ERROR:test_a2c:Exception during log_certificate_issuance: log error",
            log_cm.output,
        )

    def test_210_load_configuration_defaults(self):
        """Test _load_configuration uses defaults when config is empty."""
        config = configparser.ConfigParser()
        with patch(
            "acme2certifier.acme_srv.certificate.load_config", return_value=config
        ):
            with self.assertLogs("test_a2c", level="CRITICAL") as lcm:
                self.cert._load_configuration()
                self.assertEqual(self.cert.config.cert_reusage_timeframe, 0)
                self.assertEqual(self.cert.config.enrollment_timeout, 5)
                self.assertEqual(self.cert.config.retry_after, 600)
                self.assertIsNone(self.cert.config.cert_operations_log)
                self.assertFalse(self.cert.config.tnauthlist_support)
                self.assertFalse(self.cert.config.cn2san_add)
                self.assertTrue(self.cert.config.csr_binding_strict)
                self.assertTrue(self.cert.config.csr_subject_strict)
                self.assertFalse(self.cert.config.cert_san_check_strict)
                self.assertFalse(self.cert.config.ignore_pre_hook_failure)
                self.assertTrue(self.cert.config.ignore_post_hook_failure)
                self.assertFalse(self.cert.config.ignore_success_hook_failure)
            self.assertIn("CRITICAL:test_a2c:No ca_handler loaded", lcm.output)

    def test_211_load_configuration_full_config(self):
        """Test _load_configuration with all config sections and values overridden."""
        config = configparser.ConfigParser()
        config.add_section("Certificate")
        config.set("Certificate", "cert_reusage_timeframe", "123")
        config.set("Certificate", "enrollment_timeout", "9")
        config.set("Certificate", "retry_after", "321")
        config.set("Certificate", "cert_operations_log", "JSON")
        config.set("Certificate", "csr_binding_strict", "False")
        config.set("Certificate", "csr_subject_strict", "False")
        config.set("Certificate", "cert_san_check_strict", "True")
        config.add_section("Order")
        config.set("Order", "tnauthlist_support", "True")
        config.add_section("CAhandler")
        config.set(
            "CAhandler", "handler_module", "acme2certifier.cahandlers.asa_ca_handler"
        )
        config.add_section("Directory")
        config.set("Directory", "url_prefix", "/prefix")
        config.add_section("Hooks")
        config.set("Hooks", "ignore_pre_hook_failure", "True")
        config.set("Hooks", "ignore_post_hook_failure", "False")
        config.set("Hooks", "ignore_success_hook_failure", "True")
        with patch(
            "acme2certifier.acme_srv.certificate.load_config", return_value=config
        ):
            self.cert._load_configuration()
            self.assertEqual(self.cert.config.cert_reusage_timeframe, 123)
            self.assertEqual(self.cert.config.enrollment_timeout, 9)
            self.assertEqual(self.cert.config.retry_after, 321)
            self.assertEqual(self.cert.config.cert_operations_log, "json")
            self.assertFalse(self.cert.config.csr_binding_strict)
            self.assertFalse(self.cert.config.csr_subject_strict)
            self.assertTrue(self.cert.config.cert_san_check_strict)
            self.assertTrue(self.cert.config.tnauthlist_support)
            self.assertTrue(self.cert.config.cn2san_add)
            self.assertTrue(self.cert.config.ignore_pre_hook_failure)
            self.assertFalse(self.cert.config.ignore_post_hook_failure)
            self.assertTrue(self.cert.config.ignore_success_hook_failure)

    def test_212_configuration_partial_config(self):
        """Test _load_configuration with some config sections missing."""
        config = configparser.ConfigParser()
        config.add_section("Certificate")
        config.set("Certificate", "cert_reusage_timeframe", "42")
        # No Order, CAhandler, Directory, Hooks
        with patch(
            "acme2certifier.acme_srv.certificate.load_config", return_value=config
        ):
            with self.assertLogs("test_a2c", level="CRITICAL") as lcm:
                self.cert._load_configuration()
                self.assertEqual(self.cert.config.cert_reusage_timeframe, 42)
                self.assertEqual(self.cert.config.enrollment_timeout, 5)  # default
                self.assertEqual(self.cert.config.retry_after, 600)  # default
                self.assertFalse(self.cert.config.tnauthlist_support)
                self.assertFalse(self.cert.config.cn2san_add)
            self.assertIn("CRITICAL:test_a2c:No ca_handler loaded", lcm.output)

    def test_213_configuration_directory_url_prefix(self):
        """Test _load_configuration applies url_prefix to path_dic."""
        config = configparser.ConfigParser()
        config.add_section("Directory")
        config.set("Directory", "url_prefix", "/api")
        with patch(
            "acme2certifier.acme_srv.certificate.load_config", return_value=config
        ):
            with self.assertLogs("test_a2c", level="CRITICAL") as lcm:
                self.cert._load_configuration()
                # path_dic is on the instance, not config
                self.assertEqual(self.cert.path_dic["cert_path"], "/api/acme/cert/")
            self.assertIn("CRITICAL:test_a2c:No ca_handler loaded", lcm.output)

    def test_214_load_configuration_type_conversion_and_fallback(self):
        """Test _load_configuration handles type conversion and fallback logic."""
        config = configparser.ConfigParser()
        config.add_section("Certificate")
        config.set("Certificate", "cert_reusage_timeframe", "notanint")
        config.set("Certificate", "enrollment_timeout", "notanint")
        config.set("Certificate", "retry_after", "notanint")
        with patch(
            "acme2certifier.acme_srv.certificate.load_config", return_value=config
        ):
            with self.assertLogs("test_a2c", level="ERROR") as lcm:
                self.cert._load_configuration()
                self.assertEqual(self.cert.config.cert_reusage_timeframe, 0)
                self.assertEqual(self.cert.config.enrollment_timeout, 5)
                self.assertEqual(self.cert.config.retry_after, 600)
            self.assertIn(
                "ERROR:test_a2c:Invalid cert_reusage_timeframe value in configuration, using default of 0 seconds",
                lcm.output,
            )
            self.assertIn(
                "ERROR:test_a2c:Invalid enrollment_timeout value in configuration, using default of 5 seconds",
                lcm.output,
            )
            self.assertIn(
                "ERROR:test_a2c:Invalid retry_after value in configuration, using default of 600 seconds",
                lcm.output,
            )
            self.assertIn("CRITICAL:test_a2c:No ca_handler loaded", lcm.output)

    def test_215_load_configuration_logging(self):
        """Test _load_configuration logs debug message."""
        config = configparser.ConfigParser()
        with patch(
            "acme2certifier.acme_srv.certificate.load_config", return_value=config
        ):
            with self.assertLogs("test_a2c", level="DEBUG") as lcm:
                self.cert._load_configuration()
            self.assertIn(
                "DEBUG:test_a2c:Certificate._load_configuration()", lcm.output
            )

    def test_216_cert_operations_log_config_applied_to_logger(self):
        """Test that cert_operations_log configuration is applied to CertificateLogger."""
        config = configparser.ConfigParser()
        config.add_section("Certificate")
        config.set("Certificate", "cert_operations_log", "JSON")
        with patch(
            "acme2certifier.acme_srv.certificate.load_config", return_value=config
        ):
            # Before loading configuration, CertificateLogger should have None
            self.assertIsNone(self.cert.certificate_logger.cert_operations_log)
            # After loading configuration, CertificateLogger should have the config value
            with self.assertLogs("test_a2c", level="DEBUG") as log:
                self.cert._load_configuration()
                self.assertEqual(
                    self.cert.certificate_logger.cert_operations_log, "json"
                )
            self.assertIn(
                "DEBUG:test_a2c:Certificate._load_configuration()", log.output
            )

    def test_217_cert_operations_log_with_context_manager(self):
        """Test that cert_operations_log is properly applied when using context manager."""
        config = configparser.ConfigParser()
        config.add_section("Certificate")
        config.set("Certificate", "cert_operations_log", "TEXT")
        with patch(
            "acme2certifier.acme_srv.certificate.load_config", return_value=config
        ):
            # After entering context, config should be loaded and applied
            with self.assertLogs("test_a2c", level="DEBUG") as log:
                self.cert._load_configuration()
                self.assertEqual(self.cert.config.cert_operations_log, "text")
                self.assertEqual(
                    self.cert.certificate_logger.cert_operations_log, "text"
                )
            self.assertIn(
                "DEBUG:test_a2c:Certificate._load_configuration()", log.output
            )

    # Move the new tests after setUp to fix indentation
    def test_218_validate_csr_against_order_profile_logging_and_dryrun(self):
        # Setup: profile present, matches dryrun_profilename
        self.cert.config.dryrun_profilename = "dryrun-profile"
        self.cert.config.dryrun = False
        identifier_dic = {"identifiers": "[]", "profile": "dryrun-profile"}
        with (
            patch.object(
                self.cert, "_get_certificate_info", return_value={"order": "order"}
            ),
            patch.object(
                self.cert.repository, "order_lookup", return_value=identifier_dic
            ),
            patch.object(
                self.cert, "_load_and_validate_identifiers", return_value=[True]
            ),
            self.assertLogs(self.logger, level="DEBUG") as log,
        ):
            self.cert._validate_csr_against_order("cert", "csr")
        # Check both debug log messages
        debug_msgs = [
            m
            for m in log.output
            if "additional profile checks can be implemented here based on profile" in m
        ]
        self.assertTrue(any(debug_msgs))
        dryrun_msgs = [m for m in log.output if "enabling dryrun mode for profile" in m]
        self.assertTrue(any(dryrun_msgs))
        # Check that dryrun was set
        self.assertTrue(self.cert.config.dryrun)

    def test_219_validate_csr_against_order_profile_logging_no_dryrun(self):
        # Setup: profile present, does NOT match dryrun_profilename
        self.cert.config.dryrun_profilename = "dryrun-profile"
        self.cert.config.dryrun = False
        identifier_dic = {"identifiers": "[]", "profile": "other-profile"}
        with (
            patch.object(
                self.cert, "_get_certificate_info", return_value={"order": "order"}
            ),
            patch.object(
                self.cert.repository, "order_lookup", return_value=identifier_dic
            ),
            patch.object(
                self.cert, "_load_and_validate_identifiers", return_value=[True]
            ),
            self.assertLogs(self.logger, level="DEBUG") as log,
        ):
            self.cert._validate_csr_against_order("cert", "csr")
        # Check debug log for profile check
        debug_msgs = [
            m
            for m in log.output
            if "additional profile checks can be implemented here based on profile" in m
        ]
        self.assertTrue(any(debug_msgs))
        # Should NOT enable dryrun
        dryrun_msgs = [m for m in log.output if "enabling dryrun mode for profile" in m]
        self.assertFalse(any(dryrun_msgs))
        self.assertFalse(self.cert.config.dryrun)

    def test_220_process_certificate_enrollment_request_dryrun(self):
        # Setup: dryrun enabled
        self.cert.config.dryrun = True
        self.cert.err_msg_dic["unauthorized"] = "unauthorized"
        # Patch dependencies so validation passes
        from acme2certifier.acme_srv.helpers.global_variables import (
            DRYRUN_ENROLLMENT_SKIPPED_DETAIL,
        )

        with (
            patch.object(self.cert, "_validate_input_parameters", return_value=None),
            patch.object(self.cert, "_validate_csr_against_order", return_value=True),
            self.assertLogs(self.logger, level="INFO") as log,
        ):
            result = self.cert.process_certificate_enrollment_request(
                "cert", "csr", "order"
            )
        self.assertIn(
            "Dry run mode enabled - skipping enrollment and certificate issuance",
            " ".join(log.output),
        )
        self.assertEqual(
            result,
            (
                "unauthorized",
                DRYRUN_ENROLLMENT_SKIPPED_DETAIL,
            ),
        )

    def test_221_process_certificate_revocation_ca_non_200(self):
        """CA revoke non-200 must ERROR with account correlation."""
        payload = {"certificate": "cert"}
        with (
            patch.object(
                self.cert,
                "_validate_revocation_request",
                return_value=(200, "unspecified"),
            ),
            patch.object(self.cert, "cahandler") as mock_cahandler,
            self.assertLogs(self.cert.logger, level="ERROR") as log,
        ):
            mock_ca = MagicMock()
            mock_ca.revoke.return_value = (400, "alreadyRevoked", "gone")
            mock_cahandler.return_value.__enter__.return_value = mock_ca
            result = self.cert._process_certificate_revocation("acc", payload)
            self.assertEqual(result, (400, "serverinternal", "revocation failed"))
        self.assertIn(
            "ERROR:test_a2c:Certificate revoke failed: CA returned code=400 type=alreadyRevoked detail=gone account=acc",
            log.output,
        )

    def test_222_handle_failed_certificate_poll_warning(self):
        """Poll failure must WARNING with CA detail and correlation."""
        with patch.object(self.cert, "_store_certificate_error", return_value=1):
            with self.assertLogs(self.cert.logger, level="WARNING") as log:
                self.cert._handle_failed_certificate_poll(
                    "cert", "ca timeout", "poll-id", "order", False
                )
        self.assertIn(
            "WARNING:test_a2c:Certificate poll failed: ca timeout certificate=cert order=order rejected=False",
            log.output,
        )

    def test_223_lookup_certificate_owner_account_success(self):
        """_lookup_certificate_owner_account returns order__account__name"""
        self.cert.repository.certificate_lookup.return_value = {
            "order__account__name": "owner"
        }
        self.assertEqual(self.cert._lookup_certificate_owner_account("cert1"), "owner")
        self.cert.repository.certificate_lookup.assert_called_once_with(
            "name", "cert1", ["order__account__name"]
        )

    def test_224_lookup_certificate_owner_account_missing(self):
        """_lookup_certificate_owner_account returns None when cert is missing"""
        self.cert.repository.certificate_lookup.return_value = None
        self.assertIsNone(self.cert._lookup_certificate_owner_account("cert1"))

    def test_225_lookup_certificate_owner_account_db_error(self):
        """_lookup_certificate_owner_account logs critical and raises on DB error"""
        from acme2certifier.acme_srv.helpers.resource_ownership import (
            ResourceOwnershipLookupError,
        )

        self.cert.repository.certificate_lookup.side_effect = Exception("fail")
        with self.assertLogs("test_a2c", level="CRITICAL") as lcm:
            with self.assertRaises(ResourceOwnershipLookupError):
                self.cert._lookup_certificate_owner_account("cert1")
        self.assertIn(
            "CRITICAL:test_a2c:Database error: failed to look up certificate owner: fail",
            lcm.output,
        )

    def test_226_check_certificate_ownership_lookup_error(self):
        """_check_certificate_ownership maps lookup errors to 500"""
        from acme2certifier.acme_srv.helpers.resource_ownership import (
            ResourceOwnershipLookupError,
            ownership_lookup_failed,
        )

        with patch.object(
            self.cert,
            "_lookup_certificate_owner_account",
            side_effect=ResourceOwnershipLookupError("db"),
        ):
            self.assertEqual(
                self.cert._check_certificate_ownership("cert1", "acc"),
                ownership_lookup_failed(),
            )

    def test_227_resolve_certificate_ownership_unexpected_error(self):
        """_resolve_certificate_ownership maps unexpected errors to lookup failure"""
        from acme2certifier.acme_srv.helpers.resource_ownership import (
            ownership_lookup_failed,
        )

        with patch.object(
            self.cert,
            "_check_certificate_ownership",
            side_effect=RuntimeError("boom"),
        ):
            with self.assertLogs("test_a2c", level="ERROR") as lcm:
                self.assertEqual(
                    self.cert._resolve_certificate_ownership("cert1", "acc"),
                    ownership_lookup_failed(),
                )
        self.assertIn(
            "ERROR:test_a2c:Error checking certificate ownership: boom",
            lcm.output,
        )

    def test_228_lookup_order_account_name_success(self):
        """_lookup_order_account_name returns account__name when order exists"""
        self.cert.repository.order_lookup.return_value = {"account__name": "acc1"}
        self.assertEqual(self.cert._lookup_order_account_name("order1"), "acc1")
        self.cert.repository.order_lookup.assert_called_once_with(
            "name", "order1", ["account__name"]
        )

    def test_229_lookup_order_account_name_missing(self):
        """_lookup_order_account_name returns None when order is missing"""
        self.cert.repository.order_lookup.return_value = None
        self.assertIsNone(self.cert._lookup_order_account_name("order1"))

    def test_230_lookup_order_account_name_db_error(self):
        """_lookup_order_account_name logs critical and returns None on DB error"""
        self.cert.repository.order_lookup.side_effect = Exception("fail")
        with self.assertLogs("test_a2c", level="CRITICAL") as lcm:
            self.assertIsNone(self.cert._lookup_order_account_name("order1"))
        self.assertIn(
            "CRITICAL:test_a2c:Database error: failed to look up order owner: fail",
            lcm.output,
        )

    def test_231_load_and_validate_identifiers_sans_non_strict(self):
        """Non-strict path uses csr_san_get and checks the CSR names one-way"""
        self.cert.config.tnauthlist_support = False
        self.cert.config.csr_binding_strict = False
        with (
            patch(
                "acme2certifier.acme_srv.certificate.csr_san_get",
                return_value=["DNS:foo.example.com"],
            ) as mock_san,
            patch(
                "acme2certifier.acme_srv.certificate.csr_extra_cn_get",
                return_value=[],
            ),
            patch(
                "acme2certifier.acme_srv.certificate.csr_subject_email_get",
                return_value=[],
            ),
            patch(
                "acme2certifier.acme_srv.certificate.csr_unbound_subject_get",
                return_value=[],
            ),
            patch(
                "acme2certifier.acme_srv.certificate.csr_unbound_content_get",
                return_value=[],
            ),
            patch(
                "acme2certifier.acme_srv.certificate.csr_ca_extensions_get",
                return_value=[],
            ),
            patch(
                "acme2certifier.acme_srv.certificate.csr_bound_names_get",
                return_value={("dns", "foo.example.com")},
            ) as mock_bound,
            patch.object(self.cert, "_csr_extensions_unreadable", return_value=False),
            patch.object(
                self.cert, "_validate_identifiers_against_sans", return_value=[True]
            ) as mock_validate,
        ):
            result = self.cert._load_and_validate_identifiers(
                {"identifiers": '[{"type":"dns","value":"foo.example.com"}]'}, "csr"
            )
        self.assertEqual(result, [True, True])
        mock_san.assert_called_once()
        mock_bound.assert_called_once()
        mock_validate.assert_called_once()

    def test_232_order_identifier_set_skips_incomplete(self):
        """_order_identifier_set skips identifiers missing type or value"""
        result = self.cert._order_identifier_set(
            [
                {"type": "dns"},
                {"value": "example.com"},
                {"type": "dns", "value": "ok.example.com"},
            ]
        )
        self.assertEqual(result, {("dns", "ok.example.com")})

    def test_233_validate_identifiers_against_sans_strict_from_san_list(self):
        """Strict mode with bound_names=None converts san_list"""
        self.cert.config.csr_binding_strict = True
        with patch(
            "acme2certifier.acme_srv.certificate.san_list_to_bound_names",
            return_value={("dns", "foo.example.com")},
        ) as mock_convert:
            result = self.cert._validate_identifiers_against_sans(
                [{"type": "dns", "value": "foo.example.com"}],
                ["DNS:foo.example.com"],
            )
        self.assertEqual(result, [True])
        mock_convert.assert_called_once()

    def test_234_load_certificate_details_response_success(self):
        """_load_certificate_details_response returns caller code on success"""
        with patch.object(
            self.cert,
            "get_certificate_details",
            return_value={"code": 200, "data": "pem"},
        ):
            code, message, detail, response_dic = (
                self.cert._load_certificate_details_response(
                    "http://example.com/cert/1", 200, None, None
                )
            )
        self.assertEqual(code, 200)
        self.assertIsNone(message)
        self.assertIsNone(detail)
        self.assertEqual(response_dic, {"code": 200, "data": "pem"})

    def test_235_resolve_cahandler_eab_csr_bound(self):
        """EAB cahandler_name plus CSR lookups are passed to the registry."""
        bound = MagicMock()
        registry = MagicMock()
        registry.resolve.return_value = bound
        self.cert.cahandler_registry = registry
        self.cert.eab_profiling = True
        eab_handler = MagicMock()
        eab_handler.cahandler_name_get.return_value = "ejbca"
        eab_cls = MagicMock()
        eab_cls.return_value.__enter__.return_value = eab_handler
        self.cert.eab_handler_class = eab_cls
        with (
            patch(
                "acme2certifier.acme_srv.certificate.profile_lookup",
                return_value="long",
            ),
            patch(
                "acme2certifier.acme_srv.certificate.cahandler_lookup",
                return_value="stored",
            ),
        ):
            result = self.cert._resolve_cahandler(csr="csr1")
        self.assertIs(result, bound)
        eab_handler.cahandler_name_get.assert_called_once_with("csr1", revocation=False)
        registry.resolve.assert_called_once_with(
            cahandler_name="ejbca",
            order_profile="long",
            csr="csr1",
            stored_name="stored",
        )

    def test_236_resolve_cahandler_eab_exception(self):
        """EAB lookup failures are logged and resolution continues."""
        bound = MagicMock()
        registry = MagicMock()
        registry.resolve.return_value = bound
        self.cert.cahandler_registry = registry
        self.cert.eab_profiling = True
        eab_cls = MagicMock(side_effect=Exception("eab fail"))
        self.cert.eab_handler_class = eab_cls
        with (
            patch(
                "acme2certifier.acme_srv.certificate.profile_lookup",
                return_value=None,
            ),
            patch(
                "acme2certifier.acme_srv.certificate.cahandler_lookup",
                return_value=None,
            ),
            self.assertLogs("test_a2c", level="WARNING") as lcm,
        ):
            result = self.cert._resolve_cahandler(csr="csr1")
        self.assertIs(result, bound)
        self.assertIn(
            "WARNING:test_a2c:Failed to look up cahandler_name via EAB handler: eab fail",
            lcm.output,
        )

    def test_237_resolve_cahandler_revocation_cert_raw(self):
        """Revocation resolves via stored cert_raw lookup."""
        bound = MagicMock()
        registry = MagicMock()
        registry.resolve.return_value = bound
        self.cert.cahandler_registry = registry
        with (
            patch(
                "acme2certifier.acme_srv.certificate.cahandler_lookup",
                return_value="openssl",
            ) as mock_lookup,
            patch(
                "acme2certifier.acme_srv.certificate.profile_lookup",
                return_value=None,
            ),
        ):
            result = self.cert._resolve_cahandler(cert_raw="certraw", revocation=True)
        self.assertIs(result, bound)
        mock_lookup.assert_called_once_with(self.logger, cert_raw="certraw")
        registry.resolve.assert_called_once_with(
            cahandler_name=None,
            order_profile=None,
            csr=None,
            stored_name="openssl",
        )

    def test_238_resolve_cahandler_order_name(self):
        """Order lookup supplies profile and stored handler name."""
        bound = MagicMock()
        registry = MagicMock()
        registry.resolve.return_value = bound
        self.cert.cahandler_registry = registry
        self.cert.repository.order_lookup.return_value = {
            "profile": "short",
            "cahandler": "openssl",
        }
        result = self.cert._resolve_cahandler(order_name="ord1")
        self.assertIs(result, bound)
        self.cert.repository.order_lookup.assert_called_once_with(
            "name", "ord1", ["profile", "cahandler"]
        )
        registry.resolve.assert_called_once_with(
            cahandler_name=None,
            order_profile="short",
            csr=None,
            stored_name="openssl",
        )

    def test_239_resolve_cahandler_order_lookup_exception(self):
        """Order lookup failures do not resolve the default handler."""
        registry = MagicMock()
        self.cert.cahandler_registry = registry
        self.cert.repository.order_lookup.side_effect = Exception("db fail")
        with self.assertLogs("test_a2c", level="ERROR") as lcm:
            result = self.cert._resolve_cahandler(order_name="ord1")
        self.assertIsNone(result)
        registry.resolve.assert_not_called()
        self.assertIn(
            "ERROR:test_a2c:Failed to load order profile/cahandler for ord1: db fail",
            lcm.output,
        )
        self.assertIn(
            "ERROR:test_a2c:Certificate._resolve_cahandler: handler lookup failed: db fail",
            lcm.output,
        )

    def test_240_resolve_cahandler_unknown_eab_name_returns_none(self):
        """Named EAB handler that does not resolve returns None."""
        registry = MagicMock()
        registry.resolve.return_value = None
        self.cert.cahandler_registry = registry
        self.cert.eab_profiling = True
        eab_handler = MagicMock()
        eab_handler.cahandler_name_get.return_value = "missing"
        eab_cls = MagicMock()
        eab_cls.return_value.__enter__.return_value = eab_handler
        self.cert.eab_handler_class = eab_cls
        with (
            patch(
                "acme2certifier.acme_srv.certificate.profile_lookup",
                return_value=None,
            ),
            patch(
                "acme2certifier.acme_srv.certificate.cahandler_lookup",
                return_value=None,
            ),
        ):
            self.assertIsNone(self.cert._resolve_cahandler(csr="csr1"))

    def test_241_resolve_cahandler_none_falls_back_to_default(self):
        """Unresolved registry without an EAB name uses the default handler."""
        registry = MagicMock()
        registry.resolve.return_value = None
        self.cert.cahandler_registry = registry
        default = MagicMock()
        self.cert.cahandler = default
        with self.assertLogs("test_a2c", level="ERROR") as lcm:
            result = self.cert._resolve_cahandler()
        self.assertIs(result, default)
        self.assertIn(
            "ERROR:test_a2c:Certificate._resolve_cahandler: no handler resolved; using default",
            lcm.output,
        )

    def test_242_persist_order_cahandler_success(self):
        """Persists the resolved handler name on the order in multi-handler mode."""
        registry = MagicMock()
        registry.multi_handler = True
        self.cert.cahandler_registry = registry
        self.cert._persist_order_cahandler("ord1", "openssl")
        self.cert.repository.order_update.assert_called_once_with(
            {"name": "ord1", "cahandler": "openssl"}
        )

    def test_243_persist_order_cahandler_exception(self):
        """Order persist failures are logged as warnings."""
        registry = MagicMock()
        registry.multi_handler = True
        self.cert.cahandler_registry = registry
        self.cert.repository.order_update.side_effect = Exception("db fail")
        with self.assertLogs("test_a2c", level="WARNING") as lcm:
            self.cert._persist_order_cahandler("ord1", "openssl")
        self.assertIn(
            "WARNING:test_a2c:Failed to persist cahandler 'openssl' on order ord1: db fail",
            lcm.output,
        )

    def test_244_process_certificate_enrollment_handler_none(self):
        """Enrollment returns a serverinternal error when no handler resolves."""
        self.cert.config.cert_reusage_timeframe = False
        with patch.object(self.cert, "_resolve_cahandler", return_value=None):
            result = self.cert._process_certificate_enrollment("csr", "ord1")
        self.assertEqual(
            result,
            (self.cert.err_msg_dic["serverinternal"], None, None, None, False),
        )

    def test_245_process_certificate_revocation_handler_none(self):
        """Revocation returns 500 when no handler resolves."""
        with (
            patch.object(
                self.cert, "_validate_revocation_request", return_value=(200, None)
            ),
            patch.object(self.cert, "_resolve_cahandler", return_value=None),
        ):
            code, message, detail = self.cert._process_certificate_revocation(
                "account", {"certificate": "certraw"}
            )
        self.assertEqual(code, 500)
        self.assertEqual(message, self.cert.err_msg_dic["serverinternal"])
        self.assertIsNone(detail)

    def test_246_poll_certificate_status_handler_none(self):
        """Poll returns None when no handler resolves."""
        with (
            patch.object(self.cert, "_validate_input_parameters", return_value=None),
            patch.object(self.cert, "_resolve_cahandler", return_value=None),
        ):
            self.assertIsNone(
                self.cert.poll_certificate_status("cert", "poll", "csr", "order")
            )

    def test_247_persist_order_cahandler_skips_classical(self):
        """Classical mode does not persist cahandler on the order."""
        self.cert.cahandler_registry = None
        self.cert._persist_order_cahandler("ord1", "openssl")
        self.cert.repository.order_update.assert_not_called()

        registry = MagicMock()
        registry.multi_handler = False
        self.cert.cahandler_registry = registry
        self.cert._persist_order_cahandler("ord1", "openssl")
        self.cert.repository.order_update.assert_not_called()

    def test_248_cahandler_hints_from_order_missing(self):
        """Empty order lookup returns no profile or stored handler."""
        self.cert.repository.order_lookup.return_value = None
        self.assertEqual(self.cert._cahandler_hints_from_order("ord1"), (None, None))
        self.cert.repository.order_lookup.assert_called_once_with(
            "name", "ord1", ["profile", "cahandler"]
        )

    def test_249_cert_bundle_rewrite_skipped_on_error(self):
        """existing enrollment error is not rewritten"""
        error, bundle, raw = self.cert._cert_bundle_rewrite("boom", "bundle", "raw")
        self.assertEqual("boom", error)
        self.assertEqual("bundle", bundle)
        self.assertEqual("raw", raw)

    def test_250_cert_bundle_rewrite_skipped_without_bundle(self):
        """no bundle means no rewrite"""
        error, bundle, raw = self.cert._cert_bundle_rewrite(None, None, "raw")
        self.assertIsNone(error)
        self.assertIsNone(bundle)
        self.assertEqual("raw", raw)

    def test_251_cert_bundle_rewrite_success(self):
        """successful skip replaces the stored bundle"""
        from acme2certifier.acme_srv.helpers.cahandler_registry import BoundCAHandler

        factory = BoundCAHandler(
            object,
            "CAhandler",
            "default",
            cert_chain_skip_list=["aa"],
        )
        factory.cert_chain_rewrite = MagicMock(return_value=(None, "rewritten"))
        error, bundle, raw = self.cert._cert_bundle_rewrite(
            None, "bundle", "raw", factory
        )
        factory.cert_chain_rewrite.assert_called_once_with(self.cert.logger, "bundle")
        self.assertIsNone(error)
        self.assertEqual("rewritten", bundle)
        self.assertEqual("raw", raw)

    def test_252_cert_bundle_rewrite_failure_clears_bundle(self):
        """skip-list error on BoundCAHandler discards bundle and raw"""
        from acme2certifier.acme_srv.helpers.cahandler_registry import BoundCAHandler

        factory = BoundCAHandler(
            object,
            "CAhandler",
            "default",
            cert_chain_skip_list=[],
            cert_chain_skip_list_error="Configuration error: skip",
        )
        with self.assertLogs("test_a2c", level="ERROR") as lcm:
            error, bundle, raw = self.cert._cert_bundle_rewrite(
                None, "bundle", "raw", factory
            )
        self.assertEqual("Configuration error: skip", error)
        self.assertIsNone(bundle)
        self.assertIsNone(raw)
        self.assertTrue(
            any("Certificate chain rewrite failed" in line for line in lcm.output)
        )

    def test_253_cert_bundle_rewrite_append_error_clears_bundle(self):
        """append error on BoundCAHandler discards bundle and raw"""
        from acme2certifier.acme_srv.helpers.cahandler_registry import BoundCAHandler

        factory = BoundCAHandler(
            object,
            "CAhandler",
            "default",
            cert_chain_append_error="Configuration error: append",
        )
        with self.assertLogs("test_a2c", level="ERROR") as lcm:
            error, bundle, raw = self.cert._cert_bundle_rewrite(
                None, "bundle", "raw", factory
            )
        self.assertEqual("Configuration error: append", error)
        self.assertIsNone(bundle)
        self.assertIsNone(raw)
        self.assertTrue(
            any("Certificate chain rewrite failed" in line for line in lcm.output)
        )

    def test_254_cert_bundle_rewrite_applies_eab_overlay(self):
        """EAB overlay factory is used for rewrite"""
        from acme2certifier.acme_srv.helpers.cahandler_registry import BoundCAHandler

        factory = BoundCAHandler(object, "CAhandler", "default")
        overlaid = BoundCAHandler(object, "CAhandler", "default")
        overlaid.cert_chain_rewrite = MagicMock(return_value=(None, "overlaid"))
        factory.eab_chain_overlay = MagicMock(return_value=(None, overlaid))
        self.cert.eab_profiling = True
        self.cert.eab_handler_class = MagicMock()
        with patch.object(
            self.cert,
            "_eab_cahandler_profile",
            return_value={"cert_chain_skip_list": ["aa"]},
        ):
            error, bundle, raw = self.cert._cert_bundle_rewrite(
                None, "bundle", "raw", factory, "csr"
            )
        factory.eab_chain_overlay.assert_called_once_with(
            self.cert.logger, {"cert_chain_skip_list": ["aa"]}
        )
        overlaid.cert_chain_rewrite.assert_called_once_with(self.cert.logger, "bundle")
        self.assertIsNone(error)
        self.assertEqual("overlaid", bundle)
        self.assertEqual("raw", raw)

    def test_255_cert_bundle_rewrite_eab_overlay_error(self):
        """invalid EAB overlay fails closed"""
        from acme2certifier.acme_srv.helpers.cahandler_registry import BoundCAHandler

        factory = BoundCAHandler(object, "CAhandler", "default")
        factory.eab_chain_overlay = MagicMock(
            return_value=("Configuration error: skip", factory)
        )
        factory.cert_chain_rewrite = MagicMock()
        self.cert.eab_profiling = True
        self.cert.eab_handler_class = MagicMock()
        with patch.object(
            self.cert,
            "_eab_cahandler_profile",
            return_value={"cert_chain_skip_list": "nope"},
        ):
            with self.assertLogs("test_a2c", level="ERROR") as lcm:
                error, bundle, raw = self.cert._cert_bundle_rewrite(
                    None, "bundle", "raw", factory, "csr"
                )
        self.assertEqual("Configuration error: skip", error)
        self.assertIsNone(bundle)
        self.assertIsNone(raw)
        factory.cert_chain_rewrite.assert_not_called()
        self.assertTrue(
            any("Certificate chain rewrite failed" in line for line in lcm.output)
        )

    def test_256_process_certificate_enrollment_rewrites_bundle(self):
        """enroll path rewrites the handler bundle"""
        mock_ca = MagicMock()
        mock_ca.__enter__.return_value = mock_ca
        mock_ca.enroll.return_value = (None, "bundle", "raw", "poll")
        self.cert.cahandler = MagicMock(return_value=mock_ca)
        self.cert.config.cert_reusage_timeframe = False
        with patch.object(
            self.cert,
            "_cert_bundle_rewrite",
            return_value=(None, "rewritten", "raw"),
        ) as mock_rewrite:
            result = self.cert._process_certificate_enrollment("csr")
        self.assertEqual((None, "rewritten", "raw", "poll", False), result)
        mock_rewrite.assert_called_once_with(
            None, "bundle", "raw", self.cert.cahandler, "csr"
        )

    def test_257_process_certificate_enrollment_reuse_skips_rewrite(self):
        """certificate reuse returns the stored bundle without rewrite"""
        self.cert.config.cert_reusage_timeframe = True
        with (
            patch.object(
                self.cert,
                "_check_certificate_reusability",
                return_value=(None, "bundle", "raw", "poll"),
            ),
            patch.object(self.cert, "_cert_bundle_rewrite") as mock_rewrite,
        ):
            result = self.cert._process_certificate_enrollment("csr")
        self.assertEqual((None, "bundle", "raw", "poll", True), result)
        mock_rewrite.assert_not_called()

    def test_258_poll_certificate_status_rewrites_bundle(self):
        """poll path rewrites a successful bundle"""
        mock_ca = MagicMock()
        mock_ca.poll.return_value = (None, "bundle", "raw", "poll", False)
        factory = MagicMock(return_value=mock_ca)
        factory.return_value.__enter__.return_value = mock_ca
        with (
            patch.object(self.cert, "_validate_input_parameters", return_value=None),
            patch.object(self.cert, "_resolve_cahandler", return_value=factory),
            patch.object(
                self.cert, "_handle_successful_certificate_poll", return_value=1
            ) as mock_ok,
            patch.object(
                self.cert,
                "_cert_bundle_rewrite",
                return_value=(None, "rewritten", "raw"),
            ) as mock_rewrite,
        ):
            result = self.cert.poll_certificate_status("cert", "poll", "csr", "order")
        self.assertEqual(1, result)
        mock_rewrite.assert_called_once_with(None, "bundle", "raw", factory, "csr")
        mock_ok.assert_called_once_with(
            "cert", "rewritten", "raw", "order", "poll", "csr"
        )

    def test_259_poll_certificate_status_rewrite_failure(self):
        """poll rewrite failure is handled as a failed poll"""
        mock_ca = MagicMock()
        mock_ca.poll.return_value = (None, "bundle", "raw", "poll", False)
        factory = MagicMock(return_value=mock_ca)
        factory.return_value.__enter__.return_value = mock_ca
        with (
            patch.object(self.cert, "_validate_input_parameters", return_value=None),
            patch.object(self.cert, "_resolve_cahandler", return_value=factory),
            patch.object(self.cert, "_handle_failed_certificate_poll") as mock_failed,
            patch.object(
                self.cert,
                "_cert_bundle_rewrite",
                return_value=("Configuration error: skip", None, None),
            ),
        ):
            result = self.cert.poll_certificate_status("cert", "poll", "csr", "order")
        self.assertIsNone(result)
        mock_failed.assert_called_once()

    def test_260_eab_cahandler_profile_disabled(self):
        """profiling off skips the EAB lookup"""
        self.cert.eab_profiling = False
        self.cert.eab_handler_class = MagicMock()
        self.assertEqual({}, self.cert._eab_cahandler_profile("csr"))

    def test_261_eab_cahandler_profile_get(self):
        """kid cahandler profile is returned from the EAB handler"""
        handler = MagicMock()
        handler.eab_profile_get.return_value = {"cert_chain_skip_list": ["aa"]}
        eab_cls = MagicMock()
        eab_cls.return_value.__enter__.return_value = handler
        self.cert.eab_profiling = True
        self.cert.eab_handler_class = eab_cls
        self.assertEqual(
            {"cert_chain_skip_list": ["aa"]},
            self.cert._eab_cahandler_profile("csr"),
        )

    def test_262_eab_cahandler_profile_get_none(self):
        """None from eab_profile_get becomes an empty dict"""
        handler = MagicMock()
        handler.eab_profile_get.return_value = None
        eab_cls = MagicMock()
        eab_cls.return_value.__enter__.return_value = handler
        self.cert.eab_profiling = True
        self.cert.eab_handler_class = eab_cls
        self.assertEqual({}, self.cert._eab_cahandler_profile("csr"))

    def test_263_eab_cahandler_profile_without_get(self):
        """handler without eab_profile_get yields an empty dict"""

        class _Handler:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        self.cert.eab_profiling = True
        self.cert.eab_handler_class = MagicMock(return_value=_Handler())
        self.assertEqual({}, self.cert._eab_cahandler_profile("csr"))

    def test_264_eab_cahandler_profile_exception(self):
        """EAB lookup failures are warned and ignored"""
        self.cert.eab_profiling = True
        self.cert.eab_handler_class = MagicMock(side_effect=RuntimeError("eab down"))
        with self.assertLogs("test_a2c", level="WARNING") as lcm:
            self.assertEqual({}, self.cert._eab_cahandler_profile("csr"))
        self.assertIn(
            "WARNING:test_a2c:Failed to look up EAB cahandler profile: eab down",
            lcm.output,
        )

    def test_265_process_certificate_enrollment_order_span(self):
        """enrollment span records the order name"""
        self.cert.config.cert_reusage_timeframe = False
        self.cert.cahandler_registry = None
        mock_ca = MagicMock()
        mock_ca.__enter__.return_value = mock_ca
        mock_ca.enroll.return_value = (None, "cert", "raw", "poll")
        factory = MagicMock(return_value=mock_ca)
        factory.name = "openssl"
        self.cert.cahandler = factory
        with (
            patch.object(self.cert, "_lookup_order_account_name", return_value=None),
            patch("acme2certifier.acme_srv.certificate.span") as mock_span,
        ):
            mock_span.return_value.__enter__.return_value = MagicMock()
            result = self.cert._process_certificate_enrollment(
                "csr", order_name="order-1"
            )
        self.assertEqual((None, "cert", "raw", "poll", False), result)
        ca_calls = [
            call
            for call in mock_span.call_args_list
            if call.args and call.args[0] == "acme.ca_handler.call"
        ]
        self.assertEqual("order-1", ca_calls[0].kwargs["attributes"]["acme.order_name"])

    def test_266_process_certificate_enrollment_request_histogram_cahandler(self):
        """issuance histogram includes cahandler when present on enroll span"""
        with (
            patch.object(self.cert, "_validate_input_parameters", return_value={}),
            patch.object(self.cert, "_validate_csr_against_order", return_value=True),
            patch.object(
                self.cert,
                "_handle_enrollment_thread_execution",
                return_value=(None, "detail"),
            ),
            patch(
                "acme2certifier.acme_srv.certificate.span_attribute",
                return_value="openssl",
            ),
            patch("acme2certifier.acme_srv.certificate.histogram_record") as mock_hist,
        ):
            result = self.cert.process_certificate_enrollment_request("cert", "csr")
        self.assertEqual(result, (None, "detail"))
        mock_hist.assert_called_once()
        attrs = mock_hist.call_args.kwargs["attributes"]
        self.assertEqual(attrs["acme.cahandler"], "openssl")
        self.assertEqual(attrs["acme.outcome"], "success")

    def test_267_enroll_via_cahandler_exception_returns_error(self):
        """enroll() exceptions become (error, None, None, None) for the error path."""
        handler_factory = MagicMock()
        handler_factory.return_value.__enter__.return_value.enroll.side_effect = (
            RuntimeError("ca boom")
        )
        handler_factory.return_value.__exit__.return_value = False
        with (
            patch("acme2certifier.acme_srv.certificate.span") as mock_span,
            patch(
                "acme2certifier.acme_srv.certificate.set_span_outcome"
            ) as mock_outcome,
            patch("acme2certifier.acme_srv.certificate.counter_add") as mock_counter,
            self.assertLogs(self.cert.logger, level="ERROR") as log,
        ):
            mock_span.return_value.__enter__.return_value = MagicMock()
            mock_span.return_value.__exit__.return_value = False
            result = self.cert._enroll_via_cahandler(
                handler_factory, "testhandler", "csr", "order"
            )
        self.assertEqual(result, ("ca boom", None, None, None))
        mock_outcome.assert_called()
        self.assertEqual(mock_outcome.call_args.args[1], "error")
        mock_counter.assert_called()
        self.assertIn("enroll() raised", log.output[0])

    def test_268_process_enrollment_unexpected_exception_invalidates_order(self):
        """Unexpected enrollment exceptions go through _handle_enrollment_error."""
        with (
            patch.object(self.cert, "_execute_pre_enrollment_hooks", return_value=None),
            patch.object(
                self.cert,
                "_process_certificate_enrollment",
                side_effect=RuntimeError("unexpected"),
            ),
            patch.object(
                self.cert,
                "_handle_enrollment_error",
                return_value=(None, "serverinternal", "enrollment failed"),
            ) as mock_handle,
            self.assertLogs(self.cert.logger, level="ERROR") as log,
        ):
            result = self.cert._process_enrollment_and_store_certificate(
                "cert_name", "csr", "order_name"
            )
        self.assertEqual(result, (None, "serverinternal", "enrollment failed"))
        mock_handle.assert_called_once_with(
            "unexpected", None, "order_name", "cert_name"
        )
        self.assertIn("Unexpected error during enrollment", log.output[0])

    def test_269_handle_enrollment_thread_execution_records_failure(self):
        """Thread setup failures also persist error / invalidate order."""
        with (
            patch(
                "acme2certifier.acme_srv.certificate.ThreadWithReturnValue",
                side_effect=Exception("Thread error"),
            ),
            patch.object(
                self.cert,
                "_handle_enrollment_error",
                return_value=(None, "serverinternal", "detail"),
            ) as mock_handle,
        ):
            result = self.cert._handle_enrollment_thread_execution(
                "cert_name", "csr", "order"
            )
        self.assertEqual(result[0], "serverinternal")
        mock_handle.assert_called_once_with("Thread error", None, "order", "cert_name")

    def test_270_handle_enrollment_thread_store_failure_logs_critical(self):
        """Nested store failure while recording thread error is CRITICAL."""
        with (
            patch(
                "acme2certifier.acme_srv.certificate.ThreadWithReturnValue",
                side_effect=Exception("Thread error"),
            ),
            patch.object(
                self.cert,
                "_handle_enrollment_error",
                side_effect=Exception("store fail"),
            ),
            self.assertLogs("test_a2c", level="INFO") as lcm,
        ):
            result = self.cert._handle_enrollment_thread_execution(
                "cert_name", "csr", "order"
            )
        self.assertEqual(result[0], self.cert.err_msg_dic["serverinternal"])
        self.assertEqual(result[1], "Enrollment thread execution failed")
        self.assertTrue(
            any(
                "failed to record enrollment thread failure: store fail" in line
                for line in lcm.output
                if line.startswith("CRITICAL:")
            )
        )

    @patch(
        "acme2certifier.acme_srv.certificate.cert_san_get",
        return_value=["DNS:a.example.com", "DNS:b.example.com"],
    )
    @patch(
        "acme2certifier.acme_srv.certificate.csr_san_get",
        return_value=["DNS:a.example.com", "DNS:b.example.com"],
    )
    def test_271_missing_csr_sans_all_present(self, mock_csr_san, mock_cert_san):
        """CSR SANs fully covered by issued certificate."""
        self.assertEqual(self.cert._missing_csr_sans("csr", "cert"), [])

    @patch(
        "acme2certifier.acme_srv.certificate.cert_san_get",
        return_value=["DNS:a.example.com"],
    )
    @patch(
        "acme2certifier.acme_srv.certificate.csr_san_get",
        return_value=["DNS:a.example.com", "DNS:b.example.com"],
    )
    def test_272_missing_csr_sans_one_missing(self, mock_csr_san, mock_cert_san):
        """One CSR SAN absent from issued certificate."""
        self.assertEqual(
            self.cert._missing_csr_sans("csr", "cert"),
            ["dns:b.example.com"],
        )

    @patch("acme2certifier.acme_srv.certificate.cert_san_get", return_value=[])
    @patch("acme2certifier.acme_srv.certificate.csr_san_get", return_value=[])
    def test_273_missing_csr_sans_empty_csr(self, mock_csr_san, mock_cert_san):
        """CN-only CSR with no SANs needs no coverage check."""
        self.assertEqual(self.cert._missing_csr_sans("csr", "cert"), [])

    @patch(
        "acme2certifier.acme_srv.certificate.cert_san_get",
        return_value=["DNS:A.EXAMPLE.COM"],
    )
    @patch(
        "acme2certifier.acme_srv.certificate.csr_san_get",
        return_value=["dns:a.example.com"],
    )
    def test_274_missing_csr_sans_case_insensitive(self, mock_csr_san, mock_cert_san):
        """SAN comparison is case-insensitive."""
        self.assertEqual(self.cert._missing_csr_sans("csr", "cert"), [])

    @patch(
        "acme2certifier.acme_srv.certificate.csr_san_get",
        side_effect=Exception("parse fail"),
    )
    def test_275_missing_csr_sans_parse_error(self, mock_csr_san):
        """Parse failures return no missing SANs and log a warning."""
        with self.assertLogs("test_a2c", level="WARNING") as lcm:
            self.assertEqual(self.cert._missing_csr_sans("csr", "cert"), [])
        self.assertTrue(
            any(
                "Could not compare CSR SANs against issued certificate" in line
                for line in lcm.output
            )
        )

    @patch("acme2certifier.acme_srv.certificate.cert_san_get", return_value=[])
    @patch(
        "acme2certifier.acme_srv.certificate.csr_san_get",
        return_value=["DNS:a.example.com"],
    )
    def test_276_missing_csr_sans_pem_uses_recode_false(
        self, mock_csr_san, mock_cert_san
    ):
        """PEM from enrollment must be parsed without base64url recode."""
        pem = "-----BEGIN CERTIFICATE-----\nleaf\n-----END CERTIFICATE-----\n"
        self.assertEqual(
            self.cert._missing_csr_sans("csr", pem),
            ["dns:a.example.com"],
        )
        mock_cert_san.assert_called_once_with(self.cert.logger, pem, recode=False)

    @patch(
        "acme2certifier.acme_srv.certificate.cert_san_get",
        return_value=["DNS:a.example.com"],
    )
    @patch(
        "acme2certifier.acme_srv.certificate.csr_san_get",
        return_value=["DNS:a.example.com", "DNS:b.example.com"],
    )
    def test_277_check_issued_certificate_sans_log_only(
        self, mock_csr_san, mock_cert_san
    ):
        """Default mode logs missing SANs but still allows delivery."""
        self.cert.config.cert_san_check_strict = False
        with self.assertLogs("test_a2c", level="ERROR") as lcm:
            self.assertIsNone(self.cert._check_issued_certificate_sans("csr", "cert"))
        self.assertIn(
            "ERROR:test_a2c:Issued certificate missing CSR SANs: ['dns:b.example.com']",
            lcm.output,
        )

    @patch(
        "acme2certifier.acme_srv.certificate.cert_san_get",
        return_value=["DNS:a.example.com"],
    )
    @patch(
        "acme2certifier.acme_srv.certificate.csr_san_get",
        return_value=["DNS:a.example.com", "DNS:b.example.com"],
    )
    def test_278_check_issued_certificate_sans_strict(
        self, mock_csr_san, mock_cert_san
    ):
        """Strict mode returns an enrollment error string including missing SANs."""
        self.cert.config.cert_san_check_strict = True
        with self.assertLogs("test_a2c", level="ERROR") as lcm:
            self.assertEqual(
                self.cert._check_issued_certificate_sans("csr", "cert"),
                "Issued certificate missing CSR SANs: ['dns:b.example.com']",
            )
        self.assertIn(
            "ERROR:test_a2c:Issued certificate missing CSR SANs: ['dns:b.example.com']",
            lcm.output,
        )

    def test_279_process_enrollment_san_mismatch_log_only(self):
        """Enrollment still stores the certificate when SAN check is non-strict."""
        self.cert.config.cert_san_check_strict = False
        with (
            patch.object(self.cert, "_execute_pre_enrollment_hooks", return_value=None),
            patch.object(
                self.cert,
                "_process_certificate_enrollment",
                return_value=(None, "cert", "raw", "poll", False),
            ),
            patch.object(
                self.cert,
                "_check_issued_certificate_sans",
                return_value=None,
            ) as mock_check,
            patch.object(
                self.cert,
                "_store_certificate_and_update_order",
                return_value=("result", None),
            ) as mock_store,
            patch.object(
                self.cert, "_execute_post_enrollment_hooks", return_value=None
            ),
        ):
            result = self.cert._process_enrollment_and_store_certificate(
                "cert_name", "csr", "order_name"
            )
            self.assertEqual(result, ("result", None, None))
            mock_check.assert_called_once_with("csr", "cert")
            mock_store.assert_called_once()

    def test_280_process_enrollment_san_mismatch_strict(self):
        """Strict SAN mismatch refuses storage and uses enrollment error path."""
        self.cert.config.cert_san_check_strict = True
        missing_detail = "Issued certificate missing CSR SANs: ['dns:b.example.com']"
        with (
            patch.object(self.cert, "_execute_pre_enrollment_hooks", return_value=None),
            patch.object(
                self.cert,
                "_process_certificate_enrollment",
                return_value=(None, "cert", "raw", "poll", False),
            ),
            patch.object(
                self.cert,
                "_check_issued_certificate_sans",
                return_value=missing_detail,
            ),
            patch.object(
                self.cert,
                "_store_certificate_and_update_order",
            ) as mock_store,
            patch.object(
                self.cert,
                "_handle_enrollment_error",
                return_value=(None, "serverinternal", missing_detail),
            ) as mock_handle,
            patch.object(self.cert, "_execute_post_enrollment_hooks") as mock_post,
        ):
            result = self.cert._process_enrollment_and_store_certificate(
                "cert_name", "csr", "order_name"
            )
            self.assertEqual(result, (None, "serverinternal", missing_detail))
            mock_store.assert_not_called()
            mock_handle.assert_called_once_with(
                missing_detail,
                None,
                "order_name",
                "cert_name",
            )
            mock_post.assert_not_called()

    def test_281_poll_certificate_san_mismatch_log_only(self):
        """Poll still stores the certificate when SAN check is non-strict."""
        self.cert.config.cert_san_check_strict = False
        with (
            patch.object(self.cert, "_validate_input_parameters", return_value=None),
            patch.object(self.cert, "cahandler") as mock_cahandler,
            patch.object(
                self.cert, "_check_issued_certificate_sans", return_value=None
            ) as mock_check,
            patch.object(
                self.cert, "_handle_successful_certificate_poll", return_value=123
            ) as mock_success,
            patch.object(self.cert, "_handle_failed_certificate_poll") as mock_failed,
        ):
            mock_ca = MagicMock()
            mock_ca.poll.return_value = (None, "cert", "raw", "poll", False)
            mock_cahandler.return_value.__enter__.return_value = mock_ca
            result = self.cert.poll_certificate_status("cert", "poll", "csr", "order")
            self.assertEqual(result, 123)
            mock_check.assert_called_once_with("csr", "cert")
            mock_success.assert_called_once()
            mock_failed.assert_not_called()

    def test_282_poll_certificate_san_mismatch_strict(self):
        """Strict SAN mismatch on poll rejects and does not store."""
        self.cert.config.cert_san_check_strict = True
        missing_detail = "Issued certificate missing CSR SANs: ['dns:b.example.com']"
        with (
            patch.object(self.cert, "_validate_input_parameters", return_value=None),
            patch.object(self.cert, "cahandler") as mock_cahandler,
            patch.object(
                self.cert,
                "_check_issued_certificate_sans",
                return_value=missing_detail,
            ),
            patch.object(
                self.cert, "_handle_successful_certificate_poll"
            ) as mock_success,
            patch.object(self.cert, "_handle_failed_certificate_poll") as mock_failed,
        ):
            mock_ca = MagicMock()
            mock_ca.poll.return_value = (None, "cert", "raw", "poll", False)
            mock_cahandler.return_value.__enter__.return_value = mock_ca
            result = self.cert.poll_certificate_status("cert", "poll", "csr", "order")
            self.assertIsNone(result)
            mock_success.assert_not_called()
            mock_failed.assert_called_once_with(
                "cert",
                missing_detail,
                "poll",
                "order",
                True,
            )

    def test_283_resolve_client_enrollment_error_missing_sans(self):
        """Missing-SAN strict errors are forwarded as client-visible detail."""
        self.cert.err_msg_dic = {"serverinternal": "serverinternal"}
        detail = "Issued certificate missing CSR SANs: ['dns:b.example.com']"
        error, client_detail = self.cert._resolve_client_enrollment_error(detail, None)
        self.assertEqual(error, "serverinternal")
        self.assertEqual(client_detail, detail)

    def test_284_handle_enrollment_error_missing_sans(self):
        """Enrollment error path keeps missing-SAN detail for the client."""
        self.cert.err_msg_dic = {
            "serverinternal": "serverinternal",
            "rejectedidentifier": "rejectedidentifier",
        }
        detail = "Issued certificate missing CSR SANs: ['dns:b.example.com']"
        with (
            patch.object(self.cert, "_update_order_status") as mock_update,
            patch.object(self.cert, "_store_certificate_error") as mock_store,
        ):
            result = self.cert._handle_enrollment_error(detail, None, "order1", "cert1")
            mock_update.assert_called_with({"name": "order1", "status": "invalid"})
            mock_store.assert_called_with("cert1", detail, None)
            self.assertEqual(result, (None, "serverinternal", detail))

    def test_285_load_and_validate_identifiers_unbound_content(self):
        """CSR attributes or extensions outside of binding fail the identifier check"""
        self.cert.config.tnauthlist_support = True
        for identifiers, tnauthlist in (
            ('[{"type": "dns", "value": "foo.example.com"}]', False),
            ('[{"type": "tnauthlist", "value": "foo"}]', True),
        ):
            with (
                patch(
                    "acme2certifier.acme_srv.certificate.csr_extra_cn_get",
                    return_value=[],
                ),
                patch(
                    "acme2certifier.acme_srv.certificate.csr_subject_email_get",
                    return_value=[],
                ),
                patch(
                    "acme2certifier.acme_srv.certificate.csr_unbound_subject_get",
                    return_value=[],
                ),
                patch(
                    "acme2certifier.acme_srv.certificate.csr_unbound_content_get",
                    return_value=["extension:1.3.6.1.4.1.311.25.2"],
                ) as mock_unbound,
                patch.object(
                    self.cert, "_csr_extensions_unreadable", return_value=False
                ),
                patch.object(
                    self.cert, "_validate_identifiers_against_tnauthlist"
                ) as mock_tnauthlist,
                patch.object(
                    self.cert, "_validate_identifiers_against_sans"
                ) as mock_sans,
            ):
                with self.assertLogs(self.cert.logger, level="WARNING") as lcm:
                    result = self.cert._load_and_validate_identifiers(
                        {"identifiers": identifiers}, "csr"
                    )
                self.assertEqual(result, [False])
                mock_unbound.assert_called_once_with(
                    self.cert.logger, "csr", tnauthlist=tnauthlist
                )
                mock_tnauthlist.assert_not_called()
                mock_sans.assert_not_called()
            self.assertIn(
                "WARNING:test_a2c:CSR contains attributes or extensions not covered by ACME binding: ['extension:1.3.6.1.4.1.311.25.2']",
                lcm.output,
            )

    def test_286_csr_content_unbound_unreadable(self):
        """CSR attributes or extensions which cannot be read are unbound"""
        with patch(
            "acme2certifier.acme_srv.certificate.csr_unbound_content_get",
            side_effect=Exception("fail"),
        ):
            with self.assertLogs(self.cert.logger, level="WARNING") as lcm:
                self.assertTrue(self.cert._csr_content_unbound("csr"))
        self.assertIn(
            "WARNING:test_a2c:Error while reading CSR attributes and extensions: fail",
            lcm.output,
        )
        with patch(
            "acme2certifier.acme_srv.certificate.csr_unbound_content_get",
            return_value=[],
        ):
            self.assertFalse(self.cert._csr_content_unbound("csr"))

    def test_287_csr_names_in_order(self):
        """_csr_names_in_order: a CSR name outside the order is reported"""
        identifiers = [
            {"type": "dns", "value": "foo.example.com"},
            {"type": "dns", "value": "bar.example.com"},
        ]
        with patch(
            "acme2certifier.acme_srv.certificate.csr_bound_names_get",
            return_value={("dns", "foo.example.com")},
        ):
            self.assertTrue(self.cert._csr_names_in_order(identifiers, "csr"))
        with patch(
            "acme2certifier.acme_srv.certificate.csr_bound_names_get",
            return_value={("dns", "foo.example.com"), ("dns", "cn.example.com")},
        ):
            with self.assertLogs("test_a2c", level="WARNING") as lcm:
                self.assertFalse(self.cert._csr_names_in_order(identifiers, "csr"))
        self.assertIn(
            "WARNING:test_a2c:CSR/order identifier mismatch: bound_only={('dns', 'cn.example.com')}",
            lcm.output,
        )

    def test_288_validate_identifiers_against_tnauthlist_skips_name_identifiers(self):
        """Mixed orders match only TNAuthList identifiers against the extension."""
        identifier_dic = {
            "identifiers": (
                '[{"type": "dns", "value": "ok.example"},'
                ' {"type": "tnauthlist", "value": "abc"}]'
            )
        }
        result = self.cert._validate_identifiers_against_tnauthlist(
            identifier_dic, ["abc"]
        )
        self.assertEqual(result, [True])

    def test_289_name_identifiers_filters_tnauthlist(self):
        """Name binding sees dns/ip/email identifiers only."""
        identifiers = [
            {"type": "dns", "value": "ok.example"},
            {"type": "tnauthlist", "value": "abc"},
            {"type": "ip", "value": "192.0.2.10"},
        ]
        self.assertEqual(
            self.cert._name_identifiers(identifiers),
            [
                {"type": "dns", "value": "ok.example"},
                {"type": "ip", "value": "192.0.2.10"},
            ],
        )

    def test_290_csr_name_binding_tnauthlist_only_rejects_names(self):
        """A TNAuthList-only order rejects CSR names."""
        with patch(
            "acme2certifier.acme_srv.certificate.csr_bound_names_get",
            return_value={("dns", "payroll.corp.test")},
        ):
            with self.assertLogs("test_a2c", level="WARNING") as lcm:
                self.assertEqual(
                    self.cert._validate_csr_name_binding([], "csr"), [False]
                )
        self.assertTrue(
            any(
                "CSR names are not covered by the TNAuthList order:" in line
                for line in lcm.output
            )
        )

    def test_291_csr_name_binding_tnauthlist_only_allows_nameless_csr(self):
        """A TNAuthList-only order accepts a CSR without names."""
        with patch(
            "acme2certifier.acme_srv.certificate.csr_bound_names_get",
            return_value=set(),
        ):
            self.assertEqual(self.cert._validate_csr_name_binding([], "csr"), [True])

    def test_292_validate_certificate_authorization_mixed_order(self):
        """Revocation of a mixed order checks TNAuthList and certificate names."""
        self.cert.config.tnauthlist_support = True
        identifier_dic = {
            "identifiers": (
                '[{"type": "dns", "value": "ok.example"},'
                ' {"type": "tnauthlist", "value": "abc"}]'
            )
        }
        with (
            patch.object(
                self.cert,
                "_validate_authorization_tnauthlist",
                return_value=[True],
            ),
            patch.object(
                self.cert,
                "_validate_authorization_sans",
                return_value=[True],
            ) as mock_sans,
        ):
            result = self.cert._validate_certificate_authorization(
                identifier_dic, "cert"
            )
        self.assertEqual(result, [True, True])
        mock_sans.assert_called_once_with(
            [{"type": "dns", "value": "ok.example"}], "cert"
        )

    def test_293_csr_ca_extensions_requested(self):
        """CA or OCSP responder extensions fail the CSR check."""
        with patch(
            "acme2certifier.acme_srv.certificate.csr_ca_extensions_get",
            return_value=["basicConstraints:CA"],
        ):
            with self.assertLogs("test_a2c", level="WARNING") as lcm:
                self.assertTrue(self.cert._csr_ca_extensions_requested("csr"))
        self.assertTrue(
            any(
                "CSR requests extensions not covered by an ACME order:" in line
                for line in lcm.output
            )
        )
        with patch(
            "acme2certifier.acme_srv.certificate.csr_ca_extensions_get",
            return_value=[],
        ):
            self.assertFalse(self.cert._csr_ca_extensions_requested("csr"))

    def test_294_csr_ca_extensions_requested_unreadable(self):
        """CA extensions that cannot be read fail closed."""
        with patch(
            "acme2certifier.acme_srv.certificate.csr_ca_extensions_get",
            side_effect=Exception("fail"),
        ):
            with self.assertLogs("test_a2c", level="WARNING") as lcm:
                self.assertTrue(self.cert._csr_ca_extensions_requested("csr"))
        self.assertTrue(
            any(
                "Error while reading CSR CA extensions: fail" in line
                for line in lcm.output
            )
        )

    def test_295_process_certificate_enrollment_request_refused_invalidates_order(
        self,
    ) -> None:
        """CSR vs order mismatch ends without enrollment and invalidates the order."""
        self.cert.err_msg_dic["badcsr"] = "badcsr"
        with (
            patch.object(self.cert, "_validate_input_parameters", return_value={}),
            patch.object(self.cert, "_validate_csr_against_order", return_value=False),
            patch.object(self.cert, "_handle_enrollment_thread_execution") as mock_enr,
            patch.object(self.cert, "_update_order_status") as mock_update,
        ):
            result = self.cert.process_certificate_enrollment_request(
                "cert", "csr", "order"
            )
        self.assertEqual(result, ("badcsr", "CSR validation failed"))
        mock_enr.assert_not_called()
        mock_update.assert_called_once_with({"name": "order", "status": "invalid"})

    def test_296_process_certificate_enrollment_request_dryrun_invalidates_order(
        self,
    ) -> None:
        """Dry run enrolls nothing, so the order is invalidated as well."""
        self.cert.config.dryrun = True
        self.cert.err_msg_dic["unauthorized"] = "unauthorized"
        with (
            patch.object(self.cert, "_validate_input_parameters", return_value={}),
            patch.object(self.cert, "_validate_csr_against_order", return_value=True),
            patch.object(self.cert, "_update_order_status") as mock_update,
        ):
            result = self.cert.process_certificate_enrollment_request(
                "cert", "csr", "order"
            )
        self.assertEqual(result[0], "unauthorized")
        mock_update.assert_called_once_with({"name": "order", "status": "invalid"})

    def test_297_process_certificate_enrollment_request_started_keeps_order(
        self,
    ) -> None:
        """A started enrollment decides the order status itself, even on error."""
        with (
            patch.object(self.cert, "_validate_input_parameters", return_value={}),
            patch.object(self.cert, "_validate_csr_against_order", return_value=True),
            patch.object(
                self.cert,
                "_handle_enrollment_thread_execution",
                return_value=("serverinternal", "enrollment failed"),
            ),
            patch.object(self.cert, "_update_order_status") as mock_update,
        ):
            result = self.cert.process_certificate_enrollment_request(
                "cert", "csr", "order"
            )
        self.assertEqual(result, ("serverinternal", "enrollment failed"))
        mock_update.assert_not_called()

    def test_298_process_enrollment_and_store_certificate_pre_hook_error_order(
        self,
    ) -> None:
        """A failing pre-hook stops before the CA handler and invalidates the order."""
        with (
            patch.object(
                self.cert,
                "_execute_pre_enrollment_hooks",
                return_value=(None, "pre_hook_error", "hook failed"),
            ),
            patch.object(self.cert, "_process_certificate_enrollment") as mock_enr,
            patch.object(self.cert, "_update_order_status") as mock_update,
        ):
            result = self.cert._process_enrollment_and_store_certificate(
                "cert_name", "csr", "order_name"
            )
        self.assertEqual(result, (None, "pre_hook_error", "hook failed"))
        mock_enr.assert_not_called()
        mock_update.assert_called_once_with({"name": "order_name", "status": "invalid"})

    def test_299_enrollment_binds_certificate_name(self):
        """The certificate name is bound for CSR lookups during enrollment only."""
        from acme2certifier.acme_srv.helpers.config import enrollment_certificate_get

        bound = []

        def _enroll(_csr, _order_name):
            bound.append(enrollment_certificate_get())
            return (None, "cert", "raw", "poll", False)

        with (
            patch.object(self.cert, "_execute_pre_enrollment_hooks", return_value=None),
            patch.object(
                self.cert, "_process_certificate_enrollment", side_effect=_enroll
            ),
            patch.object(
                self.cert,
                "_store_certificate_and_update_order",
                return_value=("result", None),
            ),
            patch.object(self.cert, "_execute_post_enrollment_hooks", return_value=[]),
        ):
            self.cert._process_enrollment_and_store_certificate(
                "cert_name", "csr", "order_name"
            )
        self.assertEqual(["cert_name"], bound)
        self.assertIsNone(enrollment_certificate_get())

    def test_300_poll_binds_certificate_name(self):
        """The certificate name is bound for CSR lookups during a poll only."""
        from acme2certifier.acme_srv.helpers.config import enrollment_certificate_get

        bound = []

        def _poll(_certificate_name, _poll_identifier, _csr):
            bound.append(enrollment_certificate_get())
            return ("error", None, None, "poll", False)

        with (
            patch.object(self.cert, "_validate_input_parameters", return_value=None),
            patch.object(self.cert, "cahandler") as mock_cahandler,
            patch.object(self.cert, "_handle_failed_certificate_poll"),
        ):
            mock_ca = MagicMock()
            mock_ca.poll.side_effect = _poll
            mock_cahandler.return_value.__enter__.return_value = mock_ca
            self.cert.poll_certificate_status("cert_name", "poll", "csr", "order")
        self.assertEqual(["cert_name"], bound)
        self.assertIsNone(enrollment_certificate_get())

    def test_301_resolve_cahandler_eab_kid_lookup_failed(self):
        """The default handler is not used when the eab_kid lookup fails."""
        from acme2certifier.acme_srv.helpers.eab_profile import EabProfileLookupError

        registry = MagicMock()
        self.cert.cahandler_registry = registry
        self.cert.eab_profiling = True
        eab_handler = MagicMock()
        eab_handler.cahandler_name_get.side_effect = EabProfileLookupError(
            "eab_kid lookup failed for csr"
        )
        eab_cls = MagicMock()
        eab_cls.return_value.__enter__.return_value = eab_handler
        eab_cls.return_value.__exit__.return_value = False
        self.cert.eab_handler_class = eab_cls
        with self.assertLogs("test_a2c", level="ERROR") as lcm:
            self.assertIsNone(self.cert._resolve_cahandler(csr="csr1"))
        self.assertIn(
            "ERROR:test_a2c:Certificate._resolve_cahandler: no handler resolved: eab_kid lookup failed for csr",
            lcm.output,
        )
        eab_handler.cahandler_name_get.assert_called_once_with("csr1", revocation=False)
        registry.resolve.assert_not_called()

    def test_302_process_certificate_enrollment_eab_kid_lookup_failed(self):
        """Enrollment stops before any CA handler if the eab_kid is unknown."""
        from acme2certifier.acme_srv.helpers.eab_profile import EabProfileLookupError

        self.cert.config.cert_reusage_timeframe = 0
        self.cert.cahandler_registry = MagicMock()
        self.cert.eab_profiling = True
        eab_handler = MagicMock()
        eab_handler.cahandler_name_get.side_effect = EabProfileLookupError(
            "eab_kid lookup failed for csr"
        )
        eab_cls = MagicMock()
        eab_cls.return_value.__enter__.return_value = eab_handler
        eab_cls.return_value.__exit__.return_value = False
        self.cert.eab_handler_class = eab_cls
        with patch.object(self.cert, "_enroll_via_cahandler") as mock_enroll:
            result = self.cert._process_certificate_enrollment("csr1", "order1")
        self.assertEqual(result, ("serverinternal", None, None, None, False))
        mock_enroll.assert_not_called()
        self.mock_cahandler.assert_not_called()

    def test_303_eab_cahandler_profile_lookup_failed(self):
        """A failed kid lookup is not turned into an empty chain profile."""
        from acme2certifier.acme_srv.helpers.eab_profile import EabProfileLookupError

        handler = MagicMock()
        handler.eab_profile_get.side_effect = EabProfileLookupError(
            "eab_kid lookup failed for csr"
        )
        eab_cls = MagicMock()
        eab_cls.return_value.__enter__.return_value = handler
        self.cert.eab_profiling = True
        self.cert.eab_handler_class = eab_cls
        with self.assertRaises(EabProfileLookupError):
            self.cert._eab_cahandler_profile("csr")

    def test_304_resolve_cahandler_eab_kid_not_in_profile_store(self):
        """A kid without profile entry is not handed to the default handler."""
        from acme2certifier.acme_srv.helpers.eab_profile import EabProfileLookupError

        registry = MagicMock()
        self.cert.cahandler_registry = registry
        self.cert.eab_profiling = True
        eab_handler = MagicMock()
        eab_handler.cahandler_name_get.side_effect = EabProfileLookupError("no entry")
        eab_cls = MagicMock()
        eab_cls.return_value.__enter__.return_value = eab_handler
        eab_cls.return_value.__exit__.return_value = False
        self.cert.eab_handler_class = eab_cls
        with self.assertLogs("test_a2c", level="ERROR") as lcm:
            self.assertIsNone(self.cert._resolve_cahandler(csr="csr1"))
        self.assertIn(
            "ERROR:test_a2c:Certificate._resolve_cahandler: no handler resolved: no entry",
            lcm.output,
        )
        registry.resolve.assert_not_called()

    def test_305_resolve_cahandler_revocation_lookup_exception(self):
        """A failed stored handler lookup does not resolve the default handler."""
        registry = MagicMock()
        self.cert.cahandler_registry = registry
        with (
            patch(
                "acme2certifier.acme_srv.certificate.cahandler_lookup",
                side_effect=Exception("db fail"),
            ),
            self.assertLogs("test_a2c", level="ERROR") as lcm,
        ):
            result = self.cert._resolve_cahandler(cert_raw="certraw", revocation=True)
        self.assertIsNone(result)
        registry.resolve.assert_not_called()
        self.assertIn(
            "ERROR:test_a2c:Certificate._resolve_cahandler: handler lookup failed: db fail",
            lcm.output,
        )

    def test_306_resolve_cahandler_csr_lookup_exception(self):
        """A failed profile lookup does not resolve the default handler."""
        registry = MagicMock()
        self.cert.cahandler_registry = registry
        with (
            patch(
                "acme2certifier.acme_srv.certificate.profile_lookup",
                side_effect=Exception("db fail"),
            ),
            patch(
                "acme2certifier.acme_srv.certificate.cahandler_lookup",
                return_value=None,
            ),
            self.assertLogs("test_a2c", level="ERROR") as lcm,
        ):
            result = self.cert._resolve_cahandler(csr="csr1")
        self.assertIsNone(result)
        registry.resolve.assert_not_called()
        self.assertIn(
            "ERROR:test_a2c:Certificate._resolve_cahandler: handler lookup failed: db fail",
            lcm.output,
        )

    def test_307_resolve_cahandler_revocation_eab_cert_raw_recoded(self):
        """Revocation recodes cert_raw to base64 for the EAB kid lookup only."""
        bound = MagicMock()
        registry = MagicMock()
        registry.resolve.return_value = bound
        self.cert.cahandler_registry = registry
        self.cert.eab_profiling = True
        eab_handler = MagicMock()
        eab_handler.cahandler_name_get.return_value = "ejbca"
        eab_cls = MagicMock()
        eab_cls.return_value.__enter__.return_value = eab_handler
        self.cert.eab_handler_class = eab_cls
        with (
            patch(
                "acme2certifier.acme_srv.certificate.cahandler_lookup",
                return_value=None,
            ) as mock_lookup,
            patch(
                "acme2certifier.acme_srv.certificate.profile_lookup",
                return_value="long",
            ) as mock_profile,
        ):
            result = self.cert._resolve_cahandler(cert_raw="ab-_cd9", revocation=True)
        self.assertIs(result, bound)
        eab_handler.cahandler_name_get.assert_called_once_with(
            "ab+/cd9=", revocation=True
        )
        mock_lookup.assert_called_once_with(self.logger, cert_raw="ab-_cd9")
        mock_profile.assert_called_once_with(self.logger, cert_raw="ab-_cd9")
        registry.resolve.assert_called_once_with(
            cahandler_name="ejbca",
            order_profile="long",
            csr=None,
            stored_name=None,
        )

    def test_308_backfill_order_cahandler_uses_former_handler(self):
        """Empty orders.cahandler is pinned to former_handler in multi-handler mode."""
        registry = MagicMock()
        registry.multi_handler = True
        registry.former_name = "old"
        registry.default_name = "new"
        registry.handlers = {"old": {}, "new": {}}
        self.cert.cahandler_registry = registry
        self.cert.dbstore.orders_cahandler_backfill.return_value = 2
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.cert._backfill_order_cahandler()
        self.cert.dbstore.orders_cahandler_backfill.assert_called_once_with("old")
        self.assertIn(
            "INFO:test_a2c:Backfilled orders.cahandler=old on 2 pre-migration order(s)",
            lcm.output,
        )

    def test_309_backfill_order_cahandler_skips_classical_mode(self):
        """Classical mode does not rewrite orders.cahandler."""
        registry = MagicMock()
        registry.multi_handler = False
        self.cert.cahandler_registry = registry
        self.cert.dbstore.orders_cahandler_backfill.reset_mock()
        self.cert._backfill_order_cahandler()
        self.cert.dbstore.orders_cahandler_backfill.assert_not_called()

    def test_310_process_certificate_revocation_ca_non_200_forward(self):
        """CA revoke non-200 reaches the client if ca_error_details_forward is on."""
        payload = {"certificate": "cert"}
        self.cert.config.ca_error_details_forward = True
        with (
            patch.object(
                self.cert,
                "_validate_revocation_request",
                return_value=(200, "unspecified"),
            ),
            patch.object(self.cert, "cahandler") as mock_cahandler,
        ):
            mock_ca = MagicMock()
            mock_ca.revoke.return_value = (400, "alreadyRevoked", "gone")
            mock_cahandler.return_value.__enter__.return_value = mock_ca
            result = self.cert._process_certificate_revocation("acc", payload)
            self.assertEqual(result, (400, "alreadyRevoked", "gone"))

    def test_311_resolve_client_revocation_error_default(self):
        """Known ACME error type survives, the CA's revocation detail does not."""
        from acme2certifier.acme_srv.helpers.global_variables import (
            REVOCATION_FAILED_DETAIL,
        )

        self.cert.err_msg_dic["alreadyrevoked"] = "alreadyrevoked"
        self.assertEqual(
            ("alreadyrevoked", REVOCATION_FAILED_DETAIL),
            self.cert._resolve_client_revocation_error(
                "cert",
                "alreadyrevoked",
                "HTTPConnectionPool(host='ca.internal')",
            ),
        )

    def test_312_resolve_client_revocation_error_type(self):
        """CA text in the error type is hidden from the client as well."""
        from acme2certifier.acme_srv.helpers.global_variables import (
            REVOCATION_FAILED_DETAIL,
        )

        serverinternal = self.cert.err_msg_dic["serverinternal"]
        for message in ("ca said: no such serial", None):
            self.assertEqual(
                (serverinternal, REVOCATION_FAILED_DETAIL),
                self.cert._resolve_client_revocation_error("cert", message, None),
            )

    def test_313_resolve_client_revocation_error_forward(self):
        """Type and detail of the CA pass through untouched with forwarding on."""
        self.cert.config.ca_error_details_forward = True
        self.assertEqual(
            ("ca type", "ca detail"),
            self.cert._resolve_client_revocation_error("cert", "ca type", "ca detail"),
        )

    def test_314_resolve_client_revocation_error_eab_profile(self):
        """Per-kid ca_error_details_forward from the eab profile beats the config."""
        from acme2certifier.acme_srv.helpers.global_variables import (
            REVOCATION_FAILED_DETAIL,
        )

        handler = MagicMock()
        eab_cls = MagicMock()
        eab_cls.return_value.__enter__.return_value = handler
        self.cert.eab_profiling = True
        self.cert.eab_handler_class = eab_cls
        serverinternal = self.cert.err_msg_dic["serverinternal"]

        handler.eab_profile_get.return_value = {"ca_error_details_forward": "True"}
        self.cert.config.ca_error_details_forward = False
        self.assertEqual(
            (serverinternal, "ca detail"),
            self.cert._resolve_client_revocation_error(
                "ce-_t", serverinternal, "ca detail"
            ),
        )
        handler.eab_profile_get.assert_called_with("ce+/t===", revocation=True)

        handler.eab_profile_get.return_value = {"ca_error_details_forward": False}
        self.cert.config.ca_error_details_forward = True
        self.assertEqual(
            (serverinternal, REVOCATION_FAILED_DETAIL),
            self.cert._resolve_client_revocation_error(
                "ce-_t", serverinternal, "ca detail"
            ),
        )

    def test_315_resolve_client_revocation_error_eab_lookup_failed(self):
        """A failed kid lookup hides CA revocation details."""
        from acme2certifier.acme_srv.helpers.eab_profile import EabProfileLookupError
        from acme2certifier.acme_srv.helpers.global_variables import (
            REVOCATION_FAILED_DETAIL,
        )

        handler = MagicMock()
        handler.eab_profile_get.side_effect = EabProfileLookupError(
            "eab_kid lookup failed for csr"
        )
        eab_cls = MagicMock()
        eab_cls.return_value.__enter__.return_value = handler
        self.cert.eab_profiling = True
        self.cert.eab_handler_class = eab_cls
        self.cert.config.ca_error_details_forward = False
        self.assertEqual(
            (self.cert.err_msg_dic["serverinternal"], REVOCATION_FAILED_DETAIL),
            self.cert._resolve_client_revocation_error("cert", "ca type", "ca detail"),
        )

    def test_316_backfill_order_cahandler_unregistered_handler(self):
        """Backfill stops when the former handler is not registered."""
        registry = MagicMock()
        registry.multi_handler = True
        registry.former_name = "gone"
        registry.default_name = "new"
        registry.handlers = {"new": {}}
        self.cert.cahandler_registry = registry
        self.cert.dbstore.orders_cahandler_backfill.reset_mock()
        with self.assertLogs("test_a2c", level="ERROR") as lcm:
            self.cert._backfill_order_cahandler()
        self.cert.dbstore.orders_cahandler_backfill.assert_not_called()
        self.assertIn(
            "ERROR:test_a2c:Cannot backfill orders.cahandler: handler 'gone' is not registered",
            lcm.output,
        )

    def test_317_backfill_order_cahandler_db_error(self):
        """Backfill logs a database error and returns."""
        registry = MagicMock()
        registry.multi_handler = True
        registry.former_name = "old"
        registry.default_name = "new"
        registry.handlers = {"old": {}, "new": {}}
        self.cert.cahandler_registry = registry
        self.cert.dbstore.orders_cahandler_backfill.side_effect = RuntimeError(
            "db down"
        )
        with self.assertLogs("test_a2c", level="ERROR") as lcm:
            self.cert._backfill_order_cahandler()
        self.assertIn(
            "ERROR:test_a2c:Failed to backfill orders.cahandler: db down",
            lcm.output,
        )

    def test_318_cert_bundle_rewrite_eab_lookup_failed(self):
        """EAB profile lookup failure fails chain rewrite closed."""
        from acme2certifier.acme_srv.helpers.cahandler_registry import BoundCAHandler
        from acme2certifier.acme_srv.helpers.eab_profile import EabProfileLookupError

        factory = BoundCAHandler(object, "CAhandler", "default")
        factory.cert_chain_rewrite = MagicMock()
        self.cert.eab_profiling = True
        self.cert.eab_handler_class = MagicMock()
        with patch.object(
            self.cert,
            "_eab_cahandler_profile",
            side_effect=EabProfileLookupError("kid missing"),
        ):
            with self.assertLogs("test_a2c", level="ERROR") as lcm:
                error, bundle, raw = self.cert._cert_bundle_rewrite(
                    None, "bundle", "raw", factory, "csr"
                )
        self.assertEqual("EAB profile lookup failed", error)
        self.assertIsNone(bundle)
        self.assertIsNone(raw)
        factory.cert_chain_rewrite.assert_not_called()
        self.assertIn(
            "ERROR:test_a2c:Certificate chain rewrite failed: kid missing",
            lcm.output,
        )

    def test_319_validate_identifiers_against_tnauthlist_dns_only(self):
        """A tnauthlist order with only DNS identifiers is rejected."""
        identifier_dic = {"identifiers": '[{"type": "dns", "value": "example.com"}]'}
        result = self.cert._validate_identifiers_against_tnauthlist(
            identifier_dic, ["abc"]
        )
        self.assertEqual(result, [False])

    def test_320_store_certificate_and_update_order_store_failed(self):
        """An issued certificate that was not stored counts as a failed enrollment."""
        self.cert.hooks = MagicMock()
        with patch.object(
            self.cert, "_store_certificate_in_database", return_value=None
        ):
            with self.assertLogs("test_a2c", level="CRITICAL") as lcm:
                result, error = self.cert._store_certificate_and_update_order(
                    "cert", "raw", "poll", "cert_name", "order", "csr"
                )
        self.assertIsNone(result)
        self.assertEqual(error, (None, "serverinternal", "enrollment failed"))
        self.assertIn(
            "CRITICAL:test_a2c:Database error: certificate cert_name of order order got issued but could not be stored: raw",
            lcm.output,
        )
        self.mock_repository.order_update.assert_called_once_with(
            {"name": "order", "status": "invalid"}
        )
        self.mock_repository.certificate_add.assert_called_once_with(
            {"error": "Database error", "name": "cert_name", "poll_identifier": None}
        )
        self.cert.hooks.success_hook.assert_not_called()

    def test_321_process_enrollment_store_failed(self):
        """Finalize reports an error if the issued certificate was not stored."""
        self.cert.config.cert_operations_log = "json"
        self.cert.certificate_logger = MagicMock()
        self.mock_repository.certificate_add.return_value = None
        with (
            patch.object(self.cert, "_execute_pre_enrollment_hooks", return_value=None),
            patch.object(
                self.cert,
                "_process_certificate_enrollment",
                return_value=(None, "cert", "raw", None, False),
            ),
            patch.object(
                self.cert, "_check_issued_certificate_sans", return_value=None
            ),
            patch.object(self.cert, "_execute_post_enrollment_hooks"),
            self.assertLogs("test_a2c", level="CRITICAL"),
        ):
            result = self.cert._process_enrollment_and_store_certificate(
                "cert_name", "csr", "order"
            )
        self.assertEqual(result, (None, "serverinternal", "enrollment failed"))
        self.mock_repository.order_update.assert_called_once_with(
            {"name": "order", "status": "invalid"}
        )
        self.cert.certificate_logger.log_certificate_issuance.assert_not_called()

    def test_322_handle_successful_certificate_poll_store_failed(self):
        """A polled certificate that was not stored does not change the order."""
        with patch.object(
            self.cert, "_store_certificate_in_database", return_value=None
        ):
            with self.assertLogs("test_a2c", level="CRITICAL") as lcm:
                result = self.cert._handle_successful_certificate_poll(
                    "cert_name", "cert", "raw", "order"
                )
        self.assertIsNone(result)
        self.assertIn(
            "CRITICAL:test_a2c:Database error: polled certificate cert_name of order order could not be stored",
            lcm.output,
        )
        self.mock_repository.order_update.assert_not_called()

    def test_323_load_hooks_configuration_load_failed(self):
        """Hooks that are configured but cannot be imported become failing hooks."""
        for option in ("hooks_module", "hooks_file"):
            parser = configparser.ConfigParser()
            parser["Hooks"] = {option: "/does/not/exist/hooks.py"}
            self.cert.hooks = None
            self.cert._load_hooks_configuration(parser)
            self.assertIsInstance(
                self.cert.hooks, self.certificate.HooksUnavailable, option
            )

    def test_324_load_hooks_configuration_not_configured(self):
        """A Hooks section naming neither hooks_module nor hooks_file has no hooks."""
        parser = configparser.ConfigParser()
        parser["Hooks"] = {"ignore_pre_hook_failure": "False"}
        self.cert._load_hooks_configuration(parser)
        self.assertIsNone(self.cert.hooks)

    def test_325_hooks_unavailable_hooks_fail(self):
        """Hooks that failed to load make each of the three hooks fail."""
        self.cert.hooks = self.certificate.HooksUnavailable()
        self.cert.config.ignore_pre_hook_failure = False
        self.cert.config.ignore_post_hook_failure = False
        self.cert.config.ignore_success_hook_failure = False
        self.cert._store_certificate_in_database = MagicMock(return_value=1)
        self.cert._update_order_status = MagicMock()
        self.assertEqual(
            (None, "pre_hook_error", "pre-hook failed"),
            self.cert._execute_pre_enrollment_hooks("cert", "order", "csr"),
        )
        self.assertEqual(
            (None, "post_hook_error", "post-hook failed"),
            self.cert._execute_post_enrollment_hooks("cert", "order", "csr", None),
        )
        with patch(
            "acme2certifier.acme_srv.certificate.cert_dates_get", return_value=(1, 2)
        ):
            _result, error = self.cert._store_certificate_and_update_order(
                "cert", "raw", None, "certname", "order", "csr"
            )
        self.assertEqual((None, "success_hook_error", "success-hook failed"), error)

    def test_326_hooks_unavailable_hooks_fail_ignored(self):
        """The ignore_*_hook_failure options also cover hooks that failed to load."""
        self.cert.hooks = self.certificate.HooksUnavailable()
        self.cert.config.ignore_pre_hook_failure = True
        self.cert.config.ignore_post_hook_failure = True
        self.cert.config.ignore_success_hook_failure = True
        self.cert._store_certificate_in_database = MagicMock(return_value=1)
        self.cert._update_order_status = MagicMock()
        self.assertIsNone(
            self.cert._execute_pre_enrollment_hooks("cert", "order", "csr")
        )
        self.assertIsNone(
            self.cert._execute_post_enrollment_hooks("cert", "order", "csr", None)
        )
        with patch(
            "acme2certifier.acme_srv.certificate.cert_dates_get", return_value=(1, 2)
        ):
            _result, error = self.cert._store_certificate_and_update_order(
                "cert", "raw", None, "certname", "order", "csr"
            )
        self.assertIsNone(error)

    def test_327_process_enrollment_hooks_unavailable(self):
        """The CA handler is never reached when the hooks failed to load."""
        self.cert.hooks = self.certificate.HooksUnavailable()
        self.cert.config.ignore_pre_hook_failure = False
        with patch.object(self.cert, "_process_certificate_enrollment") as mock_enroll:
            result = self.cert._process_enrollment_and_store_certificate(
                "cert1", "csr", "order1"
            )
        self.assertEqual((None, "pre_hook_error", "pre-hook failed"), result)
        mock_enroll.assert_not_called()

    def test_328_store_certificate_and_update_order_valid_after_success_hook(self):
        """No order status is written before success_hook has returned."""
        self.cert.hooks = MagicMock()
        self.cert.config.ignore_success_hook_failure = False
        with (
            patch.object(self.cert, "_store_certificate_in_database", return_value=1),
            patch.object(self.cert, "_update_order_status") as mock_update,
        ):
            self.cert.hooks.success_hook.side_effect = (
                lambda *_args: mock_update.assert_not_called()
            )
            result, error = self.cert._store_certificate_and_update_order(
                "cert", "raw", "poll", "cert_name", "order", "csr"
            )
            self.cert.hooks.success_hook.assert_called_once()
            mock_update.assert_called_once_with({"name": "order", "status": "valid"})
            self.assertEqual(result, 1)
            self.assertIsNone(error)

    def test_329_process_enrollment_success_hook_failure_invalidates_order(self):
        """Enrollment aborted by a failing success_hook ends with an invalid order."""
        self.cert.hooks = MagicMock()
        self.cert.hooks.success_hook.side_effect = Exception("success_hook failed")
        self.cert.config.ignore_success_hook_failure = False
        self.cert.config.cert_operations_log = None
        with (
            patch.object(
                self.cert,
                "_process_certificate_enrollment",
                return_value=(None, "cert", "raw", None, False),
            ),
            patch.object(
                self.cert, "_check_issued_certificate_sans", return_value=None
            ),
            patch.object(self.cert, "_store_certificate_in_database", return_value=1),
            patch.object(self.cert, "_update_order_status") as mock_update,
        ):
            result = self.cert._process_enrollment_and_store_certificate(
                "cert_name", "csr", "order"
            )
            self.assertEqual(
                result, (None, "success_hook_error", "success-hook failed")
            )
            mock_update.assert_called_once_with({"name": "order", "status": "invalid"})
            self.cert.hooks.post_hook.assert_not_called()

    def test_330_csr_subject_unbound(self):
        """Extra subject DN attributes fail the CSR check."""
        with patch(
            "acme2certifier.acme_srv.certificate.csr_unbound_subject_get",
            return_value=["2.5.4.10"],
        ):
            with self.assertLogs("test_a2c", level="WARNING") as lcm:
                self.assertTrue(self.cert._csr_subject_unbound("csr"))
        self.assertTrue(
            any(
                "CSR contains subject attributes not covered by ACME binding:" in line
                for line in lcm.output
            )
        )
        with patch(
            "acme2certifier.acme_srv.certificate.csr_unbound_subject_get",
            return_value=[],
        ):
            self.assertFalse(self.cert._csr_subject_unbound("csr"))

    def test_331_csr_subject_unbound_unreadable(self):
        """Subject attributes that cannot be read fail closed."""
        with patch(
            "acme2certifier.acme_srv.certificate.csr_unbound_subject_get",
            side_effect=Exception("fail"),
        ):
            with self.assertLogs("test_a2c", level="WARNING") as lcm:
                self.assertTrue(self.cert._csr_subject_unbound("csr"))
        self.assertTrue(
            any(
                "Error while reading CSR subject attributes: fail" in line
                for line in lcm.output
            )
        )

    def test_332_csr_subject_unbound_allowed_when_not_strict(self):
        """csr_subject_strict False skips the extra subject-attribute reject."""
        self.cert.config.csr_subject_strict = False
        with patch(
            "acme2certifier.acme_srv.certificate.csr_unbound_subject_get",
            return_value=["2.5.4.10"],
        ) as mock_unbound:
            self.assertFalse(self.cert._csr_subject_unbound("csr"))
        mock_unbound.assert_not_called()

    def test_333_csr_subject_unbound_skipped_for_eab_subject_profile(self):
        """An EAB subject profile skips the extra subject-attribute reject."""
        with (
            patch.object(self.cert, "_eab_subject_profile_active", return_value=True),
            patch(
                "acme2certifier.acme_srv.certificate.csr_unbound_subject_get",
                return_value=["2.5.4.10"],
            ) as mock_unbound,
        ):
            self.assertFalse(self.cert._csr_subject_unbound("csr", "cert1"))
        mock_unbound.assert_not_called()

    def test_334_eab_subject_profile_active(self):
        """The EAB subject skip uses this certificate's kid profile."""
        self.cert.eab_profiling = True
        handler = MagicMock()
        handler.__enter__.return_value = handler
        handler.__exit__.return_value = False
        handler.eab_profile_get.return_value = {
            "subject": {"organizationName": "acme corp"}
        }
        self.cert.eab_handler_class = MagicMock(return_value=handler)
        self.assertTrue(self.cert._eab_subject_profile_active("csr", "cert1"))
        handler.eab_profile_get.assert_called_once_with("csr", revocation=False)

        handler.eab_profile_get.return_value = {"allowed_domainlist": ["example.com"]}
        self.assertFalse(self.cert._eab_subject_profile_active("csr", "cert1"))

        self.cert.eab_profiling = False
        self.assertFalse(self.cert._eab_subject_profile_active("csr", "cert1"))
        self.assertFalse(self.cert._eab_subject_profile_active("csr", None))

    def test_335_eab_subject_profile_lookup_failure_keeps_strict(self):
        """A failed EAB subject-profile lookup keeps the strict subject reject."""
        from acme2certifier.acme_srv.helpers.eab_profile import EabProfileLookupError

        self.cert.eab_profiling = True
        self.cert.eab_handler_class = MagicMock()
        with patch.object(
            self.cert,
            "_eab_cahandler_profile",
            side_effect=EabProfileLookupError("missing kid"),
        ):
            with self.assertLogs("test_a2c", level="WARNING") as lcm:
                self.assertFalse(self.cert._eab_subject_profile_active("csr", "cert1"))
        self.assertTrue(
            any(
                "EAB subject profile lookup failed; keeping strict subject binding:"
                in line
                for line in lcm.output
            )
        )

    def test_336_check_certificate_reusability_revoked(self):
        """No reuse of a certificate flagged as revoked."""
        cert_data = {
            "expire_uts": 9999999999,
            "issue_uts": 1,
            "cert": "cert_value",
            "cert_raw": "raw_value",
            "created_at": 1,
            "id": 44,
            "order__account__name": "acct1",
            "error": "revoked",
        }
        self.cert.repository.search_certificates.return_value = [cert_data]
        self.cert.config.cert_reusage_timeframe = 2
        with patch("acme2certifier.acme_srv.certificate.uts_now", return_value=2):
            _, cert, cert_raw, message = self.cert._check_certificate_reusability(
                "csr", "acct1"
            )
        self.assertIsNone(cert)
        self.assertIsNone(cert_raw)
        self.assertIsNone(message)

    def test_337_check_certificate_reusability_skips_revoked(self):
        """The search continues behind a revoked certificate."""
        revoked = {
            "expire_uts": 9999999999,
            "issue_uts": 2,
            "cert": "revoked_cert",
            "cert_raw": "revoked_raw",
            "created_at": 1,
            "id": 45,
            "order__account__name": "acct1",
            "error": "revoked",
        }
        reusable = {
            "expire_uts": 9999999999,
            "issue_uts": 1,
            "cert": "cert_value",
            "cert_raw": "raw_value",
            "created_at": 1,
            "id": 46,
            "order__account__name": "acct1",
            "error": "poll failed",
        }
        self.cert.repository.search_certificates.return_value = [revoked, reusable]
        self.cert.config.cert_reusage_timeframe = 2
        with patch("acme2certifier.acme_srv.certificate.uts_now", return_value=2):
            _, cert, cert_raw, message = self.cert._check_certificate_reusability(
                "csr", "acct1"
            )
        self.assertEqual(cert, "cert_value")
        self.assertEqual(cert_raw, "raw_value")
        self.assertIn("reused certificate from id: 46", message)

    def test_338_store_certificate_revocation(self):
        """_store_certificate_revocation marks all rows with the certificate"""
        self.cert.repository.search_certificates.return_value = [
            {"name": "cert1"},
            {"name": "cert2"},
        ]
        with patch(
            "acme2certifier.acme_srv.certificate.b64_url_recode",
            return_value="cert_raw",
        ):
            self.cert._store_certificate_revocation("certificate")
        self.cert.repository.search_certificates.assert_called_with(
            "cert_raw", "cert_raw", ("name",)
        )
        self.cert.repository.certificate_add.assert_any_call(
            {"name": "cert1", "error": "revoked"}
        )
        self.cert.repository.certificate_add.assert_any_call(
            {"name": "cert2", "error": "revoked"}
        )
        self.assertEqual(self.cert.repository.certificate_add.call_count, 2)

    def test_339_store_certificate_revocation_not_found(self):
        """_store_certificate_revocation writes nothing if the search returns None"""
        self.cert.repository.search_certificates.return_value = None
        self.cert._store_certificate_revocation("certificate")
        self.cert.repository.certificate_add.assert_not_called()

    def test_340_store_certificate_revocation_db_error(self):
        """_store_certificate_revocation logs a database error and does not raise"""
        self.cert.repository.search_certificates.side_effect = Exception("db error")
        with self.assertLogs(self.cert.logger, level="CRITICAL") as log:
            self.cert._store_certificate_revocation("certificate")
        self.assertIn("failed to store certificate revocation: db error", log.output[0])
        self.cert.repository.certificate_add.assert_not_called()

    def test_341_process_certificate_revocation_stores_revocation(self):
        """Only a revocation confirmed by the CA handler is stored."""
        payload = {"certificate": "cert"}
        with (
            patch.object(
                self.cert,
                "_validate_revocation_request",
                return_value=(200, "unspecified"),
            ),
            patch.object(self.cert, "cahandler") as mock_cahandler,
            patch.object(self.cert, "_store_certificate_revocation") as mock_store,
        ):
            mock_ca = MagicMock()
            mock_cahandler.return_value.__enter__.return_value = mock_ca
            mock_ca.revoke.return_value = (400, "alreadyRevoked", "gone")
            self.cert._process_certificate_revocation("account", payload)
            mock_store.assert_not_called()
            mock_ca.revoke.return_value = (200, None, None)
            result = self.cert._process_certificate_revocation("account", payload)
            self.assertEqual(result, (200, None, None))
            mock_store.assert_called_once_with("cert")

    def test_342_update_certificate_dates_keeps_poll_identifier(self):
        """refreshing the dates leaves the identifier needed for revocation in place"""
        cert = {
            "name": "cert",
            "cert": "cert",
            "cert_raw": "raw",
            "issue_uts": 0,
            "expire_uts": 0,
            "poll_identifier": "poll_identifier",
        }
        with (
            patch(
                "acme2certifier.acme_srv.certificate.cert_dates_get",
                return_value=(1, 2),
            ),
            patch.object(
                self.cert, "_store_certificate_in_database", return_value=1
            ) as mock_store,
        ):
            self.cert._update_certificate_dates(cert)
        mock_store.assert_called_once_with(
            "cert", "cert", "raw", 1, 2, "poll_identifier"
        )

    def test_343_dates_update_reads_poll_identifier(self):
        """dates_update() asks the database for the poll_identifier it writes back"""
        with (
            patch.object(self.cert, "certlist_search", return_value=[]) as mock_search,
            patch.object(self.cert, "_update_certificate_dates") as mock_update,
        ):
            self.cert.dates_update()
        self.assertIn("poll_identifier", mock_search.call_args.kwargs["vlist"])
        mock_update.assert_not_called()

    def test_344_handle_successful_certificate_poll_stores_poll_identifier(self):
        """a polled certificate is stored with the identifier CAhandler.poll() gave"""
        with (
            patch(
                "acme2certifier.acme_srv.certificate.cert_dates_get",
                return_value=(1, 2),
            ),
            patch.object(
                self.cert, "_store_certificate_in_database", return_value=123
            ) as mock_store,
            patch.object(self.cert.repository, "order_update"),
        ):
            result = self.cert._handle_successful_certificate_poll(
                "cert_name", "cert", "raw", "order", "poll_identifier"
            )
        self.assertEqual(123, result)
        mock_store.assert_called_once_with(
            "cert_name", "cert", "raw", 1, 2, "poll_identifier"
        )

    def test_345_log_certificate_issuance_disabled(self):
        """Nothing is logged while cert_operations_log is unset."""
        self.cert.config.cert_operations_log = None
        with patch.object(
            self.cert.certificate_logger, "log_certificate_issuance"
        ) as mock_log:
            self.cert.log_certificate_issuance("cert_name", "raw", "order_name")
            mock_log.assert_not_called()

    def test_346_log_certificate_issuance_enabled(self):
        """With cert_operations_log set the issuance is handed to the logger."""
        self.cert.config.cert_operations_log = "json"
        with patch.object(
            self.cert.certificate_logger, "log_certificate_issuance"
        ) as mock_log:
            self.cert.log_certificate_issuance("cert_name", "raw", "order_name", True)
            mock_log.assert_called_once_with("cert_name", "raw", "order_name", True)

    def test_347_handle_successful_certificate_poll_logs_issuance(self):
        """A polled certificate that was stored is logged as issued."""
        self.cert.config.cert_operations_log = "json"
        with (
            patch.object(self.cert, "_store_certificate_in_database", return_value=123),
            patch.object(self.cert, "run_success_hook", return_value=None),
            patch.object(
                self.cert.certificate_logger, "log_certificate_issuance"
            ) as mock_log,
        ):
            result = self.cert._handle_successful_certificate_poll(
                "cert_name", "cert", "raw", "order_name"
            )
            self.assertEqual(result, 123)
            mock_log.assert_called_once_with("cert_name", "raw", "order_name", False)

    def test_348_handle_successful_certificate_poll_not_stored_no_issuance_log(self):
        """A polled certificate that could not be stored is not logged as issued."""
        self.cert.config.cert_operations_log = "json"
        with (
            patch.object(
                self.cert, "_store_certificate_in_database", return_value=None
            ),
            patch.object(
                self.cert.certificate_logger, "log_certificate_issuance"
            ) as mock_log,
        ):
            result = self.cert._handle_successful_certificate_poll(
                "cert_name", "cert", "raw", "order_name"
            )
            self.assertIsNone(result)
            mock_log.assert_not_called()

    def test_349_handle_successful_certificate_poll_success_hook_failed(self):
        """A failing success_hook invalidates the order and skips the issuance log."""
        self.cert.config.cert_operations_log = "json"
        with (
            patch.object(self.cert, "_store_certificate_in_database", return_value=123),
            patch.object(
                self.cert,
                "run_success_hook",
                return_value=(None, "success_hook_error", "success-hook failed"),
            ),
            patch.object(self.cert, "_update_order_status") as mock_update,
            patch.object(
                self.cert.certificate_logger, "log_certificate_issuance"
            ) as mock_log,
        ):
            result = self.cert._handle_successful_certificate_poll(
                "cert_name", "cert", "raw", "order_name", "poll", "csr"
            )
        self.assertIsNone(result)
        mock_update.assert_called_once_with({"name": "order_name", "status": "invalid"})
        mock_log.assert_not_called()
        self.mock_repository.order_update.assert_not_called()

    def test_350_run_success_hook_failed(self):
        """run_success_hook returns the enroll error tuple when the hook fails."""
        self.cert.hooks = MagicMock()
        self.cert.hooks.success_hook.side_effect = Exception("success_hook failed")
        self.cert.config.ignore_success_hook_failure = False
        error = self.cert.run_success_hook(
            "cert_name", "order", "csr", "cert", "raw", "poll"
        )
        self.assertEqual(error, (None, "success_hook_error", "success-hook failed"))

    def test_351_run_success_hook_failed_ignored(self):
        """ignore_success_hook_failure lets a failing hook return no error."""
        self.cert.hooks = MagicMock()
        self.cert.hooks.success_hook.side_effect = Exception("success_hook failed")
        self.cert.config.ignore_success_hook_failure = True
        self.assertIsNone(
            self.cert.run_success_hook(
                "cert_name", "order", "csr", "cert", "raw", "poll"
            )
        )

    def test_352_eab_subject_profile_generic_lookup_failure_keeps_strict(self):
        """A non-lookup exception from the EAB subject profile keeps the strict reject."""
        self.cert.eab_profiling = True
        self.cert.eab_handler_class = MagicMock()
        with patch.object(
            self.cert,
            "_eab_cahandler_profile",
            side_effect=RuntimeError("handler exploded"),
        ):
            with self.assertLogs("test_a2c", level="WARNING") as lcm:
                self.assertFalse(self.cert._eab_subject_profile_active("csr", "cert1"))
        self.assertTrue(
            any(
                "EAB subject profile lookup failed; keeping strict subject binding:"
                in line
                for line in lcm.output
            )
        )

    def test_353_run_success_hook_success(self):
        """run_success_hook returns no error when the hook succeeds."""
        self.cert.hooks = MagicMock()
        self.cert.hooks.success_hook.return_value = None
        self.assertIsNone(
            self.cert.run_success_hook(
                "cert_name", "order", "csr", "cert", "raw", "poll"
            )
        )
        self.cert.hooks.success_hook.assert_called_once_with(
            "cert_name", "order", "csr", "cert", "raw", "poll"
        )

    def test_354_csr_parser_panic_rejects_enrollment(self):
        panic = type("PanicException", (BaseException,), {"__module__": "pyo3_runtime"})
        self.cert.err_msg_dic["badcsr"] = "badcsr"
        with (
            patch.object(self.cert, "_validate_csr_against_order", side_effect=panic),
            patch.object(self.cert, "_handle_enrollment_thread_execution") as enroll,
            patch.object(self.cert, "_update_order_status") as update,
        ):
            result = self.cert.process_certificate_enrollment_request(
                "cert", "csr", "order"
            )
        self.assertEqual(result, ("badcsr", "CSR validation failed"))
        enroll.assert_not_called()
        update.assert_called_once_with({"name": "order", "status": "invalid"})


if __name__ == "__main__":
    unittest.main()
