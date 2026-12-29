# -*- coding: utf-8 -*-
"""unittest for renewalinfo.py"""

import unittest
from unittest.mock import MagicMock, patch
import os
import sys
import tempfile

# Add the parent directory to sys.path so we can import acme_srv
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from acme2certifier.acme_srv.renewalinfo import (
    Renewalinfo,
    RenewalinfoConfig,
    RenewalinfoRepository,
)
from acme2certifier.acme_srv.helper import duration_to_seconds, uts_to_date_utc
from acme2certifier.acme_srv.helpers.resource_ownership import (
    OWNERSHIP_DENIED_DETAIL,
    UNAUTHORIZED_TYPE,
    ResourceOwnershipLookupError,
)


def _acme_prepare_response(response_dic, status_dic, *args, **kwargs):
    result = dict(response_dic or {})
    result["code"] = status_dic["code"]
    if status_dic.get("code", 200) >= 400:
        result["data"] = {
            "status": status_dic["code"],
            "type": status_dic.get("type"),
            "detail": status_dic.get("detail"),
        }
    result.setdefault("header", {})
    return result


class TestDurationToSeconds(unittest.TestCase):
    """duration_to_seconds coverage used by Renewalinfo config parsing."""

    def test_001_seconds_int(self):
        self.assertEqual(duration_to_seconds(172800), 172800)

    def test_002_seconds_string(self):
        self.assertEqual(duration_to_seconds("90s"), 90)
        self.assertEqual(duration_to_seconds("90"), 90)

    def test_003_units(self):
        self.assertEqual(duration_to_seconds("30m"), 1800)
        self.assertEqual(duration_to_seconds("48h"), 172800)
        self.assertEqual(duration_to_seconds("2d"), 172800)
        self.assertEqual(duration_to_seconds("1w"), 604800)
        self.assertEqual(duration_to_seconds("2D"), 172800)

    def test_004_whitespace(self):
        self.assertEqual(duration_to_seconds(" 3d "), 259200)
        self.assertEqual(duration_to_seconds("48 h"), 172800)

    def test_005_invalid(self):
        for value in (0, -5, "-1d", "0d", "", "foo", "2x", "1.5d", True, False):
            with self.assertRaises(ValueError):
                duration_to_seconds(value)


class TestRenewalinfoConfig(unittest.TestCase):
    def test_006_default_values(self):
        config = RenewalinfoConfig()
        self.assertFalse(config.renewal_force)
        self.assertFalse(config.renewalinfo_disable)
        self.assertEqual(config.renewalthreshold_pctg, 85.0)
        self.assertEqual(config.retry_after_timeout, 86400)
        self.assertIsNone(config.renewal_window_duration)


class TestRenewalinfoRepository(unittest.TestCase):
    def setUp(self):
        self.mock_dbstore = MagicMock()
        self.logger = MagicMock()
        self.repo = RenewalinfoRepository(self.mock_dbstore, self.logger)

    def test_007_get_certificate_by_certid_success(self):
        self.mock_dbstore.certificate_lookup.return_value = {"foo": "bar"}
        result = self.repo.get_certificate_by_certid("abc")
        self.assertEqual(result, {"foo": "bar"})
        self.mock_dbstore.certificate_lookup.assert_called_once_with(
            "renewal_info",
            "abc",
            (
                "id",
                "name",
                "cert",
                "cert_raw",
                "expire_uts",
                "issue_uts",
                "serial",
                "created_at",
                "order__account__name",
                "order__account__eab_kid",
            ),
        )

    def test_008_get_certificate_by_certid_exception(self):
        self.mock_dbstore.certificate_lookup.side_effect = Exception("fail")
        with self.assertRaises(ResourceOwnershipLookupError):
            self.repo.get_certificate_by_certid("abc")

    def test_009_get_certificates_by_serial_success(self):
        self.mock_dbstore.certificates_search.return_value = [{"foo": "bar"}]
        result = self.repo.get_certificates_by_serial("serial")
        self.assertEqual(result, [{"foo": "bar"}])
        self.mock_dbstore.certificates_search.assert_called_once_with(
            "serial",
            "serial",
            operant="is",
            vlist=[
                "id",
                "name",
                "cert",
                "cert_raw",
                "expire_uts",
                "issue_uts",
                "serial",
                "aki",
                "created_at",
                "order__account__name",
                "order__account__eab_kid",
            ],
        )

    def test_010_get_certificates_by_serial_exception(self):
        self.mock_dbstore.certificates_search.side_effect = Exception("fail")
        result = self.repo.get_certificates_by_serial("serial")
        self.assertEqual(result, [])
        self.logger.critical.assert_called()

    def test_011_add_certificate(self):
        self.repo.add_certificate({"foo": "bar"})
        self.mock_dbstore.certificate_add.assert_called_with({"foo": "bar"})

    def test_012_mark_certificate_replaced(self):
        self.mock_dbstore.certificate_replaced_update.return_value = 7
        result = self.repo.mark_certificate_replaced("cert1")
        self.assertEqual(result, 7)
        self.mock_dbstore.certificate_replaced_update.assert_called_once_with("cert1")

    def test_013_get_housekeeping_param(self):
        self.repo.get_housekeeping_param("name")
        self.mock_dbstore.hkparameter_get.assert_called_with("name")

    def test_014_add_housekeeping_param(self):
        self.repo.add_housekeeping_param({"foo": "bar"})
        self.mock_dbstore.hkparameter_add.assert_called_with({"foo": "bar"})


class TestRenewalinfo(unittest.TestCase):
    def setUp(self):
        self.mock_dbstore = MagicMock()
        self.mock_logger = MagicMock()
        self.mock_message = MagicMock()
        self.mock_repository = MagicMock()
        self.mock_config = RenewalinfoConfig(
            renewal_force=True, renewalthreshold_pctg=90.0, retry_after_timeout=1234
        )
        patcher_db = patch(
            "acme2certifier.acme_srv.renewalinfo.DBstore",
            return_value=self.mock_dbstore,
        )
        patcher_msg = patch(
            "acme2certifier.acme_srv.renewalinfo.Message",
            return_value=self.mock_message,
        )
        patcher_err = patch(
            "acme2certifier.acme_srv.renewalinfo.error_dic_get",
            return_value={"malformed": "malf"},
        )
        patcher_repo = patch(
            "acme2certifier.acme_srv.renewalinfo.RenewalinfoRepository",
            return_value=self.mock_repository,
        )
        patcher_certid_hex = patch(
            "acme2certifier.acme_srv.renewalinfo.certid_hex_get",
            return_value=(None, "hex"),
        )
        self.addCleanup(patcher_db.stop)
        self.addCleanup(patcher_msg.stop)
        self.addCleanup(patcher_err.stop)
        self.addCleanup(patcher_repo.stop)
        self.addCleanup(patcher_certid_hex.stop)
        patcher_db.start()
        patcher_msg.start()
        patcher_err.start()
        patcher_repo.start()
        patcher_certid_hex.start()
        self.renewalinfo = Renewalinfo(
            debug=True, srv_name="srv", logger=self.mock_logger
        )
        self.renewalinfo.config = self.mock_config
        self.renewalinfo.repository = self.mock_repository
        self.mock_message.prepare_response.side_effect = _acme_prepare_response

    def test_015_get_housekeeping_triggers_update(self):
        self.mock_repository.get_housekeeping_param.return_value = False
        self.mock_repository.add_housekeeping_param.return_value = True
        self.mock_repository.get_certificate_by_certid.return_value = {
            "expire_uts": 100000,
            "issue_uts": 90000,
        }
        self.mock_repository.get_certificates_by_serial.return_value = []
        with patch(
            "acme2certifier.acme_srv.renewalinfo.string_sanitize", return_value="foo"
        ):
            self.renewalinfo._update_certificate_table_with_serial_and_aki = MagicMock()
            self.renewalinfo._get_renewalinfo_data = MagicMock(
                return_value={"suggestedWindow": {"start": "a", "end": "b"}}
            )
            result = self.renewalinfo.get("/acme/renewal-info/foo")
            self.assertEqual(result["code"], 200)
            self.assertIn("data", result)
            self.renewalinfo._update_certificate_table_with_serial_and_aki.assert_called()
            self.mock_repository.add_housekeeping_param.assert_called_once_with(
                {"name": "cert_aki_serial_update", "value": True}
            )

    def test_016_get_returns_404(self):
        self.mock_repository.get_housekeeping_param.return_value = True
        self.renewalinfo._get_renewalinfo_data = MagicMock(return_value={})
        with patch(
            "acme2certifier.acme_srv.renewalinfo.string_sanitize", return_value="foo"
        ):
            result = self.renewalinfo.get("/acme/renewal-info/foo")
            self.assertEqual(result["code"], 404)
            self.assertEqual(
                result["data"],
                {
                    "status": 404,
                    "type": "malf",
                    "detail": "certificate not found",
                },
            )

    def test_017_get_returns_400_on_exception(self):
        self.mock_repository.get_housekeeping_param.return_value = True
        self.renewalinfo._get_renewalinfo_data = MagicMock(
            side_effect=Exception("fail")
        )
        with patch(
            "acme2certifier.acme_srv.renewalinfo.string_sanitize", return_value="foo"
        ):
            result = self.renewalinfo.get("/acme/renewal-info/foo")
            self.assertEqual(result["code"], 400)
            self.assertEqual(
                result["data"],
                {
                    "status": 400,
                    "type": "malf",
                    "detail": "failed to get renewal information",
                },
            )

    def test_018_update_success(self):
        self.mock_message.check.return_value = (
            200,
            None,
            None,
            None,
            {"certid": "foo", "replaced": True},
            "owner-acct",
        )
        self.mock_repository.get_certificate_by_certid.return_value = {
            "name": "cert1",
            "expire_uts": 100000,
            "issue_uts": 90000,
            "order__account__name": "owner-acct",
        }
        self.mock_repository.mark_certificate_replaced.return_value = True
        with patch(
            "acme2certifier.acme_srv.renewalinfo.certid_hex_get",
            return_value=(None, "hex"),
        ):
            result = self.renewalinfo.update("content")
            self.assertEqual(result["code"], 200)
            self.mock_repository.mark_certificate_replaced.assert_called_once_with(
                "cert1"
            )
            self.mock_repository.add_certificate.assert_not_called()

    def test_019_update_failure(self):
        self.mock_message.check.return_value = (
            200,
            None,
            None,
            None,
            {"certid": "foo", "replaced": True},
            None,
        )
        self.mock_repository.get_certificate_by_certid.return_value = None
        with patch(
            "acme2certifier.acme_srv.renewalinfo.certid_hex_get",
            return_value=(None, "hex"),
        ):
            result = self.renewalinfo.update("content")
            self.assertEqual(result["code"], 400)

    def test_020_update_payload_missing(self):
        self.mock_message.check.return_value = (
            200,
            None,
            None,
            None,
            {"foo": "bar"},
            None,
        )
        with patch(
            "acme2certifier.acme_srv.renewalinfo.certid_hex_get",
            return_value=(None, "hex"),
        ):
            result = self.renewalinfo.update("content")
            self.assertEqual(result["code"], 400)

    def test_021_lookup_certificate_by_renewalinfo_dot(self):
        self.renewalinfo._extract_serial_and_aki_from_string = MagicMock(
            return_value=("serial", "aki")
        )
        self.renewalinfo._lookup_certificate_by_serial_and_aki = MagicMock(
            return_value={"foo": "bar"}
        )
        result = self.renewalinfo._lookup_certificate_by_renewalinfo("serial.aki")
        self.assertEqual(result, {"foo": "bar"})

    def test_022_lookup_certificate_by_renewalinfo_nodot(self):
        with patch(
            "acme2certifier.acme_srv.renewalinfo.certid_hex_get",
            return_value=(None, "hex"),
        ):
            self.renewalinfo._lookup_certificate_by_certid = MagicMock(
                return_value={"foo": "bar"}
            )
            result = self.renewalinfo._lookup_certificate_by_renewalinfo("foo")
            self.assertEqual(result, {"foo": "bar"})

    def test_023_generate_renewalinfo_window_force(self):
        cert_dic = {"expire_uts": 100000, "issue_uts": 90000}
        self.renewalinfo.config.renewal_force = True
        with patch("acme2certifier.acme_srv.renewalinfo.uts_now", return_value=100000):
            result = self.renewalinfo._generate_renewalinfo_window(cert_dic)
            self.assertIn("suggestedWindow", result)

    def test_024_generate_renewalinfo_window_normal(self):
        cert_dic = {"expire_uts": 100000, "issue_uts": 90000}
        self.renewalinfo.config.renewal_force = False
        self.renewalinfo.config.renewalthreshold_pctg = 90.0
        self.renewalinfo.config.renewal_window_duration = None
        result = self.renewalinfo._generate_renewalinfo_window(cert_dic)
        self.assertEqual(result["suggestedWindow"]["start"], uts_to_date_utc(99000))
        self.assertEqual(result["suggestedWindow"]["end"], uts_to_date_utc(100000))

    def test_025_generate_renewalinfo_window_with_duration(self):
        # start=99000, duration=2d → end=min(100000, 99000+172800)=100000 (clamped to expire)
        cert_dic = {"expire_uts": 100000, "issue_uts": 90000}
        self.renewalinfo.config.renewal_force = False
        self.renewalinfo.config.renewalthreshold_pctg = 90.0
        self.renewalinfo.config.renewal_window_duration = 172800
        result = self.renewalinfo._generate_renewalinfo_window(cert_dic)
        self.assertEqual(result["suggestedWindow"]["end"], uts_to_date_utc(100000))

    def test_026_generate_renewalinfo_window_duration_caps_end(self):
        # long-lived cert: start at 85%, duration 2d caps end well before expiry
        issue = 1_000_000
        lifetime = 100 * 86400  # 100 days
        expire = issue + lifetime
        start = issue + int(lifetime * 0.85)
        cert_dic = {"expire_uts": expire, "issue_uts": issue}
        self.renewalinfo.config.renewal_force = False
        self.renewalinfo.config.renewalthreshold_pctg = 85.0
        self.renewalinfo.config.renewal_window_duration = 2 * 86400
        result = self.renewalinfo._generate_renewalinfo_window(cert_dic)
        self.assertEqual(result["suggestedWindow"]["start"], uts_to_date_utc(start))
        self.assertEqual(
            result["suggestedWindow"]["end"], uts_to_date_utc(start + 2 * 86400)
        )

    def test_027_generate_renewalinfo_window_empty(self):
        cert_dic = {}
        result = self.renewalinfo._generate_renewalinfo_window(cert_dic)
        self.assertEqual(result, {})

    def test_028_generate_renewalinfo_window_no_expire_uts(self):
        renewalinfo = self.renewalinfo
        renewalinfo.logger = MagicMock()
        # cert_dic missing 'expire_uts' key
        result = renewalinfo._generate_renewalinfo_window({"foo": "bar"})
        self.assertEqual(result, {})
        # cert_dic with 'expire_uts' as None
        result2 = renewalinfo._generate_renewalinfo_window({"expire_uts": None})
        self.assertEqual(result2, {})
        # cert_dic with 'expire_uts' as 0
        result3 = renewalinfo._generate_renewalinfo_window({"expire_uts": 0})
        self.assertEqual(result3, {})
        # cert_dic with 'expire_uts' present, but 'issue_uts' missing: uts_now() should be called
        with patch(
            "acme2certifier.acme_srv.renewalinfo.uts_now", return_value=12345
        ) as mock_uts_now:
            cert_dic = {"expire_uts": 100000}
            renewalinfo.config.renewal_force = False
            renewalinfo.config.renewalthreshold_pctg = 85.0
            renewalinfo._generate_renewalinfo_window(cert_dic)
            mock_uts_now.assert_called_once()

    def test_029_extract_serial_and_aki_from_string_valid(self):
        # serial and aki contain bytes >= 0x80 (not valid UTF-8)
        aki = "a3b1c2d4e5f60718293a4b5c6d7e8f9011223344"
        serial = "7b00000e4d1f26b303001f5016000000000e4d"
        renewalinfo_string = "o7HC1OX2BxgpOktcbX6PkBEiM0Q.ewAADk0fJrMDAB9QFgAAAAAOTQ"
        result = self.renewalinfo._extract_serial_and_aki_from_string(
            renewalinfo_string
        )
        self.assertEqual(result, (serial, aki))

    def test_030_extract_serial_and_aki_from_string_utf8_decodable_serial(self):
        # all serial bytes < 0x80 decode as UTF-8; must still return hex
        aki = "a3b1c2d4e5f60718293a4b5c6d7e8f9011223344"
        serial = "7b00000e4d1f26330300"
        renewalinfo_string = "o7HC1OX2BxgpOktcbX6PkBEiM0Q.ewAADk0fJjMDAA"
        result = self.renewalinfo._extract_serial_and_aki_from_string(
            renewalinfo_string
        )
        self.assertEqual(result, (serial, aki))

    def test_031_extract_serial_and_aki_from_string_invalid(self):
        result = self.renewalinfo._extract_serial_and_aki_from_string("foo")
        self.assertEqual(result, (None, None))

    def test_032_load_configuration_all_valid(self):
        class DummyConfig:
            def getboolean(self, section, key, fallback=None):
                return True

            def get(self, section, key, fallback=None):
                if key == "renewalthreshold_pctg":
                    return "99.9"
                if key == "retry_after_timeout":
                    return "12345"
                if key == "renewal_window_duration":
                    return "2d"
                return fallback

            def __contains__(self, key):
                return True

            def __getitem__(self, key):
                if key == "CAhandler":
                    return {"handler_file": "/dev/null"}
                raise KeyError(key)

        with patch(
            "acme2certifier.acme_srv.renewalinfo.load_config",
            return_value=DummyConfig(),
        ):
            self.renewalinfo.logger = MagicMock()
            self.renewalinfo.config = RenewalinfoConfig()
            self.renewalinfo._load_configuration()
            self.assertTrue(self.renewalinfo.config.renewal_force)
            self.assertTrue(self.renewalinfo.config.renewalinfo_disable)
            self.assertEqual(self.renewalinfo.config.renewalthreshold_pctg, 99.9)
            self.assertEqual(self.renewalinfo.config.retry_after_timeout, 12345)
            self.assertEqual(self.renewalinfo.config.renewal_window_duration, 172800)

    def test_033_load_configuration_defaults(self):
        class DummyConfig:
            def getboolean(self, section, key, fallback=None):
                return fallback

            def get(self, section, key, fallback=None):
                return fallback

            def __contains__(self, key):
                return True

            def __getitem__(self, key):
                if key == "CAhandler":
                    return {"handler_file": "/dev/null"}
                raise KeyError(key)

        with patch(
            "acme2certifier.acme_srv.renewalinfo.load_config",
            return_value=DummyConfig(),
        ):
            self.renewalinfo.logger = MagicMock()
            self.renewalinfo.config = RenewalinfoConfig()
            self.renewalinfo._load_configuration()
            self.assertFalse(self.renewalinfo.config.renewal_force)
            self.assertFalse(self.renewalinfo.config.renewalinfo_disable)
            self.assertEqual(self.renewalinfo.config.renewalthreshold_pctg, 85.0)
            self.assertEqual(self.renewalinfo.config.retry_after_timeout, 86400)
            self.assertIsNone(self.renewalinfo.config.renewal_window_duration)

    def test_034_load_configuration_renewal_force_error(self):
        class DummyConfig:
            def getboolean(self, section, key, fallback=None):
                raise Exception("failbool")

            def get(self, section, key, fallback=None):
                return fallback

            def __contains__(self, key):
                return True

            def __getitem__(self, key):
                if key == "CAhandler":
                    return {"handler_file": "/dev/null"}
                raise KeyError(key)

        with patch(
            "acme2certifier.acme_srv.renewalinfo.load_config",
            return_value=DummyConfig(),
        ):
            self.renewalinfo.logger = MagicMock()
            self.renewalinfo.config = RenewalinfoConfig()
            self.renewalinfo._load_configuration()
            # Should fallback to default False
            self.assertFalse(self.renewalinfo.config.renewal_force)
            self.assertFalse(self.renewalinfo.config.renewalinfo_disable)

    def test_035_load_configuration_renewalthreshold_pctg_error(self):
        class DummyConfig:
            def getboolean(self, section, key, fallback=None):
                return False

            def get(self, section, key, fallback=None):
                if key == "renewalthreshold_pctg":
                    raise Exception("failpctg")
                return fallback

            def __contains__(self, key):
                return True

            def __getitem__(self, key):
                if key == "CAhandler":
                    return {"handler_file": "/dev/null"}
                raise KeyError(key)

        with patch(
            "acme2certifier.acme_srv.renewalinfo.load_config",
            return_value=DummyConfig(),
        ):
            self.renewalinfo.logger = MagicMock()
            self.renewalinfo.config = RenewalinfoConfig()
            self.renewalinfo._load_configuration()
            self.renewalinfo.logger.error.assert_any_call(
                "renewalthreshold_pctg parsing error: %s", unittest.mock.ANY
            )
            self.assertEqual(self.renewalinfo.config.renewalthreshold_pctg, 85.0)

    def test_036_load_configuration_retry_after_timeout_error(self):
        class DummyConfig:
            def getboolean(self, section, key, fallback=None):
                return False

            def get(self, section, key, fallback=None):
                if key == "renewalthreshold_pctg":
                    return "85.0"
                if key == "retry_after_timeout":
                    raise Exception("failtimeout")
                return fallback

            def __contains__(self, key):
                return True

            def __getitem__(self, key):
                if key == "CAhandler":
                    return {"handler_file": "/dev/null"}
                raise KeyError(key)

        with patch(
            "acme2certifier.acme_srv.renewalinfo.load_config",
            return_value=DummyConfig(),
        ):
            self.renewalinfo.logger = MagicMock()
            self.renewalinfo.config = RenewalinfoConfig()
            self.renewalinfo._load_configuration()
            self.renewalinfo.logger.error.assert_any_call(
                "retry_after_timeout parsing error: %s", unittest.mock.ANY
            )
            self.assertEqual(self.renewalinfo.config.retry_after_timeout, 86400)

    def test_037_load_configuration_renewal_window_duration_error(self):
        class DummyConfig:
            def getboolean(self, section, key, fallback=None):
                return False

            def get(self, section, key, fallback=None):
                if key == "renewalthreshold_pctg":
                    return "85.0"
                if key == "retry_after_timeout":
                    return "86400"
                if key == "renewal_window_duration":
                    return "not-a-duration"
                return fallback

            def __contains__(self, key):
                return True

            def __getitem__(self, key):
                if key == "CAhandler":
                    return {"handler_file": "/dev/null"}
                raise KeyError(key)

        with patch(
            "acme2certifier.acme_srv.renewalinfo.load_config",
            return_value=DummyConfig(),
        ):
            self.renewalinfo.logger = MagicMock()
            self.renewalinfo.config = RenewalinfoConfig()
            self.renewalinfo._load_configuration()
            self.renewalinfo.logger.error.assert_any_call(
                "renewal_window_duration parsing error: %s", unittest.mock.ANY
            )
            self.assertIsNone(self.renewalinfo.config.renewal_window_duration)

    def test_038_get_disabled_returns_404(self):
        self.renewalinfo.config.renewalinfo_disable = True
        result = self.renewalinfo.get("/acme/renewal-info/foo")
        self.assertEqual(result, {"code": 404, "data": {}})

    def test_039_update_disabled_returns_404(self):
        self.renewalinfo.config.renewalinfo_disable = True
        result = self.renewalinfo.update("content")
        self.assertEqual(result, {"code": 404, "data": {}})

    def test_040_exit_does_nothing_and_returns_none(self):
        renewalinfo = self.renewalinfo
        # __exit__ should just return None and not raise
        result = renewalinfo.__exit__(None, None, None)
        self.assertIsNone(result)

    def test_041_context_manager_usage(self):
        # Ensure __enter__ and __exit__ work in a with-statement
        renewalinfo = self.renewalinfo
        with patch.object(renewalinfo, "_load_configuration") as mock_load_config:
            with renewalinfo as ri:
                mock_load_config.assert_called_once()
                self.assertIs(ri, renewalinfo)

    def test_042_update_certificate_table_with_serial_and_aki_success(self):
        renewalinfo = self.renewalinfo
        mock_logger = MagicMock()
        renewalinfo.logger = mock_logger
        renewalinfo.repository = MagicMock()
        renewalinfo.dbstore = MagicMock()
        # Simulate two certs, one valid, one missing cert_raw
        certs = [
            {"cert_raw": b"raw1", "name": "n1", "cert": "c1"},
            {"name": "n2", "cert": "c2"},  # missing cert_raw, should be skipped
        ]
        renewalinfo.dbstore.certificates_search.return_value = certs
        with (
            patch(
                "acme2certifier.acme_srv.renewalinfo.cert_serial_get",
                return_value="serial1",
            ),
            patch(
                "acme2certifier.acme_srv.renewalinfo.cert_aki_get", return_value="aki1"
            ),
        ):
            self.assertTrue(renewalinfo._update_certificate_table_with_serial_and_aki())
        # Only one add_certificate should be called
        renewalinfo.repository.add_certificate.assert_called_once_with(
            {
                "serial": "serial1",
                "aki": "aki1",
                "name": "n1",
                "cert_raw": b"raw1",
                "cert": "c1",
            }
        )
        # Should log start and end
        mock_logger.debug.assert_any_call(
            "Renewalinfo._update_certificate_table_with_serial_and_aki()"
        )
        mock_logger.debug.assert_any_call(
            "Renewalinfo._update_certificate_table_with_serial_and_aki(%s) - done", 1
        )

    def test_043_update_certificate_table_with_serial_and_aki_db_error(self):
        renewalinfo = self.renewalinfo
        mock_logger = MagicMock()
        renewalinfo.logger = mock_logger
        renewalinfo.repository = MagicMock()
        renewalinfo.dbstore = MagicMock()
        renewalinfo.dbstore.certificates_search.side_effect = Exception("dbfail")
        self.assertFalse(renewalinfo._update_certificate_table_with_serial_and_aki())
        # Should log the critical error
        mock_logger.critical.assert_called_with(
            "Database error: failed to retrieve certificate list for renewal info update: %s",
            unittest.mock.ANY,
        )
        # Should log end with 0
        mock_logger.debug.assert_any_call(
            "Renewalinfo._update_certificate_table_with_serial_and_aki(%s) - done", 0
        )
        # No add_certificate calls
        renewalinfo.repository.add_certificate.assert_not_called()

    def test_044_get_compat_success(self):
        renewalinfo = self.renewalinfo
        renewalinfo.logger = MagicMock()
        renewalinfo.repository = MagicMock()
        renewalinfo.err_msg_dic = {"malformed": "malf"}
        renewalinfo.config.retry_after_timeout = 123
        renewalinfo.repository.get_housekeeping_param.return_value = True
        renewalinfo._get_renewalinfo_data = MagicMock(return_value={"foo": "bar"})
        with patch(
            "acme2certifier.acme_srv.renewalinfo.string_sanitize", return_value="foo"
        ):
            result = renewalinfo.get("/acme/renewal-info/foo")
            self.assertEqual(result["code"], 200)
            self.assertIn("data", result)
            self.assertIn("header", result)

    def test_045_get_compat_404(self):
        renewalinfo = self.renewalinfo
        renewalinfo.logger = MagicMock()
        renewalinfo.repository = MagicMock()
        renewalinfo.err_msg_dic = {"malformed": "malf"}
        renewalinfo.repository.get_housekeeping_param.return_value = True
        renewalinfo._get_renewalinfo_data = MagicMock(return_value={})
        with patch(
            "acme2certifier.acme_srv.renewalinfo.string_sanitize", return_value="foo"
        ):
            result = renewalinfo.get("/acme/renewal-info/foo")
            self.assertEqual(result["code"], 404)
            self.assertEqual(
                result["data"],
                {
                    "status": 404,
                    "type": "malf",
                    "detail": "certificate not found",
                },
            )

    def test_046_get_compat_400(self):
        renewalinfo = self.renewalinfo
        renewalinfo.logger = MagicMock()
        renewalinfo.repository = MagicMock()
        renewalinfo.err_msg_dic = {"malformed": "malf"}
        renewalinfo.repository.get_housekeeping_param.return_value = True
        renewalinfo._get_renewalinfo_data = MagicMock(side_effect=Exception("fail"))
        with patch(
            "acme2certifier.acme_srv.renewalinfo.string_sanitize", return_value="foo"
        ):
            result = renewalinfo.get("/acme/renewal-info/foo")
            self.assertEqual(result["code"], 400)
            self.assertEqual(
                result["data"],
                {
                    "status": 400,
                    "type": "malf",
                    "detail": "failed to get renewal information",
                },
            )

    def test_047_update_compat_success(self):
        renewalinfo = self.renewalinfo
        renewalinfo.logger = MagicMock()
        renewalinfo.message = MagicMock()
        renewalinfo.message.prepare_response.side_effect = _acme_prepare_response
        renewalinfo.repository = MagicMock()
        renewalinfo.err_msg_dic = {"malformed": "malf"}
        renewalinfo.message.check.return_value = (
            200,
            None,
            None,
            None,
            {"certid": "foo", "replaced": True},
            "owner",
        )
        renewalinfo._lookup_certificate_by_renewalinfo = MagicMock(
            return_value={
                "name": "cert1",
                "foo": "bar",
                "order__account__name": "owner",
            }
        )
        renewalinfo.repository.mark_certificate_replaced.return_value = True
        result = renewalinfo.update("content")
        self.assertEqual(result["code"], 200)
        renewalinfo.repository.mark_certificate_replaced.assert_called_once_with(
            "cert1"
        )
        renewalinfo.repository.add_certificate.assert_not_called()

    def test_048_update_compat_failure(self):
        renewalinfo = self.renewalinfo
        renewalinfo.logger = MagicMock()
        renewalinfo.message = MagicMock()
        renewalinfo.message.prepare_response.side_effect = _acme_prepare_response
        renewalinfo.repository = MagicMock()
        renewalinfo.err_msg_dic = {"malformed": "malf"}
        renewalinfo.message.check.return_value = (
            200,
            None,
            None,
            None,
            {"certid": "foo", "replaced": True},
            None,
        )
        renewalinfo._lookup_certificate_by_renewalinfo = MagicMock(return_value=None)
        result = renewalinfo.update("content")
        self.assertEqual(result["code"], 400)

    def test_049_update_compat_payload_missing(self):
        renewalinfo = self.renewalinfo
        renewalinfo.logger = MagicMock()
        renewalinfo.message = MagicMock()
        renewalinfo.message.prepare_response.side_effect = _acme_prepare_response
        renewalinfo.repository = MagicMock()
        renewalinfo.err_msg_dic = {"malformed": "malf"}
        renewalinfo.message.check.return_value = (
            200,
            None,
            None,
            None,
            {"foo": "bar"},
            None,
        )
        result = renewalinfo.update("content")
        self.assertEqual(result["code"], 400)

    def test_050_lookup_certificate_by_serial_and_aki_found(self):
        # Setup: cert_list contains a cert with matching aki
        cert = {"aki": "aki123", "foo": "bar"}
        self.renewalinfo.repository.get_certificates_by_serial.return_value = [cert]
        result = self.renewalinfo._lookup_certificate_by_serial_and_aki(
            "serial123", "aki123"
        )
        self.assertEqual(result, cert)
        self.renewalinfo.repository.get_certificates_by_serial.assert_called_once_with(
            "serial123"
        )

    def test_051_lookup_certificate_by_serial_and_aki_leading_zero(self):
        # Setup: first call returns empty, second returns a cert with matching aki
        cert = {"aki": "aki456", "foo": "baz"}
        self.renewalinfo.repository.get_certificates_by_serial.side_effect = [
            [],
            [cert],
        ]
        result = self.renewalinfo._lookup_certificate_by_serial_and_aki(
            "0123", "aki456"
        )
        self.assertEqual(result, cert)
        self.assertEqual(
            self.renewalinfo.repository.get_certificates_by_serial.call_count, 2
        )
        self.renewalinfo.repository.get_certificates_by_serial.assert_any_call("0123")
        self.renewalinfo.repository.get_certificates_by_serial.assert_any_call("123")

    def test_052_lookup_certificate_by_serial_and_aki_not_found(self):
        # Setup: cert_list does not contain a cert with matching aki
        self.renewalinfo.repository.get_certificates_by_serial.return_value = [
            {"aki": "other"}
        ]
        result = self.renewalinfo._lookup_certificate_by_serial_and_aki(
            "serial", "aki999"
        )
        self.assertEqual(result, {})

    def test_053_lookup_certificate_by_serial_and_aki_empty_list(self):
        # Setup: cert_list is empty
        self.renewalinfo.repository.get_certificates_by_serial.return_value = []
        result = self.renewalinfo._lookup_certificate_by_serial_and_aki("serial", "aki")
        self.assertEqual(result, {})

    def test_054_get_renewalinfo_data(self):
        # Setup: _lookup_certificate_by_renewalinfo and _generate_renewalinfo_window are called
        cert_dic = {"expire_uts": 100000, "issue_uts": 90000}
        renewalinfo_dic = {
            "suggestedWindow": {"start": "2025-01-01", "end": "2026-01-01"}
        }
        self.renewalinfo._lookup_certificate_by_renewalinfo = MagicMock(
            return_value=cert_dic
        )
        self.renewalinfo._generate_renewalinfo_window = MagicMock(
            return_value=renewalinfo_dic
        )
        result = self.renewalinfo._get_renewalinfo_data("foo.bar")
        self.renewalinfo._lookup_certificate_by_renewalinfo.assert_called_once_with(
            "foo.bar"
        )
        called_cert, called_config = (
            self.renewalinfo._generate_renewalinfo_window.call_args[0]
        )
        self.assertEqual(called_cert, cert_dic)
        self.assertIsInstance(called_config, RenewalinfoConfig)
        self.assertTrue(called_config.renewal_force)
        self.assertIsNot(called_config, self.renewalinfo.config)
        self.assertEqual(result, renewalinfo_dic)

    def test_055__load_ca_handler_success(self):
        mock_cahandler_class = MagicMock()
        mock_module = MagicMock()
        mock_module.CAhandler = mock_cahandler_class
        mock_registry = MagicMock()
        mock_registry.load.return_value = mock_registry
        mock_registry.default_handler.return_value = None
        with (
            patch(
                "acme2certifier.acme_srv.renewalinfo.CAHandlerRegistry",
                return_value=mock_registry,
            ),
            patch(
                "acme2certifier.acme_srv.renewalinfo.ca_handler_load",
                return_value=mock_module,
            ),
        ):
            self.renewalinfo.cahandler = None
            self.renewalinfo._load_ca_handler(
                {"CAhandler": {"handler_file": "/dev/null"}}
            )
            from acme2certifier.acme_srv.helpers.cahandler_registry import (
                BoundCAHandler,
            )

            self.assertIsInstance(self.renewalinfo.cahandler, BoundCAHandler)
            self.assertIs(self.renewalinfo.cahandler.handler_cls, mock_cahandler_class)

    def test_056__load_ca_handler_failure(self):
        mock_registry = MagicMock()
        mock_registry.load.return_value = mock_registry
        mock_registry.default_handler.return_value = None
        with (
            patch(
                "acme2certifier.acme_srv.renewalinfo.CAHandlerRegistry",
                return_value=mock_registry,
            ),
            patch(
                "acme2certifier.acme_srv.renewalinfo.ca_handler_load", return_value=None
            ),
        ):
            self.renewalinfo.cahandler = None
            self.renewalinfo._load_ca_handler(
                {"CAhandler": {"handler_file": "/dev/null"}}
            )
            self.assertIsNone(self.renewalinfo.cahandler)
            self.mock_logger.critical.assert_called_with("No ca_handler loaded")

    def test_057_get_with_cahandler_lookup(self):
        # Simulate config.renewalinfo_lookup True and cahandler with lookup_renewalinfo
        self.renewalinfo.config.renewalinfo_lookup = True
        self.renewalinfo.config.acme_url = "https://acme.example.com"
        # Create a mock instance for the context manager
        mock_cahandler_instance = MagicMock()
        mock_cahandler_instance.lookup_renewalinfo.return_value = (201, {"foo": "bar"})
        # Create a mock class that returns the instance as context manager
        mock_cahandler_class = MagicMock()
        mock_cahandler_class.return_value.__enter__.return_value = (
            mock_cahandler_instance
        )
        mock_cahandler_class.return_value.__exit__.return_value = None
        self.renewalinfo.cahandler = mock_cahandler_class
        with patch(
            "acme2certifier.acme_srv.renewalinfo.string_sanitize", return_value="foo"
        ):
            result = self.renewalinfo.get("/acme/renewal-info/foo")
            self.assertEqual(result["code"], 201)
            self.assertIn("data", result)
            self.assertEqual(result["data"], {"foo": "bar"})

    def test_058_update_ownership_lookup_error_returns_500(self):
        """update() returns 500 when certificate ownership lookup fails"""
        renewalinfo = self.renewalinfo
        renewalinfo.message = MagicMock()
        renewalinfo.message.prepare_response.side_effect = _acme_prepare_response
        renewalinfo.message.check.return_value = (
            200,
            None,
            None,
            None,
            {"certid": "cid", "replaced": True},
            "owner",
        )
        renewalinfo._lookup_certificate_by_renewalinfo = MagicMock(
            side_effect=ResourceOwnershipLookupError("db")
        )
        result = renewalinfo.update("content")
        self.assertEqual(result["code"], 500)
        self.assertEqual(
            result["data"]["type"], "urn:ietf:params:acme:error:serverInternal"
        )

    def test_059_update_cross_account_returns_403_problem(self):
        """update() returns an ACME unauthorized problem for a foreign certid"""
        self.mock_message.check.return_value = (
            200,
            None,
            None,
            None,
            {"certid": "cid", "replaced": True},
            "attacker",
        )
        self.renewalinfo._lookup_certificate_by_renewalinfo = MagicMock(
            return_value={"name": "cert1", "order__account__name": "victim"}
        )
        result = self.renewalinfo.update("content")
        self.assertEqual(result["code"], 403)
        self.assertEqual(result["data"]["type"], UNAUTHORIZED_TYPE)
        self.assertEqual(result["data"]["detail"], OWNERSHIP_DENIED_DETAIL)
        self.mock_repository.mark_certificate_replaced.assert_not_called()

    def test_060_update_message_check_failure(self):
        """update() returns problem response when message.check fails"""
        self.mock_message.check.return_value = (
            400,
            "urn:ietf:params:acme:error:malformed",
            "bad jws",
            None,
            {},
            None,
        )
        result = self.renewalinfo.update("content")
        self.assertEqual(result["code"], 400)
        self.assertEqual(result["data"]["type"], "urn:ietf:params:acme:error:malformed")

    def test_061_update_missing_certificate_name(self):
        """update() rejects cert lookup without name"""
        self.mock_message.check.return_value = (
            200,
            None,
            None,
            None,
            {"certid": "cid", "replaced": True},
            "owner",
        )
        self.renewalinfo._lookup_certificate_by_renewalinfo = MagicMock(
            return_value={"order__account__name": "owner"}
        )
        result = self.renewalinfo.update("content")
        self.assertEqual(result["code"], 400)
        self.assertEqual(result["data"]["detail"], "certificate name missing")
        self.mock_repository.mark_certificate_replaced.assert_not_called()

    def test_062_update_mark_replaced_failed(self):
        """update() returns problem when mark_certificate_replaced fails"""
        self.mock_message.check.return_value = (
            200,
            None,
            None,
            None,
            {"certid": "cid", "replaced": True},
            "owner",
        )
        self.renewalinfo._lookup_certificate_by_renewalinfo = MagicMock(
            return_value={"name": "cert1", "order__account__name": "owner"}
        )
        self.mock_repository.mark_certificate_replaced.return_value = 0
        result = self.renewalinfo.update("content")
        self.assertEqual(result["code"], 400)
        self.assertEqual(result["data"]["detail"], "certificate update failed")

    def test_063_parse_renewalinfo_string_from_url_path_only(self):
        result = self.renewalinfo._parse_renewalinfo_string_from_url(
            "/acme/renewal-info/foo"
        )
        self.assertEqual(result, "foo")

    def test_064_parse_renewalinfo_string_from_url_scheme_mismatch(self):
        """Reverse proxy: request is http while server_name is https (#381)."""
        self.renewalinfo.server_name = "https://127.0.0.1:8001"
        ident = "42Z0u3BojSxdTg6mSo-bNyKcgpI.AOpUG6fnb-IW4i8A52l4K28"
        result = self.renewalinfo._parse_renewalinfo_string_from_url(
            f"http://127.0.0.1:8001/acme/renewal-info/{ident}"
        )
        self.assertEqual(result, ident)

    def test_065_parse_renewalinfo_string_from_url_query_and_slash(self):
        ident = "42Z0u3BojSxdTg6mSo-bNyKcgpI.AOpUG6fnb-IW4i8A52l4K28"
        result = self.renewalinfo._parse_renewalinfo_string_from_url(
            f"https://acme.example.com/acme/renewal-info/{ident}/?x=1"
        )
        self.assertEqual(result, ident)

    def test_066_parse_renewalinfo_string_from_url_bare_ident(self):
        ident = "42Z0u3BojSxdTg6mSo-bNyKcgpI.AOpUG6fnb-IW4i8A52l4K28"
        result = self.renewalinfo._parse_renewalinfo_string_from_url(ident)
        self.assertEqual(result, ident)

    def test_067_get_cahandler_empty_result_forces_404(self):
        """CA lookup with 2xx and empty body is treated as certificate not found."""
        self.renewalinfo.config.renewalinfo_lookup = True
        self.renewalinfo.config.acme_url = "https://acme.example.com"
        mock_cahandler_instance = MagicMock()
        mock_cahandler_instance.lookup_renewalinfo.return_value = (200, {})
        mock_cahandler_class = MagicMock()
        mock_cahandler_class.return_value.__enter__.return_value = (
            mock_cahandler_instance
        )
        mock_cahandler_class.return_value.__exit__.return_value = None
        self.renewalinfo.cahandler = mock_cahandler_class
        with patch(
            "acme2certifier.acme_srv.renewalinfo.string_sanitize", return_value="foo"
        ):
            result = self.renewalinfo.get("/acme/renewal-info/foo")
        self.assertEqual(result["code"], 404)
        self.assertEqual(result["data"]["detail"], "certificate not found")

    def test_068_load_ca_handler_uses_registry_default(self):
        """Registry default_handler is used when present."""
        bound = MagicMock()
        mock_registry = MagicMock()
        mock_registry.load.return_value = mock_registry
        mock_registry.default_handler.return_value = bound
        with patch(
            "acme2certifier.acme_srv.renewalinfo.CAHandlerRegistry",
            return_value=mock_registry,
        ):
            self.renewalinfo.cahandler = None
            self.renewalinfo._load_ca_handler({})
        self.assertIs(self.renewalinfo.cahandler, bound)

    def _enable_eab(self, profiles):
        """Point Renewalinfo at an in-memory kid profile store."""
        handler = MagicMock()
        instance = MagicMock()
        instance.key_file_load.return_value = profiles
        handler.return_value.__enter__.return_value = instance
        handler.return_value.__exit__.return_value = None
        self.renewalinfo.eab_profiling = True
        self.renewalinfo.eab_handler = handler
        return handler

    def _issued_cert(self, kid="kid-1"):
        return {
            "expire_uts": 100000,
            "issue_uts": 90000,
            "order__account__eab_kid": kid,
        }

    def test_069_eab_renewal_force_true_overrides_global_false(self):
        self.renewalinfo.config.renewal_force = False
        self._enable_eab({"kid-1": {"renewalinfo": {"renewal_force": True}}})
        self.renewalinfo._lookup_certificate_by_renewalinfo = MagicMock(
            return_value=self._issued_cert()
        )
        with patch(
            "acme2certifier.acme_srv.renewalinfo.uts_now", return_value=1_000_000
        ):
            result = self.renewalinfo._get_renewalinfo_data("certid")
        expire = 1_000_000 + 86400
        start = expire - (365 * 86400)
        self.assertEqual(result["suggestedWindow"]["start"], uts_to_date_utc(start))
        self.assertEqual(result["suggestedWindow"]["end"], uts_to_date_utc(expire))
        self.assertFalse(self.renewalinfo.config.renewal_force)
        self.assertTrue(self.renewalinfo._effective_config.renewal_force)

    def test_070_eab_renewal_force_false_overrides_global_true(self):
        self.assertTrue(self.renewalinfo.config.renewal_force)
        self.renewalinfo.config.renewalthreshold_pctg = 90.0
        self.renewalinfo.config.renewal_window_duration = None
        self._enable_eab({"kid-1": {"Renewalinfo": {"renewal_force": "False"}}})
        cert = self._issued_cert()
        self.renewalinfo._lookup_certificate_by_renewalinfo = MagicMock(
            return_value=cert
        )
        result = self.renewalinfo._get_renewalinfo_data("certid")
        self.assertEqual(result["suggestedWindow"]["start"], uts_to_date_utc(99000))
        self.assertEqual(result["suggestedWindow"]["end"], uts_to_date_utc(100000))
        self.assertTrue(self.renewalinfo.config.renewal_force)
        self.assertFalse(self.renewalinfo._effective_config.renewal_force)
        self.assertEqual(cert["expire_uts"], 100000)

    def test_071_eab_omitted_renewal_force_keeps_global(self):
        self.renewalinfo.config.renewal_force = True
        self.renewalinfo.config.retry_after_timeout = 1234
        self._enable_eab({"kid-1": {"renewalinfo": {"retry_after_timeout": 3600}}})
        self.mock_repository.get_housekeeping_param.return_value = True
        self.renewalinfo._lookup_certificate_by_renewalinfo = MagicMock(
            return_value=self._issued_cert()
        )
        with (
            patch(
                "acme2certifier.acme_srv.renewalinfo.string_sanitize",
                return_value="foo",
            ),
            patch(
                "acme2certifier.acme_srv.renewalinfo.uts_now", return_value=1_000_000
            ),
        ):
            result = self.renewalinfo.get("/acme/renewal-info/foo")
        expire = 1_000_000 + 86400
        start = expire - (365 * 86400)
        self.assertEqual(result["code"], 200)
        self.assertEqual(
            result["data"]["suggestedWindow"]["start"], uts_to_date_utc(start)
        )
        self.assertEqual(result["header"]["Retry-After"], "3600")
        self.assertEqual(self.renewalinfo.config.retry_after_timeout, 1234)
        self.assertTrue(self.renewalinfo.config.renewal_force)

    def test_072_eab_denied_and_unknown_keys_ignored(self):
        self.renewalinfo.config.renewal_force = False
        self.renewalinfo.config.renewalinfo_disable = False
        self.renewalinfo.config.acme_url = "https://keep.example"
        self._enable_eab(
            {
                "kid-1": {
                    "renewalinfo": {
                        "renewal_force": True,
                        "renewalinfo_disable": True,
                        "renewalinfo_lookup": True,
                        "acme_url": "https://evil.example",
                        "not_a_key": 1,
                    }
                }
            }
        )
        self.renewalinfo._lookup_certificate_by_renewalinfo = MagicMock(
            return_value=self._issued_cert()
        )
        with patch(
            "acme2certifier.acme_srv.renewalinfo.uts_now", return_value=1_000_000
        ):
            self.renewalinfo._get_renewalinfo_data("certid")
        self.assertTrue(self.renewalinfo._effective_config.renewal_force)
        self.assertFalse(self.renewalinfo._effective_config.renewalinfo_disable)
        self.assertFalse(self.renewalinfo.config.renewalinfo_disable)
        self.assertEqual(self.renewalinfo.config.acme_url, "https://keep.example")
        self.assertFalse(self.renewalinfo._effective_config.renewalinfo_lookup)
        ignored = [
            call.args[1]
            for call in self.mock_logger.warning.call_args_list
            if call.args
            and call.args[0] == "EAB profile: ignoring renewalinfo attribute: key: %s"
        ]
        self.assertEqual(
            ignored,
            ["renewalinfo_disable", "renewalinfo_lookup", "acme_url", "not_a_key"],
        )

    def test_073_eab_bad_value_keeps_global(self):
        self.renewalinfo.config.renewal_force = True
        self.renewalinfo.config.renewalthreshold_pctg = 90.0
        self.renewalinfo.config.renewal_window_duration = None
        self._enable_eab(
            {
                "kid-1": {
                    "renewalinfo": {
                        "renewal_force": "maybe",
                        "renewalthreshold_pctg": "nope",
                    }
                }
            }
        )
        self.renewalinfo._lookup_certificate_by_renewalinfo = MagicMock(
            return_value=self._issued_cert()
        )
        with patch(
            "acme2certifier.acme_srv.renewalinfo.uts_now", return_value=1_000_000
        ):
            result = self.renewalinfo._get_renewalinfo_data("certid")
        expire = 1_000_000 + 86400
        start = expire - (365 * 86400)
        self.assertEqual(result["suggestedWindow"]["start"], uts_to_date_utc(start))
        self.assertTrue(self.renewalinfo._effective_config.renewal_force)
        self.assertEqual(self.renewalinfo._effective_config.renewalthreshold_pctg, 90.0)
        self.assertTrue(self.renewalinfo.config.renewal_force)
        self.mock_logger.error.assert_any_call(
            "EAB profile: ignoring invalid renewalinfo %s for kid %s: %s",
            "renewal_force",
            "kid-1",
            unittest.mock.ANY,
        )

    def test_074_eab_profile_load_error_keeps_global(self):
        handler = self._enable_eab({})
        handler.return_value.__enter__.return_value.key_file_load.side_effect = (
            RuntimeError("boom")
        )
        self.renewalinfo.config.renewal_force = False
        self.renewalinfo.config.renewalthreshold_pctg = 90.0
        self.renewalinfo.config.renewal_window_duration = None
        self.renewalinfo._lookup_certificate_by_renewalinfo = MagicMock(
            return_value=self._issued_cert()
        )
        result = self.renewalinfo._get_renewalinfo_data("certid")
        self.assertEqual(result["suggestedWindow"]["start"], uts_to_date_utc(99000))
        self.assertFalse(self.renewalinfo.config.renewal_force)
        self.assertFalse(self.renewalinfo._effective_config.renewal_force)
        self.mock_logger.error.assert_any_call(
            "Failed to process EAB renewalinfo profile (kid: %s): %s",
            "kid-1",
            unittest.mock.ANY,
        )

    def test_075_eab_without_kid_skips_overlay(self):
        handler = self._enable_eab({"kid-1": {"renewalinfo": {"renewal_force": True}}})
        self.renewalinfo.config.renewal_force = False
        self.renewalinfo.config.renewalthreshold_pctg = 90.0
        self.renewalinfo.config.renewal_window_duration = None
        self.renewalinfo._lookup_certificate_by_renewalinfo = MagicMock(
            return_value={"expire_uts": 100000, "issue_uts": 90000}
        )
        result = self.renewalinfo._get_renewalinfo_data("certid")
        self.assertEqual(result["suggestedWindow"]["start"], uts_to_date_utc(99000))
        self.assertFalse(self.renewalinfo._effective_config.renewal_force)
        handler.assert_not_called()

    def test_076_lookup_eab_force_replaces_upstream_window(self):
        self.renewalinfo.config.renewal_force = False
        self.renewalinfo.config.renewalinfo_lookup = True
        self.renewalinfo.config.acme_url = "https://acme.example.com"
        self._enable_eab({"kid-1": {"renewalinfo": {"renewal_force": True}}})
        self.renewalinfo._lookup_certificate_by_renewalinfo = MagicMock(
            return_value=self._issued_cert()
        )
        upstream = {
            "suggestedWindow": {"start": "upstream", "end": "upstream"},
            "explanationURL": "https://example.invalid/why",
        }
        mock_cahandler_instance = MagicMock()
        mock_cahandler_instance.lookup_renewalinfo.return_value = (200, upstream)
        mock_cahandler_class = MagicMock()
        mock_cahandler_class.return_value.__enter__.return_value = (
            mock_cahandler_instance
        )
        mock_cahandler_class.return_value.__exit__.return_value = None
        self.renewalinfo.cahandler = mock_cahandler_class
        with (
            patch(
                "acme2certifier.acme_srv.renewalinfo.string_sanitize",
                return_value="foo",
            ),
            patch(
                "acme2certifier.acme_srv.renewalinfo.uts_now", return_value=1_000_000
            ),
        ):
            result = self.renewalinfo.get("/acme/renewal-info/foo")
        expire = 1_000_000 + 86400
        start = expire - (365 * 86400)
        self.assertEqual(result["code"], 200)
        self.assertEqual(
            result["data"]["suggestedWindow"]["start"], uts_to_date_utc(start)
        )
        self.assertEqual(
            result["data"]["explanationURL"], "https://example.invalid/why"
        )
        self.assertEqual(upstream["suggestedWindow"]["start"], "upstream")
        self.assertFalse(self.renewalinfo.config.renewal_force)

    def test_077_lookup_without_force_keeps_upstream_window(self):
        self.renewalinfo.config.renewal_force = False
        self.renewalinfo.config.retry_after_timeout = 1234
        self.renewalinfo.config.renewalinfo_lookup = True
        self.renewalinfo.config.acme_url = "https://acme.example.com"
        self._enable_eab({"kid-1": {"renewalinfo": {"retry_after_timeout": 42}}})
        self.renewalinfo._lookup_certificate_by_renewalinfo = MagicMock(
            return_value=self._issued_cert()
        )
        upstream = {"suggestedWindow": {"start": "upstream", "end": "upstream"}}
        mock_cahandler_instance = MagicMock()
        mock_cahandler_instance.lookup_renewalinfo.return_value = (200, upstream)
        mock_cahandler_class = MagicMock()
        mock_cahandler_class.return_value.__enter__.return_value = (
            mock_cahandler_instance
        )
        mock_cahandler_class.return_value.__exit__.return_value = None
        self.renewalinfo.cahandler = mock_cahandler_class
        with patch(
            "acme2certifier.acme_srv.renewalinfo.string_sanitize", return_value="foo"
        ):
            result = self.renewalinfo.get("/acme/renewal-info/foo")
        self.assertEqual(result["data"], upstream)
        self.assertEqual(result["header"]["Retry-After"], "42")
        self.assertEqual(self.renewalinfo.config.retry_after_timeout, 1234)

    def test_078_eab_threshold_and_window_override_global(self):
        issue = 1_000_000
        lifetime = 100 * 86400
        expire = issue + lifetime
        self.renewalinfo.config.renewal_force = False
        self.renewalinfo.config.renewalthreshold_pctg = 90.0
        self.renewalinfo.config.renewal_window_duration = None
        self._enable_eab(
            {
                "kid-1": {
                    "renewalinfo": {
                        "renewalthreshold_pctg": 50,
                        "renewal_window_duration": "2d",
                    }
                }
            }
        )
        cert = self._issued_cert()
        cert["issue_uts"] = issue
        cert["expire_uts"] = expire
        self.renewalinfo._lookup_certificate_by_renewalinfo = MagicMock(
            return_value=cert
        )
        result = self.renewalinfo._get_renewalinfo_data("certid")
        start = issue + int(lifetime * 0.5)
        self.assertEqual(result["suggestedWindow"]["start"], uts_to_date_utc(start))
        self.assertEqual(
            result["suggestedWindow"]["end"], uts_to_date_utc(start + 2 * 86400)
        )
        self.assertEqual(self.renewalinfo.config.renewalthreshold_pctg, 90.0)
        self.assertIsNone(self.renewalinfo.config.renewal_window_duration)

    def _write_force_file(self, text, suffix=".yml"):
        """Write a force file and point Renewalinfo at it."""
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        path = os.path.join(directory.name, "renewal_force" + suffix)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)
        self.renewalinfo.config.renewal_force_file = path
        return path

    def _bump_mtime(self, path):
        stat_result = os.stat(path)
        os.utime(path, ns=(stat_result.st_atime_ns, stat_result.st_mtime_ns + 1000000))

    def test_079_force_serial_normalization(self):
        normalize = self.renewalinfo._normalize_force_serial
        self.assertEqual(normalize("serial=5AF3"), "5af3")
        self.assertEqual(normalize("5a:f3:00"), "5af300")
        self.assertEqual(normalize("0x05af300"), "5af300")
        self.assertEqual(normalize("0000"), "0")
        self.assertIsNone(normalize("zz"))
        self.assertIsNone(normalize(""))
        self.assertIsNone(normalize(12))

    def test_080_force_document_skips_bad_entries(self):
        serials, names = self.renewalinfo._parse_force_document(
            {
                "serials": ["serial=00AB", "zz", 12],
                "names": ["*.Example.COM", "*", "", "vpn.example"],
                "other": True,
            }
        )
        self.assertEqual(serials, frozenset({"ab"}))
        self.assertEqual(names, ("*.example.com", "vpn.example"))
        self.mock_logger.warning.assert_any_call(
            "renewal_force_file: ignoring unknown key: %s", "other"
        )
        self.mock_logger.warning.assert_any_call(
            "renewal_force_file: ignoring match-all name '*'"
        )

    def test_081_force_name_apex_and_wildcard_san_miss(self):
        certificate = {"cert_raw": "pem"}
        self.renewalinfo._force_names = ("*.affected.example",)
        with (
            patch(
                "acme2certifier.acme_srv.renewalinfo.cert_cn_get",
                return_value="affected.example",
            ),
            patch(
                "acme2certifier.acme_srv.renewalinfo.cert_san_get",
                return_value=[],
            ),
        ):
            self.assertFalse(self.renewalinfo._force_name_matches(certificate))
        self.renewalinfo._force_names = ("www.affected.example",)
        with (
            patch(
                "acme2certifier.acme_srv.renewalinfo.cert_cn_get",
                return_value=None,
            ),
            patch(
                "acme2certifier.acme_srv.renewalinfo.cert_san_get",
                return_value=["DNS:*.affected.example"],
            ),
        ):
            self.assertFalse(self.renewalinfo._force_name_matches(certificate))
        self.renewalinfo._force_names = ("*.affected.example",)
        with (
            patch(
                "acme2certifier.acme_srv.renewalinfo.cert_cn_get",
                return_value="www.affected.example",
            ),
            patch(
                "acme2certifier.acme_srv.renewalinfo.cert_san_get",
                return_value=[],
            ),
        ):
            self.assertTrue(self.renewalinfo._force_name_matches(certificate))

    def test_082_force_file_overrides_eab_false(self):
        self.renewalinfo.config.renewal_force = False
        self.renewalinfo.config.renewalthreshold_pctg = 90.0
        self.renewalinfo.config.renewal_window_duration = None
        self._enable_eab({"kid-1": {"renewalinfo": {"renewal_force": False}}})
        self._write_force_file("serials:\n  - 'serial=5AF3'\n")
        cert = self._issued_cert()
        cert["serial"] = "5af3"
        self.renewalinfo._lookup_certificate_by_renewalinfo = MagicMock(
            return_value=cert
        )
        with patch(
            "acme2certifier.acme_srv.renewalinfo.uts_now", return_value=1_000_000
        ):
            result = self.renewalinfo._get_renewalinfo_data("certid")
        expire = 1_000_000 + 86400
        start = expire - (365 * 86400)
        self.assertEqual(result["suggestedWindow"]["start"], uts_to_date_utc(start))
        self.assertFalse(self.renewalinfo.config.renewal_force)
        self.assertTrue(self.renewalinfo._effective_config.renewal_force)

    def test_083_bad_force_file_keeps_previous_snapshot(self):
        path = self._write_force_file("serials:\n  - abcd\n")
        self.renewalinfo._refresh_force_rules()
        self.assertEqual(self.renewalinfo._force_serials, frozenset({"abcd"}))
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("- not-a-mapping\n")
        self._bump_mtime(path)
        self.renewalinfo._refresh_force_rules()
        self.assertEqual(self.renewalinfo._force_serials, frozenset({"abcd"}))
        self.mock_logger.error.assert_any_call(
            "Failed to load renewal_force_file %s: %s", path, unittest.mock.ANY
        )

    def test_084_empty_name_list_does_not_parse_certificate(self):
        self.renewalinfo.config.renewal_force = False
        self._write_force_file("serials:\n  - abcd\nnames: []\n")
        cert = self._issued_cert()
        cert["serial"] = "ffff"
        cert["cert_raw"] = "pem"
        with patch("acme2certifier.acme_srv.renewalinfo.cert_cn_get") as common_name:
            self.renewalinfo._apply_force_file(self.renewalinfo.config, cert, "certid")
            common_name.assert_not_called()
        self.assertFalse(self.renewalinfo.config.renewal_force)

    def test_085_force_file_replaces_upstream_window(self):
        self.renewalinfo.config.renewal_force = False
        self.renewalinfo.config.renewalinfo_lookup = True
        self.renewalinfo.config.acme_url = "https://acme.example.com"
        self._write_force_file("names:\n  - lego.acme\n")
        cert = self._issued_cert()
        cert["cert_raw"] = "pem"
        self.renewalinfo._lookup_certificate_by_renewalinfo = MagicMock(
            return_value=cert
        )
        upstream = {
            "suggestedWindow": {"start": "upstream", "end": "upstream"},
            "explanationURL": "https://example.invalid/why",
        }
        mock_cahandler_instance = MagicMock()
        mock_cahandler_instance.lookup_renewalinfo.return_value = (200, upstream)
        mock_cahandler_class = MagicMock()
        mock_cahandler_class.return_value.__enter__.return_value = (
            mock_cahandler_instance
        )
        mock_cahandler_class.return_value.__exit__.return_value = None
        self.renewalinfo.cahandler = mock_cahandler_class
        with (
            patch(
                "acme2certifier.acme_srv.renewalinfo.string_sanitize",
                return_value="foo",
            ),
            patch(
                "acme2certifier.acme_srv.renewalinfo.uts_now", return_value=1_000_000
            ),
            patch(
                "acme2certifier.acme_srv.renewalinfo.cert_cn_get",
                return_value="lego.acme",
            ),
            patch(
                "acme2certifier.acme_srv.renewalinfo.cert_san_get",
                return_value=[],
            ),
        ):
            result = self.renewalinfo.get("/acme/renewal-info/foo")
        expire = 1_000_000 + 86400
        start = expire - (365 * 86400)
        self.assertEqual(result["code"], 200)
        self.assertEqual(
            result["data"]["suggestedWindow"]["start"], uts_to_date_utc(start)
        )
        self.assertEqual(
            result["data"]["explanationURL"], "https://example.invalid/why"
        )
        self.assertEqual(upstream["suggestedWindow"]["start"], "upstream")
        self.assertFalse(self.renewalinfo.config.renewal_force)

    def test_086_url_serial_used_when_row_serial_empty(self):
        self.renewalinfo.config.renewal_force = False
        self.renewalinfo.config.renewal_window_duration = None
        renewalinfo_string = "o7HC1OX2BxgpOktcbX6PkBEiM0Q.ewAADk0fJjMDAA"
        self._write_force_file("serials:\n  - 7b00000e4d1f26330300\n")
        cert = self._issued_cert()
        self.renewalinfo._lookup_certificate_by_renewalinfo = MagicMock(
            return_value=cert
        )
        with patch(
            "acme2certifier.acme_srv.renewalinfo.uts_now", return_value=1_000_000
        ):
            result = self.renewalinfo._get_renewalinfo_data(renewalinfo_string)
        expire = 1_000_000 + 86400
        start = expire - (365 * 86400)
        self.assertEqual(result["suggestedWindow"]["start"], uts_to_date_utc(start))
        self.assertTrue(self.renewalinfo._effective_config.renewal_force)

    def test_087_parse_renewalinfo_section_absent_and_force_file(self):
        """No [Renewalinfo] section is a no-op; force-file path and errors are parsed."""

        class EmptyConfig:
            def __contains__(self, key):
                return False

        self.renewalinfo.config = RenewalinfoConfig(renewal_force=True)
        self.renewalinfo._parse_renewalinfo_section(EmptyConfig())
        self.assertTrue(self.renewalinfo.config.renewal_force)

        class ForceFileConfig:
            def __contains__(self, key):
                return key == "Renewalinfo"

            def getboolean(self, section, key, fallback=None):
                return fallback

            def get(self, section, key, fallback=None):
                if key == "renewal_force_file":
                    return "  /tmp/force.yml  "
                return fallback

        self.renewalinfo.config = RenewalinfoConfig()
        self.renewalinfo._parse_renewalinfo_section(ForceFileConfig())
        self.assertEqual(self.renewalinfo.config.renewal_force_file, "/tmp/force.yml")

        class BadForceFileConfig:
            def get(self, section, key, fallback=None):
                raise RuntimeError("cfg boom")

        self.renewalinfo.config = RenewalinfoConfig()
        self.renewalinfo._parse_renewal_force_file(BadForceFileConfig())
        self.assertIsNone(self.renewalinfo.config.renewal_force_file)
        self.mock_logger.error.assert_any_call(
            "renewal_force_file parsing error: %s", unittest.mock.ANY
        )

    def test_088_eab_assign_edge_cases(self):
        """EAB overlay accepts 0/1 bools and rejects invalid typed values."""
        config = RenewalinfoConfig()
        self.assertFalse(self.renewalinfo._parse_eab_bool(0))
        self.assertTrue(self.renewalinfo._parse_eab_bool(1))
        with self.assertRaises(ValueError):
            self.renewalinfo._assign_eab_renewalinfo_value(
                config, "renewalthreshold_pctg", True
            )
        with self.assertRaises(ValueError):
            self.renewalinfo._assign_eab_renewalinfo_value(
                config, "renewalthreshold_pctg", float("nan")
            )
        with self.assertRaises(ValueError):
            self.renewalinfo._assign_eab_renewalinfo_value(
                config, "retry_after_timeout", True
            )
        with self.assertRaises(ValueError):
            self.renewalinfo._assign_eab_renewalinfo_value(config, "not_a_key", "x")
        self.renewalinfo._assign_eab_renewalinfo_value(
            config, "retry_after_timeout", "42"
        )
        self.assertEqual(config.retry_after_timeout, 42)

    def test_089_eab_renewalinfo_block_empty_or_non_dict(self):
        """Absent or non-mapping renewalinfo blocks yield {}."""
        self._enable_eab({"kid-1": {}})
        self.assertEqual(self.renewalinfo._load_eab_renewalinfo_block("kid-1"), {})
        self._enable_eab({"kid-1": {"renewalinfo": "nope"}})
        self.assertEqual(self.renewalinfo._load_eab_renewalinfo_block("kid-1"), {})
        self.mock_logger.warning.assert_any_call(
            "EAB profile: ignoring renewalinfo block for kid %s", "kid-1"
        )

    def test_090_force_normalize_and_collect_edges(self):
        """Cover empty 0x serial, non-str names, and skipping warnings."""
        self.assertIsNone(self.renewalinfo._normalize_force_serial("0x"))
        self.assertIsNone(self.renewalinfo._normalize_force_serial("0x:::"))
        self.assertIsNone(self.renewalinfo._normalize_force_name(12))
        names: list = []
        self.renewalinfo._collect_force_name(names, 12)
        self.assertEqual(names, [])
        self.mock_logger.warning.assert_any_call(
            "renewal_force_file: skipping name: %s", 12
        )
        with self.assertRaises(ValueError):
            self.renewalinfo._parse_force_document({"serials": "not-a-list"})

    def test_091_read_force_document_formats(self):
        """Empty, JSON, and unsupported suffixes for the force file."""
        self.assertEqual(self.renewalinfo._read_force_document("/tmp/x.yml", "   "), {})
        self.assertEqual(
            self.renewalinfo._read_force_document("/tmp/x.json", '{"serials": ["ab"]}'),
            {"serials": ["ab"]},
        )
        with self.assertRaises(ValueError):
            self.renewalinfo._read_force_document("/tmp/x.txt", "serials: []\n")

    def test_092_refresh_force_rules_stat_and_cache(self):
        """Missing/unreadable force files, cache hits, and first-load parse errors."""
        self.renewalinfo.config.renewal_force_file = "/no/such/force.yml"
        self.renewalinfo._force_missing_logged = False
        self.renewalinfo._refresh_force_rules()
        self.mock_logger.warning.assert_any_call(
            "renewal_force_file not found: %s", "/no/such/force.yml"
        )
        self.renewalinfo._refresh_force_rules()

        path = self._write_force_file("serials:\n  - abcd\n")
        self.renewalinfo._refresh_force_rules()
        token = self.renewalinfo._force_rules_token
        self.assertTrue(self.renewalinfo._force_rules_valid)
        self.renewalinfo._refresh_force_rules()
        self.assertEqual(self.renewalinfo._force_rules_token, token)

        with open(path, "w", encoding="utf-8") as handle:
            handle.write("- bad\n")
        self._bump_mtime(path)
        self.renewalinfo._clear_force_rules()
        self.renewalinfo.config.renewal_force_file = path
        self.renewalinfo._refresh_force_rules()
        self.assertFalse(self.renewalinfo._force_rules_valid)
        self.assertEqual(self.renewalinfo._force_serials, frozenset())
        bad_token = self.renewalinfo._force_bad_token
        self.renewalinfo._refresh_force_rules()
        self.assertEqual(self.renewalinfo._force_bad_token, bad_token)

        with patch("os.stat", side_effect=OSError("perm")):
            self.renewalinfo._force_rules_valid = False
            self.renewalinfo._refresh_force_rules()
        self.mock_logger.error.assert_any_call(
            "Failed to stat renewal_force_file %s: %s", path, unittest.mock.ANY
        )

    def test_093_url_force_serial_and_name_match_edges(self):
        """URL serial decode edges and force-name certificate failures."""
        self.assertIsNone(self.renewalinfo._url_force_serial(""))
        self.assertIsNone(self.renewalinfo._url_force_serial("nodot"))
        with patch.object(
            self.renewalinfo,
            "_extract_serial_and_aki_from_string",
            side_effect=ValueError("bad"),
        ):
            self.assertIsNone(self.renewalinfo._url_force_serial("a.b"))
        self.mock_logger.error.assert_any_call(
            "Failed to decode ARI serial for renewal force: %s", unittest.mock.ANY
        )
        with patch.object(
            self.renewalinfo,
            "_extract_serial_and_aki_from_string",
            return_value=("", "aki"),
        ):
            self.assertIsNone(self.renewalinfo._url_force_serial("a.b"))

        self.assertIsNone(self.renewalinfo._certificate_for_names({}))
        self.assertIsNone(self.renewalinfo._certificate_for_names({"cert_raw": "  "}))
        self.renewalinfo._force_names = ("example.com",)
        self.assertFalse(self.renewalinfo._force_name_matches({}))
        with (
            patch(
                "acme2certifier.acme_srv.renewalinfo.cert_cn_get",
                side_effect=RuntimeError("cn fail"),
            ),
            patch(
                "acme2certifier.acme_srv.renewalinfo.cert_san_get",
                return_value=[],
            ),
        ):
            self.assertFalse(self.renewalinfo._force_name_matches({"cert_raw": "pem"}))
        self.mock_logger.error.assert_any_call(
            "Failed to read certificate names for renewal force: %s",
            unittest.mock.ANY,
        )

    def test_094_apply_force_and_safe_certificate_errors(self):
        """Outer force-file and certificate lookup exceptions stay soft."""
        with patch.object(
            self.renewalinfo, "_refresh_force_rules", side_effect=RuntimeError("x")
        ):
            self.renewalinfo._apply_force_file(self.renewalinfo.config, {}, "id")
        self.mock_logger.error.assert_any_call(
            "Failed to apply renewal_force_file: %s", unittest.mock.ANY
        )
        with patch.object(
            self.renewalinfo,
            "_lookup_certificate_by_renewalinfo",
            side_effect=RuntimeError("lookup"),
        ):
            self.assertEqual(self.renewalinfo._safe_certificate("id"), {})
        self.mock_logger.error.assert_any_call(
            "Failed to look up certificate for EAB renewalinfo overlay: %s",
            unittest.mock.ANY,
        )

    def test_095_apply_eab_to_upstream_window_edges(self):
        """Forced overlay handles empty windows, non-dict payloads, and bad codes."""
        self.renewalinfo.config.renewal_force = True
        self.renewalinfo.config.renewal_force_file = "/tmp/force.yml"
        cert = self._issued_cert()
        effective = RenewalinfoConfig(renewal_force=True)

        def _run(rc_code, renewalinfo_dic, window):
            with (
                patch.object(self.renewalinfo, "_safe_certificate", return_value=cert),
                patch.object(
                    self.renewalinfo,
                    "_renewalinfo_config_for_certificate",
                    return_value=effective,
                ),
                patch.object(self.renewalinfo, "_apply_force_file"),
                patch.object(
                    self.renewalinfo,
                    "_generate_renewalinfo_window",
                    return_value=window,
                ),
            ):
                return self.renewalinfo._apply_eab_to_upstream(
                    "id", rc_code, renewalinfo_dic
                )

        code, payload = _run(200, {"suggestedWindow": {"start": "a"}}, {})
        self.assertEqual(code, 200)
        self.assertEqual(payload["suggestedWindow"]["start"], "a")

        code, payload = _run(
            404,
            "not-a-dict",
            {"suggestedWindow": {"start": "forced", "end": "end"}},
        )
        self.assertEqual(code, 200)
        self.assertEqual(payload["suggestedWindow"]["start"], "forced")

        code, payload = _run(
            0, {}, {"suggestedWindow": {"start": "forced", "end": "end"}}
        )
        self.assertEqual(code, 200)
        self.assertEqual(payload["suggestedWindow"]["start"], "forced")

    def test_096_lookup_certificate_by_serial_and_aki_missing(self):
        """Lookup without serial or AKI returns nothing and skips the database."""
        self.renewalinfo.repository.get_certificates_by_serial.return_value = [
            {"aki": None, "name": "unissued", "order__account__name": "owner"},
            {"aki": "", "name": "unissued2", "order__account__name": "owner"},
        ]
        for serial, aki in (
            (None, None),
            ("", ""),
            (None, "aki"),
            ("serial", None),
            ("", "aki"),
            ("serial", ""),
        ):
            result = self.renewalinfo._lookup_certificate_by_serial_and_aki(serial, aki)
            self.assertEqual(result, {}, (serial, aki))
        self.renewalinfo.repository.get_certificates_by_serial.assert_not_called()

    def test_097_update_certid_without_serial_and_aki(self):
        """update() answers not found for a malformed certid, whoever sends it."""
        self.mock_repository.get_certificates_by_serial.return_value = [
            {"aki": None, "name": "unissued", "order__account__name": "owner"},
        ]
        for certid in ("a.b.c", "AAAA.BBBB.CCCC", "..", "."):
            for account_name in ("owner", "stranger"):
                self.mock_message.check.return_value = (
                    200,
                    None,
                    None,
                    None,
                    {"certid": certid, "replaced": True},
                    account_name,
                )
                result = self.renewalinfo.update("content")
                self.assertEqual(result["code"], 400, certid)
                self.assertEqual(
                    result["data"]["detail"], "certificate not found", certid
                )
        self.mock_repository.get_certificates_by_serial.assert_not_called()
        self.mock_repository.mark_certificate_replaced.assert_not_called()

    def test_098_get_certid_without_serial_and_aki(self):
        """get() answers 404 for a malformed certid, not an unissued certificate."""
        self.mock_repository.get_housekeeping_param.return_value = True
        self.mock_repository.get_certificates_by_serial.return_value = [
            {"aki": None, "name": "unissued", "expire_uts": 100000, "issue_uts": 90000},
        ]
        result = self.renewalinfo.get("/acme/renewal-info/a.b.c")
        self.assertEqual(result["code"], 404)
        self.assertEqual(result["data"]["detail"], "certificate not found")
        self.mock_repository.get_certificates_by_serial.assert_not_called()

    @patch("acme2certifier.acme_srv.renewalinfo.cahandler_lookup")
    def test_099_cahandler_match_single_handler(self, mock_lookup):
        """_cahandler_match() is true without a registry or multi-handler mode."""
        self.renewalinfo._lookup_certificate_by_renewalinfo = MagicMock()
        self.renewalinfo.cahandler_registry = None
        self.assertTrue(self.renewalinfo._cahandler_match("certid"))
        self.renewalinfo.cahandler_registry = MagicMock(multi_handler=False)
        self.assertTrue(self.renewalinfo._cahandler_match("certid"))
        self.renewalinfo._lookup_certificate_by_renewalinfo.assert_not_called()
        mock_lookup.assert_not_called()

    @patch("acme2certifier.acme_srv.renewalinfo.cahandler_lookup")
    def test_100_cahandler_match_multi_handler(self, mock_lookup):
        """_cahandler_match() checks the handler name stored with the order."""
        self.renewalinfo.cahandler_registry = MagicMock(multi_handler=True)
        self.renewalinfo.cahandler = MagicMock()
        self.renewalinfo.cahandler.name = "public"
        self.renewalinfo._lookup_certificate_by_renewalinfo = MagicMock(
            return_value={"name": "cert", "cert_raw": "cert_raw"}
        )
        for stored_name, result in (
            ("public", True),
            ("internal", False),
            (None, True),
        ):
            mock_lookup.return_value = stored_name
            self.assertEqual(
                self.renewalinfo._cahandler_match("certid"), result, stored_name
            )
            mock_lookup.assert_called_with(self.mock_logger, cert_raw="cert_raw")

    @patch("acme2certifier.acme_srv.renewalinfo.cahandler_lookup")
    def test_101_cahandler_match_unknown_certificate(self, mock_lookup):
        """_cahandler_match() is true when the certificate is not in the database."""
        self.renewalinfo.cahandler_registry = MagicMock(multi_handler=True)
        for cert_dic in ({}, None, {"name": "cert", "cert_raw": None}):
            self.renewalinfo._lookup_certificate_by_renewalinfo = MagicMock(
                return_value=cert_dic
            )
            self.assertTrue(self.renewalinfo._cahandler_match("certid"))
        mock_lookup.assert_not_called()

    @patch("acme2certifier.acme_srv.renewalinfo.cahandler_lookup")
    def test_102_cahandler_match_lookup_failed(self, mock_lookup):
        """_cahandler_match() is false when the certificate lookup raises."""
        self.renewalinfo.cahandler_registry = MagicMock(multi_handler=True)
        err = Exception("fail")
        self.renewalinfo._lookup_certificate_by_renewalinfo = MagicMock(side_effect=err)
        self.assertFalse(self.renewalinfo._cahandler_match("certid"))
        self.mock_logger.error.assert_called_with(
            "Error when looking up certificate: %s", err
        )
        mock_lookup.assert_not_called()

    @patch("acme2certifier.acme_srv.renewalinfo.cahandler_lookup")
    def test_103_get_certificate_of_other_cahandler(self, mock_lookup):
        """get() answers locally for a certificate another handler enrolled."""
        self.renewalinfo.config.renewalinfo_lookup = True
        self.renewalinfo.config.acme_url = "https://acme.example.com"
        mock_cahandler_class = MagicMock()
        mock_cahandler_class.name = "public"
        self.renewalinfo.cahandler = mock_cahandler_class
        self.renewalinfo.cahandler_registry = MagicMock(multi_handler=True)
        self.renewalinfo._lookup_certificate_by_renewalinfo = MagicMock(
            return_value={"name": "cert", "cert_raw": "cert_raw"}
        )
        self.renewalinfo._generate_renewalinfo_window = MagicMock(
            return_value={"suggestedWindow": {"start": "start", "end": "end"}}
        )
        mock_lookup.return_value = "internal"
        with patch(
            "acme2certifier.acme_srv.renewalinfo.string_sanitize", return_value="foo"
        ):
            result = self.renewalinfo.get("/acme/renewal-info/foo")
        self.assertEqual(result["code"], 200)
        self.assertEqual(
            result["data"], {"suggestedWindow": {"start": "start", "end": "end"}}
        )
        mock_cahandler_class.assert_not_called()

    @patch("acme2certifier.acme_srv.renewalinfo.cahandler_lookup")
    def test_104_get_certificate_of_default_cahandler(self, mock_lookup):
        """get() forwards a certificate of the default handler to its CA."""
        self.renewalinfo.config.renewalinfo_lookup = True
        self.renewalinfo.config.acme_url = "https://acme.example.com"
        mock_cahandler_instance = MagicMock()
        mock_cahandler_instance.lookup_renewalinfo.return_value = (200, {"foo": "bar"})
        mock_cahandler_class = MagicMock()
        mock_cahandler_class.name = "public"
        mock_cahandler_class.return_value.__enter__.return_value = (
            mock_cahandler_instance
        )
        mock_cahandler_class.return_value.__exit__.return_value = None
        self.renewalinfo.cahandler = mock_cahandler_class
        self.renewalinfo.cahandler_registry = MagicMock(multi_handler=True)
        self.renewalinfo._lookup_certificate_by_renewalinfo = MagicMock(
            return_value={"name": "cert", "cert_raw": "cert_raw"}
        )
        mock_lookup.return_value = "public"
        with patch(
            "acme2certifier.acme_srv.renewalinfo.string_sanitize", return_value="foo"
        ):
            result = self.renewalinfo.get("/acme/renewal-info/foo")
        self.assertEqual(result["code"], 200)
        self.assertEqual(result["data"], {"foo": "bar"})
        mock_cahandler_instance.lookup_renewalinfo.assert_called_with(
            "https://acme.example.com", "foo"
        )

    def test_105_get_cahandler_lookup_rejects_malformed_certid(self):
        """Anything but a certid gets a 400 and never reaches the CA handler."""
        self.renewalinfo.config.renewalinfo_lookup = True
        self.renewalinfo.config.acme_url = "https://acme.example.com"
        mock_cahandler_class = MagicMock()
        self.renewalinfo.cahandler = mock_cahandler_class
        for certid in (
            "..",
            ".",
            "..%2F..%2Finternal%2Fstatus",
            "foo%2Fbar",
            "foo.",
            ".bar",
            "a.b.c",
            "foo bar",
        ):
            result = self.renewalinfo.get(f"/acme/renewal-info/{certid}")
            self.assertEqual(result["code"], 400, certid)
            self.assertEqual(result["data"]["detail"], "certid malformed", certid)
        mock_cahandler_class.assert_not_called()

    def test_106_get_cahandler_lookup_accepts_certid(self):
        """RFC 9773 and draft-01 certids are passed to the CA handler unchanged."""
        self.renewalinfo.config.renewalinfo_lookup = True
        self.renewalinfo.config.acme_url = "https://acme.example.com"
        mock_cahandler_instance = MagicMock()
        mock_cahandler_instance.lookup_renewalinfo.return_value = (200, {"foo": "bar"})
        mock_cahandler_class = MagicMock()
        mock_cahandler_class.return_value.__enter__.return_value = (
            mock_cahandler_instance
        )
        mock_cahandler_class.return_value.__exit__.return_value = None
        self.renewalinfo.cahandler = mock_cahandler_class
        for certid in (
            "aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE",
            "aYhba4dGQEHhs3uEe6CuLN4ByNQ=.AIdlQyE=",
            "MFswCwYJYIZIAWUDBAIBBCCeWLRusNLb--vmWOkxm34qDjTMWkc3utIhOMoMwKDqbgQg2iiKWySZrD-6c88HMZ6vhIHZPamChLlzGHeZ7pTS8jYCCD6jRWhlRB8c",
        ):
            result = self.renewalinfo.get(
                f"https://acme.example.com/acme/renewal-info/{certid}"
            )
            self.assertEqual(result["code"], 200, certid)
            mock_cahandler_instance.lookup_renewalinfo.assert_called_with(
                "https://acme.example.com", certid
            )

    def test_107_get_housekeeping_not_updated_on_failed_update(self):
        """get() leaves the serial/aki marker unset if the update could not run"""
        self.mock_repository.get_housekeeping_param.return_value = None
        self.renewalinfo._update_certificate_table_with_serial_and_aki = MagicMock(
            return_value=False
        )
        self.renewalinfo._get_renewalinfo_data = MagicMock(return_value={})
        with patch(
            "acme2certifier.acme_srv.renewalinfo.string_sanitize", return_value="foo"
        ):
            result = self.renewalinfo.get("/acme/renewal-info/foo")
        self.assertEqual(result["code"], 404)
        self.renewalinfo._update_certificate_table_with_serial_and_aki.assert_called()
        self.mock_repository.add_housekeeping_param.assert_not_called()

    def test_108_load_eab_profile_failure_disables_overlay(self):
        """A failed EAB profile load leaves renewalinfo without kid overlays."""
        with patch(
            "acme2certifier.acme_srv.renewalinfo.config_eab_profile_load",
            side_effect=RuntimeError("eab boom"),
        ):
            self.renewalinfo._load_eab_profile({})
        self.assertFalse(self.renewalinfo.eab_profiling)
        self.assertIsNone(self.renewalinfo.eab_handler)
        self.mock_logger.error.assert_any_call(
            "Failed to load EAB profile for renewalinfo: %s",
            unittest.mock.ANY,
        )

    def test_109_update_malformed_certid(self) -> None:
        """Invalid RFC and draft certids fail before any repository access."""
        from acme2certifier.acme_srv.helpers.certificates import certid_hex_get

        with patch(
            "acme2certifier.acme_srv.renewalinfo.certid_hex_get", certid_hex_get
        ):
            for certid in ("a.b", "Zm9v", "_w", "", None, 42, [], {}):
                with self.subTest(certid=certid):
                    self.mock_message.check.return_value = (
                        200,
                        None,
                        None,
                        {},
                        {"certid": certid, "replaced": True},
                        "owner",
                    )
                    result = self.renewalinfo.update("content")
                    self.assertEqual(result["code"], 400)
                    self.assertEqual(result["data"]["type"], "malf")
                    self.assertEqual(result["data"]["detail"], "certid malformed")
        self.assertEqual(self.mock_repository.method_calls, [])


if __name__ == "__main__":
    unittest.main()
