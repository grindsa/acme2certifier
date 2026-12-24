#!/usr/bin/python
# -*- coding: utf-8 -*-
"""unittests for acme2certifier"""

# pylint: disable= C0415, W0212
import unittest
import sys
import os
from OpenSSL import crypto
from unittest.mock import patch, Mock, MagicMock, mock_open
import requests
import configparser

sys.path.insert(0, ".")
sys.path.insert(1, "..")


class TestACMEHandler(unittest.TestCase):
    """test class for cgi_handler"""

    def setUp(self):
        """setup unittest"""
        import logging

        logging.basicConfig(level=logging.CRITICAL)
        self.logger = logging.getLogger("test_a2c")
        from acme2certifier.eabhandlers.kid_profile_handler import EABhandler

        self.eabhandler = EABhandler(self.logger)
        self.dir_path = os.path.dirname(os.path.realpath(__file__))

    def test_001_default(self):
        """default test which always passes"""
        self.assertEqual("foo", "foo")

    @patch("acme2certifier.eabhandlers.kid_profile_handler.EABhandler._config_load")
    def test_002__enter__(self, mock_cfg):
        """test enter  called"""
        mock_cfg.return_value = True
        self.eabhandler.__enter__()
        self.assertTrue(mock_cfg.called)

    @patch("acme2certifier.eabhandlers.base.load_config")
    def test_003_config_load(self, mock_load_cfg):
        """test _config_load - empty dictionary"""
        parser = configparser.ConfigParser()
        mock_load_cfg.return_value = parser
        self.eabhandler._config_load()
        self.assertFalse(self.eabhandler.key_file)

    @patch("acme2certifier.eabhandlers.base.load_config")
    def test_004_config_load(self, mock_load_cfg):
        """test _config_load - bogus values"""
        parser = configparser.ConfigParser()
        parser["foo"] = {"foo": "bar"}
        mock_load_cfg.return_value = parser
        self.eabhandler._config_load()
        self.assertFalse(self.eabhandler.key_file)

    @patch("acme2certifier.eabhandlers.base.load_config")
    def test_005_config_load(self, mock_load_cfg):
        """test _config_load - bogus values"""
        parser = configparser.ConfigParser()
        parser["EABhandler"] = {"foo": "bar"}
        mock_load_cfg.return_value = parser
        self.eabhandler._config_load()
        self.assertFalse(self.eabhandler.key_file)

    @patch("acme2certifier.eabhandlers.base.load_config")
    def test_006_config_load(self, mock_load_cfg):
        """test _config_load - bogus values"""
        parser = configparser.ConfigParser()
        parser["EABhandler"] = {"key_file": "key_file"}
        mock_load_cfg.return_value = parser
        self.eabhandler._config_load()
        self.assertEqual("key_file", self.eabhandler.key_file)

    def test_007_mac_key_get(self):
        """test mac_key_get without file specified and without kid"""
        with self.assertLogs("test_a2c", level="WARNING") as lcm:
            self.assertFalse(self.eabhandler.mac_key_get(None))
        self.assertIn("WARNING:test_a2c:MAC key retrieval failed: kid=None", lcm.output)

    def test_008_mac_key_get_missing_key_file(self):
        """test mac_key_get with kid but no key_file"""
        from acme2certifier.eabhandlers.base import EABStoreError

        with self.assertLogs("test_a2c", level="WARNING") as lcm:
            with self.assertRaises(EABStoreError):
                self.eabhandler.mac_key_get("kid")
        self.assertIn(
            "WARNING:test_a2c:MAC key retrieval failed: key_file is None",
            lcm.output,
        )

    @patch("builtins.open", mock_open(read_data="foo"), create=True)
    def test_009_mac_key_get(self):
        """test mac_key_get with file but no kid"""
        self.eabhandler.key_file = "file"
        with self.assertLogs("test_a2c", level="WARNING") as lcm:
            self.assertFalse(self.eabhandler.mac_key_get(None))
        self.assertIn("WARNING:test_a2c:MAC key retrieval failed: kid=None", lcm.output)

    @patch(
        "acme2certifier.eabhandlers.kid_profile_handler.EABhandler.keyfile_content_load"
    )
    @patch("builtins.open", mock_open(read_data="foo"), create=True)
    def test_010_mac_key_get(self, mock_json):
        """test mac_key_get json reader return bogus values"""
        self.eabhandler.key_file = "file"
        mock_json.return_value = {"foo", "bar"}
        with self.assertLogs("test_a2c", level="WARNING") as lcm:
            self.assertFalse(self.eabhandler.mac_key_get("kid"))
        self.assertIn(
            "WARNING:test_a2c:MAC key retrieval failed: kid=kid not found in key file",
            lcm.output,
        )

    @patch(
        "acme2certifier.eabhandlers.kid_profile_handler.EABhandler.keyfile_content_load"
    )
    @patch("builtins.open", mock_open(read_data="foo"), create=True)
    def test_011_mac_key_get(self, mock_json):
        """test mac_key_get json match"""
        self.eabhandler.key_file = "file"
        mock_json.return_value = {"kid": {"hmac": "mac", "foo": "bar"}}
        self.assertEqual("mac", self.eabhandler.mac_key_get("kid"))

    @patch(
        "acme2certifier.eabhandlers.kid_profile_handler.EABhandler.keyfile_content_load"
    )
    @patch("builtins.open", mock_open(read_data="foo"), create=True)
    def test_012_mac_key_get(self, mock_json):
        """test mac_key_get json no match"""
        self.eabhandler.key_file = "file"
        mock_json.return_value = {"kid1": "mac"}
        with self.assertLogs("test_a2c", level="WARNING") as lcm:
            self.assertFalse(self.eabhandler.mac_key_get("kid"))
        self.assertIn(
            "WARNING:test_a2c:MAC key retrieval failed: kid=kid not found in key file",
            lcm.output,
        )

    @patch(
        "acme2certifier.eabhandlers.kid_profile_handler.EABhandler.keyfile_content_load"
    )
    @patch("builtins.open", mock_open(read_data="foo"), create=True)
    def test_013_mac_key_get(self, mock_json):
        """test mac_key_get json load exception"""
        self.eabhandler.key_file = "file"
        mock_json.side_effect = Exception("ex_json_load")
        from acme2certifier.eabhandlers.base import EABStoreError

        with self.assertLogs("test_a2c", level="INFO") as lcm:
            with self.assertRaises(EABStoreError):
                self.eabhandler.mac_key_get("kid")
        self.assertIn(
            "ERROR:test_a2c:Failed to retrieve MAC key for kid=kid: ex_json_load",
            lcm.output,
        )

    @patch(
        "acme2certifier.eabhandlers.kid_profile_handler.EABhandler.keyfile_content_load"
    )
    @patch("builtins.open", mock_open(read_data="foo"), create=True)
    def test_014_mac_key_get(self, mock_json):
        """test mac_key_get kid present but missing hmac"""
        self.eabhandler.key_file = "file"
        mock_json.return_value = {"kid": {"foo": "bar"}}
        with self.assertLogs("test_a2c", level="WARNING") as lcm:
            self.assertFalse(self.eabhandler.mac_key_get("kid"))
        self.assertIn(
            "WARNING:test_a2c:MAC key retrieval failed: kid=kid missing hmac in key file",
            lcm.output,
        )

    def test_015_wllist_check(self):
        """CAhandler._wllist_check failed check as empty entry"""
        list_ = ["bar.foo$", "foo.bar$"]
        entry = None
        self.assertFalse(self.eabhandler._wllist_check(entry, list_))

    def test_016_wllist_check(self):
        """CAhandler._wllist_check check against empty list"""
        list_ = []
        entry = "host.bar.foo"
        self.assertTrue(self.eabhandler._wllist_check(entry, list_))

    def test_017_wllist_check(self):
        """CAhandler._wllist_check successful check against 1st element of a list"""
        list_ = ["bar.foo$", "foo.bar$"]
        entry = "host.bar.foo"
        self.assertTrue(self.eabhandler._wllist_check(entry, list_))

    def test_018_wllist_check(self):
        """CAhandler._wllist_check unsuccessful as endcheck failed"""
        list_ = ["bar.foo$", "foo.bar$"]
        entry = "host.bar.foo.bar_"
        self.assertFalse(self.eabhandler._wllist_check(entry, list_))

    def test_019_wllist_check(self):
        """CAhandler._wllist_check successful without $"""
        list_ = ["bar.foo", "foo.bar$"]
        entry = "host.bar.foo.bar_"
        self.assertTrue(self.eabhandler._wllist_check(entry, list_))

    def test_020_wllist_check(self):
        """CAhandler._wllist_check wildcard check"""
        list_ = ["bar.foo$", "foo.bar$"]
        entry = "*.bar.foo"
        self.assertTrue(self.eabhandler._wllist_check(entry, list_))

    def test_021_wllist_check(self):
        """CAhandler._wllist_check failed wildcard check"""
        list_ = ["bar.foo$", "foo.bar$"]
        entry = "*.bar.foo_"
        self.assertFalse(self.eabhandler._wllist_check(entry, list_))

    def test_022_wllist_check(self):
        """CAhandler._wllist_check not end check"""
        list_ = ["bar.foo$", "foo.bar$"]
        entry = "bar.foo gna"
        self.assertFalse(self.eabhandler._wllist_check(entry, list_))

    def test_023_wllist_check(self):
        """CAhandler._wllist_check $ at the end"""
        list_ = ["bar.foo$", "foo.bar$"]
        entry = "bar.foo$"
        self.assertFalse(self.eabhandler._wllist_check(entry, list_))

    def test_024_wllist_check(self):
        """CAhandler._wllist_check check against empty list flip"""
        list_ = []
        entry = "host.bar.foo"
        self.assertFalse(self.eabhandler._wllist_check(entry, list_, True))

    def test_025_wllist_check(self):
        """CAhandler._wllist_check flip successful check"""
        list_ = ["bar.foo$", "foo.bar$"]
        entry = "host.bar.foo"
        self.assertFalse(self.eabhandler._wllist_check(entry, list_, True))

    def test_026_wllist_check(self):
        """CAhandler._wllist_check flip unsuccessful check"""
        list_ = ["bar.foo$", "foo.bar$"]
        entry = "host.bar.foo"
        self.assertFalse(self.eabhandler._wllist_check(entry, list_, True))

    def test_027_wllist_check(self):
        """CAhandler._wllist_check unsuccessful whildcard check"""
        list_ = ["foo.bar$", r"\*.bar.foo"]
        entry = "host.bar.foo"
        self.assertFalse(self.eabhandler._wllist_check(entry, list_))

    def test_028_wllist_check(self):
        """CAhandler._wllist_check successful whildcard check"""
        list_ = ["foo.bar$", r"\*.bar.foo"]
        entry = "*.bar.foo"
        self.assertTrue(self.eabhandler._wllist_check(entry, list_))

    def test_029_wllist_check(self):
        """CAhandler._wllist_check DNS wildcard matches a name under bar.foo"""
        list_ = ["foo.bar$", "*.bar.foo"]
        entry = "foo.bar.foo"
        self.assertTrue(self.eabhandler._wllist_check(entry, list_))

    @patch("acme2certifier.acme_srv.helpers.domain_utils.csr_san_get")
    def test_030_chk_san_lists_get(self, mock_san):
        """CAhandler._chk_san_lists_get()"""
        csr = "csr"
        mock_san.return_value = ["dns:foo.bar", "dns:bar.foo"]
        self.assertEqual(
            (["foo.bar", "bar.foo"], []), self.eabhandler._chk_san_lists_get(csr)
        )

    @patch("acme2certifier.acme_srv.helpers.domain_utils.csr_san_get")
    def test_031_chk_san_lists_get(self, mock_san):
        """CAhandler._chk_san_lists_get()"""
        csr = "csr"
        mock_san.return_value = ["dns:foo.bar", "bar.foo"]
        self.assertEqual(
            (["foo.bar"], [False]), self.eabhandler._chk_san_lists_get(csr)
        )

    @patch("acme2certifier.acme_srv.helpers.domain_utils.csr_san_get")
    def test_032_chk_san_lists_get(self, mock_san):
        """CAhandler._chk_san_lists_get()"""
        csr = "csr"
        mock_san.return_value = None
        self.assertEqual(([], []), self.eabhandler._chk_san_lists_get(csr))

    @patch("acme2certifier.acme_srv.helpers.eab_profile.csr_cn_get")
    def test_033_cn_add(self, mock_cnget):
        """CAhandler._cn_add()"""
        csr = "csr"
        san_list = ["foo.bar", "bar.foo"]
        mock_cnget.return_value = "foobar.bar"
        self.assertEqual(
            ["foo.bar", "bar.foo", "foobar.bar"], self.eabhandler._cn_add(csr, san_list)
        )

    @patch("acme2certifier.acme_srv.helpers.eab_profile.csr_cn_get")
    def test_034_cn_add(self, mock_cnget):
        """CAhandler._cn_add()"""
        csr = "csr"
        san_list = ["foo.bar", "bar.foo"]
        mock_cnget.return_value = "bar.foo"
        self.assertEqual(["foo.bar", "bar.foo"], self.eabhandler._cn_add(csr, san_list))

    @patch("builtins.open", mock_open(read_data='{"foo": "bar"}'), create=True)
    def test_035_key_file_load(self):
        """CAhandler._cn_add()"""
        self.eabhandler.key_file = "file"
        self.assertEqual({"foo": "bar"}, self.eabhandler.key_file_load())

    @patch("builtins.open", mock_open(read_data="foobar:\n  foo: foobar"), create=True)
    def test_036_key_file_load(self):
        """CAhandler._key_file_load()"""
        self.eabhandler.key_file = "file"
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(
                {"foobar": {"foo": "foobar"}}, self.eabhandler.key_file_load()
            )
        self.assertIn(
            "ERROR:test_a2c:Failed to parse key file content as JSON: Expecting value: line 1 column 1 (char 0)",
            lcm.output,
        )

    @patch("builtins.open", mock_open(read_data='{"foo": "bar"}'), create=True)
    def test_037_key_file_load(self):
        """CAhandler._key_file_load()"""
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertFalse(self.eabhandler.key_file_load())
        self.assertIn(
            "ERROR:test_a2c:No key_file specified for EAB profile loading.",
            lcm.output,
        )

    @patch("builtins.open", mock_open(read_data="foobar: ="), create=True)
    def test_038_key_file_load(self):
        """CAhandler._key_file_load()"""
        self.eabhandler.key_file = "file"
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertFalse(self.eabhandler.key_file_load())
        self.assertIn(
            "ERROR:test_a2c:Failed to parse key file content as JSON: Expecting value: line 1 column 1 (char 0)",
            lcm.output,
        )
        self.assertIn(
            "ERROR:test_a2c:Failed to parse key file content as YAML: ConstructorError at line 1 column 9",
            lcm.output,
        )

    @patch(
        "acme2certifier.eabhandlers.kid_profile_handler.EABhandler.keyfile_content_load"
    )
    @patch("builtins.open", mock_open(read_data='{"foo": "bar"}'), create=True)
    def test_039_key_file_load(self, mock_load):
        """CAhandler._key_file_load()"""
        self.eabhandler.key_file = "file"
        mock_load.side_effect = Exception("ex_load")
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertFalse(self.eabhandler.key_file_load())
        self.assertIn("ERROR:test_a2c:Failed to load key file: ex_load", lcm.output)

    @patch("acme2certifier.eabhandlers.kid_profile_handler.EABhandler._wllist_check")
    @patch("acme2certifier.eabhandlers.kid_profile_handler.EABhandler._cn_add")
    @patch(
        "acme2certifier.eabhandlers.kid_profile_handler.EABhandler._chk_san_lists_get"
    )
    def test_040_allowed_domains_check(self, mock_san, mock_cn, mock_wlc):
        """test EABhanlder._allowed_domains_check()"""
        mock_san.return_value = (["foo"], [])
        mock_cn.return_value = ["foo", "bar"]
        mock_wlc.side_effect = [True, True]
        self.assertFalse(
            self.eabhandler._allowed_domains_check("csr", ["domain", "list"])
        )

    @patch("acme2certifier.eabhandlers.kid_profile_handler.EABhandler._wllist_check")
    @patch("acme2certifier.eabhandlers.kid_profile_handler.EABhandler._cn_add")
    @patch(
        "acme2certifier.eabhandlers.kid_profile_handler.EABhandler._chk_san_lists_get"
    )
    def test_041_allowed_domains_check(self, mock_san, mock_cn, mock_wlc):
        """test EABhanlder._allowed_domains_check()"""
        mock_san.return_value = (["foo"], [False])
        mock_cn.return_value = ["foo", "bar"]
        mock_wlc.side_effect = [True, True]
        self.assertEqual(
            "Either CN or SANs are not allowed by profile",
            self.eabhandler._allowed_domains_check("csr", ["domain", "list"]),
        )

    @patch("acme2certifier.eabhandlers.kid_profile_handler.EABhandler._wllist_check")
    @patch("acme2certifier.eabhandlers.kid_profile_handler.EABhandler._cn_add")
    @patch(
        "acme2certifier.eabhandlers.kid_profile_handler.EABhandler._chk_san_lists_get"
    )
    def test_042_allowed_domains_check(self, mock_san, mock_cn, mock_wlc):
        """test EABhanlder._allowed_domains_check()"""
        mock_san.return_value = (["foo"], [])
        mock_cn.return_value = ["foo", "bar"]
        mock_wlc.side_effect = [False, True]
        self.assertEqual(
            "Either CN or SANs are not allowed by profile",
            self.eabhandler._allowed_domains_check("csr", ["domain", "list"]),
        )

    @patch("acme2certifier.eabhandlers.kid_profile_handler.EABhandler.key_file_load")
    def test_043_eab_profile_get(self, mock_prof):
        """test EABhandler._eab_profile_get()"""
        mock_prof.return_value = {
            "eab_kid": {"cahandler": {"foo_parameter": "bar_parameter"}}
        }
        models_mock = MagicMock()
        models_mock.DBstore().certificate_lookup.return_value = {
            "foo": "bar",
            "order__account__eab_kid": "eab_kid",
        }
        modules = {"acme2certifier.acme_srv.db_handler": models_mock}
        patch.dict("sys.modules", modules).start()
        self.assertEqual(
            {"foo_parameter": "bar_parameter"}, self.eabhandler.eab_profile_get("csr")
        )

    @patch("acme2certifier.eabhandlers.kid_profile_handler.EABhandler.key_file_load")
    def test_044_eab_profile_get(self, mock_prof):
        """test EABhandler._eab_profile_get()"""
        mock_prof.return_value = {
            "eab_kid": {"cahandler1": {"foo_parameter": "bar_parameter"}}
        }
        models_mock = MagicMock()
        models_mock.DBstore().certificate_lookup.return_value = {
            "foo": "bar",
            "order__account__eab_kid": "eab_kid",
        }
        modules = {"acme2certifier.acme_srv.db_handler": models_mock}
        patch.dict("sys.modules", modules).start()
        self.assertFalse(self.eabhandler.eab_profile_get("csr"))

    @patch("acme2certifier.eabhandlers.kid_profile_handler.EABhandler.key_file_load")
    def test_045_eab_profile_get(self, mock_prof):
        """test EABhandler._eab_profile_get()"""
        mock_prof.return_value = {
            "eab_kid": {"cahandler": {"foo_parameter": "bar_parameter"}}
        }
        models_mock = MagicMock()
        models_mock.DBstore().certificate_lookup.return_value = {
            "foo": "bar",
            "1order__account__eab_kid": "eab_kid",
        }
        modules = {"acme2certifier.acme_srv.db_handler": models_mock}
        patch.dict("sys.modules", modules).start()
        # enrollment: a result lacking the eab_kid field does not mean "no eab_kid"
        from acme2certifier.acme_srv.helpers.eab_profile import EabProfileLookupError

        with self.assertRaises(EabProfileLookupError):
            self.eabhandler.eab_profile_get("csr")
        self.assertFalse(self.eabhandler.eab_profile_get("cert", revocation=True))

    @patch("acme2certifier.eabhandlers.kid_profile_handler.EABhandler.key_file_load")
    def test_046_eab_profile_get(self, mock_prof):
        """test EABhandler._eab_profile_get()"""
        mock_prof.return_value = {
            "eab_kid": {"cahandler": {"foo_parameter": "bar_parameter"}}
        }
        models_mock = MagicMock()
        models_mock.DBstore().certificate_lookup.return_value = {
            "foo": "bar",
            "order__account__eab_kid": "eab_kid1",
        }
        modules = {"acme2certifier.acme_srv.db_handler": models_mock}
        patch.dict("sys.modules", modules).start()
        from acme2certifier.acme_srv.helpers.eab_profile import EabProfileLookupError

        # the store has no entry for this kid: an error, not an empty profile
        with self.assertRaises(EabProfileLookupError):
            self.eabhandler.eab_profile_get("csr")
        self.assertFalse(self.eabhandler.eab_profile_get("csr", revocation=True))

    @patch("acme2certifier.eabhandlers.kid_profile_handler.EABhandler.key_file_load")
    def test_047_eab_profile_get(self, mock_prof):
        """test EABhandler._eab_profile_get()"""
        mock_prof.return_value = {
            "eab_kid": {"cahandler": {"foo_parameter": "bar_parameter"}}
        }
        models_mock = MagicMock()
        models_mock.DBstore().certificate_lookup.side_effect = Exception("ex_db_lookup")
        modules = {"acme2certifier.acme_srv.db_handler": models_mock}
        patch.dict("sys.modules", modules).start()
        from acme2certifier.acme_srv.helpers.eab_profile import EabProfileLookupError

        # enrollment is refused: a lookup which failed does not mean "no eab_kid"
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            with self.assertRaises(EabProfileLookupError):
                self.eabhandler.eab_profile_get("csr")
        self.assertIn(
            "ERROR:test_a2c:Database error while retrieving eab_kid: ex_db_lookup",
            lcm.output,
        )
        # revocation goes on without a profile
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertFalse(self.eabhandler.eab_profile_get("cert", revocation=True))
        self.assertIn(
            "ERROR:test_a2c:Database error while retrieving eab_kid: ex_db_lookup",
            lcm.output,
        )

    def test_048_eab_kid_get_revocation(self):
        """test EABhandler.eab_kid_get() with revocation=True uses cert_raw"""
        models_mock = MagicMock()
        models_mock.DBstore().certificate_lookup.return_value = {
            "order__account__eab_kid": "kid_rev"
        }
        modules = {"acme2certifier.acme_srv.db_handler": models_mock}
        patch.dict("sys.modules", modules).start()
        result = self.eabhandler.eab_kid_get("cert_raw_data", revocation=True)
        self.assertEqual(result, "kid_rev")
        call_args = models_mock.DBstore().certificate_lookup.call_args
        self.assertEqual(call_args[0][0], "cert_raw")

    @patch("acme2certifier.eabhandlers.kid_profile_handler.EABhandler.key_file_load")
    @patch("acme2certifier.eabhandlers.kid_profile_handler.EABhandler.eab_kid_get")
    def test_049_cahandler_name_get(self, mock_kid, mock_prof):
        """cahandler_name_get returns the per-kid registry name"""
        mock_prof.return_value = {"kid1": {"cahandler_name": "ejbca"}}
        mock_kid.return_value = "kid1"
        self.assertEqual(self.eabhandler.cahandler_name_get("csr"), "ejbca")

    @patch("acme2certifier.eabhandlers.kid_profile_handler.EABhandler.key_file_load")
    @patch("acme2certifier.eabhandlers.kid_profile_handler.EABhandler.eab_kid_get")
    def test_050_cahandler_name_get_missing(self, mock_kid, mock_prof):
        """cahandler_name_get returns None when the kid has no cahandler_name"""
        mock_prof.return_value = {"kid1": {"cahandler": {"foo": "bar"}}}
        mock_kid.return_value = "kid1"
        self.assertIsNone(self.eabhandler.cahandler_name_get("csr"))

    def test_051_eab_kid_get_enrollment_certificate(self):
        """eab_kid_get() returns the kid behind the certificate in enrollment"""
        from acme2certifier.acme_srv.helpers.config import (
            enrollment_certificate_reset,
            enrollment_certificate_set,
        )

        models_mock = MagicMock()
        dbstore = models_mock.DBstore.return_value
        dbstore.certificate_lookup.side_effect = lambda key, _value, vlist=None: {
            "order__account__eab_kid": f"kid_by_{key}"
        }
        with patch.dict(
            "sys.modules", {"acme2certifier.acme_srv.db_handler": models_mock}
        ):
            token = enrollment_certificate_set("certname", self.logger)
            try:
                self.assertEqual("kid_by_name", self.eabhandler.eab_kid_get("csr"))
                self.assertEqual(
                    ("name", "certname"), dbstore.certificate_lookup.call_args[0]
                )
                # a revocation still searches by the certificate it was given
                self.assertEqual(
                    "kid_by_cert_raw",
                    self.eabhandler.eab_kid_get("cert_raw", revocation=True),
                )
            finally:
                enrollment_certificate_reset(token, self.logger)
            self.assertEqual("kid_by_csr", self.eabhandler.eab_kid_get("csr"))

    def test_052_eab_kid_get_lookup_empty(self):
        """eab_kid_get() fails closed when the lookup comes back empty"""
        from acme2certifier.acme_srv.helpers.eab_profile import EabProfileLookupError

        models_mock = MagicMock()
        modules = {"acme2certifier.acme_srv.db_handler": models_mock}
        patch.dict("sys.modules", modules).start()
        # {} from the wsgi handler (a failed query included), None from django
        for lookup_result in ({}, None):
            models_mock.DBstore().certificate_lookup.return_value = lookup_result
            with self.assertRaises(EabProfileLookupError):
                self.eabhandler.eab_kid_get("csr")
            self.assertIsNone(self.eabhandler.eab_kid_get("cert", revocation=True))

    def test_053_eab_kid_get_account_without_kid(self):
        """eab_kid_get() accepts an account which has no eab_kid"""
        models_mock = MagicMock()
        modules = {"acme2certifier.acme_srv.db_handler": models_mock}
        patch.dict("sys.modules", modules).start()
        for eab_kid in (None, ""):
            models_mock.DBstore().certificate_lookup.return_value = {
                "name": "cert_name",
                "order__account__eab_kid": eab_kid,
            }
            self.assertFalse(self.eabhandler.eab_kid_get("csr"))

    @patch("acme2certifier.eabhandlers.kid_profile_handler.EABhandler.key_file_load")
    def test_054_cahandler_name_get_lookup_failed(self, mock_prof):
        """cahandler_name_get() does not turn a failed kid lookup into None"""
        from acme2certifier.acme_srv.helpers.eab_profile import EabProfileLookupError

        mock_prof.return_value = {"kid1": {"cahandler_name": "ejbca"}}
        models_mock = MagicMock()
        models_mock.DBstore().certificate_lookup.side_effect = Exception("ex_db_lookup")
        modules = {"acme2certifier.acme_srv.db_handler": models_mock}
        patch.dict("sys.modules", modules).start()
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            with self.assertRaises(EabProfileLookupError):
                self.eabhandler.cahandler_name_get("csr")
        self.assertIn(
            "ERROR:test_a2c:Database error while retrieving eab_kid: ex_db_lookup",
            lcm.output,
        )

    @patch("acme2certifier.eabhandlers.kid_profile_handler.EABhandler.key_file_load")
    def test_055_eab_profile_get_hmac_only_kid(self, mock_prof):
        """A kid that is in the store with only an hmac still has an empty profile"""
        mock_prof.return_value = {"eab_kid": {"hmac": "mac"}}
        models_mock = MagicMock()
        models_mock.DBstore().certificate_lookup.return_value = {
            "name": "cert_name",
            "order__account__eab_kid": "eab_kid",
        }
        modules = {"acme2certifier.acme_srv.db_handler": models_mock}
        patch.dict("sys.modules", modules).start()
        self.assertFalse(self.eabhandler.eab_profile_get("csr"))

    @patch("builtins.open", mock_open(read_data=""), create=True)
    def test_056_mac_key_get_empty_key_file(self):
        """mac_key_get raises if the key file is not a kid -> profile mapping"""
        from acme2certifier.eabhandlers.base import EABStoreError

        self.eabhandler.key_file = "file"
        with self.assertLogs("test_a2c", level="INFO"):
            with self.assertRaises(EABStoreError):
                self.eabhandler.mac_key_get("kid")

    @patch("builtins.open")
    def test_057_key_file_load_exception(self, mock_file):
        """key_file_load raises on a load error only if strict is set"""
        from acme2certifier.eabhandlers.base import EABStoreError

        self.eabhandler.key_file = "file"
        mock_file.side_effect = Exception("ex_open")
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual({}, self.eabhandler.key_file_load())
            with self.assertRaises(EABStoreError):
                self.eabhandler.key_file_load(strict=True)
        self.assertIn("ERROR:test_a2c:Failed to load key file: ex_open", lcm.output)

    def test_058_keyfile_content_load_strict(self):
        """keyfile_content_load raises on unparsable content only if strict is set"""
        from acme2certifier.eabhandlers.base import EABStoreError

        with self.assertLogs("test_a2c", level="INFO"):
            self.assertEqual({}, self.eabhandler.keyfile_content_load("{ [ : "))
            with self.assertRaises(EABStoreError):
                self.eabhandler.keyfile_content_load("{ [ : ", strict=True)

    @patch("builtins.open", mock_open(read_data="{ [ : "), create=True)
    def test_059_key_file_load_reraises_parse_error(self):
        """strict key_file_load re-raises a parse error from keyfile_content_load."""
        from acme2certifier.eabhandlers.base import EABStoreError

        self.eabhandler.key_file = "file"
        with self.assertLogs("test_a2c", level="INFO"):
            with self.assertRaises(EABStoreError):
                self.eabhandler.key_file_load(strict=True)

    def test_060_key_file_load_strict_without_key_file(self):
        """strict key_file_load raises when key_file is not configured."""
        from acme2certifier.eabhandlers.base import EABStoreError

        with self.assertLogs("test_a2c", level="ERROR") as lcm:
            with self.assertRaises(EABStoreError):
                self.eabhandler.key_file_load(strict=True)
        self.assertIn(
            "ERROR:test_a2c:No key_file specified for EAB profile loading.",
            lcm.output,
        )

    def test_061_keyfile_content_load_no_secret_in_log(self):
        """EABhandler.keyfile_content_load() a YAML error must not quote the key file"""
        for content in (
            "kid:\n  cahandler:\n    api_password: %topsecret\n",
            "kid:\n  cahandler:\n    api_password: !topsecret\n",
            "kid:\n  cahandler:\n    api_password: *topsecret\n",
            "kid:\n\thmac: topsecret\n",
            '{"kid": {"hmac": "topsecret',
            '{"kid": {"hmac": "topsecret" "cahandler": {}}}',
        ):
            with self.assertLogs("test_a2c", level="DEBUG") as lcm:
                self.assertFalse(self.eabhandler.keyfile_content_load(content))
            self.assertIn(
                "Failed to parse key file content as YAML", "".join(lcm.output)
            )
            self.assertNotIn("topsecret", "".join(lcm.output))


if __name__ == "__main__":

    unittest.main()
