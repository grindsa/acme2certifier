#!/usr/bin/python
# -*- coding: utf-8 -*-
"""unittests for EAB profile section-key normalization"""

# pylint: disable=C0415
import sys
import unittest

sys.path.insert(0, ".")
sys.path.insert(1, "..")


class TestEabProfileNormalize(unittest.TestCase):
    """test eab_profile_entry_normalize / eab_profiles_normalize"""

    def setUp(self):
        from acme2certifier.acme_srv.helpers.eab_profile import (
            eab_profile_entry_normalize,
            eab_profile_kid_entry_get,
            eab_profiles_normalize,
        )

        self.normalize_entry = eab_profile_entry_normalize
        self.normalize_profiles = eab_profiles_normalize
        self.kid_entry_get = eab_profile_kid_entry_get

    def test_001_order_section_case(self):
        """Order section title is lowercased"""
        result = self.normalize_entry(
            {
                "hmac": "mac",
                "Order": {"allowed_domainlist": ["www.example.com"]},
            }
        )
        self.assertIn("order", result)
        self.assertNotIn("Order", result)
        self.assertEqual(result["order"]["allowed_domainlist"], ["www.example.com"])

    def test_002_cahandler_section_case(self):
        """Cahandler section title is lowercased"""
        result = self.normalize_entry({"HMAC": "mac", "Cahandler": {"ca_name": "pki"}})
        self.assertEqual(result["hmac"], "mac")
        self.assertEqual(result["cahandler"]["ca_name"], "pki")

    def test_003_nested_keys_unchanged(self):
        """Nested keys inside sections keep their case"""
        result = self.normalize_entry(
            {"hmac": "mac", "order": {"Allowed_Domainlist": ["a.com"]}}
        )
        self.assertIn("Allowed_Domainlist", result["order"])

    def test_004_profiles_map(self):
        """Kid ids stay as-is; entries are normalized"""
        result = self.normalize_profiles(
            {
                "keyid_01": {
                    "hmac": "mac",
                    "Order": {"allowed_domainlist": ["www.example.com"]},
                }
            }
        )
        self.assertIn("keyid_01", result)
        self.assertIn("order", result["keyid_01"])

    def test_005_json_string_entry(self):
        """JSON string profile entry is parsed and normalized"""
        result = self.normalize_entry(
            '{"hmac":"mac","Challenge":{"http_01_support":"False"}}'
        )
        self.assertEqual(result["hmac"], "mac")
        self.assertEqual(result["challenge"]["http_01_support"], "False")

    def test_006_kid_entry_get_on_apply(self):
        """Apply helper lowercases section titles for one kid"""
        profiles = {
            "keyid_01": {
                "hmac": "mac",
                "Order": {"allowed_domainlist": ["www.example.com"]},
            }
        }
        entry = self.kid_entry_get(profiles, "keyid_01")
        self.assertIn("order", entry)
        self.assertNotIn("Order", entry)
        self.assertEqual(self.kid_entry_get(profiles, "missing"), {})

    def test_007_profiles_normalize_non_dict(self):
        """Non-dict profiles map becomes empty"""
        self.assertEqual(self.normalize_profiles(["not", "a", "map"]), {})
        self.assertEqual(self.normalize_profiles(None), {})

    def test_008_profiles_normalize_passthrough_non_object_entry(self):
        """Scalar / non-JSON string entries are kept as-is"""
        result = self.normalize_profiles({"kid_hmac": "raw-hmac-string", "kid_num": 42})
        self.assertEqual(result["kid_hmac"], "raw-hmac-string")
        self.assertEqual(result["kid_num"], 42)

    def test_009_eab_profile_get_cahandler_non_dict(self):
        """Mixin eab_profile_get treats non-dict cahandler as empty"""
        import logging
        from acme2certifier.acme_srv.helpers.eab_profile import EabProfileMixin

        class _Handler(EabProfileMixin):
            def __init__(self):
                self.logger = logging.getLogger("test_a2c")

            def key_file_load(self):
                return {"kid": {"hmac": "x", "cahandler": "not-a-dict"}}

            def eab_kid_get(self, _csr, revocation=False):
                return "kid"

        self.assertEqual(_Handler().eab_profile_get("csr"), {})

    def test_010_kid_entry_require(self):
        """Strict lookup raises if the kid is not a key of the store"""
        from acme2certifier.acme_srv.helpers.eab_profile import (
            EabProfileLookupError,
            eab_profile_kid_entry_require,
        )

        profiles = {"keyid_01": {"hmac": "mac", "Order": {"foo": "bar"}}}
        self.assertIn("order", eab_profile_kid_entry_require(profiles, "keyid_01"))
        self.assertEqual(eab_profile_kid_entry_require(profiles, None), {})
        for store in (profiles, {}, None):
            with self.assertRaises(EabProfileLookupError):
                eab_profile_kid_entry_require(store, "missing")

    def test_011_mixin_kid_not_in_profile_store(self):
        """Mixin lookups raise for enrollment and stay lenient for revocation"""
        import logging
        from acme2certifier.acme_srv.helpers.eab_profile import (
            EabProfileLookupError,
            EabProfileMixin,
        )

        class _Handler(EabProfileMixin):
            def __init__(self):
                self.logger = logging.getLogger("test_a2c")

            def key_file_load(self):
                return {}

            def eab_kid_get(self, _csr, revocation=False):
                return "kid"

        handler = _Handler()
        with self.assertRaises(EabProfileLookupError):
            handler.eab_profile_get("csr")
        with self.assertRaises(EabProfileLookupError):
            handler.cahandler_name_get("csr")
        self.assertEqual(handler.eab_profile_get("cert", revocation=True), {})
        self.assertIsNone(handler.cahandler_name_get("cert", revocation=True))


if __name__ == "__main__":
    unittest.main()
