#!/usr/bin/python
# -*- coding: utf-8 -*-
"""unittests for acme2certifier"""

import unittest
import sys
import os

try:
    from mock import patch, MagicMock, Mock
except ImportError:
    from unittest.mock import patch, MagicMock, Mock

sys.path.insert(0, ".")
sys.path.insert(1, "..")


def dict_from_row(row):
    """small helper to convert a select list into a dictionary"""
    return dict(zip(row.keys(), row))


def _cleanup(dir_path):
    """cleanup function"""
    # remove old db
    if os.path.exists(dir_path + "/acme_test.db"):
        try:
            os.remove(dir_path + "/acme_test.db")
        except:
            print("failed removal")


class TestACMEHandler(unittest.TestCase):
    """test class for cgi_handler"""

    def setUp(self):
        """setup unittest"""
        from acme2certifier.dbhandlers.wsgi_handler import DBstore, initialize
        from acme2certifier.acme_srv.version import __dbversion__
        import logging

        logging.basicConfig(level=logging.CRITICAL)
        self.logger = logging.getLogger("test_a2c")
        self.dir_path = os.path.dirname(os.path.realpath(__file__))
        self.dbstore = DBstore(False, self.logger, self.dir_path + "/acme_test.db")
        self.initialize = initialize
        self.dbversion = __dbversion__
        _cleanup(self.dir_path)
        self.dbstore._db_create()

    def tearDown(self):
        """teardown"""
        _cleanup(self.dir_path)

    def test_001_default(self):
        """default test which always passes"""
        self.assertEqual("foo", "foo")

    def test_002_nonce_add(self):
        """test DBstore.nonce_add() method"""
        self.assertEqual(1, self.dbstore.nonce_add("aaa"))

    def test_003_nonce_add_2(self):
        """test DBstore.nonce_add() method"""
        self.dbstore.nonce_add("aaa")
        self.assertEqual(2, self.dbstore.nonce_add("bbb"))

    def test_004_nonce_check_1(self):
        """test DBstore.nonce_check() method"""
        self.dbstore.nonce_add("aaa")
        self.assertTrue(self.dbstore.nonce_check("aaa"))

    def test_005_nonce_check_2(self):
        """test DBstore.nonce_check() method"""
        self.dbstore.nonce_add("aaa")
        self.dbstore.nonce_add("bbb")
        self.assertTrue(self.dbstore.nonce_check("bbb"))

    def test_006_nonce_check_3(self):
        """test DBstore.nonce_check() method for a non existing entry"""
        self.assertFalse(self.dbstore.nonce_check("ccc"))

    def test_007_nonce_delete(self):
        """test DBstore.nonce_delete() method"""
        self.dbstore.nonce_add("bbb")
        self.assertEqual(None, self.dbstore.nonce_delete("bbb"))

    def test_008_nonce_delete_check(self):
        """test DBstore.nonce_delete() method for deleted entry"""
        self.assertFalse(self.dbstore.nonce_check("bbb"))

    def test_009_nonce_consume(self):
        """test DBstore.nonce_consume() deletes once then returns 0"""
        self.dbstore.nonce_add("ccc")
        self.assertEqual(1, self.dbstore.nonce_consume("ccc"))
        self.assertFalse(self.dbstore.nonce_check("ccc"))
        self.assertEqual(0, self.dbstore.nonce_consume("ccc"))

    def test_010_nonce_unique_rejects_duplicate(self):
        """test nonce column uniqueness rejects a second insert of the same value"""
        self.dbstore.nonce_add("dup")
        with self.assertRaises(Exception):
            self.dbstore.nonce_add("dup")

    def test_011_accout_add(self):
        """test DBstore.account_add() method for a new entry without eab_kid"""
        data_dic = {
            "alg": "alg1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "contact": "contact1",
            "name": "name1",
        }
        self.assertEqual(("name1", True), self.dbstore.account_add(data_dic))

    def test_012_accout_add(self):
        """test DBstore.account_add() method for a new entry including eab_kid"""
        data_dic = {
            "alg": "alg1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "contact": "contact1",
            "name": "name1",
            "eab_kid": "eab_kid1",
        }
        self.assertEqual(("name1", True), self.dbstore.account_add(data_dic))

    def test_013_accout_add(self):
        """test DBstore.account_add() method for a new entry"""
        data_dic = {
            "alg": "alg1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "contact": "contact1",
            "name": "name1",
        }
        self.dbstore.account_add(data_dic)
        data_dic = {
            "alg": "alg2",
            "jwk": "jwk2",
            "contact": "contact2",
            "name": "name2",
        }
        self.assertEqual(("name2", True), self.dbstore.account_add(data_dic))

    def test_014_accout_add(self):
        """test DBstore.account_add() method for an new entry"""
        data_dic = {
            "alg": "alg1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "contact": "contact1",
            "name": "name1",
        }
        self.dbstore.account_add(data_dic)
        data_dic = {
            "alg": "alg2",
            "jwk": "jwk2",
            "contact": "contact2",
            "name": "name2",
        }
        self.dbstore.account_add(data_dic)
        data_dic = {
            "alg": "alg3",
            "jwk": "jwk3",
            "contact": "contact3",
            "name": "name3",
        }
        self.assertEqual(("name3", True), self.dbstore.account_add(data_dic))

    def test_015_accout_add(self):
        """test DBstore.account_add() method for an existing entry (jwk already exists)"""
        data_dic = {
            "alg": "alg3",
            "jwk": "jwk3",
            "contact": "contact3",
            "name": "name3",
        }
        self.dbstore.account_add(data_dic)
        data_dic = {
            "alg": "alg4",
            "jwk": "jwk3",
            "contact": "contact4",
            "name": "name4",
        }
        self.assertEqual(("name3", False), self.dbstore.account_add(data_dic))

    def test_016_accout_add(self):
        """test DBstore.account_add() method for an existing entry (jwk already exists) which has an eab-kid"""
        data_dic = {
            "alg": "alg3",
            "jwk": "jwk3",
            "contact": "contact3",
            "name": "name3",
            "eab_kid": "eab_kid3",
        }
        self.dbstore.account_add(data_dic)
        data_dic = {
            "alg": "alg4",
            "jwk": "jwk3",
            "contact": "contact4",
            "name": "name4",
        }
        self.assertEqual(("name3", False), self.dbstore.account_add(data_dic))

    def test_017_accout_search_alg(self):
        """test DBstore.account_seach() method for alg field"""
        data_dic = {
            "alg": "alg2",
            "jwk": "jwk2",
            "contact": "contact2",
            "name": "name2",
        }
        self.dbstore.account_add(data_dic)
        self.assertIn(("contact2"), self.dbstore._account_search("alg", "alg2"))

    def test_018_accout_search_alg(self):
        """test DBstore.account_seach() method for alg field including eab_kid"""
        data_dic = {
            "alg": "alg2",
            "jwk": "jwk2",
            "contact": "contact2",
            "name": "name2",
            "eab_kid": "eab_kid2",
        }
        self.dbstore.account_add(data_dic)
        self.assertIn(("contact2"), self.dbstore._account_search("alg", "alg2"))
        self.assertIn(("eab_kid2"), self.dbstore._account_search("alg", "alg2"))

    def test_019_accout_search_jwk(self):
        """test DBstore.account_seach() method for jwk"""
        data_dic = {
            "alg": "alg1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "contact": "contact1",
            "name": "name1",
        }
        self.dbstore.account_add(data_dic)
        self.assertIn(
            ("contact1"),
            self.dbstore._account_search("jwk", '{"key11": "val11", "key12": "val12"}'),
        )

    def test_020_accout_search_jwk(self):
        """test DBstore.account_seach() method for jwk field"""
        data_dic = {
            "alg": "alg1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "contact": "contact1",
            "name": "name1",
        }
        self.dbstore.account_add(data_dic)
        data_dic = {
            "alg": "alg2",
            "jwk": "jwk2",
            "contact": "contact2",
            "name": "name2",
        }
        self.dbstore.account_add(data_dic)
        self.assertIn(("contact2"), self.dbstore._account_search("jwk", "jwk2"))

    def test_021_accout_search_contact(self):
        """test DBstore.account_seach() method for eab_kid2 field"""
        data_dic = {
            "alg": "alg1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "contact": "contact1",
            "name": "name1",
        }
        self.dbstore.account_add(data_dic)
        data_dic = {
            "alg": "alg2",
            "jwk": "jwk2",
            "contact": "contact2",
            "name": "name2",
        }
        self.dbstore.account_add(data_dic)
        self.assertIn(("jwk2"), self.dbstore._account_search("contact", "contact2"))

    def test_022_accout_search_contact(self):
        """test DBstore.account_seach() method for contact field"""
        data_dic = {
            "alg": "alg1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "contact": "contact1",
            "name": "name1",
        }
        self.dbstore.account_add(data_dic)
        data_dic = {
            "alg": "alg2",
            "jwk": "jwk2",
            "contact": "contact2",
            "name": "name2",
            "eab_kid": "eab_kid2",
        }
        self.dbstore.account_add(data_dic)
        self.assertIn(("jwk2"), self.dbstore._account_search("contact", "contact2"))
        self.assertIn(("eab_kid2"), self.dbstore._account_search("contact", "contact2"))

    def test_023_accout_search_eab(self):
        """test DBstore.account_seach() method for eab field"""
        data_dic = {
            "alg": "alg1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "contact": "contact1",
            "name": "name1",
        }
        self.dbstore.account_add(data_dic)
        data_dic = {
            "alg": "alg2",
            "jwk": "jwk2",
            "contact": "contact2",
            "name": "name2",
            "eab_kid": "eab_kid2",
        }
        self.dbstore.account_add(data_dic)
        self.assertIn(("jwk2"), self.dbstore._account_search("eab_kid", "eab_kid2"))
        self.assertIn(("eab_kid2"), self.dbstore._account_search("eab_kid", "eab_kid2"))

    def test_024_accout_search_exponent(self):
        """test DBstore.account_seach() method for alg field"""
        data_dic = {
            "alg": "alg1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "contact": "contact1",
            "name": "name1",
        }
        self.dbstore.account_add(data_dic)
        data_dic = {
            "alg": "alg2",
            "jwk": "jwk2",
            "contact": "contact2",
            "name": "name2",
        }
        self.dbstore.account_add(data_dic)
        self.assertIn(("name1"), self.dbstore._account_search("name", "name1"))

    def test_025_jkw_load(self):
        """test DBstore.jwk_load() for an existing key"""
        data_dic = {
            "alg": "alg1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "contact": "contact1",
            "name": "name1",
        }
        self.dbstore.account_add(data_dic)
        data_dic = {
            "alg": "alg2",
            "jwk": "jwk2",
            "contact": "contact2",
            "name": "name2",
        }
        self.dbstore.account_add(data_dic)
        self.assertEqual(
            {"alg": "alg1", "key11": "val11", "key12": "val12"},
            self.dbstore.jwk_load("name1"),
        )

    def test_026_accout_search_inactive(self):
        """test DBstore.account_seach() method for alg field"""
        data_dic = {
            "alg": "alg2",
            "jwk": "jwk2",
            "contact": "contact2",
            "name": "name2",
        }
        self.dbstore.account_add(data_dic)
        data_dic = {"name": "name2", "status_id": 7}
        self.dbstore.account_update(data_dic, active=False)
        self.assertIn(
            ("contact2"), self.dbstore._account_search("alg", "alg2", active=False)
        )

    def test_027_accout_search_inactive(self):
        """test DBstore.account_seach() method for alg field"""
        data_dic = {
            "alg": "alg2",
            "jwk": "jwk2",
            "contact": "contact2",
            "name": "name2",
        }
        self.dbstore.account_add(data_dic)
        data_dic = {"name": "name2", "status_id": 7}
        self.dbstore.account_update(data_dic, active=False)
        self.assertFalse(self.dbstore._account_search("alg", "alg2"))

    def test_028_jkw_load(self):
        """test DBstore.jwk_load() for an not existing key"""
        self.assertEqual({}, self.dbstore.jwk_load("not_existing"))

    def test_029_account_delete(self):
        """test DBstore.account_delete() for an existing key"""
        data_dic = {
            "alg": "alg1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "contact": "contact1",
            "name": "name1",
        }
        self.dbstore.account_add(data_dic)
        data_dic = {
            "alg": "alg2",
            "jwk": "jwk2",
            "contact": "contact2",
            "name": "name2",
        }
        self.dbstore.account_add(data_dic)
        self.assertTrue(self.dbstore.account_delete("name2"))

    @patch("acme2certifier.dbhandlers.wsgi_handler.DBstore._identifier_check")
    def test_030_accout_search_failure(self, id_check):
        """test DBstore.account_seach() method for alg field"""
        id_check.return_value = True
        data_dic = {
            "alg": "alg2",
            "jwk": "jwk2",
            "contact": "contact2",
            "name": "name2",
        }
        self.dbstore.account_add(data_dic)
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertFalse(
                self.dbstore._account_search("invalid_field", "invalid_value")
            )
        self.assertIn(
            "ERROR:test_a2c:Account search failed for column 'invalid_field' and pattern 'invalid_value': no such column: invalid_field",
            lcm.output,
        )

    def test_031_account_delete(self):
        """test DBstore.account_delete() for an non existing key"""
        self.assertFalse(self.dbstore.account_delete("not_existing"))

    @patch("acme2certifier.dbhandlers.wsgi_handler.datestr_to_date")
    def test_032_account_lookup(self, mock_datestr):
        """test DBstore.account_lookup() for an existing value include eab_lid"""
        data_dic = {
            "alg": "alg1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "contact": "contact1",
            "name": "name1",
            "eab_kid": "eab_kid",
        }
        self.dbstore.account_add(data_dic)
        data_dic = {
            "alg": "alg2",
            "jwk": "jwk2",
            "contact": "contact2",
            "name": "name2",
        }
        self.dbstore.account_add(data_dic)
        mock_datestr.return_value = "datestr"
        self.assertEqual(
            {
                "id": 1,
                "name": "name1",
                "jwk": '{"key11": "val11", "key12": "val12"}',
                "contact": "contact1",
                "alg": "alg1",
                "created_at": "datestr",
                "eab_kid": "eab_kid",
                "status_id": 5,
            },
            self.dbstore.account_lookup("jwk", '{"key11": "val11", "key12": "val12"}'),
        )

    @patch("acme2certifier.dbhandlers.wsgi_handler.datestr_to_date")
    def test_033_account_lookup(self, mock_datestr):
        """test DBstore.account_lookup() for an existing value"""
        data_dic = {
            "alg": "alg1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "contact": "contact1",
            "name": "name1",
        }
        self.dbstore.account_add(data_dic)
        data_dic = {
            "alg": "alg2",
            "jwk": "jwk2",
            "contact": "contact2",
            "name": "name2",
        }
        self.dbstore.account_add(data_dic)
        mock_datestr.return_value = "datestr"
        self.assertEqual(
            {
                "id": 1,
                "name": "name1",
                "jwk": '{"key11": "val11", "key12": "val12"}',
                "contact": "contact1",
                "alg": "alg1",
                "created_at": "datestr",
                "eab_kid": "",
                "status_id": 5,
            },
            self.dbstore.account_lookup("jwk", '{"key11": "val11", "key12": "val12"}'),
        )

    def test_034_account_lookup(self):
        """test DBstore.account_lookup() for an not existing value"""
        data_dic = {
            "alg": "alg1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "contact": "contact1",
            "name": "name1",
        }
        self.dbstore.account_add(data_dic)
        data_dic = {
            "alg": "alg2",
            "jwk": "jwk2",
            "contact": "contact2",
            "name": "name2",
        }
        self.dbstore.account_add(data_dic)
        self.assertFalse(self.dbstore.account_lookup("jwk", "jwk4"))

    def test_035_account_lookup(self):
        """test DBstore.account_lookup() for an non existing key"""
        data_dic = {
            "alg": "alg1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "contact": "contact1",
            "name": "name1",
        }
        self.dbstore.account_add(data_dic)
        data_dic = {
            "alg": "alg2",
            "jwk": "jwk2",
            "contact": "contact2",
            "name": "name2",
        }
        self.dbstore.account_add(data_dic)
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertFalse(self.dbstore.account_lookup("non_existing_key", "name3"))
        self.assertIn(
            "WARNING:test_a2c:Column: non_existing_key not found in account table",
            lcm.output,
        )

    def test_036_order_add(self):
        """test DBstore.order_add() method for a new entry"""
        data_dic = {
            "alg": "alg1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "contact": "contact1",
            "name": "name1",
        }
        self.dbstore.account_add(data_dic)
        data_dic = {
            "name": "name",
            "identifiers": "identifiers",
            "account": "name1",
            "status": 1,
            "expires": "25",
        }
        self.assertEqual(1, self.dbstore.order_add(data_dic))

    def test_037_order_add(self):
        """test DBstore.order_add() method for a new entry with notbefore and notafter entries"""
        data_dic = {
            "alg": "alg1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "contact": "contact1",
            "name": "name1",
        }
        self.dbstore.account_add(data_dic)
        data_dic = {
            "alg": "alg2",
            "jwk": "jwk2",
            "contact": "contact2",
            "name": "name2",
        }
        self.dbstore.account_add(data_dic)
        data_dic = {
            "name": "name",
            "identifiers": "identifiers",
            "account": "name1",
            "status": 1,
            "expires": "25",
        }
        self.dbstore.order_add(data_dic)
        data_dic = {
            "name": "name2",
            "identifiers": "identifiers",
            "notbefore": 10,
            "notafter": 20,
            "account": "name2",
            "status": 2,
            "expires": "25",
        }
        self.assertEqual(2, self.dbstore.order_add(data_dic))

    def test_038_order_add(self):
        """test DBstore.order_add() method - account lookup failed"""
        data_dic = {
            "name": "name",
            "identifiers": "identifiers",
            "account": "name1",
            "status": 1,
            "expires": "25",
        }
        self.assertFalse(self.dbstore.order_add(data_dic))

    def test_039_order_lookup(self):
        """test DBstore.order_lookup() method for an existing entry"""
        data_dic = {
            "alg": "alg2",
            "jwk": "jwk2",
            "contact": "contact2",
            "name": "name2",
        }
        self.dbstore.account_add(data_dic)
        data_dic = {
            "name": "name2",
            "identifiers": "identifiers",
            "notbefore": 10,
            "notafter": 20,
            "account": "name2",
            "status": 2,
            "expires": "25",
        }
        self.dbstore.order_add(data_dic)
        self.assertEqual(
            {
                "status": "pending",
                "notafter": 20,
                "identifiers": "identifiers",
                "expires": 25,
                "notbefore": 10,
            },
            self.dbstore.order_lookup("name", "name2"),
        )

    def test_040_order_lookup(self):
        """test DBstore.order_lookup() method for a not existing entry"""
        data_dic = {
            "alg": "alg2",
            "jwk": "jwk2",
            "contact": "contact2",
            "name": "name2",
        }
        self.dbstore.account_add(data_dic)
        data_dic = {
            "name": "name2",
            "identifiers": "identifiers",
            "notbefore": 10,
            "notafter": 20,
            "account": "name2",
            "status": 2,
            "expires": "25",
        }
        self.dbstore.order_add(data_dic)
        self.assertFalse(self.dbstore.order_lookup("name", "name3"))

    def test_041_order_lookup(self):
        """test DBstore.order_lookup() method for a not existing entry"""
        self.assertFalse(self.dbstore.order_lookup("nam", "name1"))

    def test_042_order_lookup(self):
        """test DBstore.order_lookup() method with modified output list"""
        data_dic = {
            "alg": "alg1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "contact": "contact1",
            "name": "name1",
        }
        self.dbstore.account_add(data_dic)
        data_dic = {
            "alg": "alg2",
            "jwk": "jwk2",
            "contact": "contact2",
            "name": "name2",
        }
        self.dbstore.account_add(data_dic)
        data_dic = {
            "name": "name",
            "identifiers": "identifiers",
            "account": "name1",
            "status": 1,
            "expires": "25",
        }
        self.dbstore.order_add(data_dic)
        data_dic = {
            "name": "name2",
            "identifiers": "identifiers",
            "notbefore": 10,
            "notafter": 20,
            "account": "name2",
            "status": 2,
            "expires": "25",
        }
        self.dbstore.order_add(data_dic)
        self.assertEqual(
            {"account__name": "name2", "name": "name2", "status": "pending"},
            self.dbstore.order_lookup(
                "name", "name2", ("name", "status__name", "account__name")
            ),
        )

    def test_043_authorization_add(self):
        """test DBstore.authorization_add() method"""
        data_dic = {"name": "name1", "type": "type1", "value": "value1", "order": 1}
        self.assertEqual(1, self.dbstore.authorization_add(data_dic))

    def test_044_authorization_add(self):
        """test DBstore.authorization_add() method"""
        data_dic = {"name": "name1", "type": "type1", "value": "value1", "order": 1}
        self.dbstore.authorization_add(data_dic)
        data_dic = {"name": "name2", "type": "type2", "value": "value2", "order": 2}
        self.assertEqual(2, self.dbstore.authorization_add(data_dic))

    def test_045_authorization_update(self):
        """test DBstore.authorization_update() method"""
        data_dic = {
            "alg": "alg1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "contact": "contact1",
            "name": "name1",
        }
        self.dbstore.account_add(data_dic)
        data_dic = {
            "name": "name",
            "identifiers": "identifiers",
            "account": "name1",
            "status": 1,
            "expires": "25",
        }
        self.dbstore.order_add(data_dic)
        data_dic = {"name": "name1", "type": "type1", "value": "value1", "order": 1}
        self.dbstore.authorization_add(data_dic)
        data_dic = {"name": "name1", "token": "token1", "expires": "25"}
        self.assertEqual(1, self.dbstore.authorization_update(data_dic))

    def test_046_authorization_update(self):
        """test DBstore.authorization_update() method  no expires"""
        data_dic = {
            "alg": "alg1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "contact": "contact1",
            "name": "name1",
        }
        self.dbstore.account_add(data_dic)
        data_dic = {
            "name": "name",
            "identifiers": "identifiers",
            "account": "name1",
            "status": 1,
            "expires": "25",
        }
        self.dbstore.order_add(data_dic)
        data_dic = {"name": "name1", "type": "type1", "value": "value1", "order": 1}
        self.dbstore.authorization_add(data_dic)
        data_dic = {"name": "name1", "token": "token2"}
        self.assertEqual(1, self.dbstore.authorization_update(data_dic))
        self.assertEqual(
            "token2",
            dict_from_row(self.dbstore._authorization_search("name", "name1")[0])[
                "token"
            ],
        )

    def test_047_authorization_update(self):
        """test DBstore.authorization_update() method  no expires"""
        data_dic = {
            "alg": "alg1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "contact": "contact1",
            "name": "name1",
        }
        self.dbstore.account_add(data_dic)
        data_dic = {
            "name": "name",
            "identifiers": "identifiers",
            "account": "name1",
            "status": 1,
            "expires": "25",
        }
        self.dbstore.order_add(data_dic)
        data_dic = {"name": "name1", "type": "type1", "value": "value1", "order": 1}
        self.dbstore.authorization_add(data_dic)
        data_dic = {"name": "name1", "expires": "35"}
        self.assertEqual(1, self.dbstore.authorization_update(data_dic))
        self.assertEqual(
            35,
            dict_from_row(self.dbstore._authorization_search("name", "name1")[0])[
                "expires"
            ],
        )

    def test_048_authorization_update(self):
        """test DBstore.authorization_update() method  no expires"""
        data_dic = {
            "alg": "alg1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "contact": "contact1",
            "name": "name1",
        }
        self.dbstore.account_add(data_dic)
        data_dic = {
            "name": "name",
            "identifiers": "identifiers",
            "account": "name1",
            "status": 1,
            "expires": "25",
        }
        self.dbstore.order_add(data_dic)
        data_dic = {"name": "name1", "expires": "35"}
        self.assertFalse(self.dbstore.authorization_update(data_dic))

    def test_049_authorization_update(self):
        """test DBstore.authorization_update() method  no expires"""
        data_dic = {
            "alg": "alg1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "contact": "contact1",
            "name": "name1",
        }
        self.dbstore.account_add(data_dic)
        data_dic = {
            "name": "name",
            "identifiers": "identifiers",
            "account": "name1",
            "status": 1,
            "expires": "25",
        }
        self.dbstore.order_add(data_dic)
        data_dic = {"name": "name1", "type": "type1", "value": "value1", "order": 1}
        self.dbstore.authorization_add(data_dic)
        data_dic = {"name": "name1", "expires": "35", "status": "valid"}
        self.assertEqual(1, self.dbstore.authorization_update(data_dic))
        self.assertEqual(
            35,
            dict_from_row(self.dbstore._authorization_search("name", "name1")[0])[
                "expires"
            ],
        )
        self.assertEqual(
            5,
            dict_from_row(self.dbstore._authorization_search("name", "name1")[0])[
                "status_id"
            ],
        )
        self.assertEqual(
            "valid",
            dict_from_row(self.dbstore._authorization_search("name", "name1")[0])[
                "status__name"
            ],
        )

    def test_050_authorization_search(self):
        """test DBstore.authorization_search() by name"""
        data_dic = {
            "alg": "alg1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "contact": "contact1",
            "name": "name1",
        }
        self.dbstore.account_add(data_dic)
        data_dic = {
            "name": "name",
            "identifiers": "identifiers",
            "account": "name1",
            "status": 1,
            "expires": "25",
        }
        self.dbstore.order_add(data_dic)
        data_dic = {"name": "name1", "type": "type1", "value": "value1", "order": 1}
        self.dbstore.authorization_add(data_dic)
        data_dic = {"name": "name1", "token": "token1", "expires": "25"}
        self.dbstore.authorization_update(data_dic)
        self.assertIn(
            "token1",
            dict_from_row(self.dbstore._authorization_search("name", "name1")[0])[
                "token"
            ],
        )

    def test_051_authorization_search(self):
        """test DBstore.authorization_search() by token"""
        data_dic = {
            "alg": "alg1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "contact": "contact1",
            "name": "name1",
        }
        self.dbstore.account_add(data_dic)
        data_dic = {
            "name": "name",
            "identifiers": "identifiers",
            "account": "name1",
            "status": 1,
            "expires": "25",
        }
        self.dbstore.order_add(data_dic)
        data_dic = {"name": "name1", "type": "type1", "value": "value1", "order": 1}
        self.dbstore.authorization_add(data_dic)
        data_dic = {"name": "name1", "token": "token1", "expires": "25"}
        self.dbstore.authorization_update(data_dic)
        self.assertIn(
            "name1",
            dict_from_row(self.dbstore._authorization_search("type", "type1")[0])[
                "name"
            ],
        )

    @patch("acme2certifier.dbhandlers.wsgi_handler.DBstore._identifier_check")
    def test_052_authorization_invalid(self, id_check):
        """test DBstore.authorization_search() by token"""
        id_check.return_value = True
        data_dic = {
            "alg": "alg1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "contact": "contact1",
            "name": "name1",
        }
        self.dbstore.account_add(data_dic)
        data_dic = {
            "name": "name",
            "identifiers": "identifiers",
            "account": "name1",
            "status": 1,
            "expires": "25",
        }
        self.dbstore.order_add(data_dic)
        data_dic = {"name": "name1", "type": "type1", "value": "value1", "order": 1}
        self.dbstore.authorization_add(data_dic)
        data_dic = {"name": "name1", "token": "token1", "expires": "25"}
        self.dbstore.authorization_update(data_dic)
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertFalse(
                self.dbstore._authorization_search("invalid_field", "invalid_value")
            )
        self.assertIn(
            "ERROR:test_a2c:Authorization search failed for column 'invalid_field' and pattern 'invalid_value': no such column: invalid_field",
            lcm.output,
        )

    def test_053_authorization_lookup(self):
        """test DBstore.authorization_lookup() by name"""
        data_dic = {
            "alg": "alg1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "contact": "contact1",
            "name": "name1",
        }
        self.dbstore.account_add(data_dic)
        data_dic = {
            "name": "name",
            "identifiers": "identifiers",
            "account": "name1",
            "status": 1,
            "expires": "25",
        }
        self.dbstore.order_add(data_dic)
        data_dic = {"name": "name1", "type": "type1", "value": "value1", "order": 1}
        self.dbstore.authorization_add(data_dic)
        self.assertEqual(
            [{"type": "type1", "value": "value1"}],
            self.dbstore.authorization_lookup("name", "name1"),
        )

    def test_054_authorization_lookup(self):
        """test DBstore.authorization_lookup() by token"""
        data_dic = {
            "alg": "alg1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "contact": "contact1",
            "name": "name1",
        }
        self.dbstore.account_add(data_dic)
        data_dic = {
            "name": "name",
            "identifiers": "identifiers",
            "account": "name1",
            "status": 1,
            "expires": "25",
        }
        self.dbstore.order_add(data_dic)
        data_dic = {"name": "name1", "type": "type1", "value": "value1", "order": 1}
        self.dbstore.authorization_add(data_dic)
        data_dic = {"name": "name1", "token": "token1", "expires": "25"}
        self.dbstore.authorization_update(data_dic)
        self.assertEqual(
            [{"type": "type1", "value": "value1"}],
            self.dbstore.authorization_lookup("token", "token1"),
        )

    def test_055_authorization_lookup(self):
        """test DBstore.authorization_lookup() for a not existing entry"""
        self.assertFalse(self.dbstore.authorization_lookup("name", "name3"))

    def test_056_authorization_lookup(self):
        """test DBstore.authorization_lookup() for a not existing key"""
        self.assertFalse(self.dbstore.authorization_lookup("nam", "name1"))

    def test_057_authorization_lookup(self):
        """test DBstore.authorization_lookup() for a modified output"""
        data_dic = {
            "alg": "alg1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "contact": "contact1",
            "name": "name1",
        }
        self.dbstore.account_add(data_dic)
        data_dic = {
            "name": "name1",
            "identifiers": "identifiers",
            "account": "name1",
            "status": 1,
            "expires": "25",
        }
        self.dbstore.order_add(data_dic)
        data_dic = {"name": "name1", "type": "type1", "value": "value1", "order": 1}
        self.dbstore.authorization_add(data_dic)
        self.assertEqual(
            [
                {
                    "name": "name1",
                    "order__account__name": "name1",
                    "order__name": "name1",
                }
            ],
            self.dbstore.authorization_lookup(
                "name", "name1", ("name", "order__name", "order__account__name")
            ),
        )

    @patch("acme2certifier.dbhandlers.wsgi_handler.DBstore._authorization_search")
    def test_058_authorization_lookup_exc(self, mock_authz):
        """test DBstore.authorization_lookup() with exception"""
        mock_authz.side_effect = Exception("mock_authz error")
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertFalse(self.dbstore.authorization_lookup("nam", "name1"))
        self.assertIn(
            "ERROR:test_a2c:Authorization lookup(column:nam, pattern:name1) failed with err: mock_authz error",
            lcm.output,
        )

    def test_059_challenge_add(self):
        """test DBstore.challenge_add() method"""
        data_dic = {
            "alg": "alg1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "contact": "contact1",
            "name": "name1",
        }
        self.dbstore.account_add(data_dic)
        data_dic = {
            "name": "name",
            "identifiers": "identifiers",
            "account": "name1",
            "status": 1,
            "expires": "25",
        }
        self.dbstore.order_add(data_dic)
        data_dic = {"name": "name1", "type": "type1", "value": "value1", "order": 1}
        self.dbstore.authorization_add(data_dic)
        data_dic = {
            "name": "challenge1",
            "token": "token1",
            "authorization": "name1",
            "expires": 25,
            "type": "type1",
        }
        self.assertEqual(1, self.dbstore.challenge_add("value", "mtype", data_dic))

    def test_060_challenge_add(self):
        """test DBstore.challenge_add() method"""
        data_dic = {
            "alg": "alg1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "contact": "contact1",
            "name": "name1",
        }
        self.dbstore.account_add(data_dic)
        data_dic = {
            "name": "name",
            "identifiers": "identifiers",
            "account": "name1",
            "status": 1,
            "expires": "25",
        }
        self.dbstore.order_add(data_dic)
        data_dic = {"name": "name1", "type": "type1", "value": "value1", "order": 1}
        self.dbstore.authorization_add(data_dic)
        data_dic = {
            "name": "challenge1",
            "token": "token1",
            "authorization": "name1",
            "expires": 25,
            "type": "type1",
        }
        self.dbstore.challenge_add("value", "mtype", data_dic)
        data_dic = {
            "name": "challenge2",
            "token": "token2",
            "authorization": "name1",
            "expires": 25,
            "type": "type2",
        }
        self.assertEqual(2, self.dbstore.challenge_add("value", "mtype", data_dic))

    def test_061_challenge_add(self):
        """test DBstore.challenge_add() method - authorization lookup failed"""
        data_dic = {
            "name": "challenge1",
            "token": "token1",
            "authorization": "name1",
            "expires": 25,
            "type": "type1",
        }
        self.assertFalse(self.dbstore.challenge_add("value", "mtype", data_dic))

    def test_062_challenge_search(self):
        """test DBstore.challenge_search() method"""
        data_dic = {
            "alg": "alg1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "contact": "contact1",
            "name": "name1",
        }
        self.dbstore.account_add(data_dic)
        data_dic = {
            "name": "name",
            "identifiers": "identifiers",
            "account": "name1",
            "status": 1,
            "expires": "25",
        }
        self.dbstore.order_add(data_dic)
        data_dic = {"name": "name1", "type": "type1", "value": "value1", "order": 1}
        self.dbstore.authorization_add(data_dic)
        data_dic = {
            "name": "challenge1",
            "token": "token1",
            "authorization": "name1",
            "expires": 25,
            "type": "type1",
        }
        self.dbstore.challenge_add("value", "mtype", data_dic)
        self.assertIn(("type1"), self.dbstore._challenge_search("name", "challenge1"))

    def test_063_challenge_search(self):
        """test DBstore.challenge_search() method for not existing challenges"""
        self.assertFalse(self.dbstore._challenge_search("name", "challenge3"))

    @patch("acme2certifier.dbhandlers.wsgi_handler.DBstore._identifier_check")
    def test_064_challenge_search_invalid(self, id_check):
        """test DBstore.challenge_search() method"""
        id_check.return_value = True
        data_dic = {
            "alg": "alg1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "contact": "contact1",
            "name": "name1",
        }
        self.dbstore.account_add(data_dic)
        data_dic = {
            "name": "name",
            "identifiers": "identifiers",
            "account": "name1",
            "status": 1,
            "expires": "25",
        }
        self.dbstore.order_add(data_dic)
        data_dic = {"name": "name1", "type": "type1", "value": "value1", "order": 1}
        self.dbstore.authorization_add(data_dic)
        data_dic = {
            "name": "challenge1",
            "token": "token1",
            "authorization": "name1",
            "expires": 25,
            "type": "type1",
        }
        self.dbstore.challenge_add("value", "mtype", data_dic)
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertFalse(
                self.dbstore._challenge_search("invalid_field", "invalid_value")
            )
        self.assertIn(
            "ERROR:test_a2c:Challenge search failed for column 'invalid_field' and pattern 'invalid_value': no such column: challenge.invalid_field",
            lcm.output,
        )

    def test_065_challenge_lookup(self):
        """test DBstore.challenge_lookup() method"""
        data_dic = {
            "alg": "alg1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "contact": "contact1",
            "name": "name1",
        }
        self.dbstore.account_add(data_dic)
        data_dic = {
            "name": "name",
            "identifiers": "identifiers",
            "account": "name1",
            "status": 1,
            "expires": "25",
        }
        self.dbstore.order_add(data_dic)
        data_dic = {"name": "name1", "type": "type1", "value": "value1", "order": 1}
        self.dbstore.authorization_add(data_dic)
        data_dic = {
            "name": "challenge1",
            "token": "token1",
            "authorization": "name1",
            "expires": 25,
            "type": "type1",
        }
        self.dbstore.challenge_add("value", "mtype", data_dic)
        self.assertEqual(
            {"status": "pending", "token": "token1", "type": "type1"},
            self.dbstore.challenge_lookup("name", "challenge1"),
        )

    def test_066_challenge_lookup(self):
        """test DBstore.challenge_lookup() method"""
        data_dic = {
            "alg": "alg1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "contact": "contact1",
            "name": "name1",
        }
        self.dbstore.account_add(data_dic)
        data_dic = {
            "name": "name",
            "identifiers": "identifiers",
            "account": "name1",
            "status": 1,
            "expires": "25",
        }
        self.dbstore.order_add(data_dic)
        data_dic = {"name": "name1", "type": "type1", "value": "value1", "order": 1}
        self.dbstore.authorization_add(data_dic)
        data_dic = {
            "name": "challenge2",
            "token": "token2",
            "authorization": "name1",
            "expires": 25,
            "type": "type2",
        }
        self.dbstore.challenge_add("value", "mtype", data_dic)
        self.assertEqual(
            {"status": "pending", "token": "token2", "type": "type2"},
            self.dbstore.challenge_lookup("name", "challenge2"),
        )

    def test_067_challenge_lookup(self):
        """test DBstore.challenge_lookup() method  for a not existing entry"""
        self.assertFalse(self.dbstore.challenge_lookup("name", "challenge3"))

    def test_068_challenge_lookup(self):
        """test DBstore.challenge_lookup() method for not existing key"""
        self.assertFalse(self.dbstore.challenge_lookup("nam", "challenge1"))

    def test_069_challenge_lookup(self):
        """test DBstore.challenge_lookup() methodwith modified output"""
        data_dic = {
            "alg": "alg1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "contact": "contact1",
            "name": "name1",
        }
        self.dbstore.account_add(data_dic)
        data_dic = {
            "name": "name",
            "identifiers": "identifiers",
            "account": "name1",
            "status": 1,
            "expires": "25",
        }
        self.dbstore.order_add(data_dic)
        data_dic = {"name": "name1", "type": "type1", "value": "value1", "order": 1}
        self.dbstore.authorization_add(data_dic)
        data_dic = {
            "name": "challenge1",
            "token": "token1",
            "authorization": "name1",
            "expires": 25,
            "type": "type1",
        }
        self.dbstore.challenge_add("value", "mtype", data_dic)
        self.assertEqual(
            {
                "authorization": "name1",
                "authorization__order__account__name": "name1",
                "name": "challenge1",
                "authorization__order__name": "name",
            },
            self.dbstore.challenge_lookup(
                "name",
                "challenge1",
                (
                    "name",
                    "authorization__name",
                    "authorization__order__name",
                    "authorization__order__account__name",
                ),
            ),
        )

    def test_070_challenge_update(self):
        """test DBstore.challenge_update() method  without any parameter"""
        data_dic = {
            "alg": "alg1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "contact": "contact1",
            "name": "name1",
        }
        self.dbstore.account_add(data_dic)
        data_dic = {
            "name": "name",
            "identifiers": "identifiers",
            "account": "name1",
            "status": 1,
            "expires": "25",
        }
        self.dbstore.order_add(data_dic)
        data_dic = {"name": "name1", "type": "type1", "value": "value1", "order": 1}
        self.dbstore.authorization_add(data_dic)
        data_dic = {
            "name": "challenge1",
            "token": "token1",
            "authorization": "name1",
            "expires": 25,
            "type": "type1",
        }
        self.dbstore.challenge_add("value", "mtype", data_dic)
        data_dic = {"name": "challenge1"}
        self.assertFalse(self.dbstore.challenge_update(data_dic))

    def test_071_challenge_update(self):
        """test DBstore.challenge_update() method  with keyauth only"""
        data_dic = {
            "alg": "alg1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "contact": "contact1",
            "name": "name1",
        }
        self.dbstore.account_add(data_dic)
        data_dic = {
            "name": "name",
            "identifiers": "identifiers",
            "account": "name1",
            "status": 1,
            "expires": "25",
        }
        self.dbstore.order_add(data_dic)
        data_dic = {"name": "name1", "type": "type1", "value": "value1", "order": 1}
        self.dbstore.authorization_add(data_dic)
        data_dic = {
            "name": "challenge1",
            "token": "token1",
            "authorization": "name1",
            "expires": 25,
            "type": "type1",
        }
        self.dbstore.challenge_add("value", "mtype", data_dic)
        data_dic = {"name": "challenge1", "status": "valid", "keyauthorization": "auth"}
        self.assertFalse(self.dbstore.challenge_update(data_dic))

    def test_072_challenge_update(self):
        """test DBstore.challenge_update() method  with status only"""
        data_dic = {
            "alg": "alg1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "contact": "contact1",
            "name": "name1",
        }
        self.dbstore.account_add(data_dic)
        data_dic = {
            "name": "name",
            "identifiers": "identifiers",
            "account": "name1",
            "status": 1,
            "expires": "25",
        }
        self.dbstore.order_add(data_dic)
        data_dic = {"name": "name1", "type": "type1", "value": "value1", "order": 1}
        self.dbstore.authorization_add(data_dic)
        data_dic = {
            "name": "challenge1",
            "token": "token1",
            "authorization": "name1",
            "expires": 25,
            "type": "type1",
        }
        self.dbstore.challenge_add("value", "mtype", data_dic)
        data_dic = {"name": "challenge1", "status": "valid"}
        self.assertFalse(self.dbstore.challenge_update(data_dic))

    def test_073_challenge_update(self):
        """test DBstore.challenge_update() method  with both"""
        data_dic = {
            "alg": "alg1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "contact": "contact1",
            "name": "name1",
        }
        self.dbstore.account_add(data_dic)
        data_dic = {
            "name": "name",
            "identifiers": "identifiers",
            "account": "name1",
            "status": 1,
            "expires": "25",
        }
        self.dbstore.order_add(data_dic)
        data_dic = {"name": "name1", "type": "type1", "value": "value1", "order": 1}
        self.dbstore.authorization_add(data_dic)
        data_dic = {
            "name": "challenge1",
            "token": "token1",
            "authorization": "name1",
            "expires": 25,
            "type": "type1",
        }
        self.dbstore.challenge_add("value", "mtype", data_dic)
        data_dic = {
            "name": "challenge1",
            "status": "valid",
            "keyauthorization": "auth1",
        }
        self.assertFalse(self.dbstore.challenge_update(data_dic))

    def test_074_order_search(self):
        """test DBstore.order_search() method (unsuccesful)"""
        self.assertEqual(None, self.dbstore._order_search("name", "order"))

    def test_075_order_search(self):
        """test DBstore.order_search() method (succesful)"""
        data_dic = {
            "alg": "alg1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "contact": "contact1",
            "name": "name1",
        }
        self.dbstore.account_add(data_dic)
        data_dic = {
            "name": "name",
            "identifiers": "identifiers",
            "account": "name1",
            "status": 1,
            "expires": "25",
        }
        self.dbstore.order_add(data_dic)
        self.assertEqual(
            "name", dict_from_row(self.dbstore._order_search("name", "name"))["name"]
        )

    @patch("acme2certifier.dbhandlers.wsgi_handler.DBstore._identifier_check")
    def test_076_order_search_invalid(self, id_check):
        """test DBstore.order_search() method (succesful)"""
        id_check.return_value = True
        data_dic = {
            "alg": "alg1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "contact": "contact1",
            "name": "name1",
        }
        self.dbstore.account_add(data_dic)
        data_dic = {
            "name": "name",
            "identifiers": "identifiers",
            "account": "name1",
            "status": 1,
            "expires": "25",
        }
        self.dbstore.order_add(data_dic)
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertFalse(
                self.dbstore._order_search("invalid_field", "invalid_value")
            )
        self.assertIn(
            "ERROR:test_a2c:Order search failed for column 'invalid_field' and pattern 'invalid_value': no such column: orders.invalid_field",
            lcm.output,
        )

    def test_077_certificate_add(self):
        """test DBstore.certificate_add() method (succesful)"""
        data_dic = {
            "alg": "alg1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "contact": "contact1",
            "name": "name1",
        }
        self.dbstore.account_add(data_dic)
        data_dic = {
            "name": "name",
            "identifiers": "identifiers",
            "account": "name1",
            "status": 1,
            "expires": "25",
        }
        self.dbstore.order_add(data_dic)
        data_dic = {
            "name": "certname1",
            "csr": "csr1",
            "order": "name",
            "header_info": "header_info1",
        }
        self.assertEqual(1, self.dbstore.certificate_add(data_dic))

    def test_078_certificate_add(self):
        """test DBstore.certificate_add() method (succesful)"""
        data_dic = {
            "alg": "alg1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "contact": "contact1",
            "name": "name1",
        }
        self.dbstore.account_add(data_dic)
        data_dic = {
            "name": "name1",
            "identifiers": "identifiers",
            "account": "name1",
            "status": 1,
            "expires": "25",
        }
        self.dbstore.order_add(data_dic)
        data_dic = {
            "name": "certname1",
            "csr": "csr1",
            "order": "name1",
            "header_info": "header_info1",
        }
        self.dbstore.certificate_add(data_dic)
        data_dic = {
            "name": "certname2",
            "csr": "csr2",
            "order": "name1",
            "header_info": "header_info2",
        }
        self.assertEqual(2, self.dbstore.certificate_add(data_dic))

    def test_079_certificate_add(self):
        """test DBstore.certificate_add() method with error"""
        data_dic = {
            "alg": "alg1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "contact": "contact1",
            "name": "name1",
        }
        self.dbstore.account_add(data_dic)
        data_dic = {
            "name": "name1",
            "identifiers": "identifiers",
            "account": "name1",
            "status": 1,
            "expires": "25",
        }
        self.dbstore.order_add(data_dic)
        data_dic = {
            "name": "certname1",
            "csr": "csr1",
            "order": "name1",
            "header_info": "header_info1",
        }
        self.dbstore.certificate_add(data_dic)
        data_dic = {
            "name": "certname2",
            "csr": "csr2",
            "order": "name1",
            "header_info": "header_info1",
        }
        self.dbstore.certificate_add(data_dic)
        data_dic = {
            "name": "certname3",
            "csr": "csr3",
            "order": "name2",
            "error": "error3",
            "header_info": "header_info1",
        }
        self.assertEqual(3, self.dbstore.certificate_add(data_dic))

    def test_080_certificate_add(self):
        """test DBstore.certificate_add() method for existing certificate"""
        data_dic = {
            "alg": "alg1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "contact": "contact1",
            "name": "name1",
        }
        self.dbstore.account_add(data_dic)
        data_dic = {
            "name": "name1",
            "identifiers": "identifiers",
            "account": "name1",
            "status": 1,
            "expires": "25",
        }
        self.dbstore.order_add(data_dic)
        data_dic = {
            "name": "certname1",
            "csr": "csr1",
            "order": "name1",
            "header_info": "header_info1",
        }
        self.dbstore.certificate_add(data_dic)
        data_dic = {
            "name": "certname1",
            "cert": "cert",
            "cert_raw": "cert_raw",
            "poll_identifier": "poll_identifier",
        }
        self.assertEqual(1, self.dbstore.certificate_add(data_dic))

    def test_081_certificate_add(self):
        """test DBstore.certificate_add() method existing certificate with error"""
        data_dic = {
            "alg": "alg1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "contact": "contact1",
            "name": "name1",
        }
        self.dbstore.account_add(data_dic)
        data_dic = {
            "name": "name1",
            "identifiers": "identifiers",
            "account": "name1",
            "status": 1,
            "expires": "25",
        }
        self.dbstore.order_add(data_dic)
        data_dic = {
            "name": "certname1",
            "csr": "csr1",
            "order": "name1",
            "header_info": "header_info1",
        }
        self.dbstore.certificate_add(data_dic)
        data_dic = {
            "name": "certname2",
            "csr": "csr2",
            "order": "name1",
            "header_info": "header_info1",
        }
        self.dbstore.certificate_add(data_dic)
        data_dic = {"name": "certname2", "error": "error3", "poll_identifier": None}
        self.assertEqual(2, self.dbstore.certificate_add(data_dic))

    def test_082_certificate_add(self):
        """test DBstore.certificate_add() method csr add"""
        data_dic = {
            "alg": "alg1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "contact": "contact1",
            "name": "name1",
        }
        self.dbstore.account_add(data_dic)
        data_dic = {
            "name": "name1",
            "identifiers": "identifiers",
            "account": "name1",
            "status": 1,
            "expires": "25",
        }
        self.dbstore.order_add(data_dic)
        data_dic = {"name": "certname1", "order": "name1", "header_info": None}
        self.assertEqual(1, self.dbstore.certificate_add(data_dic))
        self.assertEqual(
            {
                "cert": None,
                "order": "name1",
                "order__name": "name1",
                "name": "certname1",
                "csr": "",
            },
            self.dbstore.certificate_lookup("name", "certname1"),
        )

    def test_083_certificate_lookup(self):
        """test DBstore.certificate_lookup() by name (successful)"""
        data_dic = {
            "alg": "alg1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "contact": "contact1",
            "name": "name1",
        }
        self.dbstore.account_add(data_dic)
        data_dic = {
            "name": "name1",
            "identifiers": "identifiers",
            "account": "name1",
            "status": 1,
            "expires": "25",
        }
        self.dbstore.order_add(data_dic)
        data_dic = {
            "name": "certname1",
            "csr": "csr1",
            "order": "name1",
            "header_info": "header_info1",
        }
        self.dbstore.certificate_add(data_dic)
        data_dic = {
            "name": "certname1",
            "cert": "cert",
            "cert_raw": "cert_raw",
            "poll_identifier": "poll_identifier",
        }
        self.dbstore.certificate_add(data_dic)
        self.assertEqual(
            {
                "cert": "cert",
                "order": "name1",
                "order__name": "name1",
                "name": "certname1",
                "csr": "csr1",
            },
            self.dbstore.certificate_lookup("name", "certname1"),
        )

    def test_084_certificate_lookup(self):
        """test DBstore.certificate_lookup() by name (successful)"""
        self.assertFalse(self.dbstore.certificate_lookup("name", "certname"))

    def test_085_certificate_lookup_rejects_like_wildcards(self):
        """exact name match only — LIKE metacharacters must not enumerate (M7)"""
        data_dic = {
            "alg": "alg1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "contact": "contact1",
            "name": "name1",
        }
        self.dbstore.account_add(data_dic)
        data_dic = {
            "name": "name1",
            "identifiers": "identifiers",
            "account": "name1",
            "status": 1,
            "expires": "25",
        }
        self.dbstore.order_add(data_dic)
        data_dic = {
            "name": "certname1",
            "csr": "csr1",
            "cert": "cert",
            "order": "name1",
        }
        self.dbstore.certificate_add(data_dic)

        exact = self.dbstore.certificate_lookup("name", "certname1")
        self.assertEqual("certname1", exact.get("name"))
        self.assertFalse(self.dbstore.certificate_lookup("name", "%"))
        self.assertFalse(self.dbstore.certificate_lookup("name", "cert%"))
        self.assertFalse(self.dbstore.certificate_lookup("name", "c%1"))
        self.assertFalse(self.dbstore.certificate_lookup("name", "_________"))

    def test_086_certificate_lookup(self):
        """test DBstore.certificate_lookup() methodwith modified output"""
        data_dic = {
            "alg": "alg1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "contact": "contact1",
            "name": "name1",
        }
        self.dbstore.account_add(data_dic)
        data_dic = {
            "name": "name1",
            "identifiers": "identifiers",
            "account": "name1",
            "status": 1,
            "expires": "25",
        }
        self.dbstore.order_add(data_dic)
        data_dic = {"name": "certname1", "csr": "csr1", "order": "name1"}
        self.dbstore.certificate_add(data_dic)
        data_dic = {
            "name": "certname1",
            "cert": "cert",
            "cert_raw": "cert_raw",
            "poll_identifier": "poll_identifier",
            "header_info": None,
        }
        self.dbstore.certificate_add(data_dic)
        self.assertEqual(
            {"name": "certname1", "order__account__name": "name1"},
            self.dbstore.certificate_lookup(
                "name", "certname1", ("name", "order__account__name")
            ),
        )

    def test_087_certificate_lookup(self):
        """test DBstore.certificate_lookup() method with modified output"""
        data_dic = {
            "alg": "alg1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "contact": "contact1",
            "name": "name1",
        }
        self.dbstore.account_add(data_dic)
        data_dic = {
            "name": "name1",
            "identifiers": "identifiers",
            "account": "name1",
            "status": 1,
            "expires": "25",
        }
        self.dbstore.order_add(data_dic)
        data_dic = {"name": "certname1", "csr": "csr1", "order": "name1"}
        self.dbstore.certificate_add(data_dic)
        data_dic = {
            "name": "certname1",
            "cert": "cert",
            "cert_raw": "cert_raw",
            "poll_identifier": "poll_identifier",
        }
        self.dbstore.certificate_add(data_dic)
        self.assertFalse(
            self.dbstore.certificate_lookup(
                "name", "certname", ("name", "order__account__name")
            )
        )

    def test_088_certificate_search_invalid(self):
        """test DBstore.certificate_lookup() by name (successful)"""
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertFalse(
                self.dbstore._certificate_search("invalid_field", "invalid_value")
            )
        self.assertIn(
            "WARNING:test_a2c:Column: invalid_field not found in certificate table",
            lcm.output,
        )

    def test_089_certificate_account_check(self):
        """test DBstore.certificate_account_check() successful"""
        data_dic = {
            "alg": "alg1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "contact": "contact1",
            "name": "name1",
        }
        self.dbstore.account_add(data_dic)
        data_dic = {
            "name": "name1",
            "identifiers": "identifiers",
            "account": "name1",
            "status": 1,
            "expires": "25",
        }
        self.dbstore.order_add(data_dic)
        data_dic = {"name": "certname1", "csr": "csr1", "order": "name1"}
        self.dbstore.certificate_add(data_dic)
        data_dic = {
            "name": "certname1",
            "cert": "cert",
            "cert_raw": "cert_raw",
            "poll_identifier": "poll_identifier",
        }
        self.dbstore.certificate_add(data_dic)
        self.assertEqual(
            "name1", self.dbstore.certificate_account_check("name1", "cert_raw")
        )

    def test_090_certificate_account_check(self):
        """test DBstore.certificate_account_check() cert lookup failed"""
        self.assertFalse(self.dbstore.certificate_account_check("name1", "cert_failed"))

    def test_091_certificate_account_check(self):
        """test DBstore.certificate_account_check() cert lookup failed"""
        self.assertFalse(self.dbstore.certificate_account_check("name1", "cert_failed"))

    @patch("acme2certifier.dbhandlers.wsgi_handler.DBstore.order_lookup")
    @patch("acme2certifier.dbhandlers.wsgi_handler.DBstore.certificate_lookup")
    def test_092_certificate_account_check(self, mock_certlookup, mock_orderlookup):
        """test DBstore.certificate_account_check() order lookup failed"""
        mock_certlookup.return_value = {"order__name": "foo"}
        mock_orderlookup.return_value = {}
        self.assertFalse(self.dbstore.certificate_account_check("name1", "cert_failed"))

    @patch("acme2certifier.dbhandlers.wsgi_handler.DBstore.order_lookup")
    @patch("acme2certifier.dbhandlers.wsgi_handler.DBstore.certificate_lookup")
    def test_093_certificate_account_check(self, mock_certlookup, mock_orderlookup):
        """test DBstore.certificate_account_check() order lookup return different account_name"""
        mock_certlookup.return_value = {"order__name": "foo"}
        mock_orderlookup.return_value = {"account__name": "xxx"}
        self.assertFalse(self.dbstore.certificate_account_check("name1", "cert_failed"))

    @patch("acme2certifier.dbhandlers.wsgi_handler.DBstore.order_lookup")
    @patch("acme2certifier.dbhandlers.wsgi_handler.DBstore.certificate_lookup")
    def test_094_certificate_account_check(self, mock_certlookup, mock_orderlookup):
        """test DBstore.certificate_account_check() order lookup retured same account_name"""
        mock_certlookup.return_value = {"order__name": "foo"}
        mock_orderlookup.return_value = {"account__name": "name1"}
        self.assertEqual(
            "foo", self.dbstore.certificate_account_check("name1", "cert_failed")
        )

    @patch("acme2certifier.dbhandlers.wsgi_handler.DBstore.order_lookup")
    @patch("acme2certifier.dbhandlers.wsgi_handler.DBstore.certificate_lookup")
    def test_095_certificate_account_check(self, mock_certlookup, mock_orderlookup):
        """test DBstore.certificate_account_check() order lookup retured same account_name"""
        mock_certlookup.return_value = {"order__name": "foo1"}
        mock_orderlookup.return_value = {"account__name": "name1"}
        self.assertEqual(
            "foo1", self.dbstore.certificate_account_check(None, "cert_failed")
        )

    @patch("acme2certifier.dbhandlers.wsgi_handler.DBstore.order_lookup")
    @patch("acme2certifier.dbhandlers.wsgi_handler.DBstore.certificate_lookup")
    def test_096_certificate_account_check(self, mock_certlookup, mock_orderlookup):
        """test DBstore.certificate_account_check() order lookup retured no account__name"""
        mock_certlookup.return_value = {"order__name": "foo1"}
        mock_orderlookup.return_value = {"foo": "name1"}
        self.assertFalse(self.dbstore.certificate_account_check(None, "cert_failed"))

    def test_097_initialize(self):
        """test initialize function"""
        self.assertEqual(None, self.initialize())

    @patch("acme2certifier.dbhandlers.wsgi_handler.datestr_to_date")
    def test_098_account_update(self, mock_datestr):
        """test account update all ok"""
        mock_datestr.return_value = "datestr"
        data_dic = {
            "alg": "alg1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "contact": "contact1",
            "name": "name1",
        }
        self.dbstore.account_add(data_dic)
        data_dic = {
            "alg": "alg2",
            "jwk": "jwk2",
            "contact": "contact2",
            "name": "name2",
        }
        self.assertEqual(("name2", True), self.dbstore.account_add(data_dic))
        update_dic = {
            "alg": "alg2",
            "jwk": "jwk2",
            "contact": "contact20",
            "name": "name2",
        }
        self.assertEqual(2, self.dbstore.account_update(update_dic))
        result = {
            "id": 2,
            "name": "name2",
            "alg": "alg2",
            "contact": "contact20",
            "created_at": "datestr",
            "eab_kid": "",
            "jwk": "jwk2",
            "status_id": 5,
        }
        self.assertEqual(result, self.dbstore.account_lookup("name", "name2"))

    @patch("acme2certifier.dbhandlers.wsgi_handler.datestr_to_date")
    def test_099_account_update(self, mock_datestr):
        """test account update without alg"""
        mock_datestr.return_value = "datestr"
        data_dic = {
            "alg": "alg1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "contact": "contact1",
            "name": "name1",
        }
        self.dbstore.account_add(data_dic)
        data_dic = {
            "alg": "alg2",
            "jwk": "jwk2",
            "contact": "contact20",
            "name": "name2",
        }
        self.assertEqual(("name2", True), self.dbstore.account_add(data_dic))
        update_dic = {"jwk": "jwk2", "contact": "contact20", "name": "name2"}
        self.assertEqual(2, self.dbstore.account_update(update_dic))
        result = {
            "id": 2,
            "name": "name2",
            "alg": "alg2",
            "contact": "contact20",
            "created_at": "datestr",
            "eab_kid": "",
            "jwk": "jwk2",
            "status_id": 5,
        }
        self.assertEqual(result, self.dbstore.account_lookup("name", "name2"))

    @patch("acme2certifier.dbhandlers.wsgi_handler.datestr_to_date")
    def test_100_account_update(self, mock_datestr):
        """test account update without jwk"""
        mock_datestr.return_value = "datestr"
        data_dic = {
            "alg": "alg1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "contact": "contact1",
            "name": "name1",
        }
        self.dbstore.account_add(data_dic)
        data_dic = {
            "alg": "alg2",
            "jwk": "jwk2",
            "contact": "contact21",
            "name": "name2",
        }
        self.assertEqual(("name2", True), self.dbstore.account_add(data_dic))
        update_dic = {"alg": "alg2", "contact": "contact20", "name": "name2"}
        self.assertEqual(2, self.dbstore.account_update(update_dic))
        result = {
            "id": 2,
            "name": "name2",
            "alg": "alg2",
            "contact": "contact20",
            "created_at": "datestr",
            "eab_kid": "",
            "jwk": "jwk2",
            "status_id": 5,
        }
        self.assertEqual(result, self.dbstore.account_lookup("name", "name2"))

    @patch("acme2certifier.dbhandlers.wsgi_handler.datestr_to_date")
    def test_101_account_update(self, mock_datestr):
        """test account update without jwk"""
        mock_datestr.return_value = "datestr"
        data_dic = {
            "alg": "alg1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "contact": "contact1",
            "name": "name1",
        }
        self.dbstore.account_add(data_dic)
        data_dic = {
            "alg": "alg2",
            "jwk": "jwk2",
            "contact": "contact2",
            "name": "name2",
        }
        self.assertEqual(("name2", True), self.dbstore.account_add(data_dic))
        update_dic = {"alg": "alg2", "jwk": "jwk20", "name": "name2"}
        self.assertEqual(2, self.dbstore.account_update(update_dic))
        result = {
            "id": 2,
            "name": "name2",
            "alg": "alg2",
            "contact": "contact2",
            "created_at": "datestr",
            "eab_kid": "",
            "jwk": "jwk20",
            "status_id": 5,
        }
        self.assertEqual(result, self.dbstore.account_lookup("name", "name2"))

    @patch("acme2certifier.dbhandlers.wsgi_handler.datestr_to_date")
    def test_102_account_update(self, mock_datestr):
        """test account update without eab_kid but eab_kid inserted in account_add()"""
        mock_datestr.return_value = "datestr"
        data_dic = {
            "alg": "alg1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "contact": "contact1",
            "name": "name1",
        }
        self.dbstore.account_add(data_dic)
        data_dic = {
            "alg": "alg2",
            "jwk": "jwk2",
            "contact": "contact2",
            "name": "name2",
            "eab_kid": "eab_kid",
        }
        self.assertEqual(("name2", True), self.dbstore.account_add(data_dic))
        update_dic = {
            "alg": "alg2",
            "jwk": "jwk2",
            "contact": "contact20",
            "name": "name2",
        }
        self.assertEqual(2, self.dbstore.account_update(update_dic))
        result = {
            "id": 2,
            "name": "name2",
            "alg": "alg2",
            "contact": "contact20",
            "created_at": "datestr",
            "eab_kid": "eab_kid",
            "jwk": "jwk2",
            "status_id": 5,
        }
        self.assertEqual(result, self.dbstore.account_lookup("name", "name2"))

    def test_103_account_update(self):
        """test account update - account.search() did not return anything"""
        update_dic = {
            "alg": "alg2",
            "jwk": "jwk2",
            "contact": "contact20",
            "name": "name2",
        }
        self.assertFalse(self.dbstore.account_update(update_dic))

    def test_104_accountlist_get(self):
        """test DBstore.accountlist_get"""
        data_dic = {
            "alg": "alg1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "contact": "contact1",
            "name": "name1",
        }
        self.dbstore.account_add(data_dic)
        data_dic = {
            "name": "name",
            "identifiers": "identifiers",
            "account": "name1",
            "status": 1,
            "expires": "25",
        }
        self.dbstore.order_add(data_dic)
        data_dic = {"name": "name1", "type": "type1", "value": "value1", "order": 1}
        self.dbstore.authorization_add(data_dic)
        data_dic = {
            "name": "challenge1",
            "token": "token1",
            "authorization": "name1",
            "expires": 25,
            "type": "type1",
        }
        self.dbstore.challenge_add("value1", "mtype1", data_dic)
        data_dic = {
            "name": "challenge2",
            "token": "token2",
            "authorization": "name1",
            "expires": 25,
            "type": "type2",
        }
        self.dbstore.challenge_add("value2", "mtype2", data_dic)
        vlist = [
            "id",
            "name",
            "eab_kid",
            "contact",
            "created_at",
            "jwk",
            "alg",
            "order__id",
            "order__name",
            "order__status__id",
            "order__status__name",
            "order__notbefore",
            "order__notafter",
            "order__expires",
            "order__identifiers",
            "order__authorization__id",
            "order__authorization__name",
            "order__authorization__type",
            "order__authorization__value",
            "order__authorization__expires",
            "order__authorization__token",
            "order__authorization__created_at",
            "order__authorization__status__id",
            "order__authorization__status__name",
            "order__authorization__challenge__id",
            "order__authorization__challenge__name",
            "order__authorization__challenge__token",
            "order__authorization__challenge__expires",
            "order__authorization__challenge__type",
            "order__authorization__challenge__keyauthorization",
            "order__authorization__challenge__created_at",
            "order__authorization__challenge__status__id",
            "order__authorization__challenge__status__name",
        ]
        account_list = {
            "id": 1,
            "name": "name1",
            "eab_kid": "",
            "contact": "contact1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "alg": "alg1",
            "order__id": 1,
            "order__name": "name",
            "order__status__id": 1,
            "order__status__name": "invalid",
            "order__notbefore": "",
            "order__notafter": "",
            "order__expires": 25,
            "order__identifiers": "identifiers",
            "order__authorization__id": 1,
            "order__authorization__name": "name1",
            "order__authorization__type": "type1",
            "order__authorization__value": "value1",
            "order__authorization__expires": None,
            "order__authorization__token": None,
            "order__authorization__status__id": 2,
            "order__authorization__status__name": "pending",
            "order__authorization__challenge__id": 1,
            "order__authorization__challenge__name": "challenge1",
            "order__authorization__challenge__token": "token1",
            "order__authorization__challenge__expires": 25,
            "order__authorization__challenge__type": "type1",
            "order__authorization__challenge__keyauthorization": None,
            "order__authorization__challenge__status__id": 2,
            "order__authorization__challenge__status__name": "pending",
        }
        result_vlist, result_account_list = self.dbstore.accountlist_get()
        self.assertEqual(vlist, result_vlist)
        self.assertTrue(
            set(account_list.items()).issubset(set(result_account_list[0].items()))
        )

    def test_105_authorizations_expired_search_invalid(self):
        """test DBstore.authorizations_expired_search()"""
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertFalse(
                self.dbstore.authorizations_expired_search(
                    "invalid_field", "invalid_value"
                )
            )
        self.assertIn(
            "WARNING:test_a2c:Column: invalid_field not found in authorization table",
            lcm.output,
        )

    def test_106_authorizations_expired_search(self):
        """test DBstore.authorizations_expired_search()"""
        data_dic = {
            "alg": "alg1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "contact": "contact1",
            "name": "name1",
        }
        self.dbstore.account_add(data_dic)
        data_dic = {
            "name": "name",
            "identifiers": "identifiers",
            "account": "name1",
            "status": 1,
            "expires": "25",
        }
        self.dbstore.order_add(data_dic)
        data_dic = {"name": "name1", "type": "type1", "value": "value1", "order": 1}
        self.dbstore.authorization_add(data_dic)
        result = {
            "id": 1,
            "name": "name1",
            "expires": None,
            "value": "value1",
            "token": None,
            "status__id": 2,
            "status__name": "pending",
            "order__id": 1,
            "order__name": "name",
        }
        result_list = self.dbstore.authorizations_expired_search("name", "name1")
        self.assertTrue(set(result.items()).issubset(set(result_list[0].items())))

    def test_107_certificate_delete(self):
        """test DBstore.certificate_delete() method (succesful)"""
        data_dic = {
            "alg": "alg1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "contact": "contact1",
            "name": "name1",
        }
        self.dbstore.account_add(data_dic)
        data_dic = {
            "name": "name",
            "identifiers": "identifiers",
            "account": "name1",
            "status": 1,
            "expires": "25",
        }
        self.dbstore.order_add(data_dic)
        data_dic = {"name": "certname1", "csr": "csr1", "order": "name"}
        self.dbstore.certificate_add(data_dic)
        result = {
            "name": "certname1",
            "csr": "csr1",
            "order": "name",
            "order__name": "name",
            "cert": None,
        }
        self.assertEqual(result, self.dbstore.certificate_lookup("name", "certname1"))
        self.dbstore.certificate_delete("name", "certname1")
        # check if certificate is deleted
        self.assertFalse(self.dbstore.certificate_lookup("name", "certname1"))

    def test_108_certificate_delete(self):
        """test DBstore.certificate_delete() method (unsuccesful bcs of invalid column)"""
        data_dic = {
            "alg": "alg1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "contact": "contact1",
            "name": "name1",
        }
        self.dbstore.account_add(data_dic)
        data_dic = {
            "name": "name",
            "identifiers": "identifiers",
            "account": "name1",
            "status": 1,
            "expires": "25",
        }
        self.dbstore.order_add(data_dic)
        data_dic = {"name": "certname1", "csr": "csr1", "order": "name"}
        self.dbstore.certificate_add(data_dic)
        result = {
            "name": "certname1",
            "csr": "csr1",
            "order": "name",
            "order__name": "name",
            "cert": None,
        }
        self.assertEqual(result, self.dbstore.certificate_lookup("name", "certname1"))
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.dbstore.certificate_delete("nam_e", "certname1")
        self.assertIn(
            "WARNING:test_a2c:Column: nam_e not found in certificate table",
            lcm.output,
        )
        # check if certificate is NOT deleted
        self.assertTrue(self.dbstore.certificate_lookup("name", "certname1"))

    def test_109_certificatelist_get(self):
        """test DBstore.certificatelist_get()"""
        data_dic = {
            "alg": "alg1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "contact": "contact1",
            "name": "name1",
        }
        self.dbstore.account_add(data_dic)
        data_dic = {
            "name": "name",
            "identifiers": "identifiers",
            "account": "name1",
            "status": 1,
            "expires": "25",
        }
        self.dbstore.order_add(data_dic)
        data_dic = {"name": "certname1", "csr": "csr1", "order": "name"}
        self.dbstore.certificate_add(data_dic)
        data_dic = {
            "name": "certname1",
            "cert": "cert",
            "cert_raw": "cert_raw",
            "poll_identifier": "poll_identifier",
        }
        self.assertEqual(1, self.dbstore.certificate_add(data_dic))
        vlist = [
            "id",
            "name",
            "cert_raw",
            "csr",
            "poll_identifier",
            "created_at",
            "issue_uts",
            "expire_uts",
            "order__id",
            "order__name",
            "order__status__name",
            "order__notbefore",
            "order__notafter",
            "order__expires",
            "order__identifiers",
            "order__account__name",
            "order__account__contact",
            "order__account__created_at",
            "order__account__jwk",
            "order__account__alg",
            "order__account__eab_kid",
        ]
        certlist = {
            "id": 1,
            "name": "certname1",
            "cert_raw": "cert_raw",
            "csr": "csr1",
            "poll_identifier": "poll_identifier",
            "issue_uts": 0,
            "expire_uts": 0,
            "order__id": 1,
            "order__name": "name",
            "order__status__name": 1,
            "order__notbefore": "",
            "order__notafter": "",
            "order__expires": 25,
            "order__identifiers": "identifiers",
            "order__account__name": "name1",
            "order__account__contact": "contact1",
            "order__account__jwk": '{"key11": "val11", "key12": "val12"}',
            "order__account__alg": "alg1",
            "order__account__eab_kid": "",
        }
        result_vlist, result_certifcate_list = self.dbstore.certificatelist_get()
        self.assertEqual(vlist, result_vlist)
        self.assertTrue(
            set(certlist.items()).issubset(set(result_certifcate_list[0].items()))
        )

    def test_110_dbversion(self):
        """test db_version"""
        self.assertEqual(
            (self.dbversion, "a2c-schema-update --mode wsgi"),
            self.dbstore.dbversion_get(),
        )

    @patch("acme2certifier.dbhandlers.wsgi_handler.DBstore._db_close")
    @patch("acme2certifier.dbhandlers.wsgi_handler.DBstore._db_open")
    def test_111_dbversion(self, mock_open, mock_close):
        """test db_version no result"""
        self.dbstore.cursor = Mock()
        self.dbstore.cursor.fetchone = Mock(return_value=[])
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(
                (None, "a2c-schema-update --mode wsgi"), self.dbstore.dbversion_get()
            )
        self.assertIn(
            "ERROR:test_a2c:DBStore.dbversion_get() lookup failed", lcm.output
        )

    def test_112_certificates_search_failed(self):
        """test DBstore.certificates_search()"""
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertFalse(
                self.dbstore.certificates_search(
                    "invalid_field",
                    "invalid_value",
                )
            )
        self.assertIn(
            "WARNING:test_a2c:Column: invalid_field not found in certificate table",
            lcm.output,
        )

    def test_113_certificates_search(self):
        """test DBstore.certificates_search()"""
        data_dic = {
            "alg": "alg1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "contact": "contact1",
            "name": "name1",
        }
        self.dbstore.account_add(data_dic)
        data_dic = {
            "name": "name",
            "identifiers": "identifiers",
            "account": "name1",
            "status": 1,
            "expires": "25",
        }
        self.dbstore.order_add(data_dic)
        data_dic = {"name": "certname1", "csr": "csr1", "order": "name"}
        self.dbstore.certificate_add(data_dic)
        data_dic = {"name": "certname1", "cert": "cert", "cert_raw": "cert_raw"}
        self.dbstore.certificate_add(data_dic)
        self.assertEqual(
            [
                {
                    "name": "certname1",
                    "csr": "csr1",
                    "cert": "cert",
                    "order__name": "name",
                    "order": "name",
                }
            ],
            self.dbstore.certificates_search("cert", "cert"),
        )
        self.assertEqual(
            [
                {
                    "name": "certname1",
                    "csr": "csr1",
                    "cert": "cert",
                    "order__name": "name",
                    "order": "name",
                }
            ],
            self.dbstore.certificates_search("cert_raw", "cert_raw"),
        )
        self.assertEqual(
            [
                {
                    "name": "certname1",
                    "csr": "csr1",
                    "cert": "cert",
                    "order__name": "name",
                    "order": "name",
                }
            ],
            self.dbstore.certificates_search("certificate.name", "certname1"),
        )
        self.assertEqual(
            [{"cert": "cert", "name": "certname1"}],
            self.dbstore.certificates_search(
                "certificate.name", "certname1", vlist=["name", "cert"]
            ),
        )

    def test_114_certificates_search(self):
        """test DBstore.certificates_search() no result"""
        data_dic = {
            "alg": "alg1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "contact": "contact1",
            "name": "name1",
        }
        self.dbstore.account_add(data_dic)
        data_dic = {
            "name": "name",
            "identifiers": "identifiers",
            "account": "name1",
            "status": 1,
            "expires": "25",
        }
        self.dbstore.order_add(data_dic)
        data_dic = {"name": "certname1", "csr": "csr1", "order": "name"}
        self.dbstore.certificate_add(data_dic)
        data_dic = {"name": "certname1", "cert": "cert", "cert_raw": "cert_raw"}
        self.dbstore.certificate_add(data_dic)
        self.assertFalse(self.dbstore.certificates_search("cert", "cert1"))

    def test_115_certificates_search(self):
        """test DBstore.certificates_search() rewrite order_status_id"""
        data_dic = {
            "alg": "alg1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "contact": "contact1",
            "name": "name1",
        }
        self.dbstore.account_add(data_dic)
        data_dic = {
            "name": "name",
            "identifiers": "identifiers",
            "account": "name1",
            "status": 1,
            "expires": "25",
        }
        self.dbstore.order_add(data_dic)
        data_dic = {"name": "certname1", "csr": "csr1", "order": "name"}
        self.dbstore.certificate_add(data_dic)
        data_dic = {"name": "certname1", "cert": "cert", "cert_raw": "cert_raw"}
        self.dbstore.certificate_add(data_dic)
        self.assertEqual(
            [
                {
                    "name": "certname1",
                    "csr": "csr1",
                    "cert": "cert",
                    "order__name": "name",
                    "order": "name",
                }
            ],
            self.dbstore.certificates_search("order__status_id", 1),
        )

    def test_116_challenge_search(self):
        """test DBstore.challenge_search method"""
        data_dic = {
            "alg": "alg1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "contact": "contact1",
            "name": "name1",
        }
        self.dbstore.account_add(data_dic)
        data_dic = {
            "name": "name",
            "identifiers": "identifiers",
            "account": "name1",
            "status": 1,
            "expires": "25",
        }
        self.dbstore.order_add(data_dic)
        data_dic = {"name": "name1", "type": "type1", "value": "value1", "order": 1}
        self.dbstore.authorization_add(data_dic)
        data_dic = {
            "name": "challenge1",
            "token": "token1",
            "authorization": "name1",
            "expires": 25,
            "type": "type1",
        }
        self.dbstore.challenge_add("value", "mtype", data_dic)
        result = [
            {
                "name": "challenge1",
                "status": "pending",
                "status__name": "pending",
                "token": "token1",
                "type": "type1",
            }
        ]
        self.assertEqual(
            result, self.dbstore.challenges_search("challenge.name", "challenge1")
        )
        self.assertEqual(
            result, self.dbstore.challenges_search("challenge.token", "token1")
        )
        self.assertEqual(
            result, self.dbstore.challenges_search("status__name", "pending")
        )
        self.assertEqual(
            [{"name": "challenge1", "token": "token1"}],
            self.dbstore.challenges_search(
                "status__name", "pending", vlist=["name", "token"]
            ),
        )

    def test_117_challenge_search(self):
        """test DBstore.challenge_search failed"""
        data_dic = {
            "alg": "alg1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "contact": "contact1",
            "name": "name1",
        }
        self.dbstore.account_add(data_dic)
        data_dic = {
            "name": "name",
            "identifiers": "identifiers",
            "account": "name1",
            "status": 1,
            "expires": "25",
        }
        self.dbstore.order_add(data_dic)
        data_dic = {"name": "name1", "type": "type1", "value": "value1", "order": 1}
        self.dbstore.authorization_add(data_dic)
        data_dic = {
            "name": "challenge1",
            "token": "token1",
            "authorization": "name1",
            "expires": 25,
            "type": "type1",
        }
        self.dbstore.challenge_add("value", "mtype", data_dic)
        self.assertFalse(self.dbstore.challenges_search("challenge.name", "challenge"))

    def test_118_challenges_search_invalid(self):
        """test DBstore.challenges_search() invalid field"""
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertFalse(
                self.dbstore.challenges_search("invalid_field", "invalid_value")
            )
        self.assertIn(
            "WARNING:test_a2c:Column: invalid_field not found in challenge table",
            lcm.output,
        )

    def test_119_db_update_orders(self):
        """test dbupdate - alter orders table"""
        self.dbstore.cursor = Mock()
        self.dbstore.cursor.fetchall = Mock(
            return_value=[[2, "identifiers", "varchar"]]
        )
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.dbstore._db_update_orders()
        self.assertIn(
            "INFO:test_a2c:alter orders table - change identifier field type to TEXT",
            lcm.output,
        )

    def test_120_db_update_orders(self):
        """test dbupdate - alter orders table"""
        self.dbstore.cursor = Mock()
        self.dbstore.cursor.fetchall = Mock(return_value=[[2, "foo"]])
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.dbstore._db_update_orders()
        self.assertIn(
            "INFO:test_a2c:alter challenge orders - add profile",
            lcm.output,
        )

    def test_121_db_update_authorization(self):
        """test dbupdate - alter authorizations table"""
        self.dbstore.cursor = Mock()
        self.dbstore.cursor.fetchall = Mock(return_value=[[2, "value", "varchar"]])
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.dbstore._db_update_authorization()
        self.assertIn(
            "INFO:test_a2c:alter authorization table - change value field type to TEXT",
            lcm.output,
        )

    @patch("acme2certifier.dbhandlers.wsgi_handler.DBstore._db_close")
    @patch("acme2certifier.dbhandlers.wsgi_handler.DBstore._db_open")
    def test_122_db_update(self, mock_open, mock_close):
        """test dbupdate - not alter certificates table"""
        self.dbstore.cursor = Mock()
        self.dbstore.cursor.fetchall = Mock(
            return_value=[[2, "poll_identifier"], [2, "issue_uts"], [2, "expire_uts"]]
        )
        self.dbstore.cursor.fetchone = Mock(return_value=[1, 2, 3, 4, 5])
        mock_open.return_value = Mock()
        mock_close.return_value = Mock()
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertTrue = self.dbstore.db_update()
        self.assertIn("INFO:test_a2c:alter challenge table - add validated", lcm.output)
        self.assertIn("INFO:test_a2c:alter account table - add eab_kid", lcm.output)
        self.assertIn("INFO:test_a2c:alter account table - add eab_kid", lcm.output)

    @patch("acme2certifier.dbhandlers.wsgi_handler.DBstore._db_close")
    @patch("acme2certifier.dbhandlers.wsgi_handler.DBstore._db_open")
    def test_123_db_update(self, mock_open, mock_close):
        """test dbupdate - not alter challenge table"""
        self.dbstore.cursor = Mock()
        self.dbstore.cursor.fetchall = Mock(return_value=[[2, "validated"]])
        self.dbstore.cursor.fetchone = Mock(return_value=[1, 2, 3, 4, 5])
        mock_open.return_value = Mock()
        mock_close.return_value = Mock()
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertTrue = self.dbstore.db_update()
        self.assertIn(
            "INFO:test_a2c:alter certificate table - add poll_identifier", lcm.output
        )
        self.assertIn(
            "INFO:test_a2c:alter certificate table - add issue_uts", lcm.output
        )
        self.assertIn(
            "INFO:test_a2c:alter certificate table - add expire_uts", lcm.output
        )
        self.assertIn("INFO:test_a2c:alter account table - add eab_kid", lcm.output)

    @patch("acme2certifier.dbhandlers.wsgi_handler.DBstore._db_close")
    @patch("acme2certifier.dbhandlers.wsgi_handler.DBstore._db_open")
    def test_124_db_update(self, mock_open, mock_close):
        """test dbupdate - not alter account table"""
        self.dbstore.cursor = Mock()
        self.dbstore.cursor.fetchall = Mock(return_value=[[2, "eab_kid"]])
        self.dbstore.cursor.fetchone = Mock(return_value=[1, 2, 3, 4, 5])
        mock_open.return_value = Mock()
        mock_close.return_value = Mock()
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertTrue = self.dbstore.db_update()
        self.assertIn(
            "INFO:test_a2c:alter certificate table - add poll_identifier", lcm.output
        )
        self.assertIn(
            "INFO:test_a2c:alter certificate table - add issue_uts", lcm.output
        )
        self.assertIn(
            "INFO:test_a2c:alter certificate table - add expire_uts", lcm.output
        )
        self.assertIn("INFO:test_a2c:alter challenge table - add validated", lcm.output)

    @patch("acme2certifier.dbhandlers.wsgi_handler.DBstore._db_close")
    @patch("acme2certifier.dbhandlers.wsgi_handler.DBstore._db_open")
    def test_125_db_update(self, mock_open, mock_close):
        """test dbupdate - status update"""
        self.dbstore.cursor = Mock()
        self.dbstore.cursor.fetchall = Mock(return_value=[[2, "foo"]])
        self.dbstore.cursor.fetchone = Mock(
            side_effect=[None, [1, 2, 3, 4, 5], [1, 2], [0, 2], [1]]
        )
        mock_open.return_value = Mock()
        mock_close.return_value = Mock()
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.dbstore.db_update()
        self.assertIn(
            "INFO:test_a2c:alter certificate table - add poll_identifier", lcm.output
        )
        self.assertIn(
            "INFO:test_a2c:alter certificate table - add issue_uts", lcm.output
        )
        self.assertIn(
            "INFO:test_a2c:alter certificate table - add expire_uts", lcm.output
        )
        self.assertIn("INFO:test_a2c:alter challenge table - add validated", lcm.output)
        self.assertIn("INFO:test_a2c:alter account table - add eab_kid", lcm.output)
        self.assertIn("INFO:test_a2c:adding additional status", lcm.output)
        self.assertIn("INFO:test_a2c:create cliaccount table", lcm.output)

    @patch("acme2certifier.dbhandlers.wsgi_handler.DBstore._db_close")
    @patch("acme2certifier.dbhandlers.wsgi_handler.DBstore._db_open")
    def test_126_db_update(self, mock_open, mock_close):
        """test dbupdate - housekeeping update"""
        self.dbstore.cursor = Mock()
        self.dbstore.cursor.fetchall = Mock(return_value=[[2, "foo"]])
        self.dbstore.cursor.fetchone = Mock(
            side_effect=[None, [2, 2, 3, 4, 5], [1, 2], [1, 2], [1]]
        )
        mock_open.return_value = Mock()
        mock_close.return_value = Mock()
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.dbstore.db_update()
        self.assertIn(
            "INFO:test_a2c:alter certificate table - add poll_identifier", lcm.output
        )
        self.assertIn(
            "INFO:test_a2c:alter certificate table - add issue_uts", lcm.output
        )
        self.assertIn(
            "INFO:test_a2c:alter certificate table - add expire_uts", lcm.output
        )
        self.assertIn("INFO:test_a2c:alter challenge table - add validated", lcm.output)
        self.assertIn("INFO:test_a2c:alter account table - add eab_kid", lcm.output)
        self.assertIn("INFO:test_a2c:adding additional status", lcm.output)
        self.assertIn("INFO:test_a2c:alter account table - add eab_kid", lcm.output)
        self.assertIn("INFO:test_a2c:create housekeeping table and trigger", lcm.output)

    @patch("acme2certifier.dbhandlers.wsgi_handler.DBstore._db_close")
    @patch("acme2certifier.dbhandlers.wsgi_handler.DBstore._db_open")
    def test_127_db_update(self, mock_open, mock_close):
        """test dbupdate -  update"""
        self.dbstore.cursor = Mock()
        self.dbstore.cursor.fetchall = Mock(return_value=[[2, "foo"]])
        self.dbstore.cursor.fetchone = Mock(
            side_effect=[None, [1, 2, 3, 4, 5], [2, 2], [2, 2], [1]]
        )
        mock_open.return_value = Mock()
        mock_close.return_value = Mock()
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.dbstore.db_update()
        self.assertIn(
            "INFO:test_a2c:alter certificate table - add poll_identifier", lcm.output
        )
        self.assertIn(
            "INFO:test_a2c:alter certificate table - add issue_uts", lcm.output
        )
        self.assertIn(
            "INFO:test_a2c:alter certificate table - add expire_uts", lcm.output
        )
        self.assertIn("INFO:test_a2c:alter challenge table - add validated", lcm.output)
        self.assertIn("INFO:test_a2c:alter account table - add eab_kid", lcm.output)
        self.assertIn("INFO:test_a2c:adding additional status", lcm.output)
        self.assertIn("INFO:test_a2c:alter account table - add eab_kid", lcm.output)
        self.assertIn("INFO:test_a2c:create cahandler table", lcm.output)
        self.assertIn("INFO:test_a2c:create cliaccount table", lcm.output)

    def test_128_order_update(self):
        """test DBstore.order_add() method for a new entry"""
        data_dic = {
            "alg": "alg1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "contact": "contact1",
            "name": "name1",
        }
        self.dbstore.account_add(data_dic)
        data_dic = {
            "name": "name",
            "identifiers": "identifiers",
            "account": "name1",
            "status": 1,
            "expires": "25",
        }
        self.assertEqual(1, self.dbstore.order_add(data_dic))
        update_dic = {"name": "name", "status": "valid"}
        self.dbstore.order_update(update_dic)
        result = {
            "expires": 25,
            "notbefore": 0,
            "notafter": 0,
            "identifiers": "identifiers",
            "status": "valid",
        }
        self.assertEqual(result, self.dbstore.order_lookup("name", "name"))

    def test_129_order_update_if_status(self):
        """conditional ready→processing updates once then returns 0"""
        data_dic = {
            "alg": "alg1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "contact": "contact1",
            "name": "name1",
        }
        self.dbstore.account_add(data_dic)
        self.dbstore.order_add(
            {
                "name": "ord-cas",
                "identifiers": "identifiers",
                "account": "name1",
                "status": 3,  # ready
                "expires": "25",
            }
        )
        self.assertEqual(
            1, self.dbstore.order_update_if_status("ord-cas", "processing", "ready")
        )
        self.assertEqual(
            "processing",
            self.dbstore.order_lookup("name", "ord-cas")["status"],
        )
        self.assertEqual(
            0, self.dbstore.order_update_if_status("ord-cas", "processing", "ready")
        )

    def test_130_challenge_update_if_status(self):
        """conditional pending→processing updates once then returns 0"""
        self.dbstore.account_add(
            {
                "alg": "alg1",
                "jwk": '{"key11": "val11", "key12": "val12"}',
                "contact": "contact1",
                "name": "name1",
            }
        )
        self.dbstore.order_add(
            {
                "name": "ord-chal-cas",
                "identifiers": "identifiers",
                "account": "name1",
                "status": 2,
                "expires": "25",
            }
        )
        self.dbstore.authorization_add(
            {"name": "authz-cas", "type": "dns", "value": "ex.com", "order": 1}
        )
        self.dbstore.challenge_add(
            "ex.com",
            "http-01",
            {
                "name": "chal-cas",
                "token": "tok",
                "authorization": "authz-cas",
                "expires": 25,
                "type": "http-01",
            },
        )
        self.assertEqual(
            1,
            self.dbstore.challenge_update_if_status(
                "chal-cas", "processing", "pending"
            ),
        )
        self.assertEqual(
            "processing",
            self.dbstore.challenge_lookup("name", "chal-cas")["status"],
        )
        self.assertEqual(
            0,
            self.dbstore.challenge_update_if_status(
                "chal-cas", "processing", "pending"
            ),
        )

    def test_131_authorization_update_if_status(self):
        """conditional pending→valid updates once then returns 0"""
        self.dbstore.account_add(
            {
                "alg": "alg1",
                "jwk": '{"key11": "val11", "key12": "val12"}',
                "contact": "contact1",
                "name": "name1",
            }
        )
        self.dbstore.order_add(
            {
                "name": "ord-az-cas",
                "identifiers": "identifiers",
                "account": "name1",
                "status": 2,
                "expires": "25",
            }
        )
        self.dbstore.authorization_add(
            {"name": "authz-cas2", "type": "dns", "value": "ex.com", "order": 1}
        )
        self.assertEqual(
            1,
            self.dbstore.authorization_update_if_status(
                "authz-cas2", "valid", "pending"
            ),
        )
        rows = self.dbstore.authorization_lookup("name", "authz-cas2", ["status__name"])
        self.assertEqual("valid", rows[0]["status__name"])
        self.assertEqual(
            0,
            self.dbstore.authorization_update_if_status(
                "authz-cas2", "valid", "pending"
            ),
        )

    def test_132_order_update(self):
        """test DBstore.order_add() method for a new entry"""
        data_dic = {
            "alg": "alg1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "contact": "contact1",
            "name": "name1",
        }
        self.dbstore.account_add(data_dic)
        data_dic = {
            "name": "name1",
            "identifiers": "identifiers2",
            "account": "name1",
            "status": 1,
            "expires": "25",
        }
        self.assertEqual(1, self.dbstore.order_add(data_dic))
        data_dic = {
            "name": "name2",
            "identifiers": "identifiers2",
            "account": "name1",
            "status": 2,
            "expires": "25",
        }
        self.assertEqual(2, self.dbstore.order_add(data_dic))
        expected_result = {
            "account__contact": "contact1",
            "account__id": 1,
            "account__name": "name1",
            "expires": 25,
            "id": 2,
            "identifiers": "identifiers2",
            "name": "name2",
            "status__id": 2,
            "status__name": "pending",
        }
        order_list = self.dbstore.orders_invalid_search("name", "name2")
        self.assertTrue(
            set(expected_result.items()).issubset(set(order_list[0].items()))
        )

    def test_133_orders_invalid_search_invalid(self):
        """test DBstore.orders_invalid_search()"""
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertFalse(
                self.dbstore.orders_invalid_search("invalid_field", "invalid_value")
            )
        self.assertIn(
            "WARNING:test_a2c:Column: invalid_field not found in orders table",
            lcm.output,
        )

    @patch("acme2certifier.dbhandlers.wsgi_handler.DBstore._db_create")
    @patch("acme2certifier.dbhandlers.wsgi_handler.load_config")
    def test_134__init__(self, mock_cfg, mock_create):
        """test init no dbfile specifiction"""
        self.dbstore.db_name = None
        mock_create.return_value = True
        self.dbstore.__init__()
        self.assertTrue(mock_cfg.called)
        self.assertTrue(self.dbstore.db_name.endswith("/acme_srv.db"))
        self.assertFalse(self.dbstore.db_name.endswith("dbhandlers/acme_srv.db"))

    @patch("acme2certifier.dbhandlers.wsgi_handler.DBstore._db_create")
    @patch("acme2certifier.dbhandlers.wsgi_handler.load_config")
    def test_135__init__(self, mock_cfg, mock_create):
        """test init no dbfile specifiction"""
        self.dbstore.db_name = None
        mock_create.return_value = True
        mock_cfg.return_value = {"FOO": {"foo": "bar"}}
        self.dbstore.__init__()
        self.assertTrue(mock_cfg.called)
        self.assertTrue(self.dbstore.db_name.endswith("/acme_srv.db"))
        self.assertFalse(self.dbstore.db_name.endswith("dbhandlers/acme_srv.db"))

    @patch("acme2certifier.dbhandlers.wsgi_handler.DBstore._db_create")
    @patch("acme2certifier.dbhandlers.wsgi_handler.load_config")
    def test_136__init__(self, mock_cfg, mock_create):
        """test init DBhandler but no dbfile specifiction"""
        self.dbstore.db_name = None
        mock_create.return_value = True
        mock_cfg.return_value = {"DBhandler": {"foo": "bar"}}
        self.dbstore.__init__()
        self.assertTrue(mock_cfg.called)
        self.assertTrue(self.dbstore.db_name.endswith("/acme_srv.db"))
        self.assertFalse(self.dbstore.db_name.endswith("dbhandlers/acme_srv.db"))

    @patch("acme2certifier.dbhandlers.wsgi_handler.DBstore._db_create")
    @patch("acme2certifier.dbhandlers.wsgi_handler.load_config")
    def test_137__init__(self, mock_cfg, mock_create):
        """test init with relative dbfile without ACME2CERTIFIER_BASE_DIR"""
        self.dbstore.db_name = None
        mock_create.return_value = True
        mock_cfg.return_value = {"DBhandler": {"dbfile": "foo.db"}}
        os.environ.pop("ACME2CERTIFIER_BASE_DIR", None)
        self.dbstore.__init__()
        self.assertTrue(mock_cfg.called)
        self.assertEqual("foo.db", self.dbstore.db_name)

    @patch("acme2certifier.dbhandlers.wsgi_handler.DBstore._db_create")
    @patch("acme2certifier.dbhandlers.wsgi_handler.load_config")
    def test_138__init__(self, mock_cfg, mock_create):
        """relative dbfile is resolved against ACME2CERTIFIER_BASE_DIR"""
        self.dbstore.db_name = None
        mock_create.return_value = True
        mock_cfg.return_value = {"DBhandler": {"dbfile": "volume/a2c.db"}}
        os.environ["ACME2CERTIFIER_BASE_DIR"] = "/var/www/acme2certifier"
        try:
            self.dbstore.__init__()
            self.assertEqual(
                "/var/www/acme2certifier/volume/a2c.db", self.dbstore.db_name
            )
        finally:
            os.environ.pop("ACME2CERTIFIER_BASE_DIR", None)

    @patch("acme2certifier.dbhandlers.wsgi_handler.DBstore._db_create")
    @patch("acme2certifier.dbhandlers.wsgi_handler.load_config")
    def test_139__init__(self, mock_cfg, mock_create):
        """absolute dbfile is left unchanged even when ACME2CERTIFIER_BASE_DIR is set"""
        self.dbstore.db_name = None
        mock_create.return_value = True
        mock_cfg.return_value = {"DBhandler": {"dbfile": "/tmp/custom.db"}}
        os.environ["ACME2CERTIFIER_BASE_DIR"] = "/var/www/acme2certifier"
        try:
            self.dbstore.__init__()
            self.assertEqual("/tmp/custom.db", self.dbstore.db_name)
        finally:
            os.environ.pop("ACME2CERTIFIER_BASE_DIR", None)

    def test_140_cahandler_add(self):
        """test DBstore.cahandler_add() method for a new entry"""
        data_dic = {"name": "name1", "value1": "value1"}
        self.assertEqual(1, self.dbstore.cahandler_add(data_dic))
        data_dic = {"name": "name2", "value1": "value1", "value2": "value2"}
        self.assertEqual(2, self.dbstore.cahandler_add(data_dic))

    def test_141_cahandler_add(self):
        """test DBstore.cahandler_add() method for an existing entry"""
        data_dic = {"name": "name1", "value1": "value1"}
        self.assertEqual(1, self.dbstore.cahandler_add(data_dic))
        data_dic = {"name": "name1", "value1": "value1", "value2": "value2"}
        self.assertEqual(1, self.dbstore.cahandler_add(data_dic))

    def test_142_cahandler_lookup(self):
        """test DBstore.cahandler_lookup() method"""
        data_dic = {"name": "name1", "value1": "value1"}
        self.assertEqual(1, self.dbstore.cahandler_add(data_dic))
        result = {"name": "name1", "value1": "value1", "value2": ""}
        self.assertEqual(
            result,
            self.dbstore.cahandler_lookup(
                "name", "name1", ("name", "value1", "value2")
            ),
        )

    def test_143_cahandler_search(self):
        """test DBstore.cahandler_lookup() method"""
        data_dic = {"name": "name1", "value1": "value1"}
        self.assertEqual(1, self.dbstore.cahandler_add(data_dic))
        result = {"name": "name1", "value1": "value1", "value2": ""}
        self.assertIn(("name1"), self.dbstore._cahandler_search("name", "name1"))

    @patch("acme2certifier.dbhandlers.wsgi_handler.DBstore._identifier_check")
    @patch("acme2certifier.dbhandlers.wsgi_handler.DBstore._db_close")
    @patch("acme2certifier.dbhandlers.wsgi_handler.DBstore._db_open")
    def test_144_cahandler_search(self, mock_open, mock_close, idchk):
        """test DBstore.cahandler_lookup() triggers exception"""
        self.dbstore.cursor = Mock()
        self.dbstore.cursor.fetchone = Exception("foo")
        mock_open.return_value = Mock()
        mock_close.return_value = Mock()
        idchk.return_value = True
        result = {"name": "name1", "value1": "value1", "value2": ""}
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertFalse(self.dbstore._cahandler_search("name", "name1"))
        self.assertIn(
            "ERROR:test_a2c:CA handler search failed for column 'name' and pattern 'name1': 'Exception' object is not callable",
            lcm.output,
        )

    @patch("acme2certifier.dbhandlers.wsgi_handler.DBstore._identifier_check")
    def test_145_cahandler_search_invalid(self, id_check):
        """test DBstore.cahandler_lookup() method"""
        id_check.return_value = False
        data_dic = {"name": "name1", "value1": "value1"}
        self.assertEqual(1, self.dbstore.cahandler_add(data_dic))
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertFalse(self.dbstore._cahandler_search("name", "name1"))
        self.assertIn(
            "WARNING:test_a2c:Column: name not found in cahandler table", lcm.output
        )

    def test_146_hkparameter_add(self):
        """test DBstore.hkparameter_add() method for a new entry"""
        data_dic = {"name": "name1", "value": "value1"}
        self.assertEqual(("name1", True), self.dbstore.hkparameter_add(data_dic))
        data_dic = {"name": "name2", "value": "value2"}
        self.assertEqual(("name2", True), self.dbstore.hkparameter_add(data_dic))

    def test_147_hkparameter_add(self):
        """test DBstore.hkparameter_add() method for an existing entry"""
        data_dic = {"name": "name1", "value": "value1"}
        self.assertEqual(("name1", True), self.dbstore.hkparameter_add(data_dic))
        data_dic = {"name": "name1", "value": "value2"}
        self.assertEqual(("name1", False), self.dbstore.hkparameter_add(data_dic))

    def test_148_hkparameter_get(self):
        """test DBstore.hkparameter_add() method for a new entry"""
        data_dic = {"name": "name1", "value": "value1"}
        self.assertEqual(("name1", True), self.dbstore.hkparameter_add(data_dic))
        self.assertEqual("value1", self.dbstore.hkparameter_get("name1"))

    def test_149_cliaccount_add(self):
        """test DBstore.cliaccount_add() method for an new entry"""
        data_dic = {
            "name": "name1",
            "jwk": "jwk1",
            "contact": "contact1",
            "cliadmin": True,
            "certificateadmin": True,
            "reportadmin": True,
        }
        self.assertEqual(1, self.dbstore.cliaccount_add(data_dic))
        data_dic = {
            "name": "name2",
            "jwk": "jwk2",
            "contact": "contact2",
            "cliadmin": False,
            "certificateadmin": False,
            "reportadmin": False,
        }
        self.assertEqual(2, self.dbstore.cliaccount_add(data_dic))
        cli_account_list = self.dbstore.cliaccountlist_get()
        result1 = {
            "id": 1,
            "name": "name1",
            "jwk": "jwk1",
            "contact": "contact1",
            "cliadmin": 1,
            "reportadmin": 1,
            "certificateadmin": 1,
        }
        result2 = {
            "id": 2,
            "name": "name2",
            "jwk": "jwk2",
            "contact": "contact2",
            "cliadmin": 0,
            "reportadmin": 0,
            "certificateadmin": 0,
        }
        self.assertTrue(set(result1.items()).issubset(set(cli_account_list[0].items())))
        self.assertTrue(set(result2.items()).issubset(set(cli_account_list[1].items())))

    def test_150_cliaccount_add(self):
        """test DBstore.cliaccount_add() update jwk"""
        data_dic = {
            "name": "name1",
            "jwk": "jwk1",
            "contact": "contact1",
            "cliadmin": True,
            "certificateadmin": True,
            "reportadmin": True,
        }
        self.assertEqual(1, self.dbstore.cliaccount_add(data_dic))
        data_dic = {
            "name": "name1",
            "jwk": "jwk2",
            "cliadmin": False,
            "certificateadmin": False,
            "reportadmin": False,
        }
        self.assertEqual(1, self.dbstore.cliaccount_add(data_dic))
        result = {
            "id": 1,
            "name": "name1",
            "jwk": "jwk2",
            "contact": "contact1",
            "cliadmin": 0,
            "reportadmin": 0,
            "certificateadmin": 0,
        }
        cli_account_list = self.dbstore.cliaccountlist_get()
        self.assertTrue(set(result.items()).issubset(set(cli_account_list[0].items())))

    def test_151_cliaccount_add(self):
        """test DBstore.cliaccount_add() update contact"""
        data_dic = {
            "name": "name1",
            "jwk": "jwk1",
            "contact": "contact1",
            "cliadmin": True,
            "certificateadmin": True,
            "reportadmin": True,
        }
        self.assertEqual(1, self.dbstore.cliaccount_add(data_dic))
        data_dic = {
            "name": "name1",
            "contact": "contact2",
            "cliadmin": False,
            "certificateadmin": False,
            "reportadmin": False,
        }
        self.assertEqual(1, self.dbstore.cliaccount_add(data_dic))
        result = {
            "id": 1,
            "name": "name1",
            "jwk": "jwk1",
            "contact": "contact2",
            "cliadmin": 0,
            "reportadmin": 0,
            "certificateadmin": 0,
        }
        cli_account_list = self.dbstore.cliaccountlist_get()
        self.assertTrue(set(result.items()).issubset(set(cli_account_list[0].items())))

    def test_152_cliaccount_delete(self):
        """test DBstore.cliaccount_delete() sucessful"""
        data_dic = {
            "name": "name1",
            "jwk": "jwk1",
            "contact": "contact1",
            "cliadmin": True,
            "certificateadmin": True,
            "reportadmin": True,
        }
        self.assertEqual(1, self.dbstore.cliaccount_add(data_dic))
        self.dbstore.cliaccount_delete({"name": "name1"})
        self.assertFalse(self.dbstore.cliaccountlist_get())

    def test_153_cliaccount_delete(self):
        """test DBstore.cliaccount_delete() sucessful"""
        data_dic = {
            "name": "name1",
            "jwk": "jwk1",
            "contact": "contact1",
            "cliadmin": True,
            "certificateadmin": True,
            "reportadmin": True,
        }
        self.assertEqual(1, self.dbstore.cliaccount_add(data_dic))
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.dbstore.cliaccount_delete({"name": "name2"})
        self.assertIn(
            "ERROR:test_a2c:CLI account delete failed: no entry found for kid 'name2'",
            lcm.output,
        )
        cli_account_list = self.dbstore.cliaccountlist_get()
        result = {
            "id": 1,
            "name": "name1",
            "jwk": "jwk1",
            "contact": "contact1",
            "cliadmin": 1,
            "reportadmin": 1,
            "certificateadmin": 1,
        }
        self.assertTrue(set(result.items()).issubset(set(cli_account_list[0].items())))

    def test_154_cli_jwk_load(self):
        """test cli_jwk_load for an existing entry"""
        data_dic = {
            "name": "name1",
            "jwk": '{"foo": "bar"}',
            "contact": "contact1",
            "cliadmin": True,
            "certificateadmin": True,
            "reportadmin": True,
        }
        self.assertEqual(1, self.dbstore.cliaccount_add(data_dic))
        self.assertEqual({"foo": "bar"}, self.dbstore.cli_jwk_load("name1"))

    def test_155_cli_jwk_load(self):
        """test cli_jwk_load for a not existing entry"""
        data_dic = {
            "name": "name1",
            "jwk": '{"foo": "bar"}',
            "contact": "contact1",
            "cliadmin": True,
            "certificateadmin": True,
            "reportadmin": True,
        }
        self.assertEqual(1, self.dbstore.cliaccount_add(data_dic))
        self.assertFalse(self.dbstore.cli_jwk_load("name2"))

    def test_156_cli_permissions_get(self):
        """test cli_jwk_load for an existing entry"""
        data_dic = {
            "name": "name1",
            "jwk": '{"foo": "bar"}',
            "contact": "contact1",
            "cliadmin": True,
            "certificateadmin": True,
            "reportadmin": True,
        }
        self.assertEqual(1, self.dbstore.cliaccount_add(data_dic))
        self.assertEqual(
            {"cliadmin": 1, "reportadmin": 1, "certificateadmin": 1},
            self.dbstore.cli_permissions_get("name1"),
        )

    def test_157_cli_permissions_get(self):
        """test cli_jwk_load for a not existing entry"""
        data_dic = {
            "name": "name1",
            "jwk": '{"foo": "bar"}',
            "contact": "contact1",
            "cliadmin": True,
            "certificateadmin": True,
            "reportadmin": True,
        }
        self.assertEqual(1, self.dbstore.cliaccount_add(data_dic))
        self.assertFalse(self.dbstore.cli_permissions_get("name2"))

    def test_158__cliaccount_search(self):
        """test cliaccount_search exception"""
        data_dic = {
            "name": "name1",
            "jwk": "jwk",
            "contact": "contact1",
            "cliadmin": True,
            "certificateadmin": True,
            "reportadmin": True,
        }
        self.assertEqual(1, self.dbstore.cliaccount_add(data_dic))
        result = {
            "name": "name1",
            "jwk": "jwk",
            "contact": "contact1",
            "cliadmin": True,
            "certificateadmin": True,
            "reportadmin": True,
        }
        cli_account_list = self.dbstore._cliaccount_search("name", "name1")
        self.assertTrue(
            set(result.items()).issubset(set(dict(cli_account_list).items()))
        )

    @patch("acme2certifier.dbhandlers.wsgi_handler.DBstore._identifier_check")
    @patch("acme2certifier.dbhandlers.wsgi_handler.DBstore._db_close")
    @patch("acme2certifier.dbhandlers.wsgi_handler.DBstore._db_open")
    def test_159__cliaccount_search(self, mock_open, mock_close, idchk):
        self.dbstore.cursor = Mock()
        self.dbstore.cursor.fetchone = Exception("foo")
        mock_open.return_value = Mock()
        mock_close.return_value = Mock()
        idchk.return_value = True
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertFalse(self.dbstore._cliaccount_search("name", "name2"))
        self.assertIn(
            "ERROR:test_a2c:CLI account search failed for column 'name' and pattern 'name2': 'Exception' object is not callable",
            lcm.output,
        )

    @patch("acme2certifier.dbhandlers.wsgi_handler.DBstore._identifier_check")
    @patch("acme2certifier.dbhandlers.wsgi_handler.DBstore._db_close")
    @patch("acme2certifier.dbhandlers.wsgi_handler.DBstore._db_open")
    def test_160__cliaccount_search(self, mock_open, mock_close, idchk):
        self.dbstore.cursor = Mock()
        self.dbstore.cursor.fetchone = Exception("foo")
        mock_open.return_value = Mock()
        mock_close.return_value = Mock()
        idchk.return_value = False
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertFalse(self.dbstore._cliaccount_search("name", "name2"))
        self.assertIn(
            "WARNING:test_a2c:Column: name not found in cliaccount table", lcm.output
        )

    def test_161_status_search_invalid(self):
        """test DBstore.status_search() method (unsuccesful)"""
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertEqual(
                (None, None),
                self.dbstore._status_search("invalid_field", "invalid_status"),
            )
        self.assertIn(
            "WARNING:test_a2c:Column: invalid_field not found in status table",
            lcm.output,
        )

    def test_162_table_check(self):
        """test DBstore.table_check() method"""
        self.assertTrue(self.dbstore._table_check("account"))
        self.assertFalse(self.dbstore._table_check("accounts"))

    def test_163_identifier_check(self):
        """test DBstore._identifier_check() method"""
        self.assertTrue(self.dbstore._identifier_check("account", "contact"))
        self.assertFalse(self.dbstore._identifier_check("account", "unkown"))
        self.assertTrue(self.dbstore._identifier_check("order", "name"))
        self.assertFalse(self.dbstore._identifier_check("order", "name1"))
        self.assertTrue(self.dbstore._identifier_check("account", "order.profile"))
        self.assertFalse(self.dbstore._identifier_check("account", "order.profile1"))
        self.assertTrue(self.dbstore._identifier_check("account", "order__profile"))
        self.assertFalse(self.dbstore._identifier_check("account", "order__profile1"))

    @patch("acme2certifier.dbhandlers.wsgi_handler.DBstore._table_check")
    def test_164_identifier_check(self, mock_tg):
        """test DBstore._identifier_check() method"""
        mock_tg.return_value = True
        self.assertTrue(self.dbstore._identifier_check("account", "contact"))

    @patch("acme2certifier.dbhandlers.wsgi_handler.DBstore._table_check")
    def test_165_identifier_check(self, mock_tg):
        """test DBstore._identifier_check() method"""
        mock_tg.return_value = False
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.assertFalse(self.dbstore._identifier_check("account", "contact"))
        self.assertIn(
            "WARNING:test_a2c:Table 'account' does not exist in the database.",
            lcm.output,
        )

    def test_166_nonce_delete_bulk_empty(self):
        """test DBstore.nonce_delete_bulk() with empty list"""
        self.assertEqual(0, self.dbstore.nonce_delete_bulk([]))

    def test_167_nonce_delete_bulk(self):
        """test DBstore.nonce_delete_bulk() deletes listed nonces"""
        self.dbstore.nonce_add("n1")
        self.dbstore.nonce_add("n2")
        self.dbstore.nonce_add("n3")
        deleted = self.dbstore.nonce_delete_bulk(["n1", "n3"])
        self.assertEqual(2, deleted)
        self.assertFalse(self.dbstore.nonce_check("n1"))
        self.assertTrue(self.dbstore.nonce_check("n2"))
        self.assertFalse(self.dbstore.nonce_check("n3"))

    def test_168_nonce_delete_bulk_chunked(self):
        """test DBstore.nonce_delete_bulk() with more than chunk_size entries"""
        nonces = [f"n{i:04d}" for i in range(950)]
        for nonce in nonces:
            self.dbstore.nonce_add(nonce)
        deleted = self.dbstore.nonce_delete_bulk(nonces)
        self.assertEqual(950, deleted)
        self.assertFalse(self.dbstore.nonce_check(nonces[0]))
        self.assertFalse(self.dbstore.nonce_check(nonces[-1]))

    def test_169_nonce_search_by_timestamp(self):
        """test DBstore.nonce_search_by_timestamp() returns older nonces"""
        self.dbstore.nonce_add("old_nonce")
        # far-future cutoff so the just-created nonce is included
        result = self.dbstore.nonce_search_by_timestamp(4102444800)
        self.assertIn("old_nonce", result)

    def test_170_nonce_search_by_timestamp_empty(self):
        """test DBstore.nonce_search_by_timestamp() with no matching rows"""
        self.dbstore.nonce_add("fresh_nonce")
        # timestamp 0 should not match CURRENT_TIMESTAMP rows
        result = self.dbstore.nonce_search_by_timestamp(0)
        self.assertEqual([], result)

    def test_171_db_update_nonce_dedupes_and_indexes(self):
        """test _db_update_nonce removes duplicates and creates unique index"""
        # Insert duplicates by temporarily dropping uniqueness if present.
        self.dbstore._db_open()
        self.dbstore.cursor.execute("DROP INDEX IF EXISTS nonce_nonce_unique")
        # Table may already enforce UNIQUE via CREATE TABLE; rebuild without it.
        self.dbstore.cursor.execute("ALTER TABLE nonce RENAME TO nonce_tmp")
        self.dbstore.cursor.execute(
            'CREATE TABLE "nonce" ('
            '"id" integer NOT NULL PRIMARY KEY AUTOINCREMENT, '
            '"nonce" varchar(30) NOT NULL, '
            '"created_at" TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL)'
        )
        self.dbstore.cursor.execute(
            "INSERT INTO nonce(id, nonce, created_at) "
            "SELECT id, nonce, created_at FROM nonce_tmp"
        )
        self.dbstore.cursor.execute("DROP TABLE nonce_tmp")
        self.dbstore.cursor.execute(
            "INSERT INTO nonce(nonce) VALUES ('dup'), ('dup'), ('keep')"
        )
        self.dbstore._db_close()

        self.dbstore._db_open()
        self.dbstore._db_update_nonce()
        self.dbstore._db_close()

        self.dbstore._db_open()
        self.dbstore.cursor.execute(
            "SELECT nonce, COUNT(*) FROM nonce GROUP BY nonce HAVING COUNT(*) > 1"
        )
        self.assertEqual([], self.dbstore.cursor.fetchall())
        self.dbstore.cursor.execute(
            "SELECT count(*) FROM sqlite_master WHERE type='index' "
            "AND name='nonce_nonce_unique'"
        )
        self.assertEqual(1, self.dbstore.cursor.fetchone()[0])
        self.dbstore._db_close()

        # Idempotent second run
        self.dbstore._db_open()
        self.dbstore._db_update_nonce()
        self.dbstore._db_close()

    def test_172_certificate_replaced_update(self):
        """certificate_replaced_update sets replaced flag; missing returns 0"""
        data_dic = {
            "alg": "alg1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "contact": "contact1",
            "name": "name1",
        }
        self.dbstore.account_add(data_dic)
        data_dic = {
            "name": "ordRepl",
            "identifiers": "identifiers",
            "account": "name1",
            "status": 1,
            "expires": "25",
        }
        self.dbstore.order_add(data_dic)
        data_dic = {
            "name": "certRepl",
            "csr": "csr1",
            "order": "ordRepl",
            "header_info": "header_info1",
        }
        cid = self.dbstore.certificate_add(data_dic)
        self.assertEqual(0, self.dbstore.certificate_replaced_update("missing"))
        self.assertEqual(cid, self.dbstore.certificate_replaced_update("certRepl"))
        row = self.dbstore._certificate_search("name", "certRepl")
        self.assertEqual(1, dict_from_row(row)["replaced"])

    def test_173_order_update_cahandler(self):
        """order_update persists cahandler on the order row"""
        data_dic = {
            "alg": "alg1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "contact": "contact1",
            "name": "name1",
        }
        self.dbstore.account_add(data_dic)
        self.assertEqual(
            1,
            self.dbstore.order_add(
                {
                    "name": "ordCh",
                    "identifiers": "identifiers",
                    "account": "name1",
                    "status": 1,
                    "expires": "25",
                }
            ),
        )
        self.dbstore.order_update({"name": "ordCh", "cahandler": "openssl"})
        result = self.dbstore.order_lookup("name", "ordCh", ["cahandler"])
        self.assertEqual({"cahandler": "openssl"}, result)

    def test_174_order_update_no_changes(self):
        """order_update with neither status nor cahandler is a no-op"""
        data_dic = {
            "alg": "alg1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "contact": "contact1",
            "name": "name1",
        }
        self.dbstore.account_add(data_dic)
        self.assertEqual(
            1,
            self.dbstore.order_add(
                {
                    "name": "ordNoop",
                    "identifiers": "identifiers",
                    "account": "name1",
                    "status": 1,
                    "expires": "25",
                }
            ),
        )
        self.dbstore.order_update({"name": "ordNoop"})
        result = self.dbstore.order_lookup("name", "ordNoop")
        self.assertEqual("invalid", result["status"])

    def _db_write_lock_free(self):
        """check if another connection can get the write lock of the test database"""
        import sqlite3

        dbs = sqlite3.connect(self.dir_path + "/acme_test.db", timeout=0.1)
        try:
            dbs.execute("BEGIN IMMEDIATE")
            result = True
        except sqlite3.OperationalError:
            result = False
        dbs.close()
        return result

    def test_175_account_update_failure_releases_lock(self):
        """a statement which fails must not leave the database locked"""
        import sqlite3

        for name in ("name1", "name2"):
            data_dic = {
                "alg": "alg",
                "jwk": f"jwk_{name}",
                "contact": "contact",
                "name": name,
            }
            self.dbstore.account_add(data_dic)
        data_dic = {"name": "name1", "status_id": 7, "jwk": "DEACTIVATED"}
        self.assertEqual(1, self.dbstore.account_update(data_dic, active=False))
        # same jwk for a 2nd account violates the unique constraint
        data_dic = {"name": "name2", "status_id": 7, "jwk": "DEACTIVATED"}
        with self.assertRaises(sqlite3.IntegrityError):
            self.dbstore.account_update(data_dic, active=False)
        self.assertIsNone(self.dbstore.dbs)
        self.assertTrue(self._db_write_lock_free())
        # nothing of the failed update is stored and the database can be used
        result = self.dbstore.account_lookup("name", "name2")
        self.assertEqual("jwk_name2", result["jwk"])
        self.assertEqual(1, self.dbstore.nonce_add("aaa"))

    def test_176_account_update_error_releases_lock(self):
        """a python error following a statement must not leave the database locked"""
        data_dic = {
            "alg": "alg",
            "jwk": "jwk",
            "contact": "contact",
            "name": "name1",
        }
        self.dbstore.account_add(data_dic)
        # the update sets the account inactive - the id lookup for active accounts fails
        with self.assertRaises(TypeError):
            self.dbstore.account_update({"name": "name1", "status_id": 7})
        self.assertIsNone(self.dbstore.dbs)
        self.assertTrue(self._db_write_lock_free())
        result = self.dbstore.account_lookup("name", "name1")
        self.assertEqual(5, result["status_id"])

    def test_177_db_close_failure_releases_lock(self):
        """a commit which fails must not leave the database locked"""
        import sqlite3

        class FailingCommit(sqlite3.Connection):
            """connection refusing to commit"""

            def commit(self):
                raise sqlite3.OperationalError("database is locked")

        with patch(
            "acme2certifier.dbhandlers.wsgi_handler.sqlite3.connect", FailingCommit
        ):
            with self.assertRaises(sqlite3.OperationalError):
                self.dbstore.nonce_add("aaa")
        self.assertIsNone(self.dbstore.dbs)
        self.assertTrue(self._db_write_lock_free())
        self.assertFalse(self.dbstore.nonce_check("aaa"))

    def test_178_db_abort(self):
        """_db_abort() with no connection and with a connection which fails to close"""
        self.dbstore._db_abort()
        self.assertIsNone(self.dbstore.dbs)
        self.dbstore.dbs = Mock()
        self.dbstore.dbs.rollback.side_effect = Exception("rollback failed")
        with self.assertLogs("test_a2c", level="ERROR") as lcm:
            self.dbstore._db_abort()
        self.assertIn(
            "ERROR:test_a2c:Failed to close database connection: rollback failed",
            lcm.output,
        )
        self.assertIsNone(self.dbstore.dbs)

    def test_179_db_handles_per_thread(self):
        """each thread has a connection and a cursor of its own"""
        import threading

        self.dbstore._db_open()
        dbs = self.dbstore.dbs
        cursor = self.dbstore.cursor
        result = []

        def _worker():
            result.append((self.dbstore.dbs, self.dbstore.cursor))
            result.append(self.dbstore.nonce_add("aaa"))

        thread = threading.Thread(target=_worker)
        thread.start()
        thread.join()
        self.assertEqual([(None, None), 1], result)
        self.assertIs(dbs, self.dbstore.dbs)
        self.assertIs(cursor, self.dbstore.cursor)
        self.dbstore._db_close()
        self.assertTrue(self.dbstore.nonce_check("aaa"))

    def test_180_certificates_search_exact_match(self):
        """test DBstore.certificates_search() matches exactly, regardless of size"""
        data_dic = {
            "alg": "alg1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "contact": "contact1",
            "name": "name1",
        }
        self.dbstore.account_add(data_dic)
        data_dic = {
            "name": "name",
            "identifiers": "identifiers",
            "account": "name1",
            "status": 1,
            "expires": "25",
        }
        self.dbstore.order_add(data_dic)
        # longer than the LIKE pattern SQLite is willing to evaluate
        cert_raw = "A" * 50001
        data_dic = {"name": "certname1", "csr": "csr1", "order": "name"}
        self.dbstore.certificate_add(data_dic)
        data_dic = {"name": "certname1", "cert": "cert", "cert_raw": cert_raw}
        self.dbstore.certificate_add(data_dic)
        self.assertEqual(
            [{"name": "certname1"}],
            self.dbstore.certificates_search("cert_raw", cert_raw, vlist=["name"]),
        )
        self.assertFalse(self.dbstore.certificates_search("csr", "csr_"))
        self.assertFalse(self.dbstore.certificates_search("csr", "CSR1"))

    def test_181_orders_cahandler_backfill(self):
        """issued empty orders.cahandler is filled; pending and stored names stay"""
        data_dic = {
            "alg": "alg1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "contact": "contact1",
            "name": "name1",
        }
        self.dbstore.account_add(data_dic)
        for order_name in ("ordPend", "ordCsr", "ordIssued", "ordKept"):
            self.dbstore.order_add(
                {
                    "name": order_name,
                    "identifiers": "identifiers",
                    "account": "name1",
                    "status": 1,
                    "expires": "25",
                }
            )
        self.dbstore.certificate_add(
            {"name": "certCsr", "csr": "csr-pending", "order": "ordCsr"}
        )
        self.dbstore.certificate_add(
            {"name": "certIss", "csr": "csr-issued", "order": "ordIssued"}
        )
        self.dbstore.certificate_add(
            {"name": "certIss", "cert": "cert-issued", "cert_raw": "raw-cert"}
        )
        self.dbstore.certificate_add(
            {"name": "certKept", "csr": "csr-kept", "order": "ordKept"}
        )
        self.dbstore.certificate_add(
            {"name": "certKept", "cert": "cert-kept", "cert_raw": "raw-kept"}
        )
        self.dbstore.order_update({"name": "ordKept", "cahandler": "openssl"})
        self.assertEqual(1, self.dbstore.orders_cahandler_backfill("old"))
        self.assertEqual(
            {"cahandler": ""},
            self.dbstore.order_lookup("name", "ordPend", ["cahandler"]),
        )
        self.assertEqual(
            {"cahandler": ""},
            self.dbstore.order_lookup("name", "ordCsr", ["cahandler"]),
        )
        self.assertEqual(
            {"cahandler": "old"},
            self.dbstore.order_lookup("name", "ordIssued", ["cahandler"]),
        )
        self.assertEqual(
            {"cahandler": "openssl"},
            self.dbstore.order_lookup("name", "ordKept", ["cahandler"]),
        )
        self.assertEqual(0, self.dbstore.orders_cahandler_backfill("old"))

    def test_182_challenge_lookup_keyauthorization_not_logged(self):
        """challenge_lookup() returns keyauthorization but logs it masked"""
        data_dic = {
            "alg": "alg1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "contact": "contact1",
            "name": "name1",
        }
        self.dbstore.account_add(data_dic)
        data_dic = {
            "name": "name",
            "identifiers": "identifiers",
            "account": "name1",
            "status": 1,
            "expires": "25",
        }
        self.dbstore.order_add(data_dic)
        data_dic = {"name": "name1", "type": "type1", "value": "value1", "order": 1}
        self.dbstore.authorization_add(data_dic)
        data_dic = {
            "name": "challenge1",
            "token": "token",
            "authorization": "name1",
            "expires": 25,
            "type": "email-reply-00",
            "keyauthorization": "secret_token1",
        }
        self.dbstore.challenge_add("value", "mtype", data_dic)
        with self.assertLogs("test_a2c", level="DEBUG") as lcm:
            self.assertEqual(
                {"name": "challenge1", "keyauthorization": "secret_token1"},
                self.dbstore.challenge_lookup(
                    "name", "challenge1", ("name", "keyauthorization")
                ),
            )
        self.assertIn(
            "DEBUG:test_a2c:DBStore.challenge_lookup() ended with:{'name': 'challenge1', 'keyauthorization': '- modified -'}",
            lcm.output,
        )
        self.assertFalse([line for line in lcm.output if "secret_token1" in line])

    def test_183_certificate_add_keeps_dates(self):
        """certificate_add without dates leaves the stored dates untouched"""
        data_dic = {
            "alg": "alg1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "contact": "contact1",
            "name": "name1",
        }
        self.dbstore.account_add(data_dic)
        data_dic = {
            "name": "ordDates",
            "identifiers": "identifiers",
            "account": "name1",
            "status": 1,
            "expires": "25",
        }
        self.dbstore.order_add(data_dic)
        data_dic = {"name": "certDates", "csr": "csr1", "order": "ordDates"}
        cid = self.dbstore.certificate_add(data_dic)
        data_dic = {
            "name": "certDates",
            "cert": "cert",
            "cert_raw": "cert_raw",
            "issue_uts": 1000,
            "expire_uts": 2000,
        }
        self.assertEqual(cid, self.dbstore.certificate_add(data_dic))
        # same keys as the serial/aki backfill in Renewalinfo: no dates
        data_dic = {
            "name": "certDates",
            "cert": "cert",
            "cert_raw": "cert_raw",
            "serial": "serial",
            "aki": "aki",
        }
        self.assertEqual(cid, self.dbstore.certificate_add(data_dic))
        row = dict_from_row(self.dbstore._certificate_search("name", "certDates"))
        self.assertEqual("serial", row["serial"])
        self.assertEqual("aki", row["aki"])
        self.assertEqual(1000, row["issue_uts"])
        self.assertEqual(2000, row["expire_uts"])

    def test_184_certificate_add_updates_dates(self):
        """certificate_add stores issue_uts/expire_uts it is given, a 0 included"""
        data_dic = {
            "alg": "alg1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "contact": "contact1",
            "name": "name1",
        }
        self.dbstore.account_add(data_dic)
        data_dic = {
            "name": "ordDates",
            "identifiers": "identifiers",
            "account": "name1",
            "status": 1,
            "expires": "25",
        }
        self.dbstore.order_add(data_dic)
        data_dic = {"name": "certDates", "csr": "csr1", "order": "ordDates"}
        cid = self.dbstore.certificate_add(data_dic)
        data_dic = {
            "name": "certDates",
            "cert": "cert",
            "cert_raw": "cert_raw",
            "issue_uts": 1000,
            "expire_uts": 2000,
        }
        self.assertEqual(cid, self.dbstore.certificate_add(data_dic))
        data_dic = {
            "name": "certDates",
            "cert": "cert2",
            "cert_raw": "cert_raw2",
            "issue_uts": 3000,
            "expire_uts": 0,
        }
        self.assertEqual(cid, self.dbstore.certificate_add(data_dic))
        row = dict_from_row(self.dbstore._certificate_search("name", "certDates"))
        self.assertEqual(3000, row["issue_uts"])
        self.assertEqual(0, row["expire_uts"])

    def test_185_db_update_failed(self):
        """db_update failing half way leaves rebuilt tables untouched"""
        import sqlite3

        def _db_state(table, column):
            """row count, declared column type and number of leftover tmp tables"""
            dbs = sqlite3.connect(self.dbstore.db_name)
            rows = dbs.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
            column_type = [
                row[2]
                for row in dbs.execute(f"PRAGMA table_info({table})")
                if row[1] == column
            ][0]
            tmp = dbs.execute(
                "SELECT count(*) FROM sqlite_master WHERE name = 'tmp'"
            ).fetchone()[0]
            dbs.close()
            return (rows, column_type, tmp)

        # recreate orders and authorization with the schema of release 0.22
        self.dbstore._db_open()
        self.dbstore.cursor.execute("DROP TABLE orders")
        self.dbstore.cursor.execute("""
            CREATE TABLE "orders" ("id" integer NOT NULL PRIMARY KEY AUTOINCREMENT, "name" varchar(15) UNIQUE NOT NULL, "notbefore" integer DEFAULT 0, "notafter" integer DEFAULT 0, "identifiers" varchar(1048) NOT NULL, "account_id" integer NOT NULL REFERENCES "account" ("id"), "status_id" integer NOT NULL REFERENCES "status" ("id") DEFAULT 2, "expires" integer NOT NULL, "created_at" TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL)
        """)
        self.dbstore.cursor.execute("DROP TABLE authorization")
        self.dbstore.cursor.execute("""
            CREATE TABLE "authorization" ("id" integer NOT NULL PRIMARY KEY AUTOINCREMENT, "name" varchar(15) NOT NULL UNIQUE, "order_id" integer NOT NULL REFERENCES "order" ("id"), "type" varchar(5) NOT NULL, "value" varchar(64) NOT NULL, "expires" integer, "token" varchar(64), "status_id" integer NOT NULL REFERENCES "status" ("id") DEFAULT 2, "created_at" TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL)
        """)
        self.dbstore.cursor.execute(
            "INSERT INTO orders(name, identifiers, account_id, expires) VALUES('order', '[]', 1, 0)"
        )
        self.dbstore.cursor.execute(
            "INSERT INTO authorization(name, order_id, type, value) VALUES('authz', 1, 'dns', 'foo')"
        )
        self.dbstore.cursor.execute(
            "UPDATE housekeeping SET value = '0.22' WHERE name = 'dbversion'"
        )
        self.dbstore._db_close()

        # let the update break once both tables have been rebuilt
        with patch.object(
            self.dbstore,
            "_db_update_housekeeping",
            side_effect=sqlite3.OperationalError("database or disk is full"),
        ):
            with self.assertRaises(sqlite3.OperationalError):
                self.dbstore.db_update()
        self.assertEqual((1, "varchar(1048)", 0), _db_state("orders", "identifiers"))
        self.assertEqual((1, "varchar(64)", 0), _db_state("authorization", "value"))
        self.assertEqual("0.22", self.dbstore.dbversion_get()[0])

        # a second run finds the old schema and migrates both tables
        self.dbstore.db_update()
        self.assertEqual((1, "TEXT", 0), _db_state("orders", "identifiers"))
        self.assertEqual((1, "TEXT", 0), _db_state("authorization", "value"))
        self.assertEqual(self.dbversion, self.dbstore.dbversion_get()[0])

    def test_186_account_update_partial(self):
        """account update writes only the columns handed over"""
        import sqlite3

        data_dic = {
            "alg": "alg1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "contact": "contact1",
            "name": "name1",
        }
        self.dbstore.account_add(data_dic)
        statement_list = []
        sqlite3_connect = sqlite3.connect

        def _connect(*args, **kwargs):
            dbs = sqlite3_connect(*args, **kwargs)
            dbs.set_trace_callback(statement_list.append)
            return dbs

        with patch(
            "acme2certifier.dbhandlers.wsgi_handler.sqlite3.connect",
            side_effect=_connect,
        ):
            self.assertEqual(
                1, self.dbstore.account_update({"name": "name1", "contact": "contact2"})
            )
        update_list = [stmt for stmt in statement_list if stmt.startswith("UPDATE")]
        self.assertEqual(1, len(update_list))
        # neither the stored key nor the stored status may be part of the write
        self.assertNotIn("jwk", update_list[0])
        self.assertNotIn("alg", update_list[0])
        self.assertEqual(1, update_list[0].count("status_id"))
        self.assertTrue(update_list[0].endswith("AND status_id = 5"))

    def test_187_account_update_deactivated(self):
        """account update does not touch a deactivated account"""
        data_dic = {
            "alg": "alg1",
            "jwk": '{"key11": "val11", "key12": "val12"}',
            "contact": "contact1",
            "name": "name1",
        }
        self.dbstore.account_add(data_dic)
        self.assertEqual(
            1,
            self.dbstore.account_update(
                {"name": "name1", "status_id": 7, "jwk": "DEACTIVATED"}, active=False
            ),
        )
        self.assertFalse(
            self.dbstore.account_update({"name": "name1", "contact": "contact2"})
        )
        self.assertFalse(self.dbstore.account_update({"name": "name1", "jwk": "jwk2"}))
        result = self.dbstore._account_search("name", "name1", active=False)
        self.assertEqual(7, result["status_id"])
        self.assertEqual("DEACTIVATED", result["jwk"])
        self.assertEqual("contact1", result["contact"])

    def test_188_account_update_if_jwk(self):
        """key-change write succeeds once while the expected key is stored"""
        data_dic = {
            "alg": "ES256",
            "jwk": '{"kty": "EC", "x": "aa"}',
            "contact": "contact1",
            "name": "name1",
        }
        self.dbstore.account_add(data_dic)
        self.assertEqual(
            1,
            self.dbstore.account_update_if_jwk(
                "name1",
                '{"kty": "EC", "x": "bb"}',
                '{"kty": "EC", "x": "aa"}',
                "ES384",
            ),
        )
        result = self.dbstore.account_lookup("name", "name1")
        self.assertEqual('{"kty": "EC", "x": "bb"}', result["jwk"])
        self.assertEqual("ES384", result["alg"])
        self.assertEqual(
            0,
            self.dbstore.account_update_if_jwk(
                "name1",
                '{"kty": "EC", "x": "cc"}',
                '{"kty": "EC", "x": "aa"}',
                "ES256",
            ),
        )
        result = self.dbstore.account_lookup("name", "name1")
        self.assertEqual('{"kty": "EC", "x": "bb"}', result["jwk"])
        self.assertEqual("ES384", result["alg"])
        self.dbstore.account_update(
            {"name": "name1", "status_id": 7, "jwk": "DEACTIVATED"}, active=False
        )
        self.assertEqual(
            0,
            self.dbstore.account_update_if_jwk(
                "name1", '{"kty": "EC", "x": "dd"}', "DEACTIVATED", "ES256"
            ),
        )

    def test_189_db_update_serial_added(self):
        """test db_update resets cert_aki_serial_update when adding serial"""
        self.dbstore._db_open()
        self.dbstore.cursor.execute("ALTER TABLE certificate RENAME TO cert_tmp")
        self.dbstore.cursor.execute(
            "CREATE TABLE certificate AS "
            "SELECT id, name, cert, cert_raw, csr, order_id FROM cert_tmp"
        )
        self.dbstore.cursor.execute("DROP TABLE cert_tmp")
        self.dbstore._db_close()
        # premature marker, as a renewal-info request on the old schema leaves it
        self.dbstore.hkparameter_add({"name": "cert_aki_serial_update", "value": True})
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            self.dbstore.db_update()
        self.assertIn("INFO:test_a2c:alter certificate table - add serial", lcm.output)
        self.assertIn(
            "INFO:test_a2c:reset cert_aki_serial_update in housekeeping table",
            lcm.output,
        )
        self.assertTrue(self.dbstore._identifier_check("certificate", "serial"))
        self.assertFalse(self.dbstore.hkparameter_get("cert_aki_serial_update"))

    def test_190_db_update_serial_existing(self):
        """test db_update keeps cert_aki_serial_update if serial exists"""
        self.dbstore.hkparameter_add({"name": "cert_aki_serial_update", "value": True})
        self.dbstore.db_update()
        self.assertTrue(self.dbstore.hkparameter_get("cert_aki_serial_update"))

    def test_191_account_update_if_jwk_without_alg(self):
        """key-change write without a new algorithm leaves the stored alg"""
        data_dic = {
            "alg": "ES256",
            "jwk": '{"kty": "EC", "x": "aa"}',
            "contact": "contact1",
            "name": "name1",
        }
        self.dbstore.account_add(data_dic)
        self.assertEqual(
            1,
            self.dbstore.account_update_if_jwk(
                "name1",
                '{"kty": "EC", "x": "bb"}',
                '{"kty": "EC", "x": "aa"}',
            ),
        )
        result = self.dbstore.account_lookup("name", "name1")
        self.assertEqual('{"kty": "EC", "x": "bb"}', result["jwk"])
        self.assertEqual("ES256", result["alg"])


if __name__ == "__main__":

    unittest.main()
