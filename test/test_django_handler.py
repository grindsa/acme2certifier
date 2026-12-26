#!/usr/bin/python
# -*- coding: utf-8 -*-
"""unittests for django_handler"""

from __future__ import annotations

import importlib
import json
import logging
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

_TEST_DJANGO_DB = Path(tempfile.mkstemp(suffix="-a2c-django-handler.sqlite3")[1])


def _bootstrap_django() -> None:
    """Configure Django sqlite test DB once for this module."""
    import django
    from django.conf import settings

    if settings.configured:
        return
    settings.configure(
        INSTALLED_APPS=[
            "django.contrib.contenttypes",
            "django.contrib.auth",
            "acme2certifier.django_app.apps.AcmeSrvConfig",
        ],
        DATABASES={
            "default": {
                "ENGINE": "django.db.backends.sqlite3",
                "NAME": str(_TEST_DJANGO_DB),
                "OPTIONS": {
                    "timeout": 30,
                    **(
                        {"transaction_mode": "IMMEDIATE"}
                        if django.VERSION >= (5, 1)
                        else {}
                    ),
                },
            }
        },
        USE_TZ=True,
        SECRET_KEY="test-a2c-django-handler",
        DEFAULT_AUTO_FIELD="django.db.models.AutoField",
        TIME_ZONE="UTC",
    )
    django.setup()


_bootstrap_django()

from acme2certifier.acme_srv.version import __dbversion__  # noqa: E402
from acme2certifier.dbhandlers import django_handler as dh_mod  # noqa: E402
from acme2certifier.dbhandlers.django_handler import DBstore, initialize  # noqa: E402
from acme2certifier.django_app.models import (  # noqa: E402
    Account,
    Authorization,
    Cahandler,
    Certificate,
    Challenge,
    Cliaccount,
    Housekeeping,
    Nonce,
    Order,
    Status,
)


def _jwk_str(kid: str = "k1") -> str:
    return json.dumps({"kty": "RSA", "kid": kid, "n": "n", "e": "AQAB"})


class TestDjangoHandler(unittest.TestCase):
    """test class for django_handler.DBstore"""

    @classmethod
    def setUpClass(cls) -> None:
        from django.core.management import call_command

        call_command("migrate", interactive=False, verbosity=0, run_syncdb=True)
        if Status.objects.count() != 8:
            call_command("loaddata", "status", verbosity=0)
        if not Housekeeping.objects.filter(name="dbversion").exists():
            Housekeeping.objects.create(name="dbversion", value=__dbversion__)

    def setUp(self) -> None:
        logging.basicConfig(level=logging.CRITICAL)
        self.logger = logging.getLogger("test_a2c")
        self.dbstore = DBstore(False, self.logger)
        self._clean_db()

    def tearDown(self) -> None:
        self._clean_db()

    def _clean_db(self) -> None:
        Nonce.objects.all().delete()
        Certificate.objects.all().delete()
        Challenge.objects.all().delete()
        Authorization.objects.all().delete()
        Order.objects.all().delete()
        Account.objects.all().delete()
        Cliaccount.objects.all().delete()
        Cahandler.objects.all().delete()
        Housekeeping.objects.exclude(name="dbversion").delete()
        if Status.objects.count() != 8:
            from django.core.management import call_command

            call_command("loaddata", "status", verbosity=0)
        if not Housekeeping.objects.filter(name="dbversion").exists():
            Housekeeping.objects.create(name="dbversion", value=__dbversion__)

    def _seed_account(self, name: str = "acct1", jwk: str | None = None) -> Account:
        return Account.objects.create(
            name=name,
            jwk=jwk or _jwk_str(name),
            alg="RS256",
            contact="mailto:a@example.com",
            status_id=5,
        )

    def _seed_order(self, account: Account, name: str = "ord1") -> Order:
        return Order.objects.create(
            name=name,
            account=account,
            identifiers='[{"type":"dns","value":"ex.com"}]',
            status_id=2,
            expires=9999999999,
        )

    def _seed_authz(self, order: Order, name: str = "authz1") -> Authorization:
        return Authorization.objects.create(
            name=name,
            order=order,
            type="dns",
            value="ex.com",
            status_id=2,
            expires=9999999999,
        )

    def _immediate_atomic_calls(self, mock_atomic: MagicMock) -> list:
        return [
            call
            for call in mock_atomic.call_args_list
            if call.kwargs.get("immediate") is True
        ]

    def _assert_sqlite_immediate_writes(
        self, mock_write: MagicMock, count: int
    ) -> None:
        self.assertEqual(count, mock_write.call_count)

    def test_001_default(self) -> None:
        """default test which always passes"""
        self.assertEqual("foo", "foo")

    def test_002_init_and_type(self) -> None:
        """test DBstore.__init__ and type attribute"""
        self.assertEqual("django", self.dbstore.type)
        self.assertIs(self.dbstore.logger, self.logger)

    def test_003_initialize_returns_major(self) -> None:
        """test initialize() returns Django major version"""
        self.assertIsInstance(initialize(), int)
        self.assertGreaterEqual(initialize(), 3)

    def test_004_modify_key(self) -> None:
        """test DBstore._modify_key()"""
        self.assertEqual("expires", self.dbstore._modify_key("expires", "LIKE"))
        self.assertEqual("expires__lte", self.dbstore._modify_key("expires", "<="))

    def test_005_status_getinstance(self) -> None:
        """test DBstore._status_getinstance()"""
        status = self.dbstore._status_getinstance("valid", "name")
        self.assertEqual("valid", status.name)

    def test_006_account_add_new(self) -> None:
        """test DBstore.account_add() creates account"""
        aname, created = self.dbstore.account_add(
            {
                "name": "acctNew",
                "jwk": _jwk_str("new"),
                "alg": "RS256",
                "contact": "mailto:n@example.com",
                "status": "valid",
                "eab_kid": "",
            }
        )
        self.assertEqual("acctNew", aname)
        self.assertTrue(created)
        self.assertTrue(Account.objects.filter(name="acctNew").exists())

    def test_007_account_add_existing_jwk(self) -> None:
        """test DBstore.account_add() returns existing when jwk matches"""
        self._seed_account("acctDup", _jwk_str("dup"))
        aname, created = self.dbstore.account_add(
            {
                "name": "other",
                "jwk": _jwk_str("dup"),
                "alg": "RS256",
                "contact": "mailto:x@example.com",
            }
        )
        self.assertEqual("acctDup", aname)
        self.assertFalse(created)

    def test_008_account_lookup_found(self) -> None:
        """test DBstore.account_lookup() hit"""
        self._seed_account("acctL")
        result = self.dbstore.account_lookup("name", "acctL")
        self.assertIsNotNone(result)
        self.assertEqual("acctL", result["name"])

    def test_009_account_lookup_miss(self) -> None:
        """test DBstore.account_lookup() miss"""
        self.assertIsNone(self.dbstore.account_lookup("name", "missing"))

    def test_010_account_delete(self) -> None:
        """test DBstore.account_delete()"""
        self._seed_account("acctDel")
        self.dbstore.account_delete("acctDel")
        self.assertFalse(Account.objects.filter(name="acctDel").exists())

    def test_011_account_update(self) -> None:
        """test DBstore.account_update()"""
        self._seed_account("acctUp")
        rid = self.dbstore.account_update(
            {
                "name": "acctUp",
                "jwk": _jwk_str("up"),
                "alg": "ES256",
                "contact": "mailto:u@example.com",
            }
        )
        self.assertIsInstance(rid, int)
        self.assertEqual("ES256", Account.objects.get(name="acctUp").alg)

    def test_012_accountlist_get(self) -> None:
        """test DBstore.accountlist_get()"""
        self._seed_account("acctList")
        vlist, rows = self.dbstore.accountlist_get()
        self.assertIn("name", vlist)
        self.assertTrue(any(r["name"] == "acctList" for r in rows))

    def test_013_account_getinstance(self) -> None:
        """test DBstore._account_getinstance()"""
        self._seed_account("acctInst")
        obj = self.dbstore._account_getinstance("acctInst")
        self.assertEqual("acctInst", obj.name)

    def test_014_order_add_and_getinstance(self) -> None:
        """test DBstore.order_add() and _order_getinstance()"""
        self._seed_account("acctOrd")
        oid = self.dbstore.order_add(
            {
                "name": "ordAdd",
                "account": "acctOrd",
                "status": 2,
                "identifiers": '[{"type":"dns","value":"a.com"}]',
                "expires": 1,
            }
        )
        self.assertIsInstance(oid, int)
        order = self.dbstore._order_getinstance("ordAdd", "name")
        self.assertEqual("ordAdd", order.name)

    def test_015_order_lookup_found(self) -> None:
        """test DBstore.order_lookup() hit with status rename"""
        acct = self._seed_account("acctOL")
        self._seed_order(acct, "ordLook")
        result = self.dbstore.order_lookup("name", "ordLook")
        self.assertIsNotNone(result)
        self.assertEqual("pending", result["status"])

    def test_016_order_lookup_miss(self) -> None:
        """test DBstore.order_lookup() miss"""
        self.assertIsNone(self.dbstore.order_lookup("name", "nope"))

    def test_017_order_lookup_account_name_branch(self) -> None:
        """test DBstore.order_lookup() account_name rename branch via mock"""
        values_qs = MagicMock()
        values_qs.__getitem__.return_value = [
            {"account_name": "acctX", "account__name": "acctX", "name": "o1"}
        ]
        with patch.object(Order.objects, "filter") as mock_filter:
            mock_filter.return_value.values.return_value = values_qs
            result = self.dbstore.order_lookup("name", "o1", vlist=["account_name"])
        self.assertEqual("acctX", result["account"])
        self.assertNotIn("account__name", result)

    def test_018_order_update(self) -> None:
        """test DBstore.order_update()"""
        acct = self._seed_account("acctOU")
        self._seed_order(acct, "ordUp")
        self.dbstore.order_update({"name": "ordUp", "status": "ready"})
        self.assertEqual(3, Order.objects.get(name="ordUp").status_id)

    def test_019_order_update_if_status(self) -> None:
        """conditional status update returns 1 then 0"""
        acct = self._seed_account("acctCAS")
        self._seed_order(acct, "ordCAS")
        self.dbstore.order_update({"name": "ordCAS", "status": "ready"})
        self.assertEqual(
            1, self.dbstore.order_update_if_status("ordCAS", "processing", "ready")
        )
        self.assertEqual(4, Order.objects.get(name="ordCAS").status_id)
        self.assertEqual(
            0, self.dbstore.order_update_if_status("ordCAS", "processing", "ready")
        )

    def test_020_challenge_update_if_status(self) -> None:
        """conditional challenge pending→processing updates once then returns 0"""
        acct = self._seed_account("acctChCAS")
        order = self._seed_order(acct, "ordChCAS")
        self._seed_authz(order, "azChCAS")
        self.dbstore.challenge_add(
            "ex.com",
            "http-01",
            {
                "name": "chCAS",
                "authorization": "azChCAS",
                "type": "http-01",
                "token": "tok",
                "status": 2,
                "expires": 1,
            },
        )
        self.assertEqual(
            1,
            self.dbstore.challenge_update_if_status("chCAS", "processing", "pending"),
        )
        self.assertEqual(4, Challenge.objects.get(name="chCAS").status_id)
        self.assertEqual(
            0,
            self.dbstore.challenge_update_if_status("chCAS", "processing", "pending"),
        )

    def test_021_authorization_update_if_status(self) -> None:
        """conditional authorization pending→valid updates once then returns 0"""
        acct = self._seed_account("acctAzCAS")
        order = self._seed_order(acct, "ordAzCAS")
        self._seed_authz(order, "azCAS")
        self.assertEqual(
            1,
            self.dbstore.authorization_update_if_status("azCAS", "valid", "pending"),
        )
        self.assertEqual(5, Authorization.objects.get(name="azCAS").status_id)
        self.assertEqual(
            0,
            self.dbstore.authorization_update_if_status("azCAS", "valid", "pending"),
        )

    def test_022_orders_invalid_search(self) -> None:
        """test DBstore.orders_invalid_search()"""
        acct = self._seed_account("acctOIS")
        Order.objects.create(
            name="ordInv",
            account=acct,
            identifiers="[]",
            status_id=3,
            expires=10,
        )
        rows = list(
            self.dbstore.orders_invalid_search(
                "name",
                "ordInv",
                vlist=["id", "name", "status__id"],
                operant="=",
            )
        )
        self.assertEqual(1, len(rows))
        self.assertEqual("ordInv", rows[0]["name"])

    def test_023_authorization_add_lookup_update(self) -> None:
        """test authorization_add / lookup / update / getinstance"""
        acct = self._seed_account("acctAz")
        order = self._seed_order(acct, "ordAz")
        aid = self.dbstore.authorization_add(
            {
                "name": "azAdd",
                "order": order.id,
                "type": "dns",
                "value": "ex.com",
                "status": "pending",
                "expires": 1,
            }
        )
        self.assertIsInstance(aid, int)
        az = self.dbstore._authorization_getinstance("azAdd")
        self.assertEqual("azAdd", az.name)
        rows = self.dbstore.authorization_lookup(
            "name", "azAdd", vlist=["type", "value"]
        )
        self.assertEqual(1, len(rows))
        self.assertEqual("dns", rows[0]["type"])
        rid = self.dbstore.authorization_update({"name": "azAdd", "status": "valid"})
        self.assertIsInstance(rid, int)
        self.assertEqual(5, Authorization.objects.get(name="azAdd").status_id)

    def test_024_authorizations_expired_search(self) -> None:
        """test DBstore.authorizations_expired_search()"""
        acct = self._seed_account("acctAzS")
        order = self._seed_order(acct, "ordAzS")
        Authorization.objects.create(
            name="azPend",
            order=order,
            type="dns",
            value="a.com",
            status_id=2,
            expires=5,
        )
        Authorization.objects.create(
            name="azExp",
            order=order,
            type="dns",
            value="b.com",
            status_id=6,
            expires=5,
        )
        rows = list(
            self.dbstore.authorizations_expired_search(
                "expires",
                5,
                vlist=["id", "name", "status__name"],
                operant="=",
            )
        )
        names = {r["name"] for r in rows}
        self.assertIn("azPend", names)
        self.assertNotIn("azExp", names)

    def test_025_authorization_update_sqlite_immediate(self) -> None:
        """test authorization_update uses immediate SQLite transactions"""
        acct = self._seed_account("acctAz3")
        order = self._seed_order(acct, "ordAz3")
        self._seed_authz(order, "az3")
        with patch.object(
            self.dbstore,
            "_sqlite_immediate_write",
            wraps=self.dbstore._sqlite_immediate_write,
        ) as mock_write:
            rid = self.dbstore.authorization_update(
                {"name": "az3", "status": "valid", "token": "tok"}
            )
        self.assertIsInstance(rid, int)
        self._assert_sqlite_immediate_writes(mock_write, 1)

    def test_026_authorization_update_non_sqlite_skips_immediate(self) -> None:
        """test authorization_update skips immediate when backend is not SQLite"""
        acct = self._seed_account("acctAz3b")
        order = self._seed_order(acct, "ordAz3b")
        self._seed_authz(order, "az3b")
        mock_atomic = MagicMock()
        with (
            patch.object(self.dbstore, "_sqlite_backend", return_value=False),
            patch.object(dh_mod.transaction, "atomic", mock_atomic),
        ):
            rid = self.dbstore.authorization_update(
                {"name": "az3b", "status": "valid", "token": "tok"}
            )
        self.assertIsInstance(rid, int)
        immediate_calls = [
            call
            for call in mock_atomic.call_args_list
            if call.kwargs.get("immediate") is True
        ]
        self.assertEqual([], immediate_calls)

    def test_027_cahandler_add_lookup(self) -> None:
        """test cahandler_add / cahandler_lookup"""
        cname, created = self.dbstore.cahandler_add(
            {"name": "ca1", "value1": "v1", "value2": "v2"}
        )
        self.assertEqual("ca1", cname)
        self.assertTrue(created)
        cname2, created2 = self.dbstore.cahandler_add(
            {"name": "ca1", "value1": "x", "value2": "y"}
        )
        self.assertEqual("ca1", cname2)
        self.assertFalse(created2)
        result = self.dbstore.cahandler_lookup("name", "ca1")
        self.assertEqual("v1", result["value1"])
        self.assertIsNone(self.dbstore.cahandler_lookup("name", "missing"))

    def test_028_challenge_add_lookup_update_search(self) -> None:
        """test challenge_add / lookup / update / search"""
        acct = self._seed_account("acctCh")
        order = self._seed_order(acct, "ordCh")
        self._seed_authz(order, "azCh")
        cid = self.dbstore.challenge_add(
            "ex.com",
            "http-01",
            {
                "name": "ch1",
                "authorization": "azCh",
                "type": "http-01",
                "token": "tok1",
                "status": 2,
                "expires": 1,
            },
        )
        self.assertIsInstance(cid, int)
        result = self.dbstore.challenge_lookup(
            "name",
            "ch1",
            vlist=["type", "token", "status__name", "authorization__name"],
        )
        self.assertEqual("http-01", result["type"])
        self.assertEqual("pending", result["status"])
        self.assertEqual("azCh", result["authorization"])
        self.assertIsNone(self.dbstore.challenge_lookup("name", "missing"))
        self.dbstore.challenge_update(
            {"name": "ch1", "status": "valid", "keyauthorization": "ka"}
        )
        self.assertEqual(5, Challenge.objects.get(name="ch1").status_id)
        rows = list(
            self.dbstore.challenges_search(
                "name", "ch1", vlist=["name", "type", "status__name", "token"]
            )
        )
        self.assertEqual(1, len(rows))

    def test_029_challenge_add_sqlite_immediate(self) -> None:
        """test challenge_add uses immediate SQLite transactions"""
        acct = self._seed_account("acctCh3")
        order = self._seed_order(acct, "ordCh3")
        self._seed_authz(order, "azCh3")
        with patch.object(
            self.dbstore,
            "_sqlite_immediate_write",
            wraps=self.dbstore._sqlite_immediate_write,
        ) as mock_write:
            cid = self.dbstore.challenge_add(
                "ex.com",
                "http-01",
                {
                    "name": "ch3",
                    "authorization": "azCh3",
                    "type": "http-01",
                    "token": "tok3",
                    "status": 2,
                    "expires": 1,
                },
            )
        self.assertIsInstance(cid, int)
        self._assert_sqlite_immediate_writes(mock_write, 1)

    def test_030_sqlite_immediate_on_hot_write_paths(self) -> None:
        """nonce, order, and challenge updates use immediate SQLite transactions"""
        acct = self._seed_account("acctHot")
        order = self._seed_order(acct, "ordHot")
        az = self._seed_authz(order, "azHot")
        Challenge.objects.create(
            name="chHot",
            authorization=az,
            type="http-01",
            token="t",
            status_id=2,
        )
        Nonce.objects.create(nonce="nHot")
        with patch.object(
            self.dbstore,
            "_sqlite_immediate_write",
            wraps=self.dbstore._sqlite_immediate_write,
        ) as mock_write:
            self.dbstore.nonce_consume("nHot")
            self.dbstore.nonce_add("nHot2")
            self.dbstore.order_update({"name": "ordHot", "status": "ready"})
            self.dbstore.challenge_update({"name": "chHot", "keyauthorization": "ka"})
        self._assert_sqlite_immediate_writes(mock_write, 4)

    def test_031_certificate_add_lookup_delete_list(self) -> None:
        """test certificate_add / lookup / delete / list / search / account_check"""
        acct = self._seed_account("acctCert")
        order = self._seed_order(acct, "ordCert")
        cid = self.dbstore.certificate_add(
            {
                "name": "cert1",
                "order": "ordCert",
                "csr": "csr-data",
                "cert": "cert-pem",
                "cert_raw": "raw-cert-bytes",
            }
        )
        self.assertIsInstance(cid, int)
        result = self.dbstore.certificate_lookup("name", "cert1")
        self.assertEqual("ordCert", result["order"])
        self.assertIsNone(self.dbstore.certificate_lookup("name", "missing"))
        checked = self.dbstore.certificate_account_check("acctCert", "raw-cert-bytes")
        self.assertEqual("ordCert", checked)
        checked2 = self.dbstore.certificate_account_check(None, "raw-cert-bytes")
        self.assertEqual("ordCert", checked2)
        checked3 = self.dbstore.certificate_account_check("wrong", "raw-cert-bytes")
        self.assertIsNone(checked3)
        self.assertIsNone(
            self.dbstore.certificate_account_check("acctCert", "no-such-cert")
        )
        vlist, rows = self.dbstore.certificatelist_get()
        self.assertIn("cert_raw", vlist)
        self.assertTrue(any(r["name"] == "cert1" for r in rows))
        search_rows = list(
            self.dbstore.certificates_search(
                "name", "cert1", vlist=["name", "csr"], operant=None
            )
        )
        self.assertEqual(1, len(search_rows))
        self.dbstore.certificate_delete("name", "cert1")
        self.assertFalse(Certificate.objects.filter(name="cert1").exists())

    def test_032_cli_jwk_and_permissions(self) -> None:
        """test cli_jwk_load / cli_permissions_get"""
        self.assertEqual({}, self.dbstore.cli_jwk_load("missing"))
        self.assertEqual({}, self.dbstore.cli_permissions_get("missing"))
        Cliaccount.objects.create(
            name="cli1",
            jwk=_jwk_str("cli"),
            contact="mailto:c@example.com",
            cliadmin=True,
            reportadmin=False,
            certificateadmin=True,
        )
        jwk = self.dbstore.cli_jwk_load("cli1")
        self.assertEqual("RSA", jwk["kty"])
        perms = self.dbstore.cli_permissions_get("cli1")
        self.assertTrue(perms["cliadmin"])
        self.assertFalse(perms["reportadmin"])

    def test_033_cli_jwk_load_bytes(self) -> None:
        """test cli_jwk_load bytes.decode path via mocked ORM row"""
        values_qs = MagicMock()
        values_qs.__getitem__.return_value = [{"jwk": b'{"kty":"EC","crv":"P-256"}'}]
        with patch.object(Cliaccount.objects, "filter") as mock_filter:
            mock_filter.return_value.values.return_value = values_qs
            jwk = self.dbstore.cli_jwk_load("cliBytes")
        self.assertEqual("EC", jwk["kty"])

    def test_034_cli_jwk_load_decode_error(self) -> None:
        """test cli_jwk_load logs ERROR then falls back to json.loads(str)"""
        Cliaccount.objects.create(
            name="cliBad",
            jwk='{"kty":"OK"}',
            contact="mailto:bad@example.com",
        )
        with self.assertLogs("test_a2c", level="INFO") as lcm:
            jwk2 = self.dbstore.cli_jwk_load("cliBad")
        self.assertEqual("OK", jwk2["kty"])
        self.assertTrue(
            any(
                "Failed to decode JWK from cliaccounts table" in line
                for line in lcm.output
            )
        )

    def test_035_dbversion_and_hkparameter(self) -> None:
        """test dbversion_get / hkparameter_add / hkparameter_get"""
        version, tool = self.dbstore.dbversion_get()
        self.assertEqual("a2c-schema-update --mode django", tool)
        self.assertIsNotNone(version)
        self.dbstore.hkparameter_add({"name": "foo", "value": "bar"})
        self.assertEqual("bar", self.dbstore.hkparameter_get("foo"))
        self.assertIsNone(self.dbstore.hkparameter_get("missing-param"))
        Housekeeping.objects.filter(name="dbversion").delete()
        self.assertEqual(
            (None, "a2c-schema-update --mode django"), self.dbstore.dbversion_get()
        )

    def test_036_jwk_load(self) -> None:
        """test DBstore.jwk_load() str and bytes paths"""
        self.assertEqual({}, self.dbstore.jwk_load("missing"))
        self._seed_account("acctJwk", _jwk_str("jwk"))
        jwk = self.dbstore.jwk_load("acctJwk")
        self.assertEqual("RS256", jwk["alg"])
        self.assertEqual("RSA", jwk["kty"])
        values_qs = MagicMock()
        values_qs.__getitem__.return_value = [{"jwk": b'{"kty":"EC"}', "alg": "ES256"}]
        with patch.object(Account.objects, "filter") as mock_filter:
            mock_filter.return_value.values.return_value = values_qs
            jwk2 = self.dbstore.jwk_load("acctJwk")
        self.assertEqual("EC", jwk2["kty"])
        self.assertEqual("ES256", jwk2["alg"])

    def test_037_nonce_ops(self) -> None:
        """test nonce_add / check / delete / consume / delete_bulk / search_by_timestamp"""
        rid = self.dbstore.nonce_add("n1")
        self.assertIsInstance(rid, int)
        self.assertTrue(self.dbstore.nonce_check("n1"))
        self.assertFalse(self.dbstore.nonce_check("missing"))
        self.dbstore.nonce_add("n2")
        self.dbstore.nonce_add("n3")
        self.assertEqual(0, self.dbstore.nonce_delete_bulk([]))
        deleted = self.dbstore.nonce_delete_bulk(["n1", "n3"])
        self.assertGreaterEqual(deleted, 2)
        self.assertFalse(self.dbstore.nonce_check("n1"))
        self.assertTrue(self.dbstore.nonce_check("n2"))
        self.assertEqual(1, self.dbstore.nonce_consume("n2"))
        self.assertFalse(self.dbstore.nonce_check("n2"))
        self.assertEqual(0, self.dbstore.nonce_consume("n2"))
        self.dbstore.nonce_add("nDel")
        self.dbstore.nonce_delete("nDel")
        self.assertFalse(self.dbstore.nonce_check("nDel"))
        self.dbstore.nonce_add("nOld")
        found = self.dbstore.nonce_search_by_timestamp(int(time.time()) + 3600)
        self.assertIn("nOld", found)
        found_empty = self.dbstore.nonce_search_by_timestamp(0)
        self.assertEqual([], found_empty)

    def test_038_nonce_unique(self) -> None:
        """test duplicate nonce insert is rejected after unique constraint"""
        self.dbstore.nonce_add("unique-n")
        with self.assertRaises(Exception):
            self.dbstore.nonce_add("unique-n")

    def test_039_certificate_add_without_order(self) -> None:
        """test certificate_add without order key"""
        # order FK is required by model; create with order via ORM then update path
        # covers branch where "order" not in data_dic by mocking update_or_create
        mock_obj = MagicMock()
        mock_obj.id = 99
        with patch.object(
            Certificate.objects,
            "update_or_create",
            return_value=(mock_obj, True),
        ) as mock_uoc:
            rid = self.dbstore.certificate_add({"name": "certNoOrd", "csr": "c"})
        self.assertEqual(99, rid)
        mock_uoc.assert_called_once()
        self.assertNotIn(
            "order",
            mock_uoc.call_args.kwargs.get(
                "defaults", mock_uoc.call_args[1] if len(mock_uoc.call_args) > 1 else {}
            ),
        )

    def test_040_challenge_update_without_status(self) -> None:
        """test challenge_update without status key"""
        acct = self._seed_account("acctCu")
        order = self._seed_order(acct, "ordCu")
        az = self._seed_authz(order, "azCu")
        Challenge.objects.create(
            name="chCu",
            authorization=az,
            type="http-01",
            token="t",
            status_id=2,
        )
        self.dbstore.challenge_update({"name": "chCu", "keyauthorization": "ka2"})
        self.assertEqual("ka2", Challenge.objects.get(name="chCu").keyauthorization)

    def test_041_order_update_without_status(self) -> None:
        """test order_update without status key"""
        acct = self._seed_account("acctOu2")
        self._seed_order(acct, "ordOu2")
        self.dbstore.order_update({"name": "ordOu2", "expires": 42})
        self.assertEqual(42, Order.objects.get(name="ordOu2").expires)

    def test_042_authorization_add_without_optional(self) -> None:
        """test authorization_add without order/status keys"""
        acct = self._seed_account("acctAzO")
        order = self._seed_order(acct, "ordAzO")
        # Must still satisfy FK via defaults path using existing order instance name
        # Use ORM seed then update_or_create path without status/order in dic via mock
        mock_obj = MagicMock()
        mock_obj.id = 77
        with patch.object(
            Authorization.objects,
            "update_or_create",
            return_value=(mock_obj, True),
        ):
            rid = self.dbstore.authorization_add(
                {"name": "azBare", "type": "dns", "value": "x"}
            )
        self.assertEqual(77, rid)
        self.assertEqual(order.name, "ordAzO")  # keep seed referenced

    def test_043_modify_key_lte_branch_in_search(self) -> None:
        """test certificates_search with <= operant"""
        acct = self._seed_account("acctLte")
        order = self._seed_order(acct, "ordLte")
        Certificate.objects.create(
            name="certLte",
            order=order,
            expire_uts=100,
            cert_raw="raw",
        )
        rows = list(
            self.dbstore.certificates_search(
                "expire_uts", 100, vlist=["name"], operant="<="
            )
        )
        self.assertTrue(any(r["name"] == "certLte" for r in rows))

    def test_044_model_unicode_methods(self) -> None:
        """test Django model __unicode__() helpers"""
        nonce = Nonce.objects.create(nonce="n-unicode")
        self.assertEqual("n-unicode", nonce.__unicode__())
        status = Status.objects.get(name="valid")
        self.assertEqual("valid", status.__unicode__())
        account = self._seed_account(name="acct-uni")
        self.assertEqual("mailto:a@example.com", account.__unicode__())
        order = self._seed_order(account, name="ord-uni")
        self.assertEqual("ord-uni", order.__unicode__())
        authz = self._seed_authz(order, name="authz-uni")
        self.assertEqual("authz-uni", authz.__unicode__())
        chall = Challenge.objects.create(
            name="chall-uni",
            authorization=authz,
            type="http-01",
            token="tok",
            status_id=2,
        )
        self.assertEqual("chall-uni", chall.__unicode__())
        cert = Certificate.objects.create(name="cert-uni", order=order)
        self.assertEqual("cert-uni", cert.__unicode__())

    def test_045_certificate_replaced_update(self) -> None:
        """certificate_replaced_update sets replaced and returns 0 when missing"""
        acct = self._seed_account("acctRepl")
        self._seed_order(acct, "ordRepl")
        cid = self.dbstore.certificate_add(
            {
                "name": "certRepl",
                "order": "ordRepl",
                "csr": "csr",
            }
        )
        self.assertEqual(0, self.dbstore.certificate_replaced_update("missing"))
        self.assertEqual(cid, self.dbstore.certificate_replaced_update("certRepl"))
        cert = Certificate.objects.get(name="certRepl")
        self.assertTrue(cert.replaced)

    def test_046_sqlite_immediate_write_django_lt_51(self) -> None:
        """Django < 5.1: immediate=True success and TypeError fallback"""
        import django

        cm = MagicMock()
        cm.__enter__ = MagicMock(return_value=None)
        cm.__exit__ = MagicMock(return_value=False)

        with patch.object(django, "VERSION", (4, 2, 0)):
            with patch.object(self.dbstore, "_sqlite_backend", return_value=True):
                with patch.object(
                    dh_mod.transaction, "atomic", return_value=cm
                ) as mock_atomic:
                    result = self.dbstore._sqlite_immediate_write(lambda: "ok-imm")
        self.assertEqual("ok-imm", result)
        mock_atomic.assert_called_once_with(immediate=True)

        def atomic_side_effect(*args, **kwargs):
            if kwargs.get("immediate") is True:
                raise TypeError("immediate unsupported")
            self.assertIsNot(
                connection._start_transaction_under_autocommit, original_start
            )
            return cm

        connection = MagicMock()
        original_start = MagicMock(name="orig_start")
        connection._start_transaction_under_autocommit = original_start

        with patch.object(django, "VERSION", (4, 2, 0)):
            with patch.object(self.dbstore, "_sqlite_backend", return_value=True):
                with patch.object(
                    dh_mod.transaction, "atomic", side_effect=atomic_side_effect
                ) as mock_atomic:
                    with patch.object(
                        dh_mod.transaction,
                        "get_connection",
                        return_value=connection,
                    ):
                        result = self.dbstore._sqlite_immediate_write(lambda: "ok-fb")
        self.assertEqual("ok-fb", result)
        self.assertEqual(2, mock_atomic.call_count)
        self.assertEqual({"immediate": True}, mock_atomic.call_args_list[0].kwargs)
        self.assertEqual((), mock_atomic.call_args_list[1].args)
        self.assertEqual({}, mock_atomic.call_args_list[1].kwargs)
        self.assertIs(connection._start_transaction_under_autocommit, original_start)

    def test_047_sqlite_immediate_write_django_51_sets_transaction_mode(
        self,
    ) -> None:
        """Django 5.1+: force connection.transaction_mode IMMEDIATE for the write"""
        import django

        cm = MagicMock()
        cm.__enter__ = MagicMock(return_value=None)
        cm.__exit__ = MagicMock(return_value=False)
        connection = MagicMock()
        connection.transaction_mode = None

        def atomic_side_effect(*_args, **_kwargs):
            self.assertEqual("IMMEDIATE", connection.transaction_mode)
            return cm

        with patch.object(django, "VERSION", (5, 1, 0)):
            with patch.object(self.dbstore, "_sqlite_backend", return_value=True):
                with patch.object(
                    dh_mod.transaction, "atomic", side_effect=atomic_side_effect
                ) as mock_atomic:
                    with patch.object(
                        dh_mod.transaction,
                        "get_connection",
                        return_value=connection,
                    ):
                        result = self.dbstore._sqlite_immediate_write(lambda: "ok-51")
        self.assertEqual("ok-51", result)
        mock_atomic.assert_called_once_with()
        self.assertIsNone(connection.transaction_mode)

    def test_048_sqlite_immediate_begin_execute(self) -> None:
        """TypeError fallback executes BEGIN IMMEDIATE on the connection"""
        import django

        cm = MagicMock()
        cm.__enter__ = MagicMock(return_value=None)
        cm.__exit__ = MagicMock(return_value=False)
        connection = MagicMock()
        original_start = MagicMock(name="orig_start")
        connection._start_transaction_under_autocommit = original_start

        def atomic_side_effect(*_args, **kwargs):
            if kwargs.get("immediate") is True:
                raise TypeError("immediate unsupported")
            connection._start_transaction_under_autocommit()
            return cm

        with patch.object(django, "VERSION", (4, 2, 0)):
            with patch.object(self.dbstore, "_sqlite_backend", return_value=True):
                with patch.object(
                    dh_mod.transaction, "atomic", side_effect=atomic_side_effect
                ):
                    with patch.object(
                        dh_mod.transaction,
                        "get_connection",
                        return_value=connection,
                    ):
                        result = self.dbstore._sqlite_immediate_write(
                            lambda: "ok-begin"
                        )
        self.assertEqual("ok-begin", result)
        connection.cursor.return_value.execute.assert_called_with("BEGIN IMMEDIATE")
        self.assertIs(connection._start_transaction_under_autocommit, original_start)

    def test_049_authorization_add_ignores_client_columns(self) -> None:
        """status_id, token, and order_id on an add do not override server fields."""
        acct = self._seed_account("acctAzX")
        order = self._seed_order(acct, "ordAzX")
        other = self._seed_order(acct, "ordOther")
        aid = self.dbstore.authorization_add(
            {
                "name": "azExtra",
                "order": order.id,
                "type": "dns",
                "value": "victim.example.com",
                "status": "pending",
                "expires": 10,
                "status_id": 5,
                "token": "chosen",
                "order_id": other.id,
                "wildcard": True,
            }
        )
        self.assertIsInstance(aid, int)
        row = Authorization.objects.get(name="azExtra")
        self.assertEqual(2, row.status_id)
        self.assertEqual(order.id, row.order_id)
        self.assertEqual("", row.token)
        self.assertEqual("victim.example.com", row.value)

    def test_050_authorization_update_ignores_status_id(self) -> None:
        """A raw status_id on update does not replace the status name."""
        acct = self._seed_account("acctAzU")
        order = self._seed_order(acct, "ordAzU")
        self._seed_authz(order, "azUpd")
        self.dbstore.authorization_update(
            {"name": "azUpd", "status": "pending", "status_id": 5, "token": "kept"}
        )
        row = Authorization.objects.get(name="azUpd")
        self.assertEqual(2, row.status_id)
        self.assertEqual("kept", row.token)

    def test_051_close_thread_connections(self) -> None:
        """close_thread_connections() closes the connection a thread opened"""
        import threading
        from django.db import connection

        result: dict[str, bool] = {}

        def _worker() -> None:
            connection.ensure_connection()
            result["opened"] = connection.connection is not None
            dh_mod.close_thread_connections()
            result["closed"] = connection.connection is None

        worker = threading.Thread(target=_worker)
        worker.start()
        worker.join()
        self.assertEqual({"opened": True, "closed": True}, result)

    def test_052_orders_cahandler_backfill(self) -> None:
        """issued empty orders.cahandler is filled; pending and stored names stay"""
        acct = self._seed_account("acctBf")
        self._seed_order(acct, "ordPend")
        self._seed_order(acct, "ordCsr")
        self._seed_order(acct, "ordIssued")
        self._seed_order(acct, "ordKept")
        self.dbstore.certificate_add(
            {"name": "certCsr", "order": "ordCsr", "csr": "csr-pending"}
        )
        self.dbstore.certificate_add(
            {
                "name": "certIss",
                "order": "ordIssued",
                "csr": "csr-issued",
                "cert_raw": "raw-cert",
            }
        )
        self.dbstore.certificate_add(
            {
                "name": "certKept",
                "order": "ordKept",
                "csr": "csr-kept",
                "cert_raw": "raw-kept",
            }
        )
        self.dbstore.order_update({"name": "ordKept", "cahandler": "openssl"})
        self.assertEqual(1, self.dbstore.orders_cahandler_backfill("old"))
        self.assertEqual("", Order.objects.get(name="ordPend").cahandler)
        self.assertEqual("", Order.objects.get(name="ordCsr").cahandler)
        self.assertEqual("old", Order.objects.get(name="ordIssued").cahandler)
        self.assertEqual("openssl", Order.objects.get(name="ordKept").cahandler)
        self.assertEqual(0, self.dbstore.orders_cahandler_backfill("old"))

    def test_053_certificate_account_check_case_insensitive_collation(self) -> None:
        """certificate_account_check() compares cert_raw itself, not via the db."""
        acct = self._seed_account("acctCi")
        self._seed_order(acct, "ordCi")
        self.dbstore.certificate_add(
            {"name": "certCi", "order": "ordCi", "cert_raw": "MIIDAQAkMA0G"}
        )
        orm_filter = Certificate.objects.filter

        def _ci_filter(**kwargs):
            # behave like "=" under a case-insensitive MariaDB/MySQL collation
            return orm_filter(**{f"{key}__iexact": val for key, val in kwargs.items()})

        with patch.object(Certificate.objects, "filter", side_effect=_ci_filter):
            # the lookup itself still hands back the row for the other spelling
            result = self.dbstore.certificate_lookup("cert_raw", "MIIDAQAKMA0G")
            self.assertEqual("certCi", result["name"])
            # but that spelling is a different certificate and must be refused
            for aname in ("acctCi", None):
                self.assertIsNone(
                    self.dbstore.certificate_account_check(aname, "MIIDAQAKMA0G")
                )
                self.assertEqual(
                    "ordCi",
                    self.dbstore.certificate_account_check(aname, "MIIDAQAkMA0G"),
                )

    def test_054_certificate_add_sqlite_immediate(self) -> None:
        """test certificate_add uses immediate SQLite transactions"""
        acct = self._seed_account("acctCertImm")
        self._seed_order(acct, "ordCertImm")
        with patch.object(
            self.dbstore,
            "_sqlite_immediate_write",
            wraps=self.dbstore._sqlite_immediate_write,
        ) as mock_write:
            cid = self.dbstore.certificate_add(
                {"name": "certImm", "order": "ordCertImm", "csr": "csr"}
            )
            cid2 = self.dbstore.certificate_add(
                {"name": "certImm", "cert": "cert-pem", "cert_raw": "raw"}
            )
        self.assertIsInstance(cid, int)
        self.assertEqual(cid, cid2)
        self._assert_sqlite_immediate_writes(mock_write, 2)

    def test_055_nonce_delete_bulk_chunked(self) -> None:
        """nonce_delete_bulk() issues one bounded statement per 900 nonces"""
        nonces = [f"n{i:04d}" for i in range(1900)]
        Nonce.objects.bulk_create([Nonce(nonce=nonce) for nonce in nonces])
        self.dbstore.nonce_add("keep")
        with patch.object(Nonce.objects, "filter", wraps=Nonce.objects.filter) as flt:
            deleted = self.dbstore.nonce_delete_bulk(nonces)
        self.assertEqual(1900, deleted)
        self.assertEqual(
            [900, 900, 100],
            [len(call.kwargs["nonce__in"]) for call in flt.call_args_list],
        )
        self.assertEqual(["keep"], list(Nonce.objects.values_list("nonce", flat=True)))

    def test_056_account_update_partial(self) -> None:
        """account_update() writes only the columns handed over"""
        self._seed_account("acctPart")
        with patch.object(Account, "save", autospec=True) as mock_save:
            rid = self.dbstore.account_update(
                {"name": "acctPart", "contact": "mailto:x@example.com"}
            )
        # no model instance loaded beforehand may be saved as a whole
        self.assertFalse(mock_save.called)
        self.assertIsInstance(rid, int)
        account = Account.objects.get(name="acctPart")
        self.assertEqual("mailto:x@example.com", account.contact)
        self.assertEqual(_jwk_str("acctPart"), account.jwk)
        self.assertEqual(5, account.status_id)

    def test_057_account_update_deactivated(self) -> None:
        """account_update() does not touch a deactivated account"""
        self._seed_account("acctDeact")
        rid = self.dbstore.account_update(
            {"name": "acctDeact", "status_id": 7, "jwk": "DEACTIVATED"}, active=False
        )
        self.assertIsInstance(rid, int)
        self.assertIsNone(
            self.dbstore.account_update(
                {"name": "acctDeact", "contact": "mailto:x@example.com"}
            )
        )
        self.assertIsNone(
            self.dbstore.account_update({"name": "acctDeact", "jwk": _jwk_str("new")})
        )
        account = Account.objects.get(name="acctDeact")
        self.assertEqual(7, account.status_id)
        self.assertEqual("DEACTIVATED", account.jwk)
        self.assertEqual("mailto:a@example.com", account.contact)

    def test_058_account_update_unknown(self) -> None:
        """account_update() does not create a missing account"""
        self.assertIsNone(
            self.dbstore.account_update(
                {"name": "acctMissing", "contact": "mailto:x@example.com"}
            )
        )
        self.assertFalse(Account.objects.filter(name="acctMissing").exists())

    def test_059_account_update_if_jwk(self) -> None:
        """key-change write succeeds once while the expected key is stored"""
        account = self._seed_account("acctJwk")
        old_jwk = account.jwk
        self.assertEqual(
            1,
            self.dbstore.account_update_if_jwk(
                "acctJwk", _jwk_str("new"), old_jwk, "ES256"
            ),
        )
        stored = Account.objects.get(name="acctJwk")
        self.assertEqual(_jwk_str("new"), stored.jwk)
        self.assertEqual("ES256", stored.alg)
        self.assertEqual(
            0,
            self.dbstore.account_update_if_jwk(
                "acctJwk", _jwk_str("other"), old_jwk, "RS256"
            ),
        )
        stored = Account.objects.get(name="acctJwk")
        self.assertEqual(_jwk_str("new"), stored.jwk)
        self.assertEqual("ES256", stored.alg)
        stored.status_id = 7
        stored.jwk = "DEACTIVATED"
        stored.save()
        self.assertEqual(
            0,
            self.dbstore.account_update_if_jwk(
                "acctJwk", _jwk_str("late"), "DEACTIVATED", "ES256"
            ),
        )
        self.assertEqual("DEACTIVATED", Account.objects.get(name="acctJwk").jwk)

    def test_060_status_fixture_keeps_dbversion(self) -> None:
        """loaddata status neither creates nor overwrites dbversion."""
        from django.core.management import call_command

        Housekeeping.objects.filter(name="dbversion").update(value="0.1")
        call_command("loaddata", "status", verbosity=0)
        self.assertEqual("0.1", self.dbstore.dbversion_get()[0])
        Housekeeping.objects.filter(name="dbversion").delete()
        call_command("loaddata", "status", verbosity=0)
        self.assertIsNone(self.dbstore.dbversion_get()[0])
        self.assertEqual(8, Status.objects.count())


class TestDjangoHandlerInitializeReload(unittest.TestCase):
    """cover initialize monkey_patches import for Django < 4 via reload"""

    def test_047_initialize_loads_monkey_patches_on_django3(self) -> None:
        """reload django_handler with Django major < 4 to hit monkey_patches import"""
        saved = {
            key: sys.modules.get(key)
            for key in (
                "django",
                "django.conf",
                "django.db",
                "django.db.transaction",
                "django.db.models",
                "acme2certifier.django_app.models",
                "acme2certifier.acme_srv.monkey_patches",
                "acme2certifier.dbhandlers.django_handler",
            )
        }
        try:
            mock_django = MagicMock()
            mock_django.VERSION = (3, 2, 0)
            mock_settings = MagicMock()
            mock_settings.configured = True
            mock_transaction = MagicMock()
            mock_queryset = MagicMock()
            monkey = MagicMock()
            mock_models = MagicMock()
            for name in (
                "Account",
                "Authorization",
                "Cahandler",
                "Certificate",
                "Challenge",
                "Cliaccount",
                "Housekeeping",
                "Nonce",
                "Order",
                "Status",
            ):
                setattr(mock_models, name, MagicMock())

            sys.modules["django"] = mock_django
            sys.modules["django.conf"] = MagicMock(settings=mock_settings)
            sys.modules["django.db"] = MagicMock(transaction=mock_transaction)
            sys.modules["django.db.transaction"] = mock_transaction
            sys.modules["django.db.models"] = MagicMock(QuerySet=mock_queryset)
            sys.modules["acme2certifier.django_app.models"] = mock_models
            sys.modules["acme2certifier.acme_srv.monkey_patches"] = monkey
            sys.modules.pop("acme2certifier.dbhandlers.django_handler", None)

            with patch.dict(os.environ, {}, clear=False):
                reloaded = importlib.import_module(
                    "acme2certifier.dbhandlers.django_handler"
                )
            self.assertEqual(3, reloaded.DJANGO_VERSION)
            self.assertIn("acme2certifier.acme_srv.monkey_patches", sys.modules)
        finally:
            sys.modules.pop("acme2certifier.dbhandlers.django_handler", None)
            for key, val in saved.items():
                if val is None:
                    sys.modules.pop(key, None)
                else:
                    sys.modules[key] = val
            # restore the real module for remaining suites
            importlib.import_module("acme2certifier.dbhandlers.django_handler")


if __name__ == "__main__":
    unittest.main()
