import unittest
from unittest.mock import MagicMock, patch, ANY
import os
import sys

# Add the parent directory to sys.path so we can import acme_srv
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

mock_db_handler = MagicMock()
mock_dbstore_class = MagicMock()
mock_db_handler.DBstore = mock_dbstore_class
sys.modules["acme2certifier.acme_srv.db_handler"] = mock_db_handler
from acme2certifier.acme_srv.directory import (
    Directory,
    DirectoryConfig,
    DirectoryRepository,
)


class TestDirectory(unittest.TestCase):
    def setUp(self):
        """Set up module-level mocks before any tests run"""
        self.mock_logger = MagicMock()
        self.mock_dbstore = MagicMock()
        self.mock_repository = DirectoryRepository(self.mock_dbstore, self.mock_logger)
        self.mock_config = DirectoryConfig()
        self.mock_cahandler = MagicMock()
        self.mock_cahandler_instance = MagicMock()
        self.mock_cahandler.return_value = self.mock_cahandler_instance
        self.mock_cahandler_instance.__enter__.return_value = (
            self.mock_cahandler_instance
        )
        self.mock_cahandler_instance.__exit__.return_value = None
        self.mock_cahandler_instance.handler_check.return_value = None
        self.directory = Directory(
            debug=None, srv_name="http://localhost", logger=self.mock_logger
        )
        self.directory.dbstore = self.mock_dbstore
        self.directory.repository = self.mock_repository
        self.directory.config = self.mock_config
        self.directory.cahandler = self.mock_cahandler

    def test_001_context_manager(self):
        with patch.object(self.directory, "_load_configuration") as mock_load_config:
            with self.directory as d:
                mock_load_config.assert_called_once()
                self.assertIs(d, self.directory)

    def test_002_load_configuration(self):
        # Mock config_dic to behave like configparser.ConfigParser
        config_dic = MagicMock()
        config_dic.getboolean.return_value = False
        with patch(
            "acme2certifier.acme_srv.directory.load_config", return_value=config_dic
        ):
            with patch(
                "acme2certifier.acme_srv.directory.config_async_mode_load",
                return_value=False,
            ) as mock_async_mode_load:
                with (
                    patch.object(
                        self.directory, "_parse_directory_section"
                    ) as mock_parse_dir,
                    patch.object(
                        self.directory, "_parse_dnspersistet_config"
                    ) as mock_parse_persist,
                    patch.object(self.directory, "_parse_booleans") as mock_parse_bool,
                    patch.object(
                        self.directory, "_parse_eab_and_profiles"
                    ) as mock_parse_eab,
                    patch.object(self.directory, "_load_ca_handler") as mock_load_ca,
                    patch.object(
                        self.directory, "_parse_cahandler_section"
                    ) as mock_parse_cahandler_section,
                    patch.object(
                        self.directory, "_parse_renewalinfo_section"
                    ) as mock_parse_renewalinfo_section,
                ):
                    self.directory._load_configuration()
                    mock_parse_dir.assert_called()
                    mock_parse_persist.assert_called()
                    mock_parse_bool.assert_called()
                    mock_parse_eab.assert_called()
                    mock_load_ca.assert_called()
                    mock_parse_cahandler_section.assert_called()
                    mock_parse_renewalinfo_section.assert_called()
                    mock_async_mode_load.assert_called()

    def test_003_parse_directory_empty(self):
        # Mock config_dic to behave like configparser.ConfigParser
        mock_config = MagicMock()
        mock_config.get.side_effect = lambda section, key, fallback=None: {
            ("CAhandler", "foo"): "bar"
        }.get((section, key), fallback)
        self.directory._parse_directory_section(mock_config)
        self.assertFalse(self.directory.config.tos_url)
        self.assertEqual(self.directory.config.url_prefix, "")
        self.assertEqual(
            self.directory.config.home, "https://github.com/grindsa/acme2certifier"
        )

    def test_004_parse_directory_section_sets_config(self):
        # Mock config_dic to behave like configparser.ConfigParser
        config_dic = MagicMock()
        config_dic.__contains__.side_effect = lambda k: k == "Directory"
        config_dic.__getitem__.side_effect = lambda k: (
            {"tos_url": "tos", "url_prefix": "/prefix", "home": "custom_home"}
            if k == "Directory"
            else None
        )
        config_dic.get.side_effect = lambda section, key, fallback=None: None
        self.directory._parse_directory_section(config_dic)
        self.assertEqual(self.directory.config.tos_url, "tos")
        self.assertEqual(self.directory.config.url_prefix, "/prefix")
        self.assertEqual(self.directory.config.home, "custom_home")

    def test_005_parse_caaidentities_json(self):
        value = '["id1", "id2"]'
        result = self.directory._parse_caaidentities(value)
        self.assertEqual(result, ["id1", "id2"])

    def test_006_parse_caaidentities_fallback(self):
        value = "id1"
        result = self.directory._parse_caaidentities(value)
        self.assertEqual(result, ["id1"])

    def test_007_parse_caaidentities_error(self):
        value = "[invalid_json]"
        with patch.object(self.mock_logger, "error") as mock_error:
            result = self.directory._parse_caaidentities(value)
            self.assertEqual(result, [])
            mock_error.assert_called()

    def test_008_parse_booleans(self):
        config_dic = MagicMock()
        config_dic.getboolean.side_effect = lambda section, key, fallback: True
        self.directory._parse_booleans(config_dic)
        self.assertTrue(self.directory.config.supress_version)
        self.assertTrue(self.directory.config.db_check)
        self.assertTrue(self.directory.config.suppress_product_information)

    def test_009_parse_booleans_error(self):
        config_dic = MagicMock()
        config_dic.getboolean.side_effect = Exception("fail")
        with patch.object(self.mock_logger, "error") as mock_error:
            self.directory._parse_booleans(config_dic)
            self.assertTrue(mock_error.called)

    def test_010_parse_eab_and_profiles(self):
        config_dic = {"EABhandler": {"eab_handler_file": "file"}}
        with patch(
            "acme2certifier.acme_srv.directory.config_profile_load",
            return_value={"profile": "data"},
        ):
            self.directory._parse_eab_and_profiles(config_dic)
            self.assertTrue(self.directory.config.eab)
            self.assertTrue(self.directory.config.eab_strict_mode)
            self.assertEqual(self.directory.config.profiles, {"profile": "data"})

    def test_011_parse_eab_and_profiles_strict_mode_false(self):
        config_dic = {
            "EABhandler": {"eab_handler_file": "file", "eab_strict_mode": "false"}
        }
        with patch(
            "acme2certifier.acme_srv.directory.config_profile_load",
            return_value={"profile": "data"},
        ):
            self.directory._parse_eab_and_profiles(config_dic)
            self.assertTrue(self.directory.config.eab)
            self.assertFalse(self.directory.config.eab_strict_mode)

    def test_012_parse_eab_and_profiles_strict_mode_invalid_fallback(self):
        config_dic = {
            "EABhandler": {
                "eab_handler_file": "file",
                "eab_strict_mode": "not-a-bool",
            }
        }
        with patch(
            "acme2certifier.acme_srv.directory.config_profile_load",
            return_value={"profile": "data"},
        ):
            with patch.object(self.mock_logger, "warning") as mock_warning:
                self.directory._parse_eab_and_profiles(config_dic)
                self.assertTrue(self.directory.config.eab_strict_mode)
                mock_warning.assert_called_once()

    def test_013_parse_eab_strict_mode_none_uses_default(self):
        config_dic = {"EABhandler": {}}
        self.directory.config.eab_strict_mode = False

        result = self.directory._parse_eab_strict_mode(config_dic)

        self.assertFalse(result)

    def test_014_parse_eab_strict_mode_bool_raw_value(self):
        config_dic = {"EABhandler": {"eab_strict_mode": False}}
        self.directory.config.eab_strict_mode = True

        result = self.directory._parse_eab_strict_mode(config_dic)

        self.assertFalse(result)

    def test_015_parse_eab_strict_mode_eabhandler_access_error_uses_default(self):
        config_dic = MagicMock()
        config_dic.getboolean.side_effect = Exception("cannot parse bool")
        config_dic.__contains__.side_effect = Exception("contains failed")
        self.directory.config.eab_strict_mode = False

        result = self.directory._parse_eab_strict_mode(config_dic)

        self.assertFalse(result)

    def test_016_parse_eab_strict_mode_true_token_on(self):
        class ConfigLike(dict):
            def getboolean(self, *args, **kwargs):
                raise Exception("force raw parsing path")

        config_dic = ConfigLike({"EABhandler": {"eab_strict_mode": "on"}})
        self.directory.config.eab_strict_mode = False

        result = self.directory._parse_eab_strict_mode(config_dic)

        self.assertTrue(result)

    def test_017_load_ca_handler_success(self):
        config_dic = {}
        bound = MagicMock()
        with patch(
            "acme2certifier.acme_srv.directory.CAHandlerRegistry"
        ) as mock_registry_cls:
            registry = mock_registry_cls.return_value
            registry.load.return_value = registry
            registry.default_handler.return_value = bound
            self.directory._load_ca_handler(config_dic)
            self.assertEqual(self.directory.cahandler, bound)

    def test_018_load_ca_handler_failure(self):
        config_dic = {}
        with patch(
            "acme2certifier.acme_srv.directory.CAHandlerRegistry"
        ) as mock_registry_cls:
            registry = mock_registry_cls.return_value
            registry.load.return_value = registry
            registry.default_handler.return_value = None
            with patch(
                "acme2certifier.acme_srv.directory.ca_handler_load", return_value=None
            ):
                with patch.object(self.mock_logger, "critical") as mock_critical:
                    self.directory._load_ca_handler(config_dic)
                    mock_critical.assert_called()

    def test_019_build_meta_information(self):
        self.directory.config.suppress_product_information = False
        self.directory.config.supress_version = False
        self.directory.config.tos_url = "tos"
        self.directory.config.caaidentities = ["id1"]
        self.directory.config.profiles = {"profile": "data"}
        self.directory.config.eab = True
        self.directory.config.eab_strict_mode = True
        meta = self.directory._build_meta_information()
        self.assertIn("home", meta)
        self.assertIn("author", meta)
        self.assertIn("name", meta)
        self.assertIn("version", meta)
        self.assertIn("termsOfService", meta)
        self.assertIn("caaIdentities", meta)
        self.assertIn("profiles", meta)
        self.assertIn("externalAccountRequired", meta)
        self.assertTrue(meta["externalAccountRequired"])

    def test_020_build_meta_information_eab_mixed_mode(self):
        self.directory.config.eab = True
        self.directory.config.eab_strict_mode = False
        meta = self.directory._build_meta_information()
        self.assertIn("externalAccountRequired", meta)
        self.assertFalse(meta["externalAccountRequired"])

    def test_021_build_meta_information_suppress(self):
        self.directory.config.suppress_product_information = True
        self.directory.config.home = "custom_home"
        meta = self.directory._build_meta_information()
        self.assertIn("home", meta)
        self.assertNotIn("author", meta)
        self.assertNotIn("name", meta)
        self.assertNotIn("version", meta)

    def test_022_build_directory_response_db_check_ok(self):
        self.directory.config.db_check = True
        self.directory.dbversion = "1.0"
        self.directory.repository = self.mock_repository
        with patch.object(
            self.mock_repository, "get_db_version", return_value=("1.0", "script")
        ):
            resp = self.directory._build_directory_response()
            self.assertEqual(resp["meta"]["db_check"], "OK")

    def test_023_build_directory_response_db_check_nok(self):
        self.directory.config.db_check = True
        self.directory.dbversion = "1.0"
        self.directory.repository = self.mock_repository
        with patch.object(
            self.mock_repository, "get_db_version", return_value=("2.0", "script")
        ):
            with patch.object(self.mock_logger, "error") as mock_error:
                resp = self.directory._build_directory_response()
                self.assertEqual(resp["meta"]["db_check"], "NOK")
                mock_error.assert_called()

    def test_024_build_directory_response_db_exception(self):
        self.directory.config.db_check = True
        self.directory.dbversion = "1.0"
        self.directory.repository = self.mock_repository
        with patch.object(
            self.mock_repository, "get_db_version", return_value=(None, None)
        ):
            with patch.object(self.mock_logger, "error") as mock_error:
                resp = self.directory._build_directory_response()
                self.assertEqual(resp["meta"]["db_check"], "NOK")
                mock_error.assert_called()

    def test_025_build_directory_response_random_key(self):
        resp = self.directory._build_directory_response()
        found_random = any(
            v
            == "https://community.letsencrypt.org/t/adding-random-entries-to-the-directory/33417"
            for v in resp.values()
        )
        self.assertTrue(found_random)
        self.assertIn("renewalInfo", resp)
        self.assertEqual(resp["renewalInfo"], "http://localhost/acme/renewal-info")

    def test_026_build_directory_response_omits_renewalinfo_when_disabled(self):
        self.directory.config.renewalinfo_disable = True
        resp = self.directory._build_directory_response()
        self.assertNotIn("renewalInfo", resp)

    def test_027_parse_renewalinfo_section_disable_true(self):
        config_dic = MagicMock()
        config_dic.__contains__.side_effect = lambda k: k == "Renewalinfo"
        config_dic.getboolean.side_effect = lambda section, key, fallback=None: True
        self.directory._parse_renewalinfo_section(config_dic)
        self.assertTrue(self.directory.config.renewalinfo_disable)

    def test_028_parse_renewalinfo_section_disable_false(self):
        config_dic = MagicMock()
        config_dic.__contains__.side_effect = lambda k: k == "Renewalinfo"
        config_dic.getboolean.side_effect = lambda section, key, fallback=None: False
        self.directory.config.renewalinfo_disable = True
        self.directory._parse_renewalinfo_section(config_dic)
        self.assertFalse(self.directory.config.renewalinfo_disable)

    def test_029_parse_renewalinfo_section_error(self):
        config_dic = MagicMock()
        config_dic.__contains__.side_effect = lambda k: k == "Renewalinfo"
        config_dic.getboolean.side_effect = Exception("fail")
        with patch.object(self.mock_logger, "error") as mock_error:
            self.directory._parse_renewalinfo_section(config_dic)
            mock_error.assert_any_call("renewalinfo_disable not set: %s", ANY)

    def test_030_get_directory_response_success(self):
        self.directory.cahandler = self.mock_cahandler
        self.mock_cahandler_instance.handler_check.return_value = None
        resp = self.directory.get_directory_response()
        self.assertIn("newAuthz", resp)
        self.assertIn("meta", resp)

    def test_031_get_directory_response_error(self):
        self.directory.cahandler = self.mock_cahandler
        self.mock_cahandler_instance.handler_check.return_value = "error"
        resp = self.directory.get_directory_response()
        self.assertIn("error", resp)

    def test_032_get_directory_response_no_handler(self):
        self.directory.cahandler = None
        resp = self.directory.get_directory_response()
        self.assertIn("error", resp)

    def test_033_directory_get(self):
        with patch.object(
            self.directory, "get_directory_response", return_value={"key": "value"}
        ):
            resp = self.directory.directory_get()
            self.assertEqual(resp, {"key": "value"})

    def test_034_servername_get(self):
        self.directory.server_name = "test_server"
        self.assertEqual(self.directory.servername_get(), "test_server")

    def test_035_parse_directory_section_calls_parse_caaidentities(self):
        # Mock config_dic to behave like configparser.ConfigParser
        config_dic = MagicMock()
        config_dic.__contains__.side_effect = lambda k: k == "Directory"
        config_dic.__getitem__.side_effect = lambda k: (
            {"tos_url": "tos", "url_prefix": "/prefix", "home": "custom_home"}
            if k == "Directory"
            else None
        )
        # Return a non-None value for caaidentities
        config_dic.get.side_effect = lambda section, key, fallback=None: (
            '["id1", "id2"]' if key == "caaidentities" else None
        )
        with patch.object(
            self.directory,
            "_parse_caaidentities",
            wraps=self.directory._parse_caaidentities,
        ) as mock_parse_caaidentities:
            self.directory._parse_directory_section(config_dic)
            mock_parse_caaidentities.assert_called_once_with('["id1", "id2"]')

    def test_036_repository_get_db_version_success(self):
        mock_dbstore = MagicMock()
        mock_dbstore.dbversion_get.return_value = ("1.0", "script")
        repo = DirectoryRepository(mock_dbstore, self.mock_logger)
        result = repo.get_db_version()
        self.assertEqual(result, ("1.0", "script"))

    def test_037_repository_get_db_version_exception(self):
        mock_dbstore = MagicMock()
        mock_dbstore.dbversion_get.side_effect = Exception("fail")
        repo = DirectoryRepository(mock_dbstore, self.mock_logger)
        with patch.object(self.mock_logger, "critical") as mock_critical:
            result = repo.get_db_version()
            self.assertEqual(result, (None, None))
            mock_critical.assert_called()

    def test_038_get_directory_response_profiles_sync_load_profiles(self):
        # Setup Directory with profiles_sync enabled and no error from handler_check
        self.directory.config.profiles_sync = True
        self.directory.config.acme_url = "https://acme.example.com"
        self.directory.config.profiles_sync_interval = 1234
        self.directory.config.async_mode = False
        self.directory.config.profiles = {}
        mock_cahandler_instance = MagicMock()
        mock_cahandler_instance.__enter__.return_value = mock_cahandler_instance
        mock_cahandler_instance.__exit__.return_value = None
        mock_cahandler_instance.handler_check.return_value = None
        mock_cahandler_instance.synchronize_profiles.return_value = {
            "profile": "loaded"
        }
        self.directory.cahandler = MagicMock(return_value=mock_cahandler_instance)
        # Ensure hasattr returns True for load_profiles
        with patch.object(
            mock_cahandler_instance,
            "load_profiles",
            wraps=mock_cahandler_instance.synchronize_profiles,
        ):
            resp = self.directory.get_directory_response()
            self.assertEqual(self.directory.config.profiles, {"profile": "loaded"})
            self.assertIn("newAuthz", resp)

    def test_039_get_directory_response_no_cahandler(self):
        self.directory.cahandler = None
        with patch.object(self.mock_logger, "critical") as mock_critical:
            resp = self.directory.get_directory_response()
            self.assertIn("error", resp)
            mock_critical.assert_called()

    def test_040_profile_list_get_success(self):
        mock_dbstore = MagicMock()
        profiles_json = None
        mock_dbstore.hkparameter_get.return_value = profiles_json
        repo = DirectoryRepository(mock_dbstore, self.mock_logger)
        self.assertFalse(repo.profile_list_get())

    def test_041_profile_list_get_success(self):
        mock_dbstore = MagicMock()
        profiles_json = '[{"name": "profile1"}, {"name": "profile2"}]'
        mock_dbstore.hkparameter_get.return_value = profiles_json
        repo = DirectoryRepository(mock_dbstore, self.mock_logger)
        result = repo.profile_list_get()
        self.assertEqual(result, [{"name": "profile1"}, {"name": "profile2"}])

    def test_042_profile_list_get_db_exception(self):
        mock_dbstore = MagicMock()
        mock_dbstore.hkparameter_get.side_effect = Exception("fail")
        repo = DirectoryRepository(mock_dbstore, self.mock_logger)
        with patch.object(self.mock_logger, "critical") as mock_critical:
            result = repo.profile_list_get()
            self.assertEqual(result, [])
            mock_critical.assert_called()

    def test_043_profile_list_get_json_error(self):
        mock_dbstore = MagicMock()
        # Use an invalid JSON string to ensure json.loads fails
        mock_dbstore.hkparameter_get.return_value = "{invalid_json: true]"
        repo = DirectoryRepository(mock_dbstore, self.mock_logger)
        with patch.object(self.mock_logger, "error") as mock_error:
            result = repo.profile_list_get()
            self.assertEqual(result, [])
            mock_error.assert_called()

    def test_044_profile_list_set_success(self):
        mock_dbstore = MagicMock()
        repo = DirectoryRepository(mock_dbstore, self.mock_logger)
        data_dic = {"profiles": ["profile1", "profile2"]}
        repo.profile_list_set(data_dic)
        mock_dbstore.hkparameter_add.assert_called_once_with(data_dic)

    def test_045_profile_list_set_db_exception(self):
        mock_dbstore = MagicMock()
        mock_dbstore.hkparameter_add.side_effect = Exception("fail")
        repo = DirectoryRepository(mock_dbstore, self.mock_logger)
        data_dic = {"profiles": ["profile1", "profile2"]}
        with patch.object(self.mock_logger, "critical") as mock_critical:
            repo.profile_list_set(data_dic)
            mock_critical.assert_called()

    def test_046_parse_cahandler_section_profiles_sync_exception(self):
        config_dic = MagicMock()
        config_dic.__contains__.side_effect = lambda k: k == "CAhandler"
        config_dic.__getitem__.side_effect = lambda k: (
            {"acme_url": "https://acme.example.com"} if k == "CAhandler" else None
        )
        config_dic.getboolean.side_effect = Exception("fail")
        with patch.object(self.mock_logger, "error") as mock_error:
            self.directory._parse_cahandler_section(config_dic)
            mock_error.assert_any_call("profiles_sync not set: %s", ANY)

    def test_047_parse_cahandler_section_sets_acme_url(self):
        config_dic = MagicMock()
        config_dic.__contains__.side_effect = lambda k: k == "CAhandler"
        config_dic.__getitem__.side_effect = lambda k: (
            {"acme_url": "https://acme.example.com"} if k == "CAhandler" else None
        )
        config_dic.getboolean.side_effect = lambda section, key, fallback=None: False
        self.directory._parse_cahandler_section(config_dic)
        self.assertEqual(self.directory.config.acme_url, "https://acme.example.com")

    def test_048_parse_cahandler_section_profiles_sync_disabled(self):
        config_dic = MagicMock()
        config_dic.__contains__.side_effect = lambda k: k == "CAhandler"
        config_dic.__getitem__.side_effect = lambda k: (
            {"acme_url": "https://acme.example.com"} if k == "CAhandler" else None
        )
        config_dic.getboolean.side_effect = lambda section, key, fallback=None: False
        self.directory.config.profiles = {}
        self.directory._parse_cahandler_section(config_dic)
        self.assertFalse(self.directory.config.profiles_sync)

    def test_049_parse_cahandler_section_profiles_sync_enabled_profiles_configured(
        self,
    ):
        config_dic = MagicMock()
        config_dic.__contains__.side_effect = lambda k: k == "CAhandler"
        config_dic.__getitem__.side_effect = lambda k: (
            {"acme_url": "https://acme.example.com"} if k == "CAhandler" else None
        )
        # First call to getboolean returns True for profiles_sync
        config_dic.getboolean.side_effect = lambda section, key, fallback=None: (
            True if key == "profiles_sync" else False
        )
        self.directory.config.profiles = {"profile": "data"}
        with patch.object(self.mock_logger, "error") as mock_error:
            self.directory._parse_cahandler_section(config_dic)
            self.assertFalse(self.directory.config.profiles_sync)
            mock_error.assert_any_call(
                "Profiles are configured via acme_srv.cfg. Disabling profile sync."
            )

    def test_050_parse_cahandler_section_profiles_sync_enabled_no_acme_url(self):
        config_dic = MagicMock()
        config_dic.__contains__.side_effect = lambda k: k == "CAhandler"
        config_dic.__getitem__.side_effect = lambda k: {} if k == "CAhandler" else None
        config_dic.getboolean.side_effect = lambda section, key, fallback=None: (
            True if key == "profiles_sync" else False
        )
        self.directory.config.profiles = {}
        self.directory.config.acme_url = None
        with patch.object(self.mock_logger, "error") as mock_error:
            self.directory._parse_cahandler_section(config_dic)
            self.assertFalse(self.directory.config.profiles_sync)
            mock_error.assert_any_call(
                "profiles_sync is set but no acme_url configured."
            )

    def test_051_parse_cahandler_section_profiles_sync_interval_set(self):
        config_dic = MagicMock()
        config_dic.__contains__.side_effect = lambda k: k == "CAhandler"
        config_dic.__getitem__.side_effect = lambda k: (
            {"acme_url": "https://acme.example.com"} if k == "CAhandler" else None
        )
        config_dic.getboolean.side_effect = lambda section, key, fallback=None: (
            True if key == "profiles_sync" else False
        )
        config_dic.getint.side_effect = lambda section, key, fallback=None: (
            1234 if key == "profiles_sync_interval" else fallback
        )
        self.directory.config.profiles = {}
        self.directory.config.acme_url = "https://acme.example.com"
        self.directory.config.profiles_sync = False
        self.directory._parse_cahandler_section(config_dic)
        self.assertEqual(self.directory.config.profiles_sync_interval, 1234)

    def test_052_parse_cahandler_section_profiles_sync_interval_error(self):
        config_dic = MagicMock()
        config_dic.__contains__.side_effect = lambda k: k == "CAhandler"
        config_dic.__getitem__.side_effect = lambda k: (
            {"acme_url": "https://acme.example.com"} if k == "CAhandler" else None
        )
        config_dic.getboolean.side_effect = lambda section, key, fallback=None: (
            True if key == "profiles_sync" else False
        )
        config_dic.getint.side_effect = Exception("fail")
        self.directory.config.profiles = {}
        self.directory.config.acme_url = "https://acme.example.com"
        self.directory.config.profiles_sync = False
        with patch.object(self.mock_logger, "error") as mock_error:
            self.directory._parse_cahandler_section(config_dic)
            mock_error.assert_any_call("profiles_sync_interval not set: %s", ANY)

    def test_053_get_directory_response_multi_handler_check_all(self):
        """Multi-handler mode runs handler_check on every referenced handler."""
        handler_a = MagicMock()
        handler_a.__enter__.return_value = handler_a
        handler_a.__exit__.return_value = None
        handler_a.handler_check.return_value = None
        handler_a.name = "openssl"
        mock_bound_a = MagicMock(return_value=handler_a)
        mock_bound_a.name = "openssl"

        handler_b = MagicMock()
        handler_b.__enter__.return_value = handler_b
        handler_b.__exit__.return_value = None
        handler_b.handler_check.return_value = None
        handler_b.name = "xca"
        mock_bound_b = MagicMock(return_value=handler_b)
        mock_bound_b.name = "xca"

        mock_registry = MagicMock()
        mock_registry.multi_handler = True
        mock_registry.startup_error = None
        mock_registry.referenced_handlers.return_value = [mock_bound_a, mock_bound_b]
        self.directory.cahandler_registry = mock_registry
        self.directory.cahandler = mock_bound_a

        resp = self.directory.get_directory_response()
        self.assertIn("newAuthz", resp)
        handler_a.handler_check.assert_called_once()
        handler_b.handler_check.assert_called_once()

    def test_054_get_directory_response_multi_handler_check_failure(self):
        """First failing referenced handler fails the directory response."""
        handler_a = MagicMock()
        handler_a.__enter__.return_value = handler_a
        handler_a.__exit__.return_value = None
        handler_a.handler_check.return_value = None
        mock_bound_a = MagicMock(return_value=handler_a)
        mock_bound_a.name = "openssl"

        handler_b = MagicMock()
        handler_b.__enter__.return_value = handler_b
        handler_b.__exit__.return_value = None
        handler_b.handler_check.return_value = "xca misconfigured"
        mock_bound_b = MagicMock(return_value=handler_b)
        mock_bound_b.name = "xca"

        mock_registry = MagicMock()
        mock_registry.multi_handler = True
        mock_registry.startup_error = None
        mock_registry.referenced_handlers.return_value = [mock_bound_a, mock_bound_b]
        self.directory.cahandler_registry = mock_registry

        resp = self.directory.get_directory_response()
        self.assertIn("error", resp)
        handler_b.handler_check.assert_called_once()

    def test_055_get_directory_response_profiles_sync_merge(self):
        """profiles_sync merges profiles from multiple handlers."""
        self.directory.config.profiles_sync = True
        self.directory.config.acme_url = "https://acme.example.com"
        self.directory.config.profiles_sync_interval = 3600
        self.directory.config.profiles = {"shared": "old-url"}

        handler_a = MagicMock()
        handler_a.__enter__.return_value = handler_a
        handler_a.__exit__.return_value = None
        handler_a.handler_check.return_value = None
        handler_a.synchronize_profiles.return_value = {
            "openssl_profile": "https://example/openssl"
        }
        mock_bound_a = MagicMock(return_value=handler_a)
        mock_bound_a.name = "openssl"

        handler_b = MagicMock()
        handler_b.__enter__.return_value = handler_b
        handler_b.__exit__.return_value = None
        handler_b.handler_check.return_value = None
        handler_b.synchronize_profiles.return_value = {
            "shared": "https://example/new",
            "xca_profile": "https://example/xca",
        }
        mock_bound_b = MagicMock(return_value=handler_b)
        mock_bound_b.name = "xca"

        mock_registry = MagicMock()
        mock_registry.multi_handler = True
        mock_registry.startup_error = None
        mock_registry.referenced_handlers.return_value = [mock_bound_a, mock_bound_b]
        self.directory.cahandler_registry = mock_registry

        with patch.object(self.mock_logger, "warning") as mock_warning:
            resp = self.directory.get_directory_response()

        self.assertIn("newAuthz", resp)
        self.assertEqual(
            self.directory.config.profiles,
            {
                "shared": "https://example/new",
                "openssl_profile": "https://example/openssl",
                "xca_profile": "https://example/xca",
            },
        )
        mock_warning.assert_called()

    def test_056_load_ca_handler_bound_fallback(self):
        """Classical fallback wraps ca_handler_load() in BoundCAHandler."""
        config_dic = {}
        mock_handler_cls = MagicMock()
        mock_module = MagicMock()
        mock_module.CAhandler = mock_handler_cls
        with patch(
            "acme2certifier.acme_srv.directory.CAHandlerRegistry"
        ) as mock_registry_cls:
            registry = mock_registry_cls.return_value
            registry.load.return_value = registry
            registry.default_handler.return_value = None
            with patch(
                "acme2certifier.acme_srv.directory.ca_handler_load",
                return_value=mock_module,
            ):
                self.directory._load_ca_handler(config_dic)
        from acme2certifier.acme_srv.helpers.cahandler_registry import BoundCAHandler

        self.assertIsInstance(self.directory.cahandler, BoundCAHandler)
        self.assertIs(self.directory.cahandler.handler_cls, mock_handler_cls)

    def test_057_directory_handlers_classical_registry(self):
        """Non-multi registry mode returns the single bound handler."""
        mock_registry = MagicMock()
        mock_registry.multi_handler = False
        mock_registry.startup_error = None
        self.directory.cahandler_registry = mock_registry
        handlers = self.directory._directory_handlers()
        self.assertEqual(handlers, [self.mock_cahandler])

    def test_058_get_directory_response_startup_error(self):
        """Registry startup_error fails the directory response."""
        mock_registry = MagicMock()
        mock_registry.multi_handler = True
        mock_registry.startup_error = "default_handler missing"
        mock_registry.referenced_handlers.return_value = []
        self.directory.cahandler_registry = mock_registry
        with patch.object(self.mock_logger, "critical") as mock_critical:
            resp = self.directory.get_directory_response()
        self.assertIn("error", resp)
        mock_critical.assert_called()

    def test_059_handler_check_error_missing_method(self):
        """Handlers without handler_check are treated as OK."""

        class BareHandler:
            pass

        self.assertIsNone(self.directory._handler_check_error(BareHandler(), "openssl"))

    def test_060_sync_handler_profiles_missing_method(self):
        """profiles_sync skips handlers without synchronize_profiles."""
        self.directory.config.profiles_sync = True

        class BareHandler:
            pass

        merged = {"existing": "url"}
        self.directory._sync_handler_profiles(BareHandler(), merged, "openssl")
        self.assertEqual(merged, {"existing": "url"})

    def test_061_resolve_issuer_persist_disabled_is_noop(self):
        self.directory.config.dns_persist_01_support = False
        self.directory.config.issuer_domain_names = []
        self.directory.config.caaidentities = ["ca.example"]
        self.directory._resolve_issuer_domain_names()
        self.assertFalse(self.directory.config.dns_persist_01_support)
        self.assertEqual(self.directory.config.issuer_domain_names, [])

    def test_062_resolve_issuer_neither_set_disables_persist(self):
        self.directory.config.dns_persist_01_support = True
        self.directory.config.issuer_domain_names = []
        self.directory.config.caaidentities = []
        with patch.object(self.mock_logger, "error") as mock_error:
            self.directory._resolve_issuer_domain_names()
            mock_error.assert_called()
        self.assertFalse(self.directory.config.dns_persist_01_support)

    def test_063_resolve_issuer_derives_from_caa(self):
        self.directory.config.dns_persist_01_support = True
        self.directory.config.issuer_domain_names = []
        self.directory.config.caaidentities = ["ca.example", "ca2.example"]
        self.directory._resolve_issuer_domain_names()
        self.assertTrue(self.directory.config.dns_persist_01_support)
        self.assertEqual(
            self.directory.config.issuer_domain_names,
            ["ca.example", "ca2.example"],
        )

    def test_064_resolve_issuer_truncates_caa_derive_to_ten(self):
        self.directory.config.dns_persist_01_support = True
        self.directory.config.issuer_domain_names = []
        self.directory.config.caaidentities = [f"ca{i}.example" for i in range(12)]
        self.directory._resolve_issuer_domain_names()
        self.assertTrue(self.directory.config.dns_persist_01_support)
        self.assertEqual(
            self.directory.config.issuer_domain_names,
            [f"ca{i}.example" for i in range(10)],
        )

    def test_065_resolve_issuer_no_caa_keeps_issuer(self):
        self.directory.config.dns_persist_01_support = True
        self.directory.config.issuer_domain_names = ["solo.example"]
        self.directory.config.caaidentities = []
        self.directory._resolve_issuer_domain_names()
        self.assertTrue(self.directory.config.dns_persist_01_support)
        self.assertEqual(self.directory.config.issuer_domain_names, ["solo.example"])

    def test_066_resolve_issuer_subset_of_caa_ok(self):
        self.directory.config.dns_persist_01_support = True
        self.directory.config.caaidentities = ["a.example", "b.example"]
        self.directory.config.issuer_domain_names = ["a.example"]
        self.directory._resolve_issuer_domain_names()
        self.assertTrue(self.directory.config.dns_persist_01_support)
        self.assertEqual(self.directory.config.issuer_domain_names, ["a.example"])

    def test_067_resolve_issuer_not_subset_disables_persist(self):
        self.directory.config.dns_persist_01_support = True
        self.directory.config.caaidentities = ["a.example"]
        self.directory.config.issuer_domain_names = ["a.example", "extra.example"]
        with patch.object(self.mock_logger, "error") as mock_error:
            self.directory._resolve_issuer_domain_names()
            mock_error.assert_called()
        self.assertFalse(self.directory.config.dns_persist_01_support)
        self.assertEqual(self.directory.config.issuer_domain_names, [])

    def test_068_parse_dnspersistet_config_calls_resolve(self):
        with (
            patch(
                "acme2certifier.acme_srv.directory.config_dnspersist_load",
                return_value={
                    "dns_persist_01_support": True,
                    "dns_persist_account_hash_prefix": "account-hash",
                    "issuer_domain_names": ["issuer.example"],
                },
            ),
            patch.object(self.directory, "_resolve_issuer_domain_names") as mock_resolve,
        ):
            self.directory._parse_dnspersistet_config({})
            self.assertTrue(self.directory.config.dns_persist_01_support)
            self.assertEqual(
                self.directory.config.issuer_domain_names, ["issuer.example"]
            )
            mock_resolve.assert_called_once()

    def test_069_build_meta_account_hash_prefix_default(self):
        self.directory.server_name = "https://acme.example"
        self.directory.config.url_prefix = ""
        self.directory.config.dns_persist_01_support = True
        self.directory.config.dns_persist_account_hash_prefix = "account-hash"
        self.directory.config.issuer_domain_names = ["issuer.example"]
        meta = self.directory._build_meta_information()
        self.assertEqual(
            meta["accountHashPrefix"],
            "https://acme.example/acme/account-hash/",
        )
        self.assertEqual(meta["issuerDomainNames"], ["issuer.example"])

    def test_070_build_meta_account_hash_prefix_with_url_prefix(self):
        self.directory.server_name = "https://acme.example"
        self.directory.config.url_prefix = "/foo"
        self.directory.config.dns_persist_01_support = True
        self.directory.config.dns_persist_account_hash_prefix = "acct-hash"
        meta = self.directory._build_meta_information()
        self.assertEqual(
            meta["accountHashPrefix"],
            "https://acme.example/foo/acme/acct-hash/",
        )

    def test_071_build_meta_omits_persist_fields_when_disabled(self):
        self.directory.server_name = "https://acme.example"
        self.directory.config.dns_persist_01_support = False
        self.directory.config.dns_persist_account_hash_prefix = "account-hash"
        self.directory.config.issuer_domain_names = ["issuer.example"]
        meta = self.directory._build_meta_information()
        self.assertNotIn("accountHashPrefix", meta)
        self.assertNotIn("issuerDomainNames", meta)


if __name__ == "__main__":
    unittest.main()
