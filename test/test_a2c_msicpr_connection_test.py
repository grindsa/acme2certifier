#!/usr/bin/python
# -*- coding: utf-8 -*-
"""unittests for a2c_msicpr_connection_test.py"""

import runpy
import sys
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

TOOL_PATH = str(
    Path(__file__).resolve().parents[1]
    / "acme2certifier/tools/a2c_msicpr_connection_test.py"
)


class TestA2CMsicprConnectionTest(unittest.TestCase):
    """tests for a2c_msicpr_connection_test"""

    def setUp(self):
        """Mock the CA handler before the tool imports its optional dependencies."""
        handler_module = MagicMock()
        self.mock_cls = handler_module.CAhandler
        self.handler = self.mock_cls.return_value.__enter__.return_value
        modules = patch.dict(
            sys.modules,
            {"acme2certifier.cahandlers.msicpr_ca_handler": handler_module},
        )
        modules.start()
        self.addCleanup(modules.stop)

    def test_001_main_creates_request(self):
        """main() builds CAhandler and calls request_create()"""
        with patch("acme2certifier.acme_srv.helper.logger_setup") as mock_log:
            mod = runpy.run_path(TOOL_PATH)
            mod["main"]()

        mock_log.assert_called_once_with(True)
        self.mock_cls.assert_called_once_with(True, mock_log.return_value)
        self.handler.request_create.assert_called_once_with()

    def test_002_module_main_entrypoint(self):
        """``__main__`` guard calls main()"""
        with patch("acme2certifier.acme_srv.helper.logger_setup"):
            runpy.run_path(TOOL_PATH, run_name="__main__")

        self.handler.request_create.assert_called_once_with()


if __name__ == "__main__":
    unittest.main()
