#!/usr/bin/python
# -*- coding: utf-8 -*-
"""unittests for threadwithreturnvalue.py"""

import unittest
from unittest.mock import patch

from acme2certifier.acme_srv.threadwithreturnvalue import ThreadWithReturnValue


class TestThreadWithReturnValue(unittest.TestCase):
    """test ThreadWithReturnValue"""

    def test_001_join_returns_target_result(self):
        """join() returns the value produced by the target"""

        def _target(value: int) -> int:
            return value * 2

        thread = ThreadWithReturnValue(target=_target, args=(21,))
        thread.start()
        self.assertEqual(thread.join(), 42)

    def test_002_join_returns_none_without_target(self):
        """join() returns None when no target was set"""
        thread = ThreadWithReturnValue()
        thread.start()
        self.assertIsNone(thread.join())

    def test_003_join_passes_kwargs_to_target(self):
        """target receives kwargs and join returns its result"""

        def _target(a: int, b: int = 0) -> int:
            return a + b

        thread = ThreadWithReturnValue(target=_target, args=(3,), kwargs={"b": 4})
        thread.start()
        self.assertEqual(thread.join(), 7)

    def test_004_join_reraises_target_exception(self):
        """join() re-raises exceptions raised by the target"""

        def _target() -> None:
            raise ValueError("boom")

        thread = ThreadWithReturnValue(target=_target)
        thread.start()
        with self.assertRaises(ValueError) as ctx:
            thread.join()
        self.assertEqual(str(ctx.exception), "boom")

    @patch("acme2certifier.acme_srv.threadwithreturnvalue.close_thread_connections")
    def test_005_run_closes_db_connections(self, mock_close) -> None:
        """the thread releases its DB connections after the target returned"""
        calls: list[str] = []
        mock_close.side_effect = lambda: calls.append("close")

        thread = ThreadWithReturnValue(target=lambda: calls.append("target"))
        thread.start()
        thread.join()
        self.assertEqual(calls, ["target", "close"])

    @patch("acme2certifier.acme_srv.threadwithreturnvalue.close_thread_connections")
    def test_006_run_closes_db_connections_on_exception(self, mock_close) -> None:
        """the thread releases its DB connections when the target raised"""

        def _target() -> None:
            raise ValueError("boom")

        thread = ThreadWithReturnValue(target=_target)
        thread.start()
        with self.assertRaises(ValueError):
            thread.join()
        mock_close.assert_called_once_with()


if __name__ == "__main__":
    unittest.main()
