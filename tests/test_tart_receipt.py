"""Preflight the signed sample metadata used by the offline Tart guest."""
import unittest

from scripts.check_macos_tart import _check_args


class TartReceiptTests(unittest.TestCase):
    static = dict(signing="ad_hoc", link_mode="static", hardened_runtime=True, dmg_signed=True,
                  notarized=False, executable_sha256="a" * 64, library_sha256=None)

    def test_signing_and_link_modes(self):
        self.assertEqual(_check_args(self.static), ("ad_hoc", "on", "a" * 64, "none"))
        dynamic = dict(self.static, link_mode="dynamic", hardened_runtime=False, library_sha256="b" * 64)
        self.assertEqual(_check_args(dynamic), ("ad_hoc", "off", "a" * 64, "b" * 64))
        signed = dict(dynamic, signing="developer_id", hardened_runtime=True)
        self.assertEqual(_check_args(signed), ("developer_id", "on", "a" * 64, "b" * 64))

    def test_invalid_signed_records_are_rejected(self):
        for changes in (dict(dmg_signed=False), dict(notarized=True), dict(hardened_runtime=False),
                        dict(library_sha256="b" * 64), dict(link_mode="dynamic", hardened_runtime=False),
                        dict(executable_sha256="bad"), dict(signing="unknown")):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                _check_args(dict(self.static, **changes))
        with self.assertRaises(ValueError):
            _check_args({})
