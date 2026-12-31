import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from click.testing import CliRunner  # noqa: E402

from unlicense.application import _normalize_argv, cli  # noqa: E402

NOTEPAD = r"C:\Windows\System32\notepad.exe"


class CliTests(unittest.TestCase):

    def setUp(self) -> None:
        self.runner = CliRunner()

    def test_help_lists_commands(self) -> None:
        result = self.runner.invoke(cli, ["--help"])
        self.assertEqual(result.exit_code, 0)
        for command in ("unpack", "detect", "inspect", "doctor", "mcp"):
            self.assertIn(command, result.output)

    def test_detect_json(self) -> None:
        if not os.path.isfile(NOTEPAD):
            self.skipTest("notepad.exe not available")
        result = self.runner.invoke(cli, ["detect", NOTEPAD, "--json"])
        self.assertEqual(result.exit_code, 0, result.output)
        payload = json.loads(result.stdout)
        self.assertTrue(payload["is_pe"])
        self.assertEqual(payload["architecture"], "x86_64")
        self.assertIsNone(payload["detected_version"])

    def test_inspect_json_reports_sections(self) -> None:
        if not os.path.isfile(NOTEPAD):
            self.skipTest("notepad.exe not available")
        result = self.runner.invoke(cli, ["inspect", NOTEPAD, "--json"])
        self.assertEqual(result.exit_code, 0, result.output)
        payload = json.loads(result.stdout)
        self.assertTrue(
            any(section["executable"] for section in payload["sections"]))
        self.assertTrue(payload["text_sections"])

    def test_doctor_json(self) -> None:
        result = self.runner.invoke(cli, ["doctor", "--json"])
        self.assertEqual(result.exit_code, 0, result.output)
        payload = json.loads(result.stdout)
        self.assertIn("python", payload)
        self.assertIn("dependencies", payload)

    def test_bare_path_routes_to_unpack(self) -> None:
        self.assertEqual(["unpack", r"C:\target.exe", "--json"],
                         _normalize_argv([r"C:\target.exe", "--json"]))
        self.assertEqual(["detect", "target.exe"],
                         _normalize_argv(["detect", "target.exe"]))
        self.assertEqual(["--help"], _normalize_argv(["--help"]))

    def test_unpack_unprotected_target_reports_structured_error(self) -> None:
        if not os.path.isfile(NOTEPAD):
            self.skipTest("notepad.exe not available")
        result = self.runner.invoke(cli, ["unpack", NOTEPAD, "--json"])
        self.assertEqual(result.exit_code, 2, result.output)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["status"], "error")
        self.assertEqual(payload["exit_code"], 2)
        self.assertIn("packer version", payload["error"])


if __name__ == "__main__":
    unittest.main()
