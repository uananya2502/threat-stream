import unittest

from threat_stream.detection.normalize import normalize_event
from threat_stream.detection.rules import RuleEngine, shell_form


def endpoint(command_line, process):
    return normalize_event({
        "event_id": "a" * 64, "event_time": "2026-11-24T17:55:33.071Z", "source": "endpoint",
        "host": "Arnav-pc", "event_type": "process_start", "process": process, "command_line": command_line,
    })


class WindowsCommandLineTests(unittest.TestCase):

    def setUp(self):
        self.engine = RuleEngine()

    def rule_ids(self, command_line, process):
        return [a["rule_id"] for a in self.engine.evaluate(endpoint(command_line, process))]

    def test_shell_form(self):
        self.assertEqual(shell_form('"C:\\Windows\\system32\\curl.exe" --version'), "curl --version")
        self.assertEqual(shell_form('"C:\\Program Files\\Git\\mingw64\\bin\\wget.exe" http://x'), "wget http://x")
        self.assertEqual(shell_form("C:\\Windows\\System32\\whoami.exe"), "whoami")
        self.assertEqual(shell_form("uname -a"), "uname -a")
        self.assertEqual(shell_form("cd /tmp; wget http://x"), "cd /tmp; wget http://x")

    def test_windows_paths_hit_command_rules(self):
        self.assertIn("DOWNLOAD_ACTIVITY",
                      self.rule_ids('"C:\\Windows\\system32\\curl.exe" --version', "C:\\Windows\\System32\\curl.exe"))
        self.assertIn("USER_RECON",
                      self.rule_ids('"C:\\Windows\\system32\\whoami.exe"', "C:\\Windows\\System32\\whoami.exe"))

    def test_benign_windows_processes_stay_quiet(self):
        chrome = "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe"
        self.assertEqual(self.rule_ids(f'"{chrome}" --type=renderer --lang=en-US', chrome), [])
        self.assertEqual(self.rule_ids("C:\\Windows\\System32\\svchost.exe -k netsvcs -p", "svchost.exe"), [])


if __name__ == "__main__":
    unittest.main()
