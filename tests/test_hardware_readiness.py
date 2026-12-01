import argparse
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from pulse import dataset, recorder


class HardwareReadinessTests(unittest.TestCase):
    def call(self, path, capture, *args, interrupt=None):
        with patch.object(recorder.sys, "platform", "win32"), \
             patch.object(recorder, "RawInputSession", return_value=capture), \
             patch.object(recorder.time, "sleep", side_effect=interrupt), \
             patch("builtins.input", return_value="yes"):
            return recorder.main(["--out", str(path), "--minutes", "0.01", *args])

    def test_capture_failure_returns_nonzero_and_stops(self):
        with tempfile.TemporaryDirectory() as d:
            capture = Mock(alive=False)
            self.assertEqual(self.call(Path(d)/"session.jsonl",capture),1)
            capture.stop.assert_called_once()

    def test_output_failure_stops_capture(self):
        with tempfile.TemporaryDirectory() as d:
            capture = Mock(alive=True)
            self.assertEqual(self.call(Path(d)/"missing"/"session.jsonl",capture),1)
            capture.stop.assert_called_once()

    def test_empty_interrupted_capture_is_not_success(self):
        with tempfile.TemporaryDirectory() as d:
            capture = Mock(alive=True)
            self.assertEqual(self.call(Path(d)/"session.jsonl",capture,interrupt=KeyboardInterrupt),1)
            capture.stop.assert_called_once()

    def test_invalid_duration_rejected_before_start(self):
        with tempfile.TemporaryDirectory() as d:
            capture=Mock()
            for arg,value in (("--window","nan"),("--minutes","-1"),("--minutes","inf")):
                with self.assertRaises(SystemExit):
                    self.call(Path(d)/"session.jsonl",capture,arg,value)
            capture.start.assert_not_called()

    def test_failed_dataset_capture_removes_partial_file(self):
        with tempfile.TemporaryDirectory() as d:
            args=argparse.Namespace(root=d,participant="P01",device="D01",
                                    condition="typing",window=5,minutes=1)
            def failed(argv):
                Path(argv[argv.index("--out")+1]).write_text("{}\n")
                return 1
            self.assertEqual(dataset._cmd_record(args,run_recorder=failed),1)
            self.assertEqual(list(Path(d).iterdir()),[])


if __name__=="__main__":
    unittest.main()
