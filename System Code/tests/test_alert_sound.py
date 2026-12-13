"""alert_sound.py: one sound per new alert, setting persistence, failures never propagate."""
import json
import os
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "frontend"))
import alert_sound  # noqa: E402


def read_json(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


class Recorder:
    def __init__(self, fail=False):
        self.calls, self.threads, self.fail = [], [], fail
        self.done = threading.Event()

    def __call__(self, path):
        self.calls.append(path)
        self.threads.append(threading.current_thread().name)
        self.done.set()
        if self.fail:
            raise RuntimeError("no audio device")


class AlertSoundTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.settings = os.path.join(self.tmp.name, "config", "ui_settings.json")

    def tearDown(self):
        self.tmp.cleanup()

    def make(self, player, interval=0.0):
        return alert_sound.AlertSound(settings_path=self.settings, player=player, min_interval_s=interval)

    def wait(self, rec, n):
        deadline = time.time() + 2
        while len(rec.calls) < n and time.time() < deadline:
            time.sleep(0.01)

    def test_default_enabled_without_settings_file(self):
        self.assertTrue(self.make(Recorder()).enabled)

    def test_same_alert_sounds_once(self):
        rec = Recorder(); n = self.make(rec)
        self.assertTrue(n.notify(("v2", 1, "t")))
        self.assertFalse(n.notify(("v2", 1, "t")))
        self.assertTrue(n.notify(("v2", 2, "t")))
        self.wait(rec, 2)
        self.assertEqual(len(rec.calls), 2)

    def test_pre_existing_alert_is_not_announced(self):
        rec = Recorder(); n = self.make(rec)
        n.mark_seen(("v2", 7, "t"))
        self.assertFalse(n.notify(("v2", 7, "t")))

    def test_burst_is_merged_into_one_sound(self):
        rec = Recorder(); n = self.make(rec, interval=5.0)
        self.assertTrue(n.notify(("v2", 1, "t")))
        self.assertFalse(n.notify(("v2", 2, "t")))
        self.assertFalse(n.notify(None))

    def test_disabled_plays_nothing_and_is_saved(self):
        rec = Recorder(); n = self.make(rec)
        n.set_enabled(False)
        self.assertFalse(n.notify(("v2", 1, "t")))
        self.assertEqual(read_json(self.settings)["alert_sound"], False)
        self.assertFalse(self.make(Recorder()).enabled)        # kept across restarts
        # an alert that arrived while disabled does not sound later
        n.set_enabled(True)
        self.assertFalse(n.notify(("v2", 1, "t")))
        time.sleep(0.1)
        self.assertEqual(rec.calls, [])

    def test_setting_keeps_other_keys(self):
        os.makedirs(os.path.dirname(self.settings))
        with open(self.settings, "w", encoding="utf-8") as fh:
            json.dump({"other": 1}, fh)
        self.make(Recorder()).set_enabled(False)
        self.assertEqual(read_json(self.settings), {"other": 1, "alert_sound": False})

    def test_playback_failure_is_contained(self):
        rec = Recorder(fail=True); n = self.make(rec)
        self.assertTrue(n.notify(("v2", 1, "t")))
        rec.done.wait(2)
        time.sleep(0.05)
        self.assertEqual(n.failures, 1)
        self.assertTrue(n.notify(("v2", 2, "t")))                # still usable afterwards

    def test_playback_runs_off_the_calling_thread(self):
        rec = Recorder(); n = self.make(rec)
        n.notify(("v2", 1, "t")); rec.done.wait(2)
        self.assertEqual(rec.threads, ["alert-sound"])

    def test_missing_sound_file_is_contained(self):
        n = alert_sound.AlertSound(settings_path=self.settings, sound_path=os.path.join(self.tmp.name, "none.wav"),
                                   min_interval_s=0.0)
        n.notify(("v2", 1, "t"))
        deadline = time.time() + 2
        while n.failures == 0 and time.time() < deadline:
            time.sleep(0.01)
        self.assertEqual(n.failures, 1)

    def test_bundled_sound_is_a_short_local_wav(self):
        import wave
        with wave.open(alert_sound.SOUND_PATH) as w:
            self.assertLess(w.getnframes() / w.getframerate(), 1.0)


if __name__ == "__main__":
    unittest.main()
