"""Emergency audio-visual notifications (frontend/emergency_alerts.py): notification layer only."""
import json
import os
import sys
import tempfile
import threading
import time
import unittest

SYSTEM_CODE = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(SYSTEM_CODE, "backend"))
sys.path.insert(0, os.path.join(SYSTEM_CODE, "frontend"))
import emergency_alerts as E  # noqa: E402
from alert_urgency import urgency_level  # noqa: E402


def alert(level, i=1):
    spec = {"Critical": (1.0, 150, "Possible DoS", "Strong"), "High": (0.72, 25, "Possible Port Scanning", "Moderate"),
            "Medium": (0.67, 25, "Unclassified Anomaly", "Insufficient"), "Low": (0.55, 1, "Unclassified Anomaly",
                                                                                   "Insufficient")}[level]
    return {"id": i, "first_seen": f"t{i}", "src_ip": "10.0.0.5", "dst_ip": "10.0.0.9", "anomaly_score": spec[0],
            "threshold": 0.5, "anomalous_flows": spec[1], "anomaly_type": spec[2], "evidence_strength": spec[3]}


class FakeProc:
    def __init__(self, text):
        self.text, self.done, self.terminated = text, False, False

    def poll(self):
        return 0 if (self.done or self.terminated) else None

    def terminate(self):
        self.terminated = True


class FakeSpeaker:
    def __init__(self, fail=False):
        self.calls, self.fail = [], fail

    def speak(self, text, volume):
        if self.fail:
            raise OSError("no speech engine")
        p = FakeProc(text)
        self.calls.append((text, volume, p))
        return p


class Base(unittest.TestCase):

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.dir.name, "ui_settings.json")
        with open(self.path, "w", encoding="utf-8") as fh:
            json.dump({"alert_sound": True, "unrelated": 1}, fh)
        self.played = []
        self.speaker = FakeSpeaker()
        self.now = [100.0]
        self.n = E.EmergencyNotifier(settings_path=self.path, player=self.played.append, speaker=self.speaker,
                                     clock=lambda: self.now[0])

    def tearDown(self):
        self.dir.cleanup()

    def wait_sounds(self, count):
        end = time.time() + 3
        while len(self.played) < count and time.time() < end:
            time.sleep(0.02)


class Levels(Base):

    def test_fixture_levels(self):
        for lv in ("Critical", "High", "Medium", "Low"):
            self.assertEqual(urgency_level(alert(lv)), lv)

    def test_critical_sound_and_spoken_message(self):
        actions = self.n.handle_alert(alert("Critical"))
        self.wait_sounds(1)
        self.assertEqual(self.played, ["Critical"])
        self.assertIn("speech", actions)
        self.assertEqual(self.speaker.calls[0][0],
                         "Emergency! Critical anomaly detected! Immediate attention required!")
        self.assertEqual(self.speaker.calls[0][1], 80)

    def test_high_sound_and_spoken_message(self):
        self.n.handle_alert(alert("High"))
        self.wait_sounds(1)
        self.assertEqual(self.played, ["High"])
        self.assertEqual(self.speaker.calls[0][0], "Warning! Warning! High anomaly detected!")

    def test_medium_and_low_have_no_speech(self):
        self.n.handle_alert(alert("Medium", 1))
        self.now[0] += 100
        self.n.handle_alert(alert("Low", 2))
        self.wait_sounds(2)
        self.assertEqual(self.played, ["Medium", "Low"])
        self.assertEqual(self.speaker.calls, [])

    def test_patterns_are_distinct(self):
        self.assertNotEqual(E.PATTERNS["Critical"], E.PATTERNS["High"])
        self.assertNotEqual(E.PATTERNS["High"], E.PATTERNS["Medium"])
        self.assertEqual(E.PATTERNS["Low"], "chime")
        total_ms = sum(ms for _, ms in E.PATTERNS["Critical"])
        self.assertLess(total_ms, 3000)                # short, never continuous


class Prioritisation(Base):

    def test_same_alert_never_notifies_twice(self):
        a = alert("High")
        self.n.handle_alert(a)
        self.now[0] += 100
        a["anomalous_flows"] = 400                     # incident update: same id / first_seen
        self.assertEqual(self.n.handle_alert(a), [])
        self.assertEqual(len(self.speaker.calls), 1)

    def test_escalation_to_critical_is_announced_once(self):
        a = alert("High", 7)
        self.n.handle_alert(a)
        self.now[0] += 1                                   # inside the cooldown: Critical still announced
        a.update({"anomaly_score": 1.0, "anomalous_flows": 150, "anomaly_type": "Possible DoS",
                  "evidence_strength": "Strong"})
        self.assertIn("speech", self.n.handle_alert(a))
        self.assertEqual(self.speaker.calls[-1][0], E.MESSAGES["Critical"])
        self.now[0] += 100
        self.assertEqual(self.n.handle_alert(a), [])       # never again for the same alert
        self.assertEqual(len(self.speaker.calls), 2)

    def test_review_handles_new_alerts_oldest_first(self):
        done = self.n.review([alert("High", 2), alert("Critical", 1)])
        self.assertEqual([i for i, _ in done], [1, 2])

    def test_pre_existing_alerts_are_not_announced(self):
        a = alert("Critical")
        self.n.mark_seen(a)
        self.assertEqual(self.n.handle_alert(a), [])

    def test_every_alert_sounds_cooldown_only_limits_flash_and_speech(self):
        self.n.handle_alert(alert("High", 1))
        self.now[0] += 2
        acts = self.n.handle_alert(alert("High", 2))
        self.assertIn("sound", acts)                       # never silent (the reported problem)
        self.assertNotIn("speech", acts)
        self.now[0] += 1
        self.assertIn("speech", self.n.handle_alert(alert("Critical", 3)))   # Critical skips the cooldown
        self.now[0] += 20
        self.speaker.calls[-1][2].done = True             # the Critical announcement has finished
        self.assertIn("speech", self.n.handle_alert(alert("High", 4)))
        self.wait_sounds(4)
        self.assertEqual(sorted(self.played), sorted(["High", "High", "Critical", "High"]))

    def test_sound_queued_while_worker_stops_is_still_played(self):
        # regression: a sound queued just as the idle worker exited used to wait for the next alert
        self.n.handle_alert(alert("Low", 1))
        self.wait_sounds(1)
        time.sleep(0.6)                                    # worker idles out
        self.now[0] += 100
        self.n.handle_alert(alert("Low", 2))
        self.wait_sounds(2)
        self.assertEqual(self.played, ["Low", "Low"])

    def test_critical_interrupts_high_speech_but_not_the_reverse(self):
        self.n.handle_alert(alert("High", 1))
        high_proc = self.speaker.calls[0][2]
        self.now[0] += 1
        self.n.handle_alert(alert("Critical", 2))
        self.assertTrue(high_proc.terminated)
        crit_proc = self.speaker.calls[1][2]
        self.now[0] += 100
        self.n.handle_alert(alert("High", 3))
        self.assertEqual(len(self.speaker.calls), 2)   # no overlap with the running Critical announcement
        self.assertFalse(crit_proc.terminated)

    def test_critical_sound_is_played_before_queued_lower_ones(self):
        gate = threading.Event()
        order = []

        def slow(level):
            gate.wait(2)
            order.append(level)
        n = E.EmergencyNotifier(settings_path=self.path, player=slow, speaker=self.speaker,
                                clock=lambda: self.now[0])
        n.handle_alert(alert("Medium", 1))
        time.sleep(0.1)                               # Medium is playing
        self.now[0] += 100
        n.handle_alert(alert("Low", 2))
        self.now[0] += 100
        n.handle_alert(alert("Critical", 3))
        gate.set()
        end = time.time() + 3
        while len(order) < 3 and time.time() < end:
            time.sleep(0.02)
        self.assertEqual(order, ["Medium", "Critical", "Low"])


class SettingsAndFailures(Base):

    def test_disabled_types(self):
        self.n.save_settings(alert_sound=False, spoken_warning=False, visual_flash=False)
        self.assertEqual(self.n.handle_alert(alert("Critical")), [])
        time.sleep(0.2)
        self.assertEqual(self.played, [])
        self.assertEqual(self.speaker.calls, [])

    def test_settings_persist_and_keep_other_keys(self):
        self.n.save_settings(speech_volume=35, notification_cooldown_s=40, visual_flash=False, bogus=1)
        with open(self.path, encoding="utf-8") as fh:
            data = json.load(fh)
        self.assertEqual((data["speech_volume"], data["notification_cooldown_s"], data["visual_flash"]),
                         (35, 40, False))
        self.assertEqual(data["unrelated"], 1)
        self.assertNotIn("bogus", data)
        fresh = E.EmergencyNotifier(settings_path=self.path, player=self.played.append, speaker=self.speaker)
        self.assertEqual(fresh.settings()["speech_volume"], 35)

    def test_speech_volume_is_used(self):
        self.n.save_settings(speech_volume=20)
        self.n.handle_alert(alert("High"))
        self.assertEqual(self.speaker.calls[0][1], 20)

    def test_audio_and_speech_failures_do_not_raise(self):
        def broken(level):
            raise RuntimeError("no audio device")
        n = E.EmergencyNotifier(settings_path=self.path, player=broken, speaker=FakeSpeaker(fail=True),
                                clock=lambda: self.now[0])
        n.handle_alert(alert("Critical"))            # must not raise
        end = time.time() + 2
        while n.failures < 2 and time.time() < end:
            time.sleep(0.02)
        self.assertGreaterEqual(n.failures, 2)

    def test_alert_record_is_not_modified(self):
        a = alert("Critical")
        before = dict(a)
        self.n.handle_alert(a)
        self.assertEqual(a, before)


class Flash(Base):

    def setUp(self):
        super().setUp()
        try:
            import tkinter as tk
            self.root = tk.Tk()
            self.root.geometry("400x300")
        except Exception as exc:                   # pragma: no cover
            self.skipTest(f"Tk not available: {exc}")

    def tearDown(self):
        self.root.destroy()
        super().tearDown()

    def pump(self, s):
        end = time.time() + s
        while time.time() < end:
            self.root.update()
            time.sleep(0.02)

    def test_critical_flash_is_red_and_stops_by_itself(self):
        self.n.handle_alert(alert("Critical"), root=self.root)
        self.pump(0.4)
        self.assertTrue(self.n.flashing())
        state = self.n._flash
        self.assertEqual(state["edges"][0].cget("bg"), E.FLASH["Critical"]["color"])
        self.assertIn("CRITICAL", state["banner"].cget("text"))
        spec = E.FLASH["Critical"]
        self.pump(spec["blinks"] * 2 * spec["period_ms"] / 1000 + 1)
        self.assertFalse(self.n.flashing())
        self.assertEqual([w for w in self.root.winfo_children()], [])     # overlay removed

    def test_high_flash_is_less_aggressive(self):
        self.assertLess(E.FLASH["High"]["thickness"], E.FLASH["Critical"]["thickness"])
        self.assertLess(E.FLASH["High"]["blinks"], E.FLASH["Critical"]["blinks"])
        self.n.handle_alert(alert("High"), root=self.root)
        self.pump(0.3)
        self.assertEqual(self.n._flash["edges"][0].cget("bg"), E.FLASH["High"]["color"])

    def test_low_has_no_flash(self):
        self.assertNotIn("flash", self.n.handle_alert(alert("Low"), root=self.root))

    def test_detection_alarm_sounds_at_least_3s_and_blinks(self):
        self.assertGreaterEqual(E.DETECTION_ALARM_MS, 3000)
        panel = E.tk.Frame(self.root, bg="#164979")
        label = E.tk.Label(panel, text="ANOMALY DETECTED", bg="#164979")
        acts = self.n.detection_alarm([panel, label])
        self.assertEqual(acts, ["sound", "blink"])
        self.wait_sounds(1)
        self.assertEqual(self.played, ["Detection"])
        self.pump(0.3)
        self.assertTrue(self.n.blinking())
        seen = set()
        end = time.time() + E.DETECTION_ALARM_MS / 1000 + 1
        while time.time() < end:
            self.root.update()
            seen.add(label.cget("bg"))
            time.sleep(0.02)
        self.assertIn(E.DETECTION_BLINK["on"], seen)      # it blinked
        self.assertFalse(self.n.blinking())               # and stopped by itself
        self.assertEqual(label.cget("bg"), "#164979")     # original colour restored

    def test_blinking_text_stays_readable_and_colour_is_restored(self):
        label = E.tk.Label(self.root, text="ANOMALY DETECTED", bg="#164979", fg="#FF5555")
        self.n.detection_alarm([label])
        on_phase = []
        end = time.time() + E.DETECTION_ALARM_MS / 1000 + 1
        while time.time() < end:
            self.root.update()
            if label.cget("bg") == E.DETECTION_BLINK["on"]:
                on_phase.append(label.cget("fg"))
            time.sleep(0.02)
        self.assertTrue(on_phase)
        self.assertEqual(set(on_phase), {"#FFFFFF"})      # white text on the red phase
        self.assertEqual(label.cget("fg"), "#FF5555")     # red text back afterwards

    def test_detection_alarm_repeats_only_after_the_gap(self):
        w = [E.tk.Label(self.root, bg="#000000")]
        self.assertTrue(self.n.detection_alarm(w))
        self.now[0] += 1
        self.assertEqual(self.n.detection_alarm(w), [])   # still ringing: not restarted
        self.now[0] += E.DETECTION_ALARM_MS / 1000 + E.DEFAULTS["detection_alarm_gap_s"] + 0.1
        self.assertTrue(self.n.detection_alarm(w))

    def test_detection_alarm_respects_settings(self):
        self.n.save_settings(alert_sound=False, visual_flash=False)
        self.assertEqual(self.n.detection_alarm([E.tk.Label(self.root)]), [])


if __name__ == "__main__":
    unittest.main()
