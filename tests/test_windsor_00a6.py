import os
import stat
import tempfile
import unittest
import numpy as np

from validitysensor.windsor_00a6.preprocess import (
    FB,
    FRAME_ROWS,
    FRAME_COLS,
    PATCH,
    MIN_FINGER_STD,
    MAGIC_FRAME1,
    find_frame_offset,
    extract_frame,
    extract_frames,
    compute_press,
    subtract_bg,
    finger_std,
    is_finger_present,
)
from validitysensor.windsor_00a6.matcher import Matcher, NccMatcher
from validitysensor.windsor_00a6.store import (
    safe_user,
    template_path,
    save_template,
    load_templates,
    list_fingers,
    delete,
    load_bg,
)


class TestWindsor00a6Preprocess(unittest.TestCase):
    def test_extract_frame_shape_and_offset(self):
        # Create a buffer of 2 frames with distinct byte values
        buf = bytearray(FB * 2)
        # In frame 0: header is first 120 bytes (0xFF), frame data is next 223*120 bytes (0x42)
        buf[:120] = b'\xff' * 120
        buf[120:FB] = b'\x42' * (FRAME_ROWS * FRAME_COLS)
        # Frame 1:
        buf[FB:FB + 120] = b'\xfe' * 120
        buf[FB + 120:FB * 2] = b'\x24' * (FRAME_ROWS * FRAME_COLS)

        f0 = extract_frame(bytes(buf), 0)
        self.assertEqual(f0.shape, (FRAME_ROWS, FRAME_COLS))
        self.assertEqual(f0.dtype, np.float32)
        self.assertTrue(np.all(f0 == 0x42))

        f1 = extract_frame(bytes(buf), 1)
        self.assertEqual(f1.shape, (FRAME_ROWS, FRAME_COLS))
        self.assertTrue(np.all(f1 == 0x24))

        frames = extract_frames(bytes(buf), n_frames=2)
        self.assertEqual(len(frames), 2)
        self.assertTrue(np.array_equal(frames[0], f0))
        self.assertTrue(np.array_equal(frames[1], f1))

    def test_extract_frame_truncated_buffer_raises(self):
        truncated = b'\x00' * (FB - 1)
        with self.assertRaises(ValueError):
            extract_frame(truncated, 0)

    def test_extract_frame_none_buffer_raises(self):
        with self.assertRaises(ValueError):
            extract_frame(None, 0)

    def test_find_frame_offset(self):
        self.assertEqual(find_frame_offset(b''), 0)
        # Buffer starting with Frame 1 magic
        buf_f1 = MAGIC_FRAME1 + b'\x00' * 100
        self.assertEqual(find_frame_offset(buf_f1), 0)

        # 256 bytes residual garbage prepended before Frame 1
        buf_shifted = b'\xaa' * 256 + MAGIC_FRAME1 + b'\x00' * FB
        self.assertEqual(find_frame_offset(buf_shifted), 256)

        # Truncated Frame 1: starts with Frame 2 header at offset 64
        magic_f2 = b'\x01\xfe\x01\x02\xb8\xfa\x11\x00'
        buf_f2 = b'\xbb' * 64 + magic_f2 + b'\x00' * FB
        self.assertEqual(find_frame_offset(buf_f2), 64)

    def test_extract_frames_alignment_with_shift(self):
        saved_raw_path = os.path.expanduser('~/.local/share/fp_00a6/ep82_00a6.bin')
        if not os.path.exists(saved_raw_path):
            self.skipTest('Saved frames not found at ~/.local/share/fp_00a6/')

        with open(saved_raw_path, 'rb') as f:
            raw = f.read()

        frames_orig = extract_frames(raw, n_frames=5)
        std_orig = finger_std(frames_orig)

        # Prepend 256 bytes of residual bytes (simulating frame 40 truncation)
        raw_shifted = b'\xfe' * 256 + raw
        frames_shifted = extract_frames(raw_shifted, n_frames=5)
        std_shifted = finger_std(frames_shifted)

        # Auto-alignment must produce identical frames and standard deviation
        self.assertAlmostEqual(std_orig, std_shifted, places=4)
        for i in range(5):
            self.assertTrue(np.array_equal(frames_orig[i], frames_shifted[i]))

    def test_compute_press(self):
        # compute_press averages frames[1:]
        f0 = np.zeros((FRAME_ROWS, FRAME_COLS), dtype=np.float32)
        f1 = np.full((FRAME_ROWS, FRAME_COLS), 10.0, dtype=np.float32)
        f2 = np.full((FRAME_ROWS, FRAME_COLS), 20.0, dtype=np.float32)
        f3 = np.full((FRAME_ROWS, FRAME_COLS), 30.0, dtype=np.float32)

        press = compute_press([f0, f1, f2, f3])
        self.assertEqual(press.shape, (FRAME_ROWS, FRAME_COLS))
        # (10 + 20 + 30) / 3 = 20.0
        self.assertTrue(np.allclose(press, 20.0))

    def test_subtract_bg(self):
        image = np.full((FRAME_ROWS, FRAME_COLS), 50.0, dtype=np.float32)
        bg = np.full((FRAME_ROWS, FRAME_COLS), 30.0, dtype=np.float32)
        diff = subtract_bg(image, bg)
        self.assertTrue(np.allclose(diff, 20.0))

    def test_finger_std(self):
        bg = np.zeros((FRAME_ROWS, FRAME_COLS), dtype=np.float32)
        # Background-only frames: uniform values -> low std
        bg_frames = [bg] + [np.full((FRAME_ROWS, FRAME_COLS), 5.0, dtype=np.float32) for _ in range(4)]
        self.assertAlmostEqual(finger_std(bg_frames, bg), 0.0)

        # Frame with variation inside PATCH region
        rng = np.random.RandomState(42)
        finger_frame = rng.normal(loc=128.0, scale=50.0, size=(FRAME_ROWS, FRAME_COLS)).astype(np.float32)
        finger_frames = [bg] + [finger_frame for _ in range(4)]
        s = finger_std(finger_frames, bg)
        self.assertGreater(s, MIN_FINGER_STD)

    def test_is_finger_present(self):
        rng = np.random.RandomState(42)
        bg = np.zeros((FRAME_ROWS, FRAME_COLS), dtype=np.float32)

        # Baseline empty sensor: spatial noise scale ~ 4.0 counts
        empty_frame = rng.normal(loc=128.0, scale=4.0, size=(FRAME_ROWS, FRAME_COLS)).astype(np.float32)
        empty_frames = [bg] + [empty_frame for _ in range(4)]
        self.assertFalse(is_finger_present(empty_frames, bg))
        self.assertFalse(is_finger_present(empty_frames, None))

        # Pressed finger: ridge variation scale ~ 50.0 counts
        finger_frame = rng.normal(loc=132.0, scale=50.0, size=(FRAME_ROWS, FRAME_COLS)).astype(np.float32)
        finger_frames = [bg] + [finger_frame for _ in range(4)]
        self.assertTrue(is_finger_present(finger_frames, bg))
        self.assertTrue(is_finger_present(finger_frames, None))

    def test_is_finger_present_bg_correlation_rejection(self):
        rng = np.random.RandomState(101)
        real_bg = rng.normal(loc=130.0, scale=30.0, size=(FRAME_ROWS, FRAME_COLS)).astype(np.float32)

        # Empty frame with noise that strongly correlates with real_bg (NCC > 0.95)
        empty_noisy = real_bg + rng.normal(loc=0.0, scale=3.0, size=(FRAME_ROWS, FRAME_COLS)).astype(np.float32)
        empty_frames = [empty_noisy for _ in range(5)]

        # Must be recognized as empty background
        self.assertFalse(is_finger_present(empty_frames, real_bg))


class TestWindsor00a6Matcher(unittest.TestCase):
    def setUp(self):
        self.matcher = NccMatcher(threshold=0.96)

    def test_matcher_interface(self):
        self.assertTrue(issubclass(NccMatcher, Matcher))

    def test_ncc_properties(self):
        rng = np.random.RandomState(123)
        a = rng.normal(loc=100.0, scale=20.0, size=(FRAME_ROWS, FRAME_COLS)).astype(np.float32)

        # Identity
        self.assertAlmostEqual(NccMatcher.ncc(a, a), 1.0, places=4)

        # Invariant to positive scale and translation
        b = a * 2.5 + 42.0
        self.assertAlmostEqual(NccMatcher.ncc(a, b), 1.0, places=4)

        # Inversion
        self.assertAlmostEqual(NccMatcher.ncc(a, -a), -1.0, places=4)

        # Constant array has 0 denominator -> returns 0.0
        const = np.full_like(a, 10.0)
        self.assertEqual(NccMatcher.ncc(const, a), 0.0)

        # Uncorrelated noise -> near 0.0
        noise = rng.normal(loc=100.0, scale=20.0, size=(FRAME_ROWS, FRAME_COLS)).astype(np.float32)
        self.assertLess(abs(NccMatcher.ncc(a, noise)), 0.1)

    def test_verify_match_and_rejection(self):
        rng = np.random.RandomState(999)
        bg = rng.normal(loc=50.0, scale=5.0, size=(FRAME_ROWS, FRAME_COLS)).astype(np.float32)

        # Synthetic fingerprint pattern
        finger_pattern = rng.normal(loc=100.0, scale=25.0, size=(FRAME_ROWS, FRAME_COLS)).astype(np.float32)
        enrolled_tmpl = finger_pattern + bg

        # Captured frames corresponding to the same finger with slight sensor noise
        captured_frames = [bg]
        for _ in range(4):
            noise = rng.normal(loc=0.0, scale=1.0, size=(FRAME_ROWS, FRAME_COLS)).astype(np.float32)
            captured_frames.append(finger_pattern + bg + noise)

        # Should match enrolled template
        matched, mf, mp = self.matcher.verify(captured_frames, [enrolled_tmpl], bg)
        self.assertTrue(matched)
        self.assertGreaterEqual(mf, 0.96)
        self.assertGreaterEqual(mp, 0.96)

        # Different finger pattern -> should reject
        diff_finger = rng.normal(loc=80.0, scale=20.0, size=(FRAME_ROWS, FRAME_COLS)).astype(np.float32)
        diff_frames = [bg] + [diff_finger + bg for _ in range(4)]
        matched, mf, mp = self.matcher.verify(diff_frames, [enrolled_tmpl], bg)
        self.assertFalse(matched)
        self.assertLess(mf, 0.96)

    def test_stage_consistency(self):
        rng = np.random.RandomState(456)
        press1 = rng.normal(loc=100.0, scale=20.0, size=(FRAME_ROWS, FRAME_COLS)).astype(np.float32)
        # Consistent press (very similar)
        press2 = press1 + rng.normal(loc=0.0, scale=0.5, size=(FRAME_ROWS, FRAME_COLS)).astype(np.float32)
        # Inconsistent press
        press3 = rng.normal(loc=100.0, scale=20.0, size=(FRAME_ROWS, FRAME_COLS)).astype(np.float32)

        sim_good = self.matcher.check_stage_consistency(press2, [press1])
        self.assertGreater(sim_good, 0.95)

        sim_bad = self.matcher.check_stage_consistency(press3, [press1])
        self.assertLess(sim_bad, 0.95)


class TestWindsor00a6SavedFramesIntegration(unittest.TestCase):
    """Test preprocess and matcher using real saved frames if present on system."""

    def test_saved_ep82_and_enrollment_matching(self):
        saved_tmpl_path = os.path.expanduser('~/.local/share/fp_00a6/enroll_00a6.npy')
        saved_raw_path = os.path.expanduser('~/.local/share/fp_00a6/ep82_00a6.bin')

        if not (os.path.exists(saved_tmpl_path) and os.path.exists(saved_raw_path)):
            self.skipTest('Saved frames not found at ~/.local/share/fp_00a6/')

        with open(saved_raw_path, 'rb') as f:
            raw = f.read()
        bg = extract_frame(raw, 0)
        tmpls = np.load(saved_tmpl_path)
        self.assertEqual(bg.shape, (FRAME_ROWS, FRAME_COLS))
        self.assertEqual(tmpls.shape[1:], (FRAME_ROWS, FRAME_COLS))

        matcher = NccMatcher(threshold=0.96)

        # Test 1: Authentic match against enrolled template
        # Simulating captured frames using the enrolled template with slight noise
        rng = np.random.RandomState(1)
        frames_match = [bg] + [tmpls[0] + rng.normal(0, 0.5, bg.shape).astype(np.float32) for _ in range(4)]
        matched, mf, mp = matcher.verify(frames_match, [t for t in tmpls], bg)
        self.assertTrue(matched)
        self.assertGreaterEqual(mf, 0.96)
        self.assertGreaterEqual(mp, 0.96)

        # Test 2: Background only (no finger) must NOT match enrolled template
        bg_frames = [extract_frame(raw, i) for i in range(5)]
        matched_bg, mf_bg, mp_bg = matcher.verify(bg_frames, [t for t in tmpls], bg)
        self.assertFalse(matched_bg)
        self.assertLess(mf_bg, 0.5)

        # Test 3: Finger presence detection on real saved frames
        # Real empty frames (no finger) -> is_finger_present must be False (noise ~ 4.3 counts)
        self.assertFalse(is_finger_present(bg_frames, bg))
        self.assertFalse(is_finger_present(bg_frames, None))
        self.assertLess(finger_std(bg_frames), MIN_FINGER_STD)

        # Real enrolled finger presses -> is_finger_present must be True (ridges ~ 23.5 counts)
        real_finger_frames = [bg] + [t for t in tmpls] + [tmpls[0]]
        self.assertTrue(is_finger_present(real_finger_frames, bg, threshold=20.0))
        self.assertGreater(finger_std(real_finger_frames), 20.0)


class TestWindsor00a6Store(unittest.TestCase):
    def test_safe_user(self):
        self.assertEqual(safe_user('alice'), 'alice')
        self.assertEqual(safe_user('user.name-123'), 'user_name-123')
        self.assertEqual(safe_user('../../root'), '______root')
        self.assertEqual(safe_user('foo;rm -rf /'), 'foo_rm_-rf__')

    def test_template_path(self):
        path = template_path('bob', 7, store_dir='/tmp/test_fp')
        self.assertEqual(path, '/tmp/test_fp/bob_7.npy')

    def test_save_and_load_templates_and_permissions(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            user = 'testuser'
            subtype = 3
            sample_data = np.ones((3, FRAME_ROWS, FRAME_COLS), dtype=np.float32)

            save_template(user, subtype, sample_data, store_dir=tmpdir)

            target_file = template_path(user, subtype, store_dir=tmpdir)
            self.assertTrue(os.path.exists(target_file))

            # Verify permissions: 0600 on file, 0700 on directory
            file_mode = stat.S_IMODE(os.stat(target_file).st_mode)
            dir_mode = stat.S_IMODE(os.stat(tmpdir).st_mode)
            self.assertEqual(file_mode, 0o600)
            self.assertEqual(dir_mode, 0o700)

            # Verify list_fingers
            fingers = list_fingers(user, store_dir=tmpdir)
            self.assertEqual(fingers, [3])

            # Save second finger (subtype 7)
            save_template(user, 7, sample_data, store_dir=tmpdir)
            self.assertEqual(sorted(list_fingers(user, store_dir=tmpdir)), [3, 7])

            # Verify load_templates
            loaded = load_templates(user, store_dir=tmpdir)
            self.assertEqual(len(loaded), 6)
            self.assertTrue(np.allclose(loaded[0], 1.0))

            # Verify delete single finger
            delete(user, subtype=3, store_dir=tmpdir)
            self.assertEqual(list_fingers(user, store_dir=tmpdir), [7])
            self.assertFalse(os.path.exists(target_file))
            self.assertTrue(os.path.exists(template_path(user, 7, store_dir=tmpdir)))

            # Verify delete all fingers for user
            delete(user, store_dir=tmpdir)
            self.assertEqual(list_fingers(user, store_dir=tmpdir), [])
            self.assertFalse(os.path.exists(template_path(user, 7, store_dir=tmpdir)))


class TestWindsor00a6Capture(unittest.TestCase):
    from unittest.mock import patch, MagicMock

    @patch('validitysensor.windsor_00a6.capture.usb')
    @patch('validitysensor.windsor_00a6.capture.sensor')
    @patch('validitysensor.windsor_00a6.capture.tls')
    def test_capture_frames_read_82_none_returns_none(self, mock_tls, mock_sensor, mock_usb):
        from validitysensor.windsor_00a6.capture import capture_frames
        from validitysensor import timeslot as prg
        mock_sensor.calib_data = b'calibrated'
        # Return a dummy command 0x02 with valid header and chunk 0x30
        c30_dummy = b'\x00' * (244 + 28 * 448)
        mock_sensor.build_cmd_02.return_value = b'\x02\x78\x00\x00\x00' + prg.merge_chunks([(0x30, c30_dummy)])
        mock_usb.read_82.return_value = None

        frames = capture_frames(5)
        self.assertIsNone(frames)

    @patch('validitysensor.windsor_00a6.capture.capture_frames')
    def test_wait_finger_lift_success(self, mock_capture):
        from validitysensor.windsor_00a6.capture import wait_finger_lift
        empty_frame = np.full((FRAME_ROWS, FRAME_COLS), 128.0, dtype=np.float32)
        mock_capture.return_value = [empty_frame for _ in range(5)]
        self.assertTrue(wait_finger_lift(timeout=1.0))

    @patch('validitysensor.windsor_00a6.capture.capture_frames')
    def test_wait_finger_lift_timeout_when_held(self, mock_capture):
        from validitysensor.windsor_00a6.capture import wait_finger_lift
        rng = np.random.RandomState(42)
        finger_frame = rng.normal(loc=132.0, scale=50.0, size=(FRAME_ROWS, FRAME_COLS)).astype(np.float32)
        mock_capture.return_value = [finger_frame for _ in range(5)]
        self.assertFalse(wait_finger_lift(timeout=0.2))

    @patch('validitysensor.windsor_00a6.capture.load_bg')
    @patch('validitysensor.windsor_00a6.capture.capture_frames')
    def test_capture_with_finger_detects_touch(self, mock_capture, mock_load_bg):
        from validitysensor.windsor_00a6.capture import capture_with_finger
        bg = np.zeros((FRAME_ROWS, FRAME_COLS), dtype=np.float32)
        mock_load_bg.return_value = bg
        rng = np.random.RandomState(42)
        finger_frame = rng.normal(loc=132.0, scale=50.0, size=(FRAME_ROWS, FRAME_COLS)).astype(np.float32)
        mock_capture.return_value = [finger_frame for _ in range(5)]

        frames, returned_bg = capture_with_finger(timeout=1.0)
        self.assertIsNotNone(frames)
        self.assertEqual(len(frames), 5)
        self.assertTrue(np.array_equal(returned_bg, bg))

    @patch('validitysensor.windsor_00a6.capture.load_bg')
    @patch('validitysensor.windsor_00a6.capture.capture_frames')
    def test_capture_with_finger_timeout_when_empty(self, mock_capture, mock_load_bg):
        from validitysensor.windsor_00a6.capture import capture_with_finger
        bg = np.zeros((FRAME_ROWS, FRAME_COLS), dtype=np.float32)
        mock_load_bg.return_value = bg
        empty_frame = np.full((FRAME_ROWS, FRAME_COLS), 128.0, dtype=np.float32)
        mock_capture.return_value = [empty_frame for _ in range(5)]

        frames, returned_bg = capture_with_finger(timeout=0.2)
        self.assertIsNone(frames)
        self.assertTrue(np.array_equal(returned_bg, bg))


class TestWindsor00a6Enroll(unittest.TestCase):
    from unittest.mock import patch

    @patch('validitysensor.windsor_00a6.save_template')
    @patch('validitysensor.windsor_00a6.wait_finger_lift')
    @patch('validitysensor.windsor_00a6.capture_with_finger')
    def test_enroll_requires_finger_lift_between_stages(self, mock_capture, mock_lift, mock_save):
        from validitysensor.windsor_00a6 import enroll
        bg = np.zeros((FRAME_ROWS, FRAME_COLS), dtype=np.float32)
        frame = np.full((FRAME_ROWS, FRAME_COLS), 100.0, dtype=np.float32)
        mock_capture.return_value = ([frame for _ in range(5)], bg)
        # Finger is not lifted after stage 1
        mock_lift.return_value = False

        cb = unittest.mock.MagicMock()
        with self.assertRaises(TimeoutError):
            enroll('testuser', 1, cb, stages=2)
        mock_save.assert_not_called()

    @patch('validitysensor.windsor_00a6.save_template')
    @patch('validitysensor.windsor_00a6.wait_finger_lift')
    @patch('validitysensor.windsor_00a6.capture_with_finger')
    def test_enroll_retries_on_inconsistent_stage(self, mock_capture, mock_lift, mock_save):
        from validitysensor.windsor_00a6 import enroll
        rng = np.random.RandomState(123)
        bg = np.zeros((FRAME_ROWS, FRAME_COLS), dtype=np.float32)
        f1 = rng.normal(loc=100.0, scale=20.0, size=(FRAME_ROWS, FRAME_COLS)).astype(np.float32)
        # Inconsistent noise frame for stage 2 attempt 1
        f_bad = rng.normal(loc=100.0, scale=20.0, size=(FRAME_ROWS, FRAME_COLS)).astype(np.float32)
        # Consistent frame for stage 2 attempt 2
        f2 = f1 + rng.normal(0, 0.5, f1.shape).astype(np.float32)

        mock_capture.side_effect = [
            ([f1] * 5, bg),
            ([f_bad] * 5, bg),
            ([f2] * 5, bg),
        ]
        mock_lift.return_value = True

        status_reports = []
        def update_cb(r, e):
            status_reports.append(e)

        enroll('testuser', 1, update_cb, stages=2)
        # First call was None (stage 1 passed), second was Exception (inconsistent), third was None (stage 2 passed)
        self.assertEqual(len(status_reports), 3)
        self.assertIsNone(status_reports[0])
        self.assertIsNotNone(status_reports[1])
        self.assertIsNone(status_reports[2])
        mock_save.assert_called_once()

    def test_usb_flush_82(self):
        from validitysensor.usb import Usb
        u = Usb()
        # When dev is None, flush_82 is a no-op
        u.dev = None
        u.flush_82()

        # Mock dev reading bytes then timing out / returning empty
        mock_dev = unittest.mock.MagicMock()
        mock_dev.read.side_effect = [b'residual_data', b'']
        u.dev = mock_dev
        u.flush_82()
        self.assertEqual(mock_dev.read.call_count, 2)

    def test_save_and_load_bg(self):
        from validitysensor.windsor_00a6.store import save_bg, load_bg
        bg_data = np.full((FRAME_ROWS, FRAME_COLS), 127.0, dtype=np.float32)
        with tempfile.NamedTemporaryFile(delete=False) as f:
            tmp_path = f.name
        try:
            save_bg(bg_data, tmp_path)
            loaded = load_bg(tmp_path)
            self.assertEqual(loaded.shape, (FRAME_ROWS, FRAME_COLS))
            self.assertTrue(np.allclose(loaded, 127.0))
        finally:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)

    @patch('validitysensor.windsor_00a6.capture_frames')
    @patch('validitysensor.windsor_00a6.save_bg')
    def test_calibrate(self, mock_save_bg, mock_capture):
        from validitysensor.windsor_00a6 import calibrate
        frame = np.full((FRAME_ROWS, FRAME_COLS), 128.0, dtype=np.float32)
        mock_capture.return_value = [frame for _ in range(5)]
        bg = calibrate(force=True)
        self.assertEqual(bg.shape, (FRAME_ROWS, FRAME_COLS))
        mock_save_bg.assert_called_once()

    @patch('validitysensor.windsor_00a6.capture_frames')
    @patch('validitysensor.windsor_00a6.save_bg')
    def test_calibrate_aborts_when_finger_present(self, mock_save_bg, mock_capture):
        from validitysensor.windsor_00a6 import calibrate
        rng = np.random.RandomState(42)
        finger_frame = rng.normal(loc=132.0, scale=50.0, size=(FRAME_ROWS, FRAME_COLS)).astype(np.float32)
        mock_capture.return_value = [finger_frame for _ in range(5)]
        calibrate(force=True)
        mock_save_bg.assert_not_called()

    def test_load_bg_rejects_corrupted_finger_press(self):
        from validitysensor.windsor_00a6.store import save_bg, load_bg
        rng = np.random.RandomState(42)
        corrupted_bg = rng.normal(loc=134.0, scale=35.0, size=(FRAME_ROWS, FRAME_COLS)).astype(np.float32)
        with tempfile.NamedTemporaryFile(delete=False) as f:
            tmp_path = f.name
        try:
            save_bg(corrupted_bg, tmp_path)
            with self.assertRaises(ValueError):
                load_bg(tmp_path)
        finally:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)

    def test_stage_consistency_accepts_natural_shift(self):
        matcher = NccMatcher()
        rng = np.random.RandomState(789)
        press1 = rng.normal(loc=100.0, scale=20.0, size=(FRAME_ROWS, FRAME_COLS)).astype(np.float32)
        press2_shifted = np.roll(press1, (20, 10), axis=(0, 1))
        sim = matcher.check_stage_consistency(press2_shifted, [press1])
        self.assertGreaterEqual(sim, matcher.stage_min_sim)


if __name__ == '__main__':
    unittest.main()
