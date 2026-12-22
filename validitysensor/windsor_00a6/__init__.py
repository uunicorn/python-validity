"""
Synaptics 138a:00a6 (Windsor / 57L0) driver module for python-validity.
Handles flashless device enrollment, verification, and two-part 0x30 capture quirk.
"""
import logging
import threading
import numpy as np

from validitysensor.usb import usb

from .preprocess import compute_press, finger_std, is_finger_present, MIN_FINGER_STD
from .matcher import Matcher, NccMatcher
from .store import save_template, load_templates, list_fingers, delete, load_bg, save_bg
from .capture import (
    capture_frames,
    capture_with_finger,
    wait_finger_lift,
    Cancelled,
    clear_sensor_status,
)

__all__ = [
    'is_00a6',
    'enroll',
    'verify',
    'cancel',
    'list_fingers',
    'delete',
    'calibrate',
    'save_bg',
    'load_bg',
    'finger_std',
    'is_finger_present',
    'MIN_FINGER_STD',
    'Cancelled',
    'Matcher',
    'NccMatcher',
]

DEFAULT_STAGES = 5
DEFAULT_VERIFY_TIMEOUT = 15.0

_op_lock = threading.Lock()
_cancel_event = threading.Event()
_default_matcher = NccMatcher()


def is_00a6() -> bool:
    """Return True if the connected USB device is 138a:00a6."""
    try:
        d = usb.usb_dev()
        return d is not None and d.idVendor == 0x138a and d.idProduct == 0x00a6
    except Exception:
        return False


def cancel():
    """Trigger cancellation of in-flight capture or verification loop."""
    _cancel_event.set()


def calibrate(force: bool = False) -> np.ndarray:
    """
    Calibrate sensor background baseline from the idle sensor.
    Saves baseline to /var/lib/python-validity/fp_00a6/bg.bin.
    """
    from .store import BG_PATH
    import os
    if not force and os.path.exists(BG_PATH):
        try:
            return load_bg(BG_PATH)
        except Exception:
            pass

    logging.info('00a6 calibrating sensor baseline...')
    frames = capture_frames(5)
    if frames is None:
        logging.warning('00a6 calibration failed: no frames received')
        return load_bg()

    if is_finger_present(frames, None):
        logging.warning('00a6 calibration aborted: finger detected on sensor, keeping existing baseline')
        return load_bg()

    bg = np.mean(frames[1:], axis=0).astype(np.float32)
    save_bg(bg)
    logging.info('00a6 background calibrated and saved to %s (mean=%.1f, std=%.2f)',
                 BG_PATH, float(bg.mean()), float(bg.std()))
    return bg


def enroll(user: str, subtype: int, update_cb, stages: int = DEFAULT_STAGES, matcher: Matcher = None):
    """
    Enroll a new finger for the specified user.
    Executes multiple capture stages, checks consistency across presses, and saves templates to disk.
    """
    _cancel_event.clear()
    matcher = matcher or _default_matcher

    if not _op_lock.acquire(timeout=2.0):
        # In-flight operation is still running; signal cancel and wait
        _cancel_event.set()
        if not _op_lock.acquire(timeout=4.0):
            raise TimeoutError('Sensor is busy with a previous operation')
        _cancel_event.clear()

    try:
        imgs = []
        while len(imgs) < stages:
            frames, bg = capture_with_finger(timeout=30.0, cancel_event=_cancel_event)
            if frames is None:
                raise TimeoutError('Enrollment timed out waiting for finger press')

            press = compute_press(frames)
            if imgs:
                sim = matcher.check_stage_consistency(press - bg, [i - bg for i in imgs])
                logging.info('00a6 enroll stage %d/%d similarity: %.3f', len(imgs) + 1, stages, sim)
                min_sim = getattr(matcher, 'stage_min_sim', 0.35)
                if sim < min_sim:
                    logging.warning('00a6 enroll stage %d/%d rejected: similarity %.3f < %.2f',
                                    len(imgs) + 1, stages, sim, min_sim)
                    update_cb(None, Exception('Finger inconsistent with previous stage'))
                    wait_finger_lift(timeout=15.0, cancel_event=_cancel_event)
                    continue

            imgs.append(press)
            update_cb(None, None)

            # Wait for finger lift before next stage (only if more stages remaining)
            if len(imgs) < stages:
                if not wait_finger_lift(timeout=30.0, cancel_event=_cancel_event, bg=bg):
                    raise TimeoutError('Finger was not lifted between enrollment stages')

        save_template(user, subtype, np.stack(imgs))
    finally:
        clear_sensor_status()
        _op_lock.release()


def verify(user: str, update_cb=None, timeout: float = DEFAULT_VERIFY_TIMEOUT, matcher: Matcher = None) -> bool:
    """
    Verify current user against enrolled templates.
    Returns True if matched, False otherwise.
    """
    _cancel_event.clear()
    matcher = matcher or _default_matcher

    if not _op_lock.acquire(timeout=2.0):
        _cancel_event.set()
        if not _op_lock.acquire(timeout=4.0):
            raise TimeoutError('Sensor is busy with a previous operation')
        _cancel_event.clear()

    try:
        tmpls = load_templates(user)
        if not tmpls:
            raise FileNotFoundError('No enrolled prints found for user %s' % user)

        frames, bg = capture_with_finger(timeout=timeout, cancel_event=_cancel_event)
        if frames is None:
            if update_cb:
                update_cb(Exception('Verification timed out'))
            return False

        matched, mf, mp = matcher.verify(frames, tmpls, bg)
        logging.info('00a6 verify: full=%.4f patch=%.4f thresh=%.2f -> match=%s',
                     mf, mp, getattr(matcher, 'threshold', 0.38), matched)
        return matched
    finally:
        clear_sensor_status()
        _op_lock.release()
