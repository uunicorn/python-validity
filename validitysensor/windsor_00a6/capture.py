import json
import logging
import os
import struct
import time

from validitysensor.sensor import sensor, CaptureMode
from validitysensor.tls import tls
from validitysensor.usb import usb
from validitysensor import timeslot as prg

from .preprocess import (
    extract_frames,
    compute_press,
    PATCH,
    FRAME_ROWS,
    FRAME_COLS,
    finger_std,
    is_finger_present,
    MIN_FINGER_STD,
)
from .store import load_bg

STATUS_FILE = '/dev/shm/validity_sensor_status.json'
FRAME_FILE = '/dev/shm/validity_sensor_frame.pgm'


def update_sensor_status(std_val: float, is_touch: bool, state: str, frame=None):
    """Write live sensor detection metrics and raw frame to /dev/shm for UI monitors."""
    try:
        data = {
            'timestamp': time.time(),
            'finger_std': round(float(std_val), 2),
            'is_touch': bool(is_touch),
            'threshold': float(MIN_FINGER_STD),
            'state': str(state),
        }
        if frame is not None:
            data['mean'] = round(float(frame.mean()), 1)
            data['min'] = int(frame.min())
            data['max'] = int(frame.max())

        with open(STATUS_FILE, 'w') as f:
            json.dump(data, f)
        try:
            os.chmod(STATUS_FILE, 0o666)
        except OSError:
            pass

        if frame is not None:
            import numpy as np
            u8 = np.clip(frame, 0, 255).astype(np.uint8)
            hdr = f"P5 {FRAME_COLS} {FRAME_ROWS} 255\n".encode()
            with open(FRAME_FILE, 'wb') as f:
                f.write(hdr + u8.tobytes())
            try:
                os.chmod(FRAME_FILE, 0o666)
            except OSError:
                pass
    except Exception:
        pass


def clear_sensor_status():
    """Reset live sensor status to IDLE."""
    update_sensor_status(0.0, False, 'IDLE')


class Cancelled(Exception):
    """Raised when an operation is cancelled by the user or DBus service."""
    pass


def capture_frames(n_frames: int = 5) -> list:
    """
    Perform a two-part 0x30 capture command to prevent the 12,223-byte firmware reset quirk.
    Timeslot slices 0..14 and 14..28 are sent in sequence via tls.app().
    """
    usb.flush_82()

    if not getattr(sensor, 'calib_data', None):
        sensor.calibrate()

    raw = sensor.build_cmd_02(CaptureMode.IDENTIFY)
    hdr = raw[:5]
    base = [c for c in prg.split_chunks(raw[5:]) if c[0] not in (0x0, 0x30)]
    c30 = dict(prg.split_chunks(raw[5:]))[0x30]

    for sl_start, sl_end in ((0, 14), (14, 28)):
        n_sl = sl_end - sl_start
        hdr_entries = c30[4:20] + c30[20 + sl_start * 8:20 + sl_end * 8]
        sub_c30 = (struct.pack('<L', 2 + n_sl) + hdr_entries +
                   c30[244 + sl_start * 448:244 + sl_end * 448])
        tls.app(hdr + prg.merge_chunks(base + [(0x30, sub_c30)]))

    buf = usb.read_82()
    if buf is None:
        logging.warning('00a6 read_82 returned None (timeout or error)')
        return None
    try:
        return extract_frames(buf, n_frames=n_frames)
    except Exception as e:
        logging.warning('00a6 frame extraction failed: %s', e)
        return None


def capture_with_finger(timeout: float = 30.0, cancel_event=None) -> tuple:
    """
    Poll the sensor until a physical finger touch is confirmed via capacitive
    ridge standard deviation, then return the scan frames and background.
    """
    bg = load_bg()
    deadline = time.time() + timeout
    while time.time() < deadline:
        if cancel_event is not None and cancel_event.is_set():
            clear_sensor_status()
            raise Cancelled()

        frames = capture_frames(5)
        if frames is None:
            time.sleep(0.1)
            continue

        s = finger_std(frames, None)
        press = compute_press(frames)
        touch = is_finger_present(frames, bg)
        update_sensor_status(s, touch, 'TOUCH_DETECTED' if touch else 'WAITING_TOUCH', frame=press)
        logging.info('00a6 finger_std=%.2f', s)
        if touch:
            return frames, bg
        time.sleep(0.1)
    clear_sensor_status()
    return None, bg


def wait_finger_lift(timeout: float = 30.0, cancel_event=None, bg=None) -> bool:
    """
    Wait for finger to be physically lifted from the sensor.
    """
    bg = bg if bg is not None else load_bg()
    deadline = time.time() + timeout
    while time.time() < deadline:
        if cancel_event is not None and cancel_event.is_set():
            clear_sensor_status()
            raise Cancelled()

        frames = capture_frames(5)
        if frames is None:
            time.sleep(0.1)
            continue
        s = finger_std(frames, None)
        press = compute_press(frames)
        touch = is_finger_present(frames, bg)
        update_sensor_status(s, touch, 'WAITING_LIFT' if touch else 'LIFT_CONFIRMED', frame=press)
        logging.info('00a6 wait_finger_lift finger_std=%.2f', s)
        if not touch:
            return True
        time.sleep(0.1)
    clear_sensor_status()
    return False
