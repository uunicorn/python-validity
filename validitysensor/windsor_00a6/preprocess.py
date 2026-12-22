import re
import numpy as np

# Frame buffer constants
FB = 120 * 224
FRAME_ROWS = 223
FRAME_COLS = 120

# Active sensor area for finger detection and patch-based cross correlation
PATCH = (slice(40, 180), slice(20, 100))

# Minimum standard deviation in the patch region to consider a finger present.
# Empty sensor FPN floor is ~18.7 to 23.6 counts; finger ridges produce ~36.0 to 58.0 counts.
MIN_FINGER_STD = 28.0


def ncc(a: np.ndarray, b: np.ndarray) -> float:
    """Compute normalized cross-correlation between two 2D arrays."""
    a0 = a - a.mean()
    b0 = b - b.mean()
    d = np.linalg.norm(a0) * np.linalg.norm(b0)
    return float((a0 * b0).sum() / d) if d else 0.0

MAGIC_FRAME1 = b'\x01\xfe\x01\x01\xb8\xfa\x11\x00'
FRAME_HEADER_RE = re.compile(rb'\x01\xfe\x01.\xb8\xfa\x11\x00', re.DOTALL)


def find_frame_offset(buf: bytes) -> int:
    """Find byte offset of the first valid frame start in raw endpoint 0x82 buffer."""
    if not buf:
        return 0
    if buf.startswith(MAGIC_FRAME1):
        return 0
    m = FRAME_HEADER_RE.search(buf)
    if m and m.start() <= len(buf) - FB:
        return m.start()
    return 0


def extract_frame(buf: bytes, index: int = 0) -> np.ndarray:
    """Extract a single 223x120 frame from raw endpoint 0x82 bytes at given index."""
    if buf is None:
        raise ValueError('Buffer is None')
    pos = find_frame_offset(buf)
    offset = pos + index * FB + 120
    end = pos + (index + 1) * FB
    if len(buf) < end:
        raise ValueError('Buffer length %d is insufficient for frame %d (need %d)' % (len(buf), index, end))
    return np.frombuffer(buf[offset:end], dtype=np.uint8).reshape(FRAME_ROWS, FRAME_COLS).astype(np.float32)


def extract_frames(buf: bytes, n_frames: int = 5) -> list:
    """Extract the first n_frames from raw endpoint 0x82 byte buffer."""
    if buf is None:
        raise ValueError('Buffer is None')
    pos = find_frame_offset(buf)
    frames = []
    for i in range(n_frames):
        offset = pos + i * FB + 120
        end = pos + (i + 1) * FB
        if len(buf) < end:
            break
        frames.append(np.frombuffer(buf[offset:end], dtype=np.uint8).reshape(FRAME_ROWS, FRAME_COLS).astype(np.float32))
    if len(frames) < n_frames:
        raise ValueError('Buffer length %d is insufficient for %d frames' % (len(buf), n_frames))
    return frames


def compute_press(frames: list) -> np.ndarray:
    """Compute mean frame for a finger press, averaging frames from index 1 onwards."""
    if len(frames) < 2:
        if len(frames) == 1:
            return frames[0].astype(np.float32)
        raise ValueError('At least one frame required to compute press')
    return np.mean(frames[1:], axis=0).astype(np.float32)


def subtract_bg(image: np.ndarray, bg: np.ndarray) -> np.ndarray:
    """Subtract background frame from image."""
    return (image - bg).astype(np.float32)


def finger_std(frames: list, bg: np.ndarray = None) -> float:
    """
    Calculate the standard deviation of the average frame in the patch region.
    If bg is provided, calculates on the background-subtracted press.
    If bg is None, calculates directly on the raw press (immune to bg file issues).
    """
    avg = compute_press(frames)
    if bg is not None:
        avg = avg - bg
    return float(avg[PATCH].std())


def is_finger_present(frames: list, bg: np.ndarray = None, threshold: float = MIN_FINGER_STD) -> bool:
    """
    Return True if a finger press is present on the sensor.
    - If baseline bg is available: verifies the frame deviates from the empty background
      (NCC < 0.88; empty sensor has NCC > 0.95 with bg).
    - Verifies patch standard deviation exceeds threshold (finger ridge contrast >= 12.0).
      Patch std is evaluated directly on raw frames (independent of bg) to avoid FPN/drift inflation.
    """
    press = compute_press(frames)
    if bg is not None and bg.std() > 1.0:
        if ncc(press, bg) >= 0.88:
            return False
    return finger_std(frames, None) >= threshold

