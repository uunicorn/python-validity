import logging
import os
import re
import numpy as np

from .preprocess import FB, FRAME_ROWS, FRAME_COLS, PATCH, MIN_FINGER_STD

STORE_DIR = '/var/lib/python-validity/fp_00a6'
BG_PATH = os.path.join(STORE_DIR, 'bg.bin')
FALLBACK_BG_PATHS = [
    BG_PATH,
    os.path.expanduser('~/.local/share/fp_00a6/ep82_00a6.bin'),
]


def safe_user(user: str) -> str:
    """Sanitize user string to prevent path traversal or invalid characters."""
    return re.sub(r'[^A-Za-z0-9_-]', '_', user)


def template_path(user: str, subtype: int, store_dir: str = STORE_DIR) -> str:
    """Return path to user's enrolled template for a given finger subtype."""
    return os.path.join(store_dir, '%s_%d.npy' % (safe_user(user), subtype))


def save_template(user: str, subtype: int, arr: np.ndarray, store_dir: str = STORE_DIR):
    """
    Save template array to root-owned 0600 file atomically.
    The containing directory is ensured to have 0700 permissions.
    """
    os.makedirs(store_dir, mode=0o700, exist_ok=True)
    try:
        os.chmod(store_dir, 0o700)
    except OSError:
        pass

    path = template_path(user, subtype, store_dir)
    tmp = path + '.tmp'

    # Open with O_CREAT | O_WRONLY | O_TRUNC and strict 0600 permissions
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'wb') as f:
        np.save(f, arr)
    os.replace(tmp, path)

    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def list_fingers(user: str, store_dir: str = STORE_DIR) -> list:
    """List integer subtypes of enrolled fingers for a given user."""
    if not os.path.isdir(store_dir):
        return []
    prefix = safe_user(user) + '_'
    out = []
    for name in os.listdir(store_dir):
        if name.startswith(prefix) and name.endswith('.npy'):
            sub_str = name[len(prefix):-4]
            if sub_str.isdigit():
                out.append(int(sub_str))
    return sorted(out)


def load_templates(user: str, subtype: int = None, store_dir: str = STORE_DIR) -> list:
    """
    Load enrolled template array(s) for a user.
    If subtype is provided, only loads that finger's template.
    Returns a flat list of 2D template arrays.
    """
    if subtype is not None:
        path = template_path(user, subtype, store_dir)
        if not os.path.exists(path):
            return []
        arr = np.load(path)
        return [arr] if arr.ndim == 2 else [arr[i] for i in range(len(arr))]

    subtypes = list_fingers(user, store_dir)
    tmpls = []
    for st in subtypes:
        path = template_path(user, st, store_dir)
        arr = np.load(path)
        if arr.ndim == 2:
            tmpls.append(arr)
        else:
            tmpls.extend([arr[i] for i in range(len(arr))])
    return tmpls


def delete(user: str, subtype: int = None, store_dir: str = STORE_DIR):
    """Delete enrolled template file(s) for a given user."""
    if subtype is not None:
        path = template_path(user, subtype, store_dir)
        if os.path.exists(path):
            os.remove(path)
        return

    for st in list_fingers(user, store_dir):
        path = template_path(user, st, store_dir)
        if os.path.exists(path):
            os.remove(path)


def save_bg(bg: np.ndarray, bg_path: str = BG_PATH):
    """Save background baseline array to disk atomically with 0600 permissions."""
    os.makedirs(os.path.dirname(bg_path), mode=0o700, exist_ok=True)
    tmp = bg_path + '.tmp'
    header = np.zeros((1, FRAME_COLS), dtype=np.uint8)
    full_arr = np.vstack([header, np.clip(bg, 0, 255).astype(np.uint8)])
    with open(tmp, 'wb') as f:
        f.write(full_arr.tobytes())
    os.replace(tmp, bg_path)
    try:
        os.chmod(bg_path, 0o600)
    except OSError:
        pass


def load_bg(bg_path: str = None) -> np.ndarray:
    """
    Load sensor background frame from disk.
    Checks specified path, then default store directory, then candidate fallbacks.
    Rejects corrupted background files (e.g. accidental finger presses with patch std > 12.0).
    """
    if bg_path is not None:
        target = bg_path
        if not os.path.exists(target):
            raise FileNotFoundError('Background file not found at %s' % target)
        candidates = [target]
    else:
        candidates = [p for p in FALLBACK_BG_PATHS if os.path.exists(p)]
        if not candidates:
            raise FileNotFoundError('Background file not found in candidates: %s' % FALLBACK_BG_PATHS)

    for target in candidates:
        try:
            with open(target, 'rb') as f:
                raw = f.read()
        except OSError:
            continue

        if len(raw) < FB:
            if bg_path is not None:
                raise ValueError('Background file %s is smaller than minimum frame buffer %d bytes' % (target, FB))
            continue

        bg = np.frombuffer(raw[120:FB], dtype=np.uint8).reshape(FRAME_ROWS, FRAME_COLS).astype(np.float32)
        if bg[PATCH].std() > MIN_FINGER_STD:
            logging.warning('Background at %s appears to be a finger press (patch std=%.2f > %.1f), rejecting',
                            target, float(bg[PATCH].std()), MIN_FINGER_STD)
            if bg_path is not None:
                raise ValueError('Background at %s has patch std %.2f > %.1f (contains finger ridges)' %
                                 (target, float(bg[PATCH].std()), MIN_FINGER_STD))
            continue
        return bg

    raise FileNotFoundError('No valid background baseline found in candidates: %s' % candidates)
