from abc import ABC, abstractmethod
import numpy as np

from .preprocess import PATCH, compute_press

DEFAULT_THRESH = 0.38
DEFAULT_STAGE_MIN_SIM = 0.35


class Matcher(ABC):
    """Abstract base class for fingerprint sample matching."""

    @abstractmethod
    def score(self, sample: np.ndarray, template: np.ndarray) -> float:
        """Compute matching similarity score between a sample and a template."""
        pass

    @abstractmethod
    def verify(self, frames: list, templates: list, bg: np.ndarray) -> tuple:
        """
        Verify captured frames against enrolled templates.
        Returns:
            (matched: bool, mean_full_score: float, mean_patch_score: float)
        """
        pass


class NccMatcher(Matcher):
    """Normalized Cross Correlation (NCC) matcher with 2D translation alignment."""

    def __init__(self, threshold: float = DEFAULT_THRESH,
                 patch_slice=PATCH,
                 stage_min_sim: float = DEFAULT_STAGE_MIN_SIM):
        self.threshold = threshold
        self.patch_slice = patch_slice
        self.stage_min_sim = stage_min_sim

    @staticmethod
    def ncc(a: np.ndarray, b: np.ndarray) -> float:
        """Compute Normalized Cross Correlation between two 2D arrays."""
        a0 = a - a.mean()
        b0 = b - b.mean()
        d = np.linalg.norm(a0) * np.linalg.norm(b0)
        return float((a0 * b0).sum() / d) if d else 0.0

    def score(self, sample: np.ndarray, template: np.ndarray) -> float:
        """Compute NCC score between two image matrices."""
        return self.ncc(sample, template)

    def aligned_ncc(self, a: np.ndarray, b: np.ndarray, max_y: int = 28, max_x: int = 18, step: int = 2) -> float:
        """Compute best NCC under small 2D translations without circular wrap-around artifacts."""
        best = self.ncc(a[self.patch_slice], b[self.patch_slice])
        h, w = a.shape
        for dy in range(-max_y, max_y + 1, step):
            for dx in range(-max_x, max_x + 1, step):
                if dy == 0 and dx == 0:
                    continue
                a_y1, a_y2 = max(0, -dy), min(h, h - dy)
                a_x1, a_x2 = max(0, -dx), min(w, w - dx)
                b_y1, b_y2 = max(0, dy), min(h, h + dy)
                b_x1, b_x2 = max(0, dx), min(w, w + dx)
                sub_a = a[a_y1:a_y2, a_x1:a_x2]
                sub_b = b[b_y1:b_y2, b_x1:b_x2]
                s = self.ncc(sub_a, sub_b)
                if s > best:
                    best = s
        return best

    def verify(self, frames: list, templates: list, bg: np.ndarray) -> tuple:
        """
        Verify captured frames against enrolled templates using translation-aligned NCC.
        """
        if not templates:
            return False, 0.0, 0.0

        tsub = [t - bg for t in templates]
        p_sub = compute_press(frames) - bg

        best_patch = max(self.aligned_ncc(p_sub, t) for t in tsub)
        best_full = max(self.ncc(p_sub, t) for t in tsub)

        for f in frames[1:]:
            fs = f - bg
            score = max(self.aligned_ncc(fs, t) for t in tsub)
            if score > best_patch:
                best_patch = score

        score = max(best_patch, best_full)
        matched = (score >= self.threshold)
        return matched, best_full, best_patch

    def check_stage_consistency(self, press_sub: np.ndarray, enrolled_sub: list) -> float:
        """Check similarity between new press and previous enrollment stages."""
        if not enrolled_sub:
            return 1.0
        return max(self.aligned_ncc(press_sub, prev) for prev in enrolled_sub)
