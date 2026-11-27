"""Detects and masks PII spans and pixel bounding rectangles in OCR payloads."""
import re
from dataclasses import dataclass
from typing import Dict, List, Optional, Pattern, Tuple


def luhn_valid(digits: str) -> bool:
    """Validates a numeric string using the Luhn mod-10 checksum."""
    nums = [int(ch) for ch in digits if ch.isdigit()]
    if not (13 <= len(nums) <= 19):
        return False
    total = 0
    reverse_digits = nums[::-1]
    for idx, val in enumerate(reverse_digits):
        if idx % 2 == 1:
            val *= 2
            if val > 9:
                val -= 9
        total += val
    return total % 10 == 0


@dataclass
class OCRBox:
    box_id: str
    text: str
    x: int
    y: int
    width: int
    height: int
    confidence: float = 1.0

    def __post_init__(self) -> None:
        if not self.box_id:
            raise ValueError("box_id is required")
        if self.width <= 0 or self.height <= 0:
            raise ValueError("OCRBox width and height must be positive")
        if not (0.0 <= self.confidence <= 1.0):
            raise ValueError("confidence must be in [0.0, 1.0]")


@dataclass
class MaskRect:
    box_id: str
    pii_type: str
    x: int
    y: int
    width: int
    height: int


@dataclass
class PIIMatch:
    box_id: str
    pii_type: str
    start: int
    end: int
    mask_rect: MaskRect


@dataclass
class RedactionResult:
    sanitized_boxes: List[OCRBox]
    matches: List[PIIMatch]
    mask_rects: List[MaskRect]
    counts_by_type: Dict[str, int]
    total_redactions: int


DEFAULT_PATTERNS: List[Tuple[str, Pattern[str]]] = [
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    ("API_KEY", re.compile(r"\b(?:sk-[A-Za-z0-9_-]{16,}|AIza[0-9A-Za-z_-]{20,}|ghp_[A-Za-z0-9]{20,})\b")),
    ("EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("SSN", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("IPV4", re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b")),
    ("PHONE", re.compile(r"(?<!\d)(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}(?!\d)")),
]

CARD_CANDIDATE_RE = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")


class OCRPIIMasker:
    """Scans OCR text boxes for PII/secrets and computes sub-box pixel blackout rects."""

    def __init__(self, extra_patterns: Optional[Dict[str, str]] = None, pad_px: int = 2) -> None:
        if pad_px < 0:
            raise ValueError("pad_px must be >= 0")
        self.pad_px = pad_px
        self._patterns: List[Tuple[str, Pattern[str]]] = list(DEFAULT_PATTERNS)
        if extra_patterns:
            for ptype, regex in extra_patterns.items():
                self._patterns.append((ptype.upper(), re.compile(regex)))

    def _sub_rect(self, box: OCRBox, start: int, end: int) -> MaskRect:
        total_len = max(len(box.text), 1)
        rel_start = start / float(total_len)
        rel_end = end / float(total_len)
        rx = max(0, int(round(box.x + rel_start * box.width)) - self.pad_px)
        rx_end = int(round(box.x + rel_end * box.width)) + self.pad_px
        rw = max(1, rx_end - rx)
        ry = max(0, box.y - self.pad_px)
        rh = box.height + 2 * self.pad_px
        return MaskRect(box_id=box.box_id, pii_type="", x=rx, y=ry, width=rw, height=rh)

    def _find_spans(self, text: str) -> List[Tuple[str, int, int]]:
        raw: List[Tuple[str, int, int]] = []
        for ptype, pat in self._patterns:
            for m in pat.finditer(text):
                raw.append((ptype, m.start(), m.end()))
        for m in CARD_CANDIDATE_RE.finditer(text):
            cleaned = re.sub(r"[ -]", "", m.group(0))
            if luhn_valid(cleaned):
                raw.append(("CREDIT_CARD", m.start(), m.end()))

        # Resolve overlaps by earliest start, longest span
        raw.sort(key=lambda item: (item[1], -(item[2] - item[1])))
        merged: List[Tuple[str, int, int]] = []
        last_end = -1
        for ptype, s, e in raw:
            if s >= last_end:
                merged.append((ptype, s, e))
                last_end = e
        return merged

    def redact_boxes(self, boxes: List[OCRBox]) -> RedactionResult:
        sanitized: List[OCRBox] = []
        matches: List[PIIMatch] = []
        rects: List[MaskRect] = []
        counts: Dict[str, int] = {}

        for box in boxes:
            spans = self._find_spans(box.text)
            if not spans:
                sanitized.append(box)
                continue

            parts: List[str] = []
            cursor = 0
            for ptype, s, e in spans:
                parts.append(box.text[cursor:s])
                parts.append(f"[MASKED:{ptype}]")
                cursor = e
                rect = self._sub_rect(box, s, e)
                rect.pii_type = ptype
                rects.append(rect)
                matches.append(PIIMatch(box_id=box.box_id, pii_type=ptype, start=s, end=e, mask_rect=rect))
                counts[ptype] = counts.get(ptype, 0) + 1
            parts.append(box.text[cursor:])

            sanitized.append(
                OCRBox(
                    box_id=box.box_id,
                    text="".join(parts),
                    x=box.x,
                    y=box.y,
                    width=box.width,
                    height=box.height,
                    confidence=box.confidence,
                )
            )

        return RedactionResult(
            sanitized_boxes=sanitized,
            matches=matches,
            mask_rects=rects,
            counts_by_type=counts,
            total_redactions=len(matches),
        )
