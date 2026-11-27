"""Unit tests for OCR Region PII Masker."""
import unittest
from ocr_region_pii_masker.core import OCRBox, OCRPIIMasker, luhn_valid


class TestOCRPIIMasker(unittest.TestCase):
    def setUp(self):
        self.masker = OCRPIIMasker(pad_px=2)

    def test_luhn_distinguishes_cards_from_order_ids(self):
        # 4111-1111-1111-1111 is Luhn-valid; 4111-1111-1111-1112 is not
        self.assertTrue(luhn_valid("4111111111111111"))
        self.assertFalse(luhn_valid("4111111111111112"))
        boxes = [
            OCRBox("b1", "Card 4111-1111-1111-1111", 0, 0, 240, 20),
            OCRBox("b2", "Order 4111-1111-1111-1112", 0, 30, 240, 20),
        ]
        res = self.masker.redact_boxes(boxes)
        self.assertEqual(res.sanitized_boxes[0].text, "Card [MASKED:CREDIT_CARD]")
        self.assertEqual(res.sanitized_boxes[1].text, "Order 4111-1111-1111-1112")
        self.assertEqual(res.counts_by_type, {"CREDIT_CARD": 1})

    def test_jwt_api_key_email_and_sub_box_geometry(self):
        jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3OCJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        text = f"User bob@acme.io token {jwt} key sk-proj-1234567890abcdef"
        box = OCRBox("b1", text, x=100, y=50, width=500, height=20)
        res = self.masker.redact_boxes([box])
        self.assertEqual(res.total_redactions, 3)
        self.assertNotIn("bob@acme.io", res.sanitized_boxes[0].text)
        self.assertNotIn("eyJhbGci", res.sanitized_boxes[0].text)
        self.assertNotIn("sk-proj-", res.sanitized_boxes[0].text)
        # Ensure mask rects fall progressively along x-axis
        xs = [r.x for r in res.mask_rects]
        self.assertEqual(xs, sorted(xs))
        self.assertGreater(xs[1], xs[0])

    def test_custom_pattern_and_clean_box_passthrough(self):
        masker = OCRPIIMasker(extra_patterns={"INTERNAL_ID": r"\bINT-\d{6}\b"})
        res = masker.redact_boxes([
            OCRBox("clean", "Submit button", 10, 10, 100, 30),
            OCRBox("custom", "Ref INT-908172", 10, 50, 140, 20),
        ])
        self.assertEqual(res.sanitized_boxes[0].text, "Submit button")
        self.assertEqual(res.sanitized_boxes[1].text, "Ref [MASKED:INTERNAL_ID]")

    def test_error_paths(self):
        with self.assertRaises(ValueError):
            OCRBox("", "abc", 0, 0, 10, 10)
        with self.assertRaises(ValueError):
            OCRBox("b1", "abc", 0, 0, 0, 10)
        with self.assertRaises(ValueError):
            OCRBox("b1", "abc", 0, 0, 10, 10, confidence=1.5)
        with self.assertRaises(ValueError):
            OCRPIIMasker(pad_px=-1)
