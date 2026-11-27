"""CLI for OCR Region PII Masker."""
import argparse
import json
from dataclasses import asdict
from .core import OCRBox, OCRPIIMasker


def main() -> None:
    parser = argparse.ArgumentParser(description="Redact PII spans and compute mask rects for OCR boxes")
    parser.add_argument("--text", default="Email alice@example.com or key sk-test-1234567890abcdef")
    args = parser.parse_args()

    res = OCRPIIMasker().redact_boxes([OCRBox("box-1", args.text, 20, 40, 400, 22)])
    print(json.dumps({
        "sanitized_text": res.sanitized_boxes[0].text,
        "counts": res.counts_by_type,
        "mask_rects": [asdict(r) for r in res.mask_rects],
    }, indent=2))


if __name__ == "__main__":
    main()
