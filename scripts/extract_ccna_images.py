"""
Extract exhibit images from CCNA PDF and attach paths to question JSON files.
Run: python scripts/extract_ccna_images.py [pdf_path]
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

from pypdf import PdfReader

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_PDF = Path(r"C:\Users\cavid\OneDrive\Desktop\CCNA\200-301_Premium File 1132 Questions Checked 1.pdf")
EXHIBIT_DIR = PROJECT_ROOT / "static" / "ccna_exhibits"
QUESTION_FILES = [
    PROJECT_ROOT / "data" / "ccna_questions.json",
    PROJECT_ROOT / "data" / "ccna_full_bank.json",
]


def build_question_page_map(reader: PdfReader) -> dict[int, int]:
    """Map each question id to the PDF page where it appears."""
    mapping: dict[int, int] = {}
    for page_idx, page in enumerate(reader.pages):
        text = page.extract_text() or ""
        for match in re.finditer(r"Question\s*#(\d+)", text, re.IGNORECASE):
            qid = int(match.group(1))
            mapping.setdefault(qid, page_idx)
    return mapping


def questions_on_page(reader: PdfReader, page_idx: int) -> list[int]:
    text = reader.pages[page_idx].extract_text() or ""
    return [int(m.group(1)) for m in re.finditer(r"Question\s*#(\d+)", text, re.IGNORECASE)]


def pick_exhibit_image(page) -> object | None:
    images = list(page.images)
    if not images:
        return None
    best = None
    best_area = 0
    for img in images:
        if not hasattr(img, "image"):
            continue
        w, h = img.image.size
        if h < 40 or w < 80:
            continue
        area = w * h
        if area > best_area:
            best_area = area
            best = img
    return best


def extract_images(pdf_path: Path) -> dict[int, str]:
    print(f"Reading {pdf_path}...")
    reader = PdfReader(str(pdf_path))
    page_map = build_question_page_map(reader)
    EXHIBIT_DIR.mkdir(parents=True, exist_ok=True)

    saved: dict[int, str] = {}
    for qid, page_idx in sorted(page_map.items()):
        page = reader.pages[page_idx]
        img = pick_exhibit_image(page)
        if not img:
            continue
        rel_path = f"ccna_exhibits/q_{qid}.png"
        out_path = PROJECT_ROOT / "static" / rel_path
        try:
            img.image.save(out_path, format="PNG")
            saved[qid] = rel_path
        except Exception as exc:
            print(f"  skip Q#{qid}: {exc}")

    print(f"Saved {len(saved)} exhibit images to {EXHIBIT_DIR}")
    return saved


def should_attach_image(q: dict, page_idx: int | None, reader: PdfReader) -> bool:
    text = (q.get("question") or "").lower()
    if "exhibit" in text or "diagram" in text or "figure" in text:
        return True
    if page_idx is None:
        return False
    return len(questions_on_page(reader, page_idx)) == 1


def attach_images_to_bank(
    bank_path: Path,
    image_map: dict[int, str],
    reader: PdfReader,
    page_map: dict[int, int],
) -> int:
    data = json.loads(bank_path.read_text(encoding="utf-8"))
    attached = 0
    for q in data.get("questions", []):
        qid = q.get("id")
        rel = image_map.get(qid)
        page_idx = page_map.get(qid)
        if rel and should_attach_image(q, page_idx, reader):
            q["image"] = rel
            q["has_exhibit"] = True
            attached += 1
        else:
            q.pop("image", None)
            q["has_exhibit"] = "exhibit" in (q.get("question") or "").lower()
    bank_path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"Updated {bank_path.name}: {attached} questions with images")
    return attached


def main():
    pdf_path = Path(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT_PDF
    if not pdf_path.exists():
        print(f"PDF not found: {pdf_path}")
        sys.exit(1)

    reader = PdfReader(str(pdf_path))
    page_map = build_question_page_map(reader)
    image_map = extract_images(pdf_path)
    for bank in QUESTION_FILES:
        if bank.exists():
            attach_images_to_bank(bank, image_map, reader, page_map)


if __name__ == "__main__":
    main()