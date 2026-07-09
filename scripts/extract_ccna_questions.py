"""
Extract MCQ questions from local CCNA 200-301 PDF into JSON for the quiz module.
Run once: python scripts/extract_ccna_questions.py
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path

from pypdf import PdfReader  # noqa: F401 — used in image attach block


def concept_fingerprint(text: str) -> str:
    t = (text or "").lower()
    t = re.sub(r"\d+\.\d+\.\d+\.\d+(?:/\d+)?", "<NET>", t)
    t = re.sub(r"/\d+", "/<P>", t)
    t = re.sub(r"\b\d+\b", "<N>", t)
    t = re.sub(r"refer to the exhibit\.?", "", t)
    t = re.sub(r"\s+", " ", t).strip()
    return hashlib.md5(t[:180].encode()).hexdigest()[:16]


def assign_difficulty(q: dict) -> int:
    text = q.get("question", "")
    score = 2
    if re.search(r"\d+\.\d+\.\d+\.\d+", text):
        score += 1
    if "choose two" in text.lower():
        score += 1
    if "refer to" in text.lower():
        score += 1
    if len(text) > 120:
        score += 1
    return min(5, max(1, score))

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_PDF = Path(r"C:\Users\cavid\OneDrive\Desktop\CCNA\200-301_Premium File 1132 Questions Checked 1.pdf")
OUTPUT = PROJECT_ROOT / "data" / "ccna_questions.json"
FULL_OUTPUT = PROJECT_ROOT / "data" / "ccna_full_bank.json"

TOPIC_KEYWORDS = {
    "subnetting": ["subnet", "prefix", "mask", "/2", "vlsm", "cidr", "network address", "broadcast", "host address"],
    "routing": ["route", "ospf", "eigrp", "static", "default gateway", "routing table", "rip", "bgp", "metric"],
    "switching": ["switch", "vlan", "trunk", "stp", "spanning", "mac address", "cam", "access port", "802.1q"],
    "ipv6": ["ipv6", "link-local", "global unicast", "unique local", "ndp", "slaac"],
    "wireless": ["802.11", "wifi", "wlan", "ssid", "wireless"],
    "security": ["acl", "firewall", "vpn", "port security", "aaa", "encryption", "ssh", "telnet"],
    "tcp_ip": ["tcp", "udp", "dhcp", "dns", "arp", "icmp", "ftp", "http", "port"],
    "wan": ["ppp", "hdlc", "frame relay", "mpls", "wan", "nat", "pat"],
}


def classify_topic(text: str) -> str:
    lower = text.lower()
    scores = {topic: 0 for topic in TOPIC_KEYWORDS}
    for topic, keywords in TOPIC_KEYWORDS.items():
        for kw in keywords:
            if kw in lower:
                scores[topic] += 1
    best = max(scores, key=scores.get)
    return best if scores[best] > 0 else "general"


def parse_questions(full_text: str) -> list[dict]:
    chunks = re.split(r"(?=(?:Topic\s*\d+)?Question\s*#\d+)", full_text, flags=re.IGNORECASE)
    questions = []

    for chunk in chunks:
        chunk = chunk.strip()
        if not chunk or "Question #" not in chunk:
            continue

        num_match = re.search(r"Question\s*#(\d+)", chunk, re.IGNORECASE)
        if not num_match:
            continue
        qnum = int(num_match.group(1))

        if re.search(r"DRAG\s*DROP|SIMULATION|HOTSPOT|DROP\s*-\s*$", chunk, re.IGNORECASE):
            continue

        after_header = chunk[num_match.end():].strip()
        answer_match = re.search(r"Correct\s+Answer:\s*([A-Da-d])", after_header, re.IGNORECASE)
        if not answer_match:
            continue

        answer_letter = answer_match.group(1).upper()
        body = after_header[: answer_match.start()].strip()

        options = {}
        opt_pattern = re.compile(r"^([A-D])\.\s*(.+)$", re.MULTILINE)
        opt_matches = list(opt_pattern.finditer(body))
        if len(opt_matches) < 2:
            continue

        first_opt_start = opt_matches[0].start()
        question_text = body[:first_opt_start].strip()
        question_text = question_text.replace("\x00", "").replace("\u0000", "")
        question_text = re.sub(r"\s+", " ", question_text)

        if len(question_text) < 15:
            continue

        for m in opt_matches:
            opt_text = m.group(2).strip()
            opt_text = opt_text.replace("\x00", "").replace("\u0000", "")
            opt_text = re.sub(r"\s+", " ", opt_text)
            options[m.group(1).upper()] = opt_text

        if answer_letter not in options or not all(options.get(k) for k in "ABCD"):
            continue

        explanation = ""
        after_answer = after_header[answer_match.end():].strip()
        after_answer = re.sub(r"Community vote distribution.*", "", after_answer, flags=re.DOTALL).strip()
        after_answer = re.sub(r"^Topic\s*\d+Question\s*#\d+.*", "", after_answer, flags=re.DOTALL).strip()
        if after_answer and not after_answer.startswith("Topic"):
            explanation = re.sub(r"\s+", " ", after_answer)[:500]

        topic = classify_topic(question_text + " " + " ".join(options.values()))
        entry = {
            "id": qnum,
            "question": question_text,
            "options": options,
            "answer": answer_letter,
            "explanation": explanation,
            "topic": topic,
            "source": "200-301-premium",
            "fingerprint": concept_fingerprint(question_text),
        }
        entry["difficulty"] = assign_difficulty(entry)
        questions.append(entry)

    seen = set()
    unique = []
    for q in sorted(questions, key=lambda x: x["id"]):
        key = q["question"][:80]
        if key in seen:
            continue
        seen.add(key)
        unique.append(q)
    return unique


def select_diverse(questions: list[dict], limit: int = 100) -> list[dict]:
    """Pick `limit` questions spread across topics (complete MCQs only)."""
    complete = [q for q in questions if all(q["options"].get(k) for k in "ABCD")]
    by_topic: dict[str, list] = {}
    for q in complete:
        by_topic.setdefault(q["topic"], []).append(q)

    per_topic = max(8, limit // max(len(by_topic), 1))
    selected = []
    for topic in sorted(by_topic.keys()):
        selected.extend(by_topic[topic][:per_topic])

    if len(selected) < limit:
        remaining = [q for q in complete if q not in selected]
        selected.extend(remaining[: limit - len(selected)])

    selected = selected[:limit]
    for i, q in enumerate(selected, 1):
        q["quiz_id"] = i
    return selected


def main():
    limit = int(sys.argv[2]) if len(sys.argv) > 2 else 100
    full_limit = int(sys.argv[3]) if len(sys.argv) > 3 else 300
    pdf_path = Path(sys.argv[1]) if len(sys.argv) > 1 and not sys.argv[1].isdigit() else DEFAULT_PDF
    if len(sys.argv) > 1 and sys.argv[1].isdigit():
        limit = int(sys.argv[1])
        full_limit = int(sys.argv[2]) if len(sys.argv) > 2 else 300
    if not pdf_path.exists():
        print(f"PDF not found: {pdf_path}")
        sys.exit(1)

    print(f"Reading {pdf_path}...")
    reader = PdfReader(str(pdf_path))
    full_text = "\n".join((p.extract_text() or "") for p in reader.pages)
    print(f"Extracted {len(full_text)} characters from {len(reader.pages)} pages")

    all_q = parse_questions(full_text)
    print(f"Parsed {len(all_q)} unique MCQ questions")

    selected = select_diverse(all_q, limit)
    full_selected = select_diverse(all_q, full_limit)

    topics = {}
    for q in selected:
        topics[q["topic"]] = topics.get(q["topic"], 0) + 1
    print("Topic distribution:", topics)

    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    for i, q in enumerate(selected, 1):
        q["quiz_id"] = i
    for i, q in enumerate(full_selected, 1):
        q["quiz_id"] = i

    payload = {
        "title": "CCNA 200-301 Exam Prep",
        "exam_code": "200-301",
        "total_available": len(all_q),
        "question_count": len(selected),
        "topics": list(topics.keys()),
        "questions": selected,
    }
    OUTPUT.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"Saved {len(selected)} questions to {OUTPUT}")

    full_payload = {**payload, "question_count": len(full_selected), "questions": full_selected}
    FULL_OUTPUT.write_text(json.dumps(full_payload, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"Saved {len(full_selected)} questions to {FULL_OUTPUT}")

    try:
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        from extract_ccna_images import extract_images, attach_images_to_bank, build_question_page_map
        reader = PdfReader(str(pdf_path))
        page_map = build_question_page_map(reader)
        image_map = extract_images(pdf_path)
        attach_images_to_bank(OUTPUT, image_map, reader, page_map)
        attach_images_to_bank(FULL_OUTPUT, image_map, reader, page_map)
    except Exception as exc:
        print(f"Image extraction skipped: {exc}")


if __name__ == "__main__":
    main()