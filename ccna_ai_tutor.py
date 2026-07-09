"""
CCNA AI Tutor — rich explanations: Concept + Logic + Exam Trick.
Uses Groq when available; falls back to rule-based templates.
"""
from __future__ import annotations

import json
import os
import re
from typing import Any

from openai import OpenAI

GROQ_API_KEY = os.getenv("GROQ_API_KEY", "")
GROQ_BASE_URL = os.getenv("GROQ_BASE_URL", "https://api.groq.com/openai/v1")
GROQ_MODEL = os.getenv("GROQ_MODEL", "llama-3.3-70b-versatile")

client = OpenAI(api_key=GROQ_API_KEY, base_url=GROQ_BASE_URL) if GROQ_API_KEY else None

TUTOR_SYSTEM = """You are a CCNA 200-301 exam coach. For each question, output ONLY valid JSON:
{
  "concept": "1-2 sentences: core networking concept being tested",
  "logic": "2-3 sentences: step-by-step why the correct answer is right",
  "exam_trick": "1 sentence: how Cisco phrases traps on this topic",
  "short": "One-line summary for quick review"
}
Be accurate, concise, exam-focused. No markdown outside JSON."""

TOPIC_TRICKS = {
    "subnetting": "Cisco often tests 'minimum number of subnets' or 'maximum hosts per subnet'. Always calculate block size first.",
    "routing": "Watch for host routes (/32) vs network routes. Longest prefix match wins. Check the destination mask carefully.",
    "switching": "Access port = single VLAN. Trunk = multiple VLANs with 802.1Q tags. Native VLAN carries untagged frames.",
    "ipv6": "Link-local (FE80::/10) is NOT routable. Unique Local (FC00::/7) is private. Global Unicast starts with 2000::/3.",
    "tcp_ip": "TCP = reliable, connection-oriented, ordered delivery. UDP = fast, connectionless, best-effort. Know the port numbers.",
    "security": "SSH encrypts everything. Telnet is plaintext. ACLs process top-to-bottom — first match wins. Implicit deny at the end.",
    "wireless": "2.4 GHz non-overlapping channels: 1, 6, 11. 5 GHz uses UNII bands. WPA3 is the current standard.",
    "wan": "NAT/PAT translates private → public. Inside local vs inside global matters. PAT uses port numbers for multiplexing.",
    "general": "Eliminate obviously wrong answers first. Cisco loves 'most likely' and 'best practice' wording. Read the full question.",
}


def _clean_text(text: str) -> str:
    text = (text or "").replace("\x00", "").replace("\u0000", "")
    return re.sub(r"\s+", " ", text).strip()


def _fallback_explanation(question: dict) -> dict[str, str]:
    topic = question.get("topic", "general")
    answer = question.get("answer", "")
    opts = question.get("options", {})
    correct_text = opts.get(answer, "")
    raw = _clean_text(question.get("explanation", ""))

    # High-quality educational fallback
    concept = f"This question tests core **{topic.replace('_', ' ').title()}** concepts required for the CCNA 200-301 exam."

    logic = f"The correct answer is **{answer}** — {correct_text}. "
    if raw and len(raw) > 25:
        logic += raw[:320]
    else:
        logic += "Review the official Cisco curriculum and practice similar scenarios in Packet Tracer."

    exam_trick = TOPIC_TRICKS.get(topic, TOPIC_TRICKS["general"])

    short = f"Key takeaway: {answer} → {correct_text[:90]}"

    return {
        "concept": concept,
        "logic": logic,
        "exam_trick": exam_trick,
        "short": short,
    }


def build_explanation(question: dict, use_ai: bool = True) -> dict[str, str]:
    """Question → Answer → Concept + Logic + Exam Trick."""
    raw = _clean_text(question.get("explanation", ""))
    if raw and len(raw) > 120 and not use_ai:
        return {
            "concept": raw[:200],
            "logic": raw[200:450] if len(raw) > 200 else raw,
            "exam_trick": TOPIC_TRICKS.get(question.get("topic", "general"), ""),
            "short": f"Answer {question.get('answer')}: {question['options'].get(question.get('answer'), '')[:60]}",
        }

    if not client or not use_ai:
        return _fallback_explanation(question)

    q_text = question.get("question", "")
    opts = question.get("options", {})
    opts_str = "\n".join(f"{k}. {v}" for k, v in sorted(opts.items()))
    user = f"""Topic: {question.get('topic', 'general')}
Question: {q_text}
Options:
{opts_str}
Correct Answer: {question.get('answer')}
Existing notes: {raw[:300] if raw else 'none'}"""

    try:
        resp = client.chat.completions.create(
            model=GROQ_MODEL,
            max_tokens=400,
            temperature=0.3,
            messages=[
                {"role": "system", "content": TUTOR_SYSTEM},
                {"role": "user", "content": user},
            ],
        )
        content = resp.choices[0].message.content or ""
        match = re.search(r"\{[\s\S]*\}", content)
        if match:
            parsed = json.loads(match.group())
            return {
                "concept": _clean_text(parsed.get("concept", "")),
                "logic": _clean_text(parsed.get("logic", "")),
                "exam_trick": _clean_text(parsed.get("exam_trick", "")),
                "short": _clean_text(parsed.get("short", "")),
            }
    except Exception:
        pass

    return _fallback_explanation(question)


def generate_question_variant(question: dict) -> dict[str, Any] | None:
    """Create a similar-but-different question by changing IPs/numbers/topology."""
    if not client:
        return _rule_based_variant(question)

    user = f"""Create ONE new CCNA MCQ variant. Same concept, DIFFERENT IPs/numbers/VLAN IDs/hostnames.
Change all specific values. Never copy text verbatim.

Original:
{question.get('question')}
Options: {json.dumps(question.get('options'))}
Answer: {question.get('answer')}
Topic: {question.get('topic')}

Output ONLY JSON:
{{
  "question": "...",
  "options": {{"A":"...","B":"...","C":"...","D":"..."}},
  "answer": "A|B|C|D",
  "explanation": "brief why correct"
}}"""

    try:
        resp = client.chat.completions.create(
            model=GROQ_MODEL,
            max_tokens=600,
            temperature=0.7,
            messages=[
                {"role": "system", "content": "You generate unique CCNA exam practice questions. JSON only."},
                {"role": "user", "content": user},
            ],
        )
        content = resp.choices[0].message.content or ""
        match = re.search(r"\{[\s\S]*\}", content)
        if match:
            v = json.loads(match.group())
            if all(v.get("options", {}).get(k) for k in "ABCD"):
                v["topic"] = question.get("topic", "general")
                v["source"] = "ai_variant"
                v["parent_id"] = question.get("id")
                return v
    except Exception:
        pass

    return _rule_based_variant(question)


def _rule_based_variant(question: dict) -> dict[str, Any] | None:
    """Simple IP/number substitution without AI."""
    import random

    text = json.dumps(question)
    if not re.search(r"\d+\.\d+\.\d+\.\d+", text):
        return None

    base = random.choice(["10", "172.16", "192.168"])
    if base == "10":
        new_net = f"10.{random.randint(1, 250)}.{random.randint(0, 255)}.0"
    elif base == "172.16":
        new_net = f"172.{random.randint(16, 31)}.{random.randint(0, 255)}.0"
    else:
        new_net = f"192.168.{random.randint(1, 254)}.0"

    def repl_ip(m):
        parts = m.group().split(".")
        return f"{parts[0]}.{parts[1]}.{random.randint(1, 254)}.{random.randint(1, 254)}"

    new_q = re.sub(r"\d+\.\d+\.\d+\.\d+", repl_ip, question.get("question", ""))
    new_opts = {}
    for k, v in question.get("options", {}).items():
        new_opts[k] = re.sub(r"\d+\.\d+\.\d+\.\d+", repl_ip, v)
        new_opts[k] = re.sub(r"/\d+", f"/{random.choice([24, 25, 26, 27, 28, 30])}", new_opts[k])

    if new_q == question.get("question"):
        return None

    return {
        "question": new_q,
        "options": new_opts,
        "answer": question.get("answer"),
        "explanation": question.get("explanation", ""),
        "topic": question.get("topic"),
        "source": "rule_variant",
        "parent_id": question.get("id"),
    }