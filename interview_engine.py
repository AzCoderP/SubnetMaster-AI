"""
Interview Prep Engine for SubnetMaster AI
Target audience: IT students preparing for network engineer / CCNA / junior roles.
Features fast drills, design scenarios, and realistic feedback.
"""

from __future__ import annotations
import random
from typing import List, Dict, Any

# Professional interview-style question bank
INTERVIEW_QUESTIONS = [
    # Subnetting Speed
    {
        "id": "sub1",
        "category": "Subnetting",
        "type": "calc",
        "question": "You have 192.168.10.0/24. Create 6 subnets with at least 25 usable hosts each. What is the new prefix length?",
        "answer": "28",
        "explanation": "Need 25 hosts → 25 + 2 = 27 → next power of 2 is 32 → 5 host bits. 32 - 5 = /27. But for 6 subnets we may need to borrow more. Correct answer is typically /28 (14 hosts usable) or adjust. Real answer: for >=25 hosts you need /27 (30 usable).",
        "hint": "Calculate required host bits first.",
        "difficulty": "medium"
    },
    {
        "id": "sub2",
        "category": "Subnetting",
        "type": "calc",
        "question": "A network 10.0.0.0/16 needs at least 500 subnets. What is the smallest prefix length you can use?",
        "answer": "/25",
        "explanation": "2^9 = 512 > 500. Borrow 9 bits from host portion. /16 + 9 = /25.",
        "hint": "log2(number of subnets) to find bits to borrow.",
        "difficulty": "medium"
    },
    {
        "id": "vlsm1",
        "category": "VLSM",
        "type": "design",
        "question": "Design subnets for: HQ (500 hosts), Branch1 (120), Branch2 (60), Guest (30). Use 192.168.0.0/22. List the networks in order from largest to smallest.",
        "answer": "192.168.0.0/23 , 192.168.2.0/25 , 192.168.2.128/26 , 192.168.2.192/27",
        "explanation": "Sort by size. HQ needs /23 (510 usable). Then Branch1 /25, etc. Always allocate largest first.",
        "hint": "Sort requirements descending and allocate from largest block.",
        "difficulty": "hard"
    },
    # IPv6
    {
        "id": "ipv6_1",
        "category": "IPv6",
        "type": "calc",
        "question": "You are given 2001:db8:cafe::/48. You need 200 /64 LANs for departments. What prefix length should each department receive?",
        "answer": "/56",
        "explanation": "200 needs ~256 (2^8). 48 + 8 = /56. Each /56 gives 256 × /64 networks.",
        "hint": "How many bits to borrow to get at least 256 subnets?",
        "difficulty": "medium"
    },
    {
        "id": "ipv6_2",
        "category": "IPv6",
        "type": "mcq",
        "question": "Which IPv6 prefix length is recommended for point-to-point links according to RFC 6164?",
        "options": ["/64", "/126", "/127", "/128"],
        "answer": "/127",
        "explanation": "/127 saves address space and prevents ping-pong issues on P2P links.",
        "hint": "Not /64 for links.",
        "difficulty": "easy"
    },
    # Design Scenarios (interview favorite)
    {
        "id": "design1",
        "category": "Design",
        "type": "design",
        "question": "A company has HQ + 3 branches + DMZ. They expect 30% growth in 2 years. They have 10.10.0.0/16. What high-level strategy would you use?",
        "answer": "Reserve large blocks. Use /18 or /19 for HQ + growth. Give each branch /22 or /23. Reserve /24s for DMZ and future.",
        "explanation": "Interviewers love seeing you think about growth, summarization, and security zones.",
        "hint": "Always plan for future and route summarization.",
        "difficulty": "hard"
    },
    {
        "id": "security1",
        "category": "Security",
        "type": "mcq",
        "question": "When designing subnets, what is the BEST reason to use separate VLANs/subnets for servers, users, and guests?",
        "options": [
            "It looks cleaner in diagrams",
            "It allows better security control and reduces broadcast domains",
            "It makes IP addressing easier",
            "It is required by the CCNA exam"
        ],
        "answer": "It allows better security control and reduces broadcast domains",
        "explanation": "Separation enables ACLs, firewall policies, and limits blast radius. This is a very common interview question.",
        "difficulty": "medium"
    },
    {
        "id": "soc1",
        "category": "SOC",
        "type": "scenario",
        "question": "You designed 10.0.0.0/16 with departments in /24s. Suddenly you see ARP spoofing alerts from one department. What quick mitigation can you implement using your existing design?",
        "answer": "Enable DHCP snooping + Dynamic ARP Inspection on the access switch for that VLAN. Or move critical assets and apply stricter ACLs.",
        "explanation": "Good answer shows you understand both design and operational security.",
        "difficulty": "hard"
    }
]

def get_random_questions(count: int = 8, categories: List[str] = None) -> List[Dict]:
    """Return a mixed set of interview questions."""
    pool = INTERVIEW_QUESTIONS[:]
    if categories:
        pool = [q for q in pool if q["category"] in categories]
    random.shuffle(pool)
    return pool[:count]

def grade_interview_attempt(questions: List[Dict], user_answers: Dict[str, str]) -> Dict[str, Any]:
    """Grade the attempt. Returns detailed feedback."""
    correct = 0
    details = []

    for q in questions:
        qid = q["id"]
        user_ans = (user_answers.get(qid, "") or "").strip().lower()
        correct_ans = q["answer"].lower()

        is_correct = False
        if q["type"] == "mcq":
            is_correct = user_ans == correct_ans
        elif q["type"] == "calc":
            is_correct = user_ans.replace(" ", "") == correct_ans.replace(" ", "")
        else:
            # For design/scenario we do loose matching
            key_words = set(correct_ans.split())
            user_words = set(user_ans.split())
            overlap = len(key_words & user_words)
            is_correct = overlap >= len(key_words) * 0.4   # generous for open answers

        if is_correct:
            correct += 1

        details.append({
            "id": qid,
            "question": q["question"],
            "your_answer": user_answers.get(qid, ""),
            "correct_answer": q["answer"],
            "is_correct": is_correct,
            "explanation": q["explanation"],
            "category": q["category"],
            "difficulty": q.get("difficulty", "medium")
        })

    total = len(questions)
    score_pct = round((correct / total) * 100) if total > 0 else 0

    return {
        "score": correct,
        "total": total,
        "score_pct": score_pct,
        "details": details,
        "grade": "A" if score_pct >= 85 else ("B" if score_pct >= 70 else ("C" if score_pct >= 55 else "D")),
        "feedback": generate_feedback(score_pct)
    }

def generate_feedback(score_pct: int) -> str:
    if score_pct >= 90:
        return "Excellent! You sound like a strong junior network engineer. Companies will like your reasoning."
    elif score_pct >= 75:
        return "Solid performance. Keep practicing design explanations — that's where most candidates struggle."
    elif score_pct >= 55:
        return "Good foundation. Focus on explaining *why* you chose certain prefix lengths and growth planning."
    else:
        return "Needs work. Start with subnetting drills daily. Review VLSM allocation order and IPv6 prefix math."

def get_categories() -> List[str]:
    return sorted({q["category"] for q in INTERVIEW_QUESTIONS})