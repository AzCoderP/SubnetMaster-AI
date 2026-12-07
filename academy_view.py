"""Presentation data for the academy, derived from the real curriculum and session."""
from urllib.parse import quote

MODULE_TOPICS = {
    "networking": {"tcp_ip", "general", "wireless"},
    "subnetting": {"subnetting", "ipv6"},
    "routing": {"routing", "wan"},
    "vlans": {"switching", "security"},
}
MODULE_NAMES_AZ = {
    "networking": "Şəbəkə əsasları", "subnetting": "Subnetting və VLSM",
    "routing": "Marşrutlaşdırma", "vlans": "VLAN və switching",
}
TOPIC_NAMES_AZ = {
    "tcp_ip": "TCP/IP və xidmətlər", "general": "Ümumi CCNA", "wireless": "Simsiz şəbəkələr",
    "subnetting": "Subnetting və VLSM", "ipv6": "IPv6", "routing": "Routing",
    "wan": "WAN və NAT", "switching": "Switching və VLAN", "security": "Təhlükəsizlik və ACL",
}


def build_academy_view(curriculum, stats, labs, session):
    completed = session.get("ccna_curriculum_progress", {})
    modules, done, total = [], 0, 0
    resume_url = None
    for module in curriculum:
        steps = module["steps"]
        valid_done = {step["id"] for step in steps} & set(completed.get(module["id"], []))
        done += len(valid_done)
        total += len(steps)
        if resume_url is None:
            next_step = next((step for step in steps if step["id"] not in valid_done), None)
            if next_step:
                resume_url = f'/ccna/learn/{module["id"]}#step-{quote(next_step["id"])}'
        modules.append({**module, "title_az": MODULE_NAMES_AZ.get(module["id"], module["title"]),
                        "done": len(valid_done), "lesson_count": len(steps),
                        "percent": round(len(valid_done) / len(steps) * 100) if steps else 0,
                        "question_count": sum(topic["count"] for topic in stats["topics"] if topic["id"] in MODULE_TOPICS.get(module["id"], set())),
                        "lab_count": sum(lab.get("module") == module["id"] for lab in labs),
                        "completed_ids": valid_done})
    colors = ["#168fff", "#9859ff", "#2ee6a0", "#ffc24f", "#3bd1e8", "#ff806b", "#b8a1ff", "#73c5ff", "#91d77a"]
    topics, offset = [], 0
    topic_total = sum(topic["count"] for topic in stats["topics"]) or 1
    for index, topic in enumerate(stats["topics"]):
        end = offset + topic["count"] / topic_total * 100
        topics.append({**topic, "label_az": TOPIC_NAMES_AZ.get(topic["id"], topic["label"]),
                       "color": colors[index % len(colors)], "start": round(offset, 3), "end": round(end, 3)})
        offset = end
    answered_ids = {row["quiz_id"] for attempt in session.get("ccna_history", [])
                    for row in attempt.get("results", [])
                    if row.get("quiz_id") is not None and row.get("your_answer") not in (None, "", "—")}
    return {"modules": modules, "topics": topics, "done": done, "total": total,
            "percent": round(done / total * 100) if total else 0,
            "answered_count": min(len(answered_ids), stats["total_questions"]),
            "resume_url": resume_url or "/ccna/learn",
            "begin_url": f'/ccna/learn/{curriculum[0]["id"]}' if curriculum else "/ccna/learn"}
