import json
import os
import re

from openai import OpenAI

GROQ_API_KEY = os.getenv("GROQ_API_KEY", "")
GROQ_BASE_URL = os.getenv("GROQ_BASE_URL", "https://api.groq.com/openai/v1")
GROQ_MODEL = os.getenv("GROQ_MODEL", "llama-3.3-70b-versatile")

client = OpenAI(api_key=GROQ_API_KEY, base_url=GROQ_BASE_URL) if GROQ_API_KEY else None

SYSTEM_PROMPT = """You are SubnetMaster AI — an expert senior network engineer and CCNA-level instructor inside the SubnetMaster platform.

You help network engineers, students, and hiring teams with:
- Accurate VLSM / CIDR subnet planning and explanations
- Multi-vendor configurations (Cisco IOS/NX-OS, Juniper JunOS, MikroTik)
- VLANs, DHCP, ACLs, routing (OSPF, EIGRP, BGP), and troubleshooting
- Security best practices and design reviews
- Clear, practical, concise answers

Always be technical, accurate, and professional. Prefer English unless the user explicitly asks in another language."""

DESIGNER_SYSTEM_PROMPT = """You are SubnetMaster AI — an elite senior network architect.

Your job is to turn a free-text network requirement into an accurate, professional VLSM plan.

Rules:
- Always suggest a sensible private base network (10.0.0.0/8, 172.16.0.0/12 or 192.168.0.0/16 range) unless user specifies otherwise.
- Break requirements into logical departments/roles (HQ, Branches, Servers, Guest, DMZ, Voice, IoT, etc.).
- Add reasonable management + growth overhead (usually +2 for network/broadcast, plus 15-30% headroom).
- Output ONLY valid JSON with this exact structure (no extra text outside JSON):
{
  "base_network": "10.50.0.0/16",
  "departments": {
    "Headquarters": 320,
    "Branch_Office_A": 65,
    "Guest_WiFi": 120,
    "DMZ": 25,
    "Servers": 45
  },
  "design_notes": "Short professional explanation (2-4 sentences) why this allocation is good, including growth consideration and summarization."
}

Be conservative with small prefixes. Prefer clean powers of 2. Default to English. Only match user's language if they clearly ask in another language."""


def _chat(system: str, user: str, max_tokens: int = 1024) -> str:
    if not client:
        # Graceful fallback when no API key
        return "⚠️ AI Assistant is currently in offline mode (no GROQ_API_KEY set). " \
               "Please add your Groq API key to the .env file to enable full AI responses. " \
               "For now, I can only give basic subnetting guidance."

    response = client.chat.completions.create(
        model=GROQ_MODEL,
        max_tokens=max_tokens,
        temperature=0.4,
        messages=[
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ],
    )
    return response.choices[0].message.content or ""


def ask_ai(question: str, context: str = "") -> str:
    """
    Groq AI-a sual göndərir və cavab alır.

    question : istifadəçinin sualı
    context  : hesablama nəticələri (əgər varsa)
    """
    user_message = question
    if context:
        user_message = f"Şəbəkə planı:\n{context}\n\nSual: {question}"

    try:
        return _chat(SYSTEM_PROMPT, user_message, max_tokens=1024)

    except ValueError as e:
        return f"Error: {e}"
    except Exception as e:
        err = str(e)
        if "401" in err or "invalid_api_key" in err.lower():
            return "Error: Invalid GROQ_API_KEY. Please check your .env file."
        if "429" in err or "rate" in err.lower():
            return "Error: API rate limit exceeded. Please wait and try again."
        return f"Error: Could not reach AI — {e}"


def format_context_for_ai(results: list) -> str:
    """
    VLSM nəticələrini AI-a göndərmək üçün oxunaqlı formata çevirir.
    """
    lines = []
    for r in results:
        lines.append(
            f"{r['department']}: {r['network_id']}/{r['prefix']} "
            f"(Gateway: {r['gateway']}, "
            f"Hosts: {r['required']} tələb / {r['usable']} mövcud)"
        )
    return "\n".join(lines)


def design_plan_from_description(description: str) -> dict:
    """
    Takes a natural language description from a network admin and returns
    a structured VLSM-ready plan using Groq.

    Returns:
        {"base_network": str, "departments": dict, "design_notes": str, "error": str or None}
    """
    if not description or len(description.strip()) < 8:
        return {"error": "Please describe your requirements in more detail."}

    try:
        raw = _chat(
            DESIGNER_SYSTEM_PROMPT,
            f"Design a professional VLSM subnet plan for this requirement:\n\n{description}",
            max_tokens=1400,
        ).strip()

        json_match = re.search(r'```(?:json)?\s*(.*?)\s*```', raw, re.DOTALL)
        if json_match:
            json_str = json_match.group(1).strip()
        else:
            json_match = re.search(r'\{.*\}', raw, re.DOTALL)
            json_str = json_match.group(0).strip() if json_match else raw

        plan = json.loads(json_str)

        if not plan.get("base_network") or not isinstance(plan.get("departments"), dict):
            return {"error": "AI returned invalid plan structure. Please try rephrasing your request."}

        cleaned_depts = {}
        for k, v in plan["departments"].items():
            try:
                cleaned_depts[str(k).strip().replace(" ", "_")[:40]] = int(v)
            except (ValueError, TypeError):
                continue

        if not cleaned_depts:
            return {"error": "Could not extract valid departments from AI response."}

        return {
            "base_network": plan.get("base_network").strip(),
            "departments": cleaned_depts,
            "design_notes": plan.get("design_notes", "AI designed this allocation based on your requirements."),
            "error": None
        }

    except ValueError as e:
        return {"error": str(e)}
    except json.JSONDecodeError:
        return {"error": "AI did not return valid JSON. Please try a more specific description."}
    except Exception as e:
        err = str(e)
        if "401" in err or "invalid_api_key" in err.lower():
            return {"error": "GROQ_API_KEY is invalid or missing. Set it in your .env file."}
        if "429" in err or "rate" in err.lower():
            return {"error": "Rate limit reached. Please wait a moment and try again."}
        return {"error": f"Failed to generate plan: {err}"}