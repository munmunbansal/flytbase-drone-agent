import json
import os
import sqlite3
from pathlib import Path
from typing import List, Optional

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from google import genai

load_dotenv()

BASE_DIR = Path(__file__).parent
DATA_FILE = BASE_DIR / "data" / "drone_feed.json"
DB_FILE = BASE_DIR / "drone_index.db"
STATIC_DIR = BASE_DIR / "static"

app = FastAPI(title="Drone Security Analyst Agent")
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

# Initialize Gemini client (only if key is configured)
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY")
gemini_client = genai.Client(api_key=GEMINI_API_KEY) if GEMINI_API_KEY else None


# ---------- Data Models (Pydantic) ----------
class DroneFrame(BaseModel):
    frame_id: int
    timestamp: str
    zone: str
    altitude_m: int
    description: str
    objects: List[str] = []


class QuestionRequest(BaseModel):
    question: str


# ---------- SQLite Frame Index ----------
def init_db():
    conn = sqlite3.connect(DB_FILE)
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS frames (
            frame_id INTEGER PRIMARY KEY,
            timestamp TEXT,
            zone TEXT,
            altitude_m INTEGER,
            description TEXT,
            objects TEXT
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            frame_id INTEGER,
            timestamp TEXT,
            zone TEXT,
            severity TEXT,
            rule_name TEXT,
            message TEXT
        )
    """)
    conn.commit()
    conn.close()


def evaluate_rules(frame: DroneFrame) -> List[dict]:
    """Deterministic rule engine for instant, reliable security alerts."""
    alerts = []
    hour = int(frame.timestamp.split(":")[0])
    desc_lower = frame.description.lower()
    objs_lower = [o.lower() for o in frame.objects]
    zone_lower = frame.zone.lower()

    # Rule 1: After-midnight person activity (00:00 - 05:00), excluding guards
    is_person = "person" in objs_lower or "person" in desc_lower
    is_guard = "guard" in objs_lower or "security guard" in desc_lower
    if (0 <= hour < 5) and is_person and not is_guard:
        severity = "HIGH"
        rule_name = "AFTER_HOURS_LOITERING"
        msg = f"Unidentified person detected at {frame.zone} at {frame.timestamp} (after-hours)."
        if "standing" in desc_lower or "walking back and forth" in desc_lower:
            msg = f"Possible loitering at {frame.zone} at {frame.timestamp}: {frame.description}"
        alerts.append({
            "frame_id": frame.frame_id,
            "timestamp": frame.timestamp,
            "zone": frame.zone,
            "severity": severity,
            "rule_name": rule_name,
            "message": msg,
        })

    # Rule 2: Restricted zone intrusion at any time
    if "restricted" in zone_lower and is_person:
        alerts.append({
            "frame_id": frame.frame_id,
            "timestamp": frame.timestamp,
            "zone": frame.zone,
            "severity": "CRITICAL",
            "rule_name": "RESTRICTED_ZONE_INTRUSION",
            "message": f"Unauthorized person in {frame.zone} at {frame.timestamp}: {frame.description}",
        })

    # Rule 3: Low altitude anomaly safety check
    if frame.altitude_m < 13 and is_person and not is_guard:
        alerts.append({
            "frame_id": frame.frame_id,
            "timestamp": frame.timestamp,
            "zone": frame.zone,
            "severity": "MEDIUM",
            "rule_name": "LOW_ALTITUDE_PROXIMITY",
            "message": f"Drone flew low ({frame.altitude_m}m) near a person at {frame.zone}, {frame.timestamp}.",
        })

    return alerts


def load_and_index_frames():
    """Reads drone_feed.json, indexes every frame into SQLite, and runs alert rules."""
    init_db()
    if not DATA_FILE.exists():
        return {"frames_indexed": 0, "alerts_raised": 0}

    with open(DATA_FILE, "r", encoding="utf-8") as f:
        raw_frames = json.load(f)

    conn = sqlite3.connect(DB_FILE)
    cur = conn.cursor()
    cur.execute("DELETE FROM frames")
    cur.execute("DELETE FROM alerts")

    alert_count = 0
    for item in raw_frames:
        frame = DroneFrame(**item)
        cur.execute(
            "INSERT INTO frames (frame_id, timestamp, zone, altitude_m, description, objects) VALUES (?, ?, ?, ?, ?, ?)",
            (
                frame.frame_id,
                frame.timestamp,
                frame.zone,
                frame.altitude_m,
                frame.description,
                json.dumps(frame.objects),
            ),
        )
        for alert in evaluate_rules(frame):
            cur.execute(
                "INSERT INTO alerts (frame_id, timestamp, zone, severity, rule_name, message) VALUES (?, ?, ?, ?, ?, ?)",
                (
                    alert["frame_id"],
                    alert["timestamp"],
                    alert["zone"],
                    alert["severity"],
                    alert["rule_name"],
                    alert["message"],
                ),
            )
            alert_count += 1

    conn.commit()
    conn.close()
    return {"frames_indexed": len(raw_frames), "alerts_raised": alert_count}


def fetch_all_context():
    conn = sqlite3.connect(DB_FILE)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    frames = [dict(r) for r in cur.execute("SELECT * FROM frames ORDER BY frame_id").fetchall()]
    alerts = [dict(r) for r in cur.execute("SELECT * FROM alerts ORDER BY frame_id").fetchall()]
    conn.close()
    for fr in frames:
        fr["objects"] = json.loads(fr["objects"])
    return frames, alerts


def call_gemini(prompt: str, fallback: str) -> str:
    if not gemini_client:
        return fallback
    try:
        response = gemini_client.models.generate_content(
            model="gemini-3.5-flash-lite",
            contents=prompt,
        )
        return response.text.strip()
    except Exception as e:
        return f"{fallback} (AI note: {str(e)[:80]})"


# ---------- API Endpoints ----------
@app.get("/")
def serve_dashboard():
    return FileResponse(str(STATIC_DIR / "index.html"))


@app.post("/api/analyze")
def analyze_feed():
    stats = load_and_index_frames()
    frames, alerts = fetch_all_context()

    # Track repeated objects across frames (simple cross-frame memory)
    object_counts = {}
    for fr in frames:
        for obj in fr["objects"]:
            key = obj.lower()
            object_counts[key] = object_counts.get(key, 0) + 1

    prompt = f"""
You are a concise Drone Security Analyst.
Below are the indexed drone patrol frames and rule-based alerts for one day:

FRAMES:
{json.dumps(frames, indent=2)}

ALERTS:
{json.dumps(alerts, indent=2)}

Write:
1. Exactly ONE clear sentence summarizing the entire day's security status (mention the key threats and any repeat vehicle).
Keep it direct and factual. Do not use bullet points or markdown.
"""
    fallback_summary = (
        f"Processed {stats['frames_indexed']} frames with {stats['alerts_raised']} alerts raised "
        "(check GEMINI_API_KEY in .env for AI summary)."
    )
    summary = call_gemini(prompt, fallback_summary)

    return {
        "stats": stats,
        "summary": summary,
        "object_counts": object_counts,
        "frames": frames,
        "alerts": alerts,
    }


@app.get("/api/frames")
def search_frames(
    object_query: Optional[str] = Query(default=None),
    time_from: Optional[str] = Query(default=None),
    time_to: Optional[str] = Query(default=None),
):
    frames, _ = fetch_all_context()
    results = []
    for fr in frames:
        if object_query:
            q = object_query.lower().strip()
            in_objects = any(q in o.lower() for o in fr["objects"])
            in_desc = q in fr["description"].lower()
            in_zone = q in fr["zone"].lower()
            if not (in_objects or in_desc or in_zone):
                continue
        if time_from and fr["timestamp"] < time_from:
            continue
        if time_to and fr["timestamp"] > time_to:
            continue
        results.append(fr)
    return {"count": len(results), "frames": results}


@app.post("/api/ask")
def ask_agent(payload: QuestionRequest):
    frames, alerts = fetch_all_context()
    if not frames:
        raise HTTPException(status_code=400, detail="No frames indexed yet. Run Analyze first.")

    prompt = f"""
You are a Drone Security Analyst Agent answering a property owner's question.
Answer ONLY using the indexed drone frames and alerts below. Mention exact timestamps, frame IDs, and zones when helpful. Be brief and clear.

FRAMES:
{json.dumps(frames, indent=2)}

ALERTS:
{json.dumps(alerts, indent=2)}

USER QUESTION: {payload.question}
"""
    fallback = "AI Q&A is unavailable because GEMINI_API_KEY is not set in .env."
    answer = call_gemini(prompt, fallback)
    return {"question": payload.question, "answer": answer}


@app.post("/api/frames/add")
def add_custom_frame(frame: DroneFrame):
    """Lets reviewers inject a live simulated frame during the demo."""
    init_db()
    conn = sqlite3.connect(DB_FILE)
    cur = conn.cursor()
    cur.execute(
        "INSERT OR REPLACE INTO frames (frame_id, timestamp, zone, altitude_m, description, objects) VALUES (?, ?, ?, ?, ?, ?)",
        (
            frame.frame_id,
            frame.timestamp,
            frame.zone,
            frame.altitude_m,
            frame.description,
            json.dumps(frame.objects),
        ),
    )
    new_alerts = evaluate_rules(frame)
    for alert in new_alerts:
        cur.execute(
            "INSERT INTO alerts (frame_id, timestamp, zone, severity, rule_name, message) VALUES (?, ?, ?, ?, ?, ?)",
            (
                alert["frame_id"],
                alert["timestamp"],
                alert["zone"],
                alert["severity"],
                alert["rule_name"],
                alert["message"],
            ),
        )
    conn.commit()
    conn.close()
    return {"added_frame": frame.frame_id, "new_alerts": new_alerts}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=True)
