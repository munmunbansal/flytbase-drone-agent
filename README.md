# Drone Security Analyst Agent

A working prototype built for the **FlytBase Agentic AI Engineer** assignment. It analyzes a simulated 24-hour drone patrol feed, flags real security and safety alerts, stores every frame in a searchable database, and lets operators ask follow-up questions in plain English.

**Live Demo:** `https://flytbase-drone-agent-wggy.onrender.com`

---

## How It Works (Hybrid Design)

Instead of pushing every raw frame to an LLM, this prototype splits the work between two layers:
* **Deterministic Python Rules (`evaluate_rules`)** handle strict safety and security checks—fast, predictable, and zero API cost:
  * `AFTER_HOURS_LOITERING` (`HIGH`) — non-guard person detected between `00:00–05:00`
  * `RESTRICTED_ZONE_INTRUSION` (`CRITICAL`) — activity inside a restricted zone at any time
  * `LOW_ALTITUDE_PROXIMITY` (`MEDIUM`) — drone altitude `< 13m` near a non-guard person
* **SQLite (`drone_index.db`)** stores every frame and alert row-by-row for structured memory and keyword/time filtering.
* **Gemini API (`gemini-3.5-flash-lite`)** generates a 1-sentence executive summary and answers follow-up questions grounded strictly in the saved patrol data.

---

## Key Features
* **Full 24-Hour Patrol Analysis (`POST /api/analyze`):** Loads `data/drone_feed.json` (15 simulated frames), computes KPIs & object counts, runs rule checks, and generates an executive summary.
* **Color-Coded Security & Safety Alerts:** Flags real threats while ignoring benign activity (morning security guard, delivery van, stray dog).
* **Ask the Agent (`POST /api/ask`):** Natural-language follow-up Q&A grounded only in indexed SQLite records.
* **Searchable Frame-by-Frame Index (`GET /api/frames`):** Filter patrol logs by detected object, zone, or time window.
* **Live Frame Test Harness (`POST /api/frames/add`):** Built-in demo simulator allowing reviewers to inject custom drone frames (simulating an incoming live stream payload) and watch the rule engine react in real time.

---

## Tech Stack
* **Backend:** Python, FastAPI, Pydantic
* **Database:** SQLite (`sqlite3`)
* **AI Layer:** Google Gemini API (`gemini-3.5-flash-lite`)
* **Frontend:** HTML, CSS, JavaScript (`static/index.html`)

---

## Run Locally

1. Clone the repository and install dependencies:
   ```bash
   git clone <your-repo-url>
   cd <your-repo-folder>
   pip install -r requirements.txt
