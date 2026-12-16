# Sentinel AI — Separate-page frontend

This is a true multi-page website, not a single long dashboard. Each navigation item opens a separate HTML page:
- `index.html` Overview
- `message.html` Message scam detection
- `url.html` Phishing URL detection
- `phone.html` Phone pattern analysis
- `risk.html` AI risk analytics assessment
- `history.html` Recent detections

## Run
1. Start your existing Flask backend with `python app.py`.
2. Open PowerShell in this folder and run `python -m http.server 3000`.
3. Open `http://localhost:3000`.

The frontend calls `http://127.0.0.1:5000` and existing analysis endpoints, plus `/api/security/overview`, `/api/security/analytics`, `/api/threats/recent`, `/api/threats`, and `/api/notifications`. The overview polls persisted backend data every 10 seconds and shows connection errors/retries, actual analysis counters, risk/category/activity charts, recent threat activity, and read/clear notification actions. The history page has server-side type/category/date/search filters, pagination, and a redacted event report view.

For the single-process Auto Detection workflow, run Flask from `backend/` and open:

- Defender overview: `http://127.0.0.1:5000/`
- Auto Detection dashboard: `http://127.0.0.1:5000/auto-protection`
- Attacker Simulator: `http://127.0.0.1:5000/attacker`

Enable Auto Detection on the Defender dashboard before starting a simulation. The simulator offers six fixed, harmless scenarios, sends at most five paced events per run, and displays each response. The backend enforces loopback-only requests and a rolling event limit. New simulator message text, phone numbers, and full URLs are saved in local Auto Detection event history; the separate unified threat history still uses redacted previews. Unknown or unavailable analysis remains unclassified. The simulator never opens URLs, executes commands, blocks traffic, or contacts an external target.

Set the API key in the overview page when the backend starts with `SENTINEL_API_KEY`. Polling is used rather than WebSocket/SSE to match the current Flask REST architecture. Browser notifications are in-dashboard records; this implementation does not claim operating-system push notifications. The overview KPIs are calculated from saved SQLite history. No demo results are fabricated. This remains an academic prototype; its model outputs are not guarantees of safety.

The overview also shows provider configuration/availability and recent
threat-intelligence reputation checks. Provider API keys are never sent by the
frontend; only backend status and verdict metadata are displayed. URL analysis
pages show provider verdict, confidence, last-check time, and conflict/unavailable
states when returned by the backend.

## Phase 7 — advanced analytics

The overview includes Chart.js distribution, activity, and trend charts with
Today, 7/30/90-day, custom date, event-type, category, source, and granularity
controls. Chart and table values come from authenticated Flask analytics APIs.
The event table supports search, sorting, pagination, and real database records.
If Chart.js CDN access is unavailable, the page retains empty/loading/error
states and does not invent chart values.

