
"""Read scanner output files and make their events available to the frontend."""

import json
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI, HTTPException, Query

# Get file paths
PROJECT_ROOT = Path(__file__).resolve().parent
BLOCKLIST_PATH = Path("/var/lib/signal-to-action/blocklist.txt")
BLOCK_DURATION = 3600

STREAM_PATHS = {
    "correlated": PROJECT_ROOT / "correlated_events.jsonl",
    "native": PROJECT_ROOT / "native_events.jsonl",
    "triaged": PROJECT_ROOT / "triaged_events.jsonl",
    "critical": PROJECT_ROOT / "critical_events.jsonl",
    "honeypot": PROJECT_ROOT / "honeypot_events.jsonl"
}

app = FastAPI(title="Signal To Action API")


def read_events(stream, n):
    """Read up to n of the newest events from one JSON file."""
    # A deque = Double ended queue --> drops the oldest event
    events = deque(maxlen=n)
    event_file_path = STREAM_PATHS[stream]

    try:
        # Store one JSON event on each line
        with event_file_path.open(encoding="utf-8") as event_file:
            for line_number, event_line in enumerate(event_file, start=1):
                if not event_line.strip():
                    continue

                try:
                    event = json.loads(event_line)
                except json.JSONDecodeError as error:
                    raise HTTPException(
                        status_code=500,
                        detail=f"Invalid JSON in {stream} event stream at line {line_number}",
                    ) from error

                if not isinstance(event, dict):
                    raise HTTPException(
                        status_code=500,
                        detail=f"Expected a JSON object in {stream} event stream at line {line_number}",
                    )

                events.append(event)
    except FileNotFoundError:
        return []

    except OSError as error:
        raise HTTPException(
            status_code=500,
            detail=f"Unable to read the {stream} event stream"
        ) from error

    return list(events)


@app.get("/api/health")
def health() -> dict[str, str]:
    """Return a simple response to show that the API is running."""
    return {"status": "ok"}


@app.get("/api/events")
def get_events(
    stream: str = Query(default="correlated"),
    limit: int = Query(default=100, ge=1, le=1000)
):
    """Return recent events from the selected stream."""
    events = read_events(stream, limit)

    return {
        "stream": stream,
        "events": events,
    }


@app.get("/api/blocked-ips")
def get_blocked_ips():
    """Return active blocks tracked by Stage 3."""
    blocks = []
    current_time = time.time()

    try:
        with BLOCKLIST_PATH.open(encoding="utf-8") as file:
            for line in file:
                parts = line.split()

                if len(parts) != 4:
                    continue

                ip, port, protocol, timestamp = parts

                try:
                    blocked_at = float(timestamp)
                    port = int(port)
                except ValueError:
                    continue

                expires_at = blocked_at + BLOCK_DURATION

                # Ignore expired blocks.
                if expires_at <= current_time:
                    continue

                blocks.append({
                    "ip": ip,
                    "port": port,
                    "protocol": protocol,
                    "blocked_at": datetime.fromtimestamp(
                        blocked_at, timezone.utc
                    ).isoformat(),
                    "expires_at": datetime.fromtimestamp(
                        expires_at, timezone.utc
                    ).isoformat()
                })

    except FileNotFoundError:
        return {"blocks": []}

    except OSError as error:
        raise HTTPException(
            status_code=500,
            detail="Unable to read the Stage 3 blocklist"
        ) from error

    return {"blocks": blocks}
