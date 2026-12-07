"""Read scanner output files and make their events available to the frontend."""

import json
from collections import deque
from pathlib import Path

from fastapi import FastAPI, HTTPException, Query

# Get file paths
PROJECT_ROOT = Path(__file__).resolve().parent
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
        raise HTTPException(status_code=500, detail=f"Unable to read the {stream} event stream") from error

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
