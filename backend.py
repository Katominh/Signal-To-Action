
"""Read scanner events and provide API endpoints for analyst actions."""

import json
import time
import uuid
from collections import deque
from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI, HTTPException, Query
from pydantic import BaseModel, Field

from automated_response.automated_blocking import block_ip, remove_block

PROJECT_ROOT = Path(__file__).resolve().parent
BLOCKLIST_PATH = Path("/var/lib/signal-to-action/blocklist.txt")
BLOCK_DURATION = 3600
REVIEW_PATH = PROJECT_ROOT / "review_actions.jsonl"

STREAM_PATHS = {
    "correlated": PROJECT_ROOT / "correlated_events.jsonl",
    "native": PROJECT_ROOT / "native_events.jsonl",
    "triaged": PROJECT_ROOT / "triaged_events.jsonl",
    "critical": PROJECT_ROOT / "critical_events.jsonl",
    "honeypot": PROJECT_ROOT / "honeypot_events.jsonl"
}

app = FastAPI(title="Signal To Action API")


class FirewallRequest(BaseModel):
    """Details of a firewall rule to add or remove."""
    ip: str
    port: int = Field(ge=1, le=65535)
    protocol: str


class AcceptRequest(BaseModel):
    """Details of an alert accepted by the analyst."""
    event: dict


def read_events(stream, n):
    """Read up to n of the newest events from one JSON file."""
    events = deque(maxlen=n)
    event_file_path = STREAM_PATHS[stream]

    try:
        with event_file_path.open(encoding="utf-8") as event_file:
            for line_number, event_line in enumerate(event_file, start=1):
                if not event_line.strip():
                    continue

                try:
                    event = json.loads(event_line)
                except json.JSONDecodeError as error:
                    raise HTTPException(
                        status_code=500,
                        detail=f"Invalid JSON in {stream} event stream at line {line_number}"
                    ) from error

                if not isinstance(event, dict):
                    raise HTTPException(
                        status_code=500,
                        detail=f"Expected a JSON object in {stream} event stream at line {line_number}"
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


def save_review_action(action, details):
    """Record analyst actions for the audit log."""
    record = {
        "time_utc": datetime.now(timezone.utc).isoformat(),
        "action": action,
        "details": details
    }

    with REVIEW_PATH.open("a", encoding="utf-8") as file:
        file.write(json.dumps(record) + "\n")


@app.get("/api/health")
def health() -> dict[str, str]:
    """Return API health status."""
    return {"status": "ok"}


@app.get("/api/events")
def get_events(
    stream: str = Query(default="correlated"),
    limit: int = Query(default=100, ge=1, le=1000)
):
    """Return recent events from the selected stream."""
    if stream not in STREAM_PATHS:
        raise HTTPException(status_code=400, detail="Invalid event stream")

    return {
        "stream": stream,
        "events": read_events(stream, limit)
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


@app.post("/api/block")
def manual_block(request: FirewallRequest):
    """Request a firewall block through privileged Stage 3."""
    request_dir = Path("/var/lib/signal-to-action/block_requests")
    result_dir = Path("/var/lib/signal-to-action/block_results")

    request_id = f"{uuid.uuid4().hex}.json"
    request_file = request_dir / request_id
    result_file = result_dir / request_id

    # Submit the request atomically to Stage 3.
    try:
        temporary_file = request_dir / f"{request_id}.tmp"
        temporary_file.write_text(json.dumps(request.model_dump()))
        temporary_file.replace(request_file)

    except OSError:
        raise HTTPException(
            status_code=500,
            detail="Unable to submit block request."
        )

    # Wait for Stage 3 to process the request.
    for _ in range(50):
        if result_file.exists():
            try:
                result = json.loads(result_file.read_text())
                result_file.unlink()
            except (OSError, ValueError):
                raise HTTPException(
                    status_code=500,
                    detail="Unable to read Stage 3 response."
                )

            if not result.get("success"):
                raise HTTPException(
                    status_code=400,
                    detail="Stage 3 could not block the IP."
                )

            save_review_action("block", request.model_dump())

            return {"status": "blocked"}

        time.sleep(0.1)

    raise HTTPException(
        status_code=504,
        detail="Stage 3 did not respond to the block request."
    )


@app.post("/api/unblock")
def manual_unblock(request: FirewallRequest):
    """Request a firewall unblock through privileged Stage 3."""
    request_dir = Path("/var/lib/signal-to-action/unblock_requests")
    result_dir = Path("/var/lib/signal-to-action/unblock_results")

    request_id = f"{uuid.uuid4().hex}.json"
    request_file = request_dir / request_id
    result_file = result_dir / request_id

    # Submit the request atomically to Stage 3.
    try:
        request_dir.mkdir(parents=True, exist_ok=True)

        temporary_file = request_dir / f"{request_id}.tmp"
        temporary_file.write_text(json.dumps(request.model_dump()))
        temporary_file.replace(request_file)

    except OSError:
        raise HTTPException(
            status_code=500,
            detail="Unable to submit unblock request."
        )

    # Wait for Stage 3 to process the request.
    for _ in range(50):
        if result_file.exists():
            try:
                result = json.loads(result_file.read_text())
                result_file.unlink()
            except (OSError, ValueError):
                raise HTTPException(
                    status_code=500,
                    detail="Unable to read Stage 3 response."
                )

            if not result.get("success"):
                raise HTTPException(
                    status_code=400,
                    detail="Stage 3 could not remove the firewall block."
                )

            save_review_action("unblock", request.model_dump())

            return {"status": "unblocked"}

        time.sleep(0.1)

    raise HTTPException(
        status_code=504,
        detail="Stage 3 did not respond to the unblock request."
    )


@app.post("/api/accept")
def accept_alert(request: AcceptRequest):
    """Record an analyst's decision to accept an alert."""
    save_review_action("accept", request.event)

    return {"status": "accepted"}


@app.get("/api/review-actions")
def get_review_actions(
    limit: int = Query(default=100, ge=1, le=1000)
):
    """Return recent analyst actions."""
    actions = deque(maxlen=limit)

    try:
        with REVIEW_PATH.open(encoding="utf-8") as file:
            for line in file:
                try:
                    actions.append(json.loads(line))
                except json.JSONDecodeError:
                    continue

    except FileNotFoundError:
        return {"actions": []}

    except OSError as error:
        raise HTTPException(
            status_code=500,
            detail="Unable to read review actions"
        ) from error

    return {"actions": list(actions)}
