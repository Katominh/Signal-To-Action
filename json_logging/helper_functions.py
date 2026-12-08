"""Persistence, JSON-log reading, and time helpers for log processing."""

from datetime import datetime
import json
import logging
import re
import os

logger = logging.getLogger(__name__)
OFFSET_F = "./offsets.txt"


def save_output(path, events):
    """Output an&d append events to a JSONL file, one event per line."""
    with open(path, "a", encoding="utf-8", buffering=1) as file:
        for event in events:
            file.write(json.dumps(event) + "\n")
            file.flush()



def store_offset(ids, offset):
    """Store the last read offset in offsets.txt for a specific log id."""
    global OFFSET_F
    offsets = {}

    try:
        with open(OFFSET_F, "r", encoding="utf-8") as file:
            for line in file:
                if line.strip():
                    line_ids, line_offset = line.strip().split(":")
                    offsets[line_ids] = int(line_offset)
    except (FileNotFoundError, ValueError):
        pass

    offsets[ids] = offset

    with open(OFFSET_F, "w", encoding="utf-8") as file:
        for line_ids, line_offset in offsets.items():
            file.write(f"{line_ids}:{line_offset}\n")


def load_offset(ids):
    """Load the last read offset from offsets.txt."""
    global OFFSET_F

    try:
        with open(OFFSET_F, "r", encoding="utf-8") as file:
            for line in file:
                if line.strip():
                    line_ids, line_offset = line.strip().split(":")
                    if line_ids == ids:
                        return int(line_offset)
    except (FileNotFoundError, ValueError):
        return 0
    return 0


def store_pending(source, events):
    """Store pending events for a specific log id."""
    with open(f"./pending_{source}.jsonl", "w", encoding="utf-8") as file:
        for event in events:
            file.write(json.dumps(event) + "\n")


def load_pending(source):
    """Load pending events for a specific log id."""
    try:
        with open(f"./pending_{source}.jsonl", "r", encoding="utf-8") as file:
            events = []
            for line_number, line in enumerate(file, start=1):
                if not line.strip():
                    continue
                try:
                    events.append(json.loads(line))
                except json.JSONDecodeError as error:
                    logger.warning(
                        "Skipping malformed pending JSON in %s at line %d: %s",
                        file.name, line_number, error.msg
                    )
            return events
    except FileNotFoundError:
        return []


def read_new_json(path, offset):
    """Read complete JSON lines from a file beginning at a byte offset."""
    events = []
    new_offset = offset

    try:
        with open(path, encoding="utf-8") as file:
            file_size = os.fstat(file.fileno()).st_size

            # Reset the offset if the log file has been truncated.
            if offset > file_size:
                offset = 0
                new_offset = 0

            file.seek(offset)

            while True:
                line_start = file.tell() # Starting point
                line = file.readline()

                if not line:
                    break

                if not line.endswith("\n"):
                    file.seek(line_start) # Go back to starting point
                    break

                # Successful
                if line.strip():
                    try:
                        events.append(json.loads(line))
                    except json.JSONDecodeError as error:
                        logger.warning(
                            "Skipping malformed JSON in %s at byte offset %d: %s",
                            path, line_start, error.msg
                        )

                new_offset = file.tell()

    # Failsafe
    except FileNotFoundError:
        yield [], offset
        return

    # Results
    yield events, new_offset


def read_new_txt(path, offset):
    """Read complete lines from auth.log and audit.log beginning at a byte offset."""
    lines = []
    new_offset = offset

    try:
        with open(path, encoding="utf-8") as file:
            file_size = os.fstat(file.fileno()).st_size

            # Reset the offset if the log file has been truncated.
            if offset > file_size:
                offset = 0
                new_offset = 0

            file.seek(offset)

            while True:
                line_start = file.tell()
                line = file.readline()

                if not line:
                    break

                if not line.endswith("\n"):
                    file.seek(line_start)
                    break

                lines.append(line.rstrip("\n"))
                new_offset = file.tell()

    except FileNotFoundError:
        yield [], offset
        return

    yield lines, new_offset


def convert_time(iso_time):
    """Convert ISO timestamps, including timezone offsets without colons."""

    # Replace UTC notation with a numeric offset.
    iso_time = iso_time.replace("Z", "+00:00")

    # Normalize offsets such as -0400 to -04:00.
    iso_time = re.sub(
        r"([+-]\d{2})(\d{2})$",
        r"\1:\2",
        iso_time
    )

    return datetime.fromisoformat(iso_time)
