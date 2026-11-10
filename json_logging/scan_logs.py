import json, collections, logging, os, sys, time

def main():
    events = []
    # Get suricata JSON logs
    with open("/var/log/suricata/eve.json", "r") as f:
        for line in f:
            print(line.strip())
            raw_event = json.loads(line.strip())
            event 
            events.append(event)

    # Get Zeek JSON logs
    with open("/var/log/zeek/current/conn.log", "r") as f:
        for line in f:
            print(line.strip())
            raw_event = json.loads(line.strip())
            events.append(event)

    return events

if __name__ == "__main__":
    main()