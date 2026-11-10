import json, collections, logging, os, sys, time

def main():
    events = []
    # Get suricata JSON logs
    with open("/var/log/suricata/eve.json", "r") as f:
        for line in f:
            print(line.strip())
            events.append(line.strip())

    # Get Zeek JSON logs
    with open("/var/log/zeek/current/conn.log", "r") as f:
        for line in f:
            print(line.strip())
            events.append(line.strip())

    return events

if __name__ == "__main__":
    main()