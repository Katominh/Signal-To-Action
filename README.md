# Signal To Action
- TRU Computer Security Project


## Standards
- Naming:
    - Class: PascalCase
    - Function: camelCase
    - Local/global var: under_score
    - Constant: CAPITAL

- Libraries
    - json
    - pytest
    - 

- JSON event:
    - E.g.
        {
            "time_utc": "2026-11-01T20:00:00Z",
            "sources": ["suricata", "zeek"],
            "src_ip": "10.0.0.20",
            "src_port": 51514,
            "dst_ip": "198.51.100.25",
            "dst_port": 443,
            "protocol": "tcp",
            "suricata_signature": "Example test alert",
            "suricata_severity": 2,
            "zeek_service": "ssl",
            "zeek_duration_s": 1.2,
            "zeek_orig_bytes": 600,
            "zeek_resp_bytes": 3000
        }   
