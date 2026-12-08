# Signal To Action
- TRU Computer Security Project

## VMware Log-in
- Username: signaltoaction
- Password: signaltoaction3260

## Standards
- Naming:
    - Branches: type/editor/description-with-hyphens
    - Class: PascalCase
    - Function: camelCase
    - Local/global var: under_score
    - Constant: CAPITAL

- Libraries
    - json
    - pytest
    - pathlib
    - datetime
    - collections
    - logging
    - pandas
    - pytest

- JSON event:
    - E.g.
        - "time_utc": "2026-11-01T20:00:00Z",
        - "sources": ["suricata", "zeek"],
        - "src_ip": "10.0.0.20",
        - "src_port": 51514,
        - "dst_ip": "198.51.100.25",
        - "dst_port": 443,
        - "protocol": "tcp",
        - "suricata_signature": "Example test alert",
        - "suricata_severity": 2,
        - "zeek_service": "ssl",
        - "zeek_duration_s": 1.2,
        - "zeek_orig_bytes": 600,
        - "zeek_resp_bytes": 3000   

- Native event:
    - E.g.
        - "time_utc": "2026-11-01T20:00:00Z",
        - "source": "audit",
        - "host": None,
        - "process": "/bin/bash",
        - "pid": 4321,
        - "user": None,
        - "source_ip": None,
        - "action": "audit_event",
        - "result": "success",
        - "record_type": "SYSCALL",
        - "audit_id": audit_message.group("serial"),
        - "details": {'type': 'SYSCALL', 'msg': 'audit(1700000002.789:458):', 'pid': '4321', 'uid': '1000', 'exe': '/bin/bash', 'syscall': '59', 'comm': 'bash', 'success': 'yes'},
        - "line": "type=SYSCALL msg=audit(1700000002.789:458): pid=4321 uid=1000 exe="/bin/bash" syscall=59 comm="bash" success=yes"

- JSON-Logging Part
    - json
    - os
    - pathlib
    - datetime
    - collections
    - logging
    - `json_logging/scan_logs.py` writes correlated Suricata/Zeek events to `correlated_events.jsonl`.
    - Auth and Linux audit (`/var/log/audit/audit.log`) records are normalized into the separate `native_events.jsonl` stream.
    - `triage_alert.template.load_triage_streams(json_stream_path, native_stream_path)` loads both streams separately.
    - `backend.py` exposes these JSONL streams through the FastAPI `/api/events` endpoint.

## Run the application locally
1. Install the Python API dependencies from the project root:
   - `python -m pip install -r requirement.txt`
2. Start the API in a terminal:
   - `uvicorn backend:app --reload --host 127.0.0.1 --port 8000`
3. If scanner input logs are available and readable, start the scanner in another terminal from the project root:
   - `python -m json_logging.scan_logs`
   - The scanner reads system log files under `/var/log`, so the account running it must have permission to read those files.
4. Start the Vite frontend in another terminal:
   - `cd frontend`
   - `npm install`
   - `npm run dev`
5. Open the local URL printed by Vite. Its `/api` requests are proxied to the API on port 8000.

- Triage-Alert Part 
    - json
    - os
    - pandas

- Automated-Response Part
    - json
    - os 
    - [ Check for firewall Python libaries like UFW ]

- Pentesting Part
    - pytest
    - os

## Ubuntu VM
- Suricata 26.04
    - sudo apt update
    - sudo apt-get install open-vm-tools open-vm-tools-desktop --reinstall
    - sudo add-apt-repository ppa:oisf/suricata-stable 
    - sudo apt install suricata -y
    - sudo suricata -T -c /etc/suricata/suricata.yaml -v

- Zeek
    - sudo apt update && sudo apt install -y curl gnupg2 wget
    - curl -fsSL https://download.opensuse.org/repositories/security:zeek/xUbuntu_26.04/Release.key | gpg --dearmor | sudo tee /etc/apt/trusted.gpg.d/security_zeek.gpg > /dev/null
    - echo 'deb http://download.opensuse.org/repositories/security:/zeek/xUbuntu_26.04/ /' | sudo tee /etc/apt/sources.list.d/security:zeek.list
    - sudo apt update
    - sudo apt install -y zeek
    - sudo apt install -y python3-websockets
    - echo 'export PATH=$PATH:/opt/zeek/bin' >> ~/.bashrc
    - source ~/.bashrc
    - zeek --version
    - ip a
    - sudo nano /opt/zeek/etc/node.cfg
        - Update the interface entry under the standalone section:
        1. [zeek]
        2. type=standalone
        3. host=localhost
        4. interface=eth0 # Replace with your actual network interface name
    - sudo nano /opt/zeek/etc/networks.cfg
        1. Add local CIDR ranges (e.g., 192.168.1.0/24 or 10.0.0.0/8 ) so Zeek properly classifies internal vs. external traffic
    - sudo zeekctl install
    - sudo zeekctl check
    - sudo zeekctl deploy
    - sudo zeekctl status
    - sudo zeekctl diag

- Cloning the github project on Ubuntu
    - git --version
        - if git is not installed
            sudo apt update
            sudo apt install git -y
    - check if SSH key already exists
        ls -la ~/.ssh
    - if does not exist
        - generate SSH key
            ssh-keygen -t ed25519 -C "ubuntu-sta"
        - enter passphrase if prompted to secure the SSH key
    - copy your public SSH key
        cat ~/.ssh/id_ed25519.pub
    - copy whatever is displayed in the terminal
    - add the ssh key to your github account making it authentication key
    - test the SSH connection on Ubuntu
        ssh -T git@github.com
    - cd ~
    - git clone git@github.com:Katominh/Signal-To-Action.git
    - open the project
        cd ~/Signal-To-Action
    - check files
        ls
    - verify git connection
        git remote -v
    - pull changes
        git pull --ff-only
    
- Set up python on Ubuntu
    - cd ~/Signal-To-Action
    - check python version
        python3 --version
    - create virtual environment
        python3 -m venv .venv
        - if venv is unavailable
            sudo apt install python3-venv
    - source .venv/bin/activate
    - Set up project dependencies
        - look for a file called requirement.txt
            ls -a
        - python -m pip install -r requirement.txt
        - verify python imports
            python -c "from json_logging import scan_logs; print('Import successful')"
    - check log permissions
        ls -l /var/log/suricata/eve.json
        ls -l /var/log/zeek/conn.log
        ls -l /var/log/auth.log
        ls -l /var/log/audit/audit.log
    - test whether python can read all four logs
        python - <<'PY'
        paths = [
            "/var/log/suricata/eve.json",
            "/var/log/zeek/conn.log",
            "/var/log/auth.log",
            "/var/log/audit/audit.log",
        ]

        for path in paths:
            try:
                with open(path, "r", encoding="utf-8") as file:
                    file.readline()
                print(f"PASS: {path}")
            except (OSError, UnicodeError) as error:
                print(f"FAIL: {path} - {error}")
        PY
    - check and fix your permissions 
        - give read access to suricata if failed
            sudo setfacl -m u:$(whoami):r /var/log/suricata/eve.json
        - verify access
            python -c "open('/var/log/suricata/eve.json').close(); print('Suricata access successful')"
    - install pytest in your .venv
        python -m pip install pytest

- Run the STA system
    - check for existing monitoring output
        ls -lh offsets.txt pending_*.jsonl correlated_events.jsonl native_events.jsonl 2>/dev/null
    - start the monitoring
        python -m json_logging.scan_logs
    - open second terminal
        - cd ~/Signal-To-Action
        - check if output files created
            ls -lh correlated_events.jsonl native_events.jsonl offsets.txt
        - inspect files
            tail -n 3 correlated_events.jsonl
            tail -n 3 native_events.jsonl
        

    

## Run Dashboard
### 3 Terminals Needed
- Backend
    - uvicorn backend:app --reload --host 127.0.0.1 --port 8000
- Scanner
    - python -m json_logging.scan_logs
- Frontend
    - cd frontend
    - npm run dev

