#!/usr/bin/env python3
"""B05: isolated correlation -> triage -> simulated firewall integration benchmark."""
import argparse, csv, importlib, importlib.util, json, statistics, subprocess, sys
import tempfile, time, tracemalloc, types
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

FIELDS = ["scenario","batch_size","trial","passed","correlated","expected_correlated",
          "critical","expected_critical","rules","expected_rules","duration_ms",
          "throughput_events_per_sec","peak_memory_kib","error"]
SCENARIOS = ("benign_only","honeypot_critical","reverse_honeypot")

class FakeFirewall:
    def __init__(self):
        self.rules = set()
        self.calls = []
    def run(self, args, *unused, **kw):
        if isinstance(args,str):
            raise AssertionError("Shell execution prohibited")
        a=list(map(str,args))
        self.calls.append(a)
        if a and Path(a[0]).name == "sudo": a=a[1:]
        if len(a)<3 or Path(a[0]).name!="iptables" or a[1] not in ("-C","-I","-D") or a[2]!="INPUT":
            raise AssertionError("Unexpected subprocess call: "+repr(a))
        action=a[1];key=tuple(a[3:])
        if action=="-C": rc=0 if key in self.rules else 1
        elif action=="-I": self.rules.add(key);rc=0
        else:
            rc=0 if key in self.rules else 1
            self.rules.discard(key)
        result=subprocess.CompletedProcess(a,rc,stdout="",stderr="")
        if kw.get("check") and rc: raise subprocess.CalledProcessError(rc,a)
        return result

def load_project(root):
    root=root.resolve()
    folder=root/"json_logging"
    if not (folder/"core_functions.py").is_file(): raise FileNotFoundError(folder/"core_functions.py")
    name="_sta_b05_json_logging"
    package=types.ModuleType(name);package.__path__=[str(folder)];package.__package__=name
    sys.modules[name]=package
    core=importlib.import_module(name+".core_functions")
    core.store_pending=lambda *a,**kw: None  # no application pending file writes
    modules=[]
    for alias,rel in (("_sta_b05_triage","triage_alert/triage.py"),
                      ("_sta_b05_firewall","automated_response/automated_blocking.py")):
        path=root/rel
        if not path.is_file():raise FileNotFoundError(path)
        spec=importlib.util.spec_from_file_location(alias,path)
        mod=importlib.util.module_from_spec(spec);sys.modules[alias]=mod;spec.loader.exec_module(mod)
        modules.append(mod)
    triage,firewall=modules
    for mod,method in ((core,"correlate_events"),(triage,"triageEvent"),(firewall,"block_ip")):
        if not callable(getattr(mod,method,None)):raise RuntimeError("Missing "+method)
    return core,triage,firewall

def inputs(n,scenario):
    now=datetime.now(timezone.utc)-timedelta(seconds=15)
    s=[];z=[]
    for i in range(n):
        ip=f"198.51.{100+(i//250)%2}.{i%250+1}"
        port=10000+i
        ts=(now+timedelta(milliseconds=i%1000)).isoformat()
        a=dict(source="suricata",time_utc=ts,src_ip=ip,src_port=port,
               dst_ip="203.0.113.10",dst_port=9000,protocol="tcp",
               suricata_severity=3,suricata_signature="B05 synthetic")
        b=dict(source="zeek",time_utc=ts,src_ip=ip,src_port=port,
               dst_ip="203.0.113.10",dst_port=9000,protocol="tcp",
               zeek_duration_s=1.0,zeek_orig_bytes=100,zeek_resp_bytes=100)
        if scenario=="reverse_honeypot":
            b["src_ip"],b["dst_ip"]=b["dst_ip"],b["src_ip"]
            b["src_port"],b["dst_port"]=b["dst_port"],b["src_port"]
        s.append(a);z.append(b)
    # One pre-generated critical event, simulating honeypot's output.
    # No HTTP server is started; honeypot.py itself is NOT tested here.
    if scenario!="benign_only":
        s.append(dict(source="honeypot",event_type="honeypot",
                      time_utc=now.isoformat(),src_ip="198.51.100.25",
                      src_port=51000,dst_ip="203.0.113.10",dst_port=8080,
                      protocol="tcp",suricata_severity=1))
    return s,z

def priority(out,ev):
    obj=out if isinstance(out,dict) else ev
    return str(obj.get("priority","")).lower()

def trial(core,triage,firewall,scenario,size):
    # Distinct temporary storage, no external commands and no application writes.
    with tempfile.TemporaryDirectory(prefix="sta_b05_") as tmp:
        tmp=Path(tmp); fake=FakeFirewall()
        with patch.object(firewall,"DIR",tmp,create=True), \
             patch.object(firewall,"BLOCKLIST",tmp/"blocklist.txt",create=True), \
             patch.object(firewall,"HANDLED_FILE",tmp/"handled_events.txt",create=True), \
             patch.object(firewall.subprocess,"run",side_effect=fake.run):
            triage.ip_event_count.clear()
            old_allowlist=triage.ALLOWLIST
            triage.ALLOWLIST=[]
            try:
                sur,zeek=inputs(size,scenario)
                hp=[x for x in sur if x["source"]=="honeypot"]
                sur=[x for x in sur if x["source"]!="honeypot"]
                tracemalloc.start();start=time.perf_counter_ns()
                matched=core.correlate_events(sur,zeek)
                events=matched+hp
                critical=[]
                for event in events:
                    result=triage.triageEvent(event)
                    if priority(result,event)=="critical":
                        critical.append(result if isinstance(result,dict) else event)
                for event in critical:
                    firewall.block_ip(event.get("src_ip"),event.get("dst_port"),event.get("protocol"))
                elapsed=(time.perf_counter_ns()-start)/1e6
                _,peak=tracemalloc.get_traced_memory();tracemalloc.stop()
                expected_critical=int(scenario!="benign_only")
                expected_rules=expected_critical
                blocklines=(tmp/"blocklist.txt").read_text().splitlines() if (tmp/"blocklist.txt").exists() else []
                passed=(len(matched)==size and len(critical)==expected_critical
                        and len(fake.rules)==expected_rules and len(blocklines)==expected_rules
                        and all(priority(e,e)!="critical" for e in matched))
                return dict(passed=passed,correlated=len(matched),expected_correlated=size,
                            critical=len(critical),expected_critical=expected_critical,
                            rules=len(fake.rules),expected_rules=expected_rules,
                            duration_ms=round(elapsed,4),
                            throughput_events_per_sec=round((size+expected_critical)*1000/elapsed,2) if elapsed else 0,
                            peak_memory_kib=round(peak/1024,2),error="")
            finally:
                if tracemalloc.is_tracing():tracemalloc.stop()
                triage.ip_event_count.clear()
                triage.ALLOWLIST=old_allowlist

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project-root",type=Path,default=Path("."))
    parser.add_argument("--output",type=Path,default=Path("signal_to_action_b05/results"))
    parser.add_argument("--runs",type=int,default=5)
    parser.add_argument("--sizes",type=int,nargs="+",default=[100,500,1000])
    args=parser.parse_args()
    if args.runs<1 or not args.sizes or any(n<1 or n>10000 for n in args.sizes):
        parser.error("Use positive --runs and batch sizes from 1 to 10000")
    core,triage,firewall=load_project(args.project_root)
    args.output.mkdir(parents=True,exist_ok=True)
    rows=[]
    for scenario in SCENARIOS:
        for size in args.sizes:
            for i in range(1,args.runs+1):
                try: result=trial(core,triage,firewall,scenario,size)
                except Exception as exc:
                    result=dict(passed=False,correlated=0,expected_correlated=size,critical=0,
                                expected_critical=int(scenario!="benign_only"),rules=0,
                                expected_rules=int(scenario!="benign_only"),duration_ms=0,
                                throughput_events_per_sec=0,peak_memory_kib=0,
                                error=f"{type(exc).__name__}: {exc}")
                row=dict(scenario=scenario,batch_size=size,trial=i,**result)
                rows.append(row)
                print(f"{scenario:19} n={size:5} trial={i} {'PASS' if row['passed'] else 'FAIL'} {row['error']}",flush=True)
    with (args.output/"raw_results.csv").open("w",newline="",encoding="utf8") as f:
        w=csv.DictWriter(f,fieldnames=FIELDS);w.writeheader();w.writerows(rows)
    with (args.output/"summary.csv").open("w",newline="",encoding="utf8") as f:
        cols=["scenario","batch_size","trials","passed","mean_ms","median_ms","stdev_ms",
              "mean_throughput_events_per_sec","mean_peak_memory_kib"]
        w=csv.DictWriter(f,fieldnames=cols);w.writeheader()
        for scenario in SCENARIOS:
            for size in args.sizes:
                group=[r for r in rows if r["scenario"]==scenario and r["batch_size"]==size]
                valid=[r for r in group if not r["error"]]
                times=[r["duration_ms"] for r in valid]
                w.writerow(dict(scenario=scenario,batch_size=size,trials=len(group),
                                passed=sum(r["passed"] for r in group),
                                mean_ms=round(statistics.mean(times),4) if times else "",
                                median_ms=round(statistics.median(times),4) if times else "",
                                stdev_ms=round(statistics.stdev(times),4) if len(times)>1 else 0,
                                mean_throughput_events_per_sec=round(statistics.mean(r["throughput_events_per_sec"] for r in valid),2) if valid else "",
                                mean_peak_memory_kib=round(statistics.mean(r["peak_memory_kib"] for r in valid),2) if valid else ""))
    metadata=dict(benchmark="B05 isolated function-level integration",
                  created_utc=datetime.now(timezone.utc).isoformat(),
                  trials_per_scenario_size=args.runs,batch_sizes=args.sizes,
                  scenarios=SCENARIOS,limitations=[
                    "Uses actual correlate_events, triageEvent, and block_ip functions",
                    "Honeypot alert is synthetic; honeypot HTTP handler not run",
                    "Does not execute scan_logs or triage polling/file I/O loops",
                    "iptables is mocked; no real packets are blocked",
                    "Measured duration is synchronous function-chain time, not real detection-to-enforcement latency",
                    "Only priority and output counts validated; not full end-to-end alert fidelity",
                    "tracemalloc measures Python-managed allocations, not RSS"])
    (args.output/"metadata.json").write_text(json.dumps(metadata,indent=2),encoding="utf8")
    print(f"\nResults: {args.output} — {sum(r['passed'] for r in rows)}/{len(rows)} passed")
    return 0 if all(r["passed"] for r in rows) else 1

if __name__=="__main__":sys.exit(main())
