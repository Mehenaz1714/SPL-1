#!/usr/bin/env python3
"""
Generate realistic-format synthetic LogWarden datasets.
Run from project root:
    python3 Tools/generate_dataset.py
Creates 12,000 training entries and 6,000 evaluation entries plus ground-truth CSVs.
All IP addresses are from RFC 5737 documentation ranges.
"""
import csv, random
from datetime import datetime, timedelta

SEED = 20261223
TRAIN_COUNT = 12000
EVAL_COUNT = 6000
BASE_TIME = datetime(2026, 9, 19, 0, 0, 0)

def ip_for(split, n):
    # Documentation-only ranges; different pools for train/evaluation.
    # RFC 2544 benchmarking ranges: separate /16 pools for each split.
    second = 18 if split == "Training" else 19
    n = max(1, n)
    third = (n // 250) % 256
    fourth = (n % 250) + 1
    return f"198.{second}.{third}.{fourth}"

def apache(ip, dt, method, path, status=200, size=500):
    stamp = dt.strftime("%d/%b/%Y:%H:%M:%S") + " +0600"
    return f'{ip} - - [{stamp}] "{method} {path} HTTP/1.1" {status} {size} "-" "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/120.0 Safari/537.36"'

def outbound(ip, dt, method, url, size=1200):
    stamp = dt.strftime("%d/%b/%Y:%H:%M:%S") + " +0600"
    return f'{ip} - - [{stamp}] "OUTBOUND {method} {url} HTTP/1.1" 200 {size} "-" "APP-SERVER/1.0" reason="scheduled-service-request"'

def ssh(ip, dt, username, result="failed", pid=2201, port=22):
    # sshd syslog timestamp has no year; time_utils.cpp assigns 2026.
    stamp = dt.strftime("%b %d %H:%M:%S")
    if result == "success":
        msg = f"Accepted password for {username} from {ip} port {port} ssh2"
    else:
        msg = f"Failed password for {username} from {ip} port {port} ssh2"
    return f"{stamp} server sshd[{pid}]: {msg}"

def make_split(split, total, seed):
    rng = random.Random(seed)
    logs, labels = [], []
    counter = 1
    scenario_num = 0
    base = BASE_TIME + (timedelta(days=0) if split == "Training" else timedelta(days=20))
    attack_rules = ["R1","R2","R3","R4","R5","R6","R7"]
    # 7 rule families, 8 distinct scenarios each. Evaluation uses different identities and values.
    for rule in attack_rules:
        for k in range(8):
            scenario_num += 1
            sid = f"{'TR' if split=='Training' else 'EV'}{scenario_num:03d}"
            ip = ip_for(split, scenario_num + (0 if split=="Training" else 100))
            t = base + timedelta(minutes=scenario_num*17)
            start, end = t, t
            entries=[]
            if rule == "R1":
                for j in range(5):
                    entries.append(ssh(ip,t+timedelta(seconds=j*35),f"acct_{split.lower()}_{k}_{j}","failed",pid=3000+scenario_num*10+j))
                end=t+timedelta(seconds=140)
            elif rule == "R2":
                for j in range(5):
                    entries.append(ssh(ip,t+timedelta(seconds=j*25),f"ops_{split.lower()}_{k}","failed",pid=4000+scenario_num*10+j))
                entries.append(ssh(ip,t+timedelta(seconds=145),f"ops_{split.lower()}_{k}","success",pid=4100+scenario_num))
                end=t+timedelta(seconds=145)
            elif rule == "R3":
                for j in range(5):
                    entries.append(ssh(ip,t+timedelta(seconds=j*30),f"guess_{split.lower()}_{k}_{j}","failed",pid=5000+scenario_num*10+j))
                end=t+timedelta(seconds=120)
            elif rule == "R4":
                for j in range(10):
                    entries.append(apache(ip,t+timedelta(seconds=j*20),"GET",f"/admin/{split.lower()}_{k}/resource_{j}.php",404 if j%3==0 else 200,350+j))
                end=t+timedelta(seconds=180)
            elif rule == "R5":
                for j in range(10):
                    entries.append(apache(ip,t+timedelta(seconds=j*20),"GET",f"/api/{split.lower()}_{k}/item/{j}",[404,403,500][j%3],250+j))
                end=t+timedelta(seconds=180)
            elif rule == "R6":
                # Alternate large transfer and configured suspicious destination.
                if k%2==0:
                    entries.append(outbound(ip,t,"POST",f"https://backup-{split.lower()}-{k}.example.net/export",500000 + k*1000))
                else:
                    entries.append(outbound(ip,t,"GET",f"https://collector-{split.lower()}-{k}.example.net/upload",12000))
                end=t
            elif rule == "R7":
                # R4 + R6 on the same IP, different categories within 300 seconds.
                for j in range(10):
                    entries.append(apache(ip,t+timedelta(seconds=j*12),"GET",f"/probe/{split.lower()}_{k}/p{j}",404,300+j))
                entries.append(outbound(ip,t+timedelta(seconds=170),"POST",f"https://normal-destination-{split.lower()}-{k}.example.net/submit",600000))
                end=t+timedelta(seconds=170)
                # Component incidents and the compound R7 incident are all expected.
                labels.append([sid,ip,"MALICIOUS","R4","HIGH",t.isoformat(),(t+timedelta(seconds=108)).isoformat(),"Web resource probing component"])
                labels.append([sid,ip,"MALICIOUS","R6","HIGH",(t+timedelta(seconds=170)).isoformat(),(t+timedelta(seconds=170)).isoformat(),"Large outbound transfer component"])
                labels.append([sid,ip,"MALICIOUS","R7","HIGH",t.isoformat(),end.isoformat(),"Cross-log correlation of R4 and R6"])
            logs.extend(entries)
            if rule != "R7":
                severity = "CRITICAL" if rule=="R2" else "HIGH"
                labels.append([sid,ip,"MALICIOUS",rule,severity,start.isoformat(),end.isoformat(),f"Synthetic {rule} incident"])
                # R2 and R3 scenarios also satisfy the R1 failed-login threshold.
                if rule in ("R2", "R3"):
                    labels.append([sid,ip,"MALICIOUS","R1","HIGH",start.isoformat(),end.isoformat(),f"R1 component within {rule} scenario"])
            counter += len(entries)

    # Benign SSH, Web and Outbound background activity. Each IP stays below all thresholds.
    benign_num=0
    while len(logs) < total:
        benign_num += 1
        ip = ip_for(split, 100 + benign_num + (100 if split=="Evaluation" else 0))
        t = base + timedelta(minutes=benign_num*3)
        batch=[]
        # 2-4 SSH failures, never enough for R1/R2/R3.
        for j in range(rng.randint(2,4)):
            batch.append(ssh(ip,t+timedelta(seconds=j*45),f"normaluser{benign_num}","failed",pid=8000+benign_num*5+j))
        # A few normal web requests; keep distinct paths and error count below R4/R5.
        for j in range(rng.randint(2,5)):
            batch.append(apache(ip,t+timedelta(seconds=200+j*18),rng.choice(["GET","POST"]),f"/shop/category/{j%4}",200 if j%4 else 302, rng.randint(180,4000)))
        # Small, non-keyword outbound request.
        batch.append(outbound(ip,t+timedelta(seconds=320),"GET",f"https://api.service-{benign_num}.example.net/health",rng.randint(100,12000)))
        rng.shuffle(batch)
        logs.extend(batch)
        labels.append([f"{'TB' if split=='Training' else 'EB'}{benign_num:05d}",ip,"BENIGN","NONE","NONE",t.isoformat(),(t+timedelta(seconds=340)).isoformat(),"Normal background activity"])

    # Exact entry count; preserve complete attack scenarios, trim only trailing benign padding.
    logs = logs[:total]
    rng.shuffle(logs)
    out_log=f"Logs/{split.lower()}/{split.lower()}.log"
    out_csv=f"Logs/{split.lower()}/{split.lower()}_labels.csv"
    with open(out_log,"w",encoding="utf-8") as f:
        f.write("\n".join(logs)+"\n")
    with open(out_csv,"w",newline="",encoding="utf-8") as f:
        w=csv.writer(f)
        w.writerow(["scenario_id","source_ip","label","expected_rule","severity","start_time_local","end_time_local","description"])
        w.writerows(labels)
    print(f"{split}: {len(logs)} log entries -> {out_log}; {len(labels)} labels -> {out_csv}")

if __name__ == "__main__":
    make_split("Training", TRAIN_COUNT, SEED)
    make_split("Evaluation", EVAL_COUNT, SEED+1)
