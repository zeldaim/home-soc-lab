#!/usr/bin/env python3
"""공격/정상 로그를 Wazuh 컨테이너의 wazuh-logtest 로 재생하고 기대한 룰이 걸렸는지 확인한다.

  python tests/replay.py [컨테이너 이름, 기본 zabbix-lab-wazuh-1]

- ssh · portscan: 한 세션에 연달아 넣고 N 번째 줄에서 기대 룰이 나오는지 본다 (빈도 룰은 같은 세션이어야 센다).
- sqli_chain: 같은 출처에서 5회 반복하면 5번째에 연쇄 룰이 나오는지 본다.
- sqli_attack: 기대 룰 중 하나가 걸려야 통과.
- sqli_benign: 개선 룰 100007 이 걸리면 오탐으로 실패. 원본 100005 가 걸리는 것은 '알려진 오탐'으로 표시만 하고 실패로 치지 않는다 (재현으로 확인된 원본 룰의 한계).
logtest 기준이라 실제 alerts.json 과 다를 수 있다 (docs/detection-gaps.md 참고). 표준 라이브러리만 쓴다.
"""
import json, re, subprocess, sys
from pathlib import Path

sys.stdout.reconfigure(encoding="utf-8")
CONTAINER = sys.argv[1] if len(sys.argv) > 1 else "zabbix-lab-wazuh-1"
SRC = "192.168.190.130"
cases = json.loads((Path(__file__).parent / "replay_cases.json").read_text(encoding="utf-8"))


def logtest(lines):
    r = subprocess.run(["docker", "exec", "-i", CONTAINER, "/var/ossec/bin/wazuh-logtest"],
                       input="\n".join(lines) + "\n", capture_output=True, text=True, timeout=120, encoding="utf-8", errors="replace")
    ids = []
    for block in (r.stdout + r.stderr).split("**Phase 1: Completed pre-decoding.")[1:]:
        p3 = block.split("**Phase 3: Completed filtering (rules).")[-1]
        m = re.search(r"id: '(\d+)'", p3)
        ids.append(m.group(1) if m else "-")
    return ids


def web(path, i=0):
    return f'{SRC} - - [14/Apr/2026:14:30:{i:02d} +0900] "GET {path} HTTP/1.1" 200 512 "-" "curl/7.88.1"'


fail = 0
def report(ok, name, detail):
    global fail
    fail += not ok
    print(f"{'PASS' if ok else 'FAIL'}  {name}  [{detail}]")

for group in ("ssh", "portscan"):
    for c in cases[group]:
        lines = [c["line"].format(i=i + 1, p=44521 + i) for i in range(c["repeat"])]
        ids = logtest(lines)
        ok = all(ids[int(n) - 1] == rid for n, rid in c["expect_at"].items())
        report(ok, c["name"], " ".join(ids))

for c in cases["sqli_chain"]:
    ids = logtest([web(c["path"].format(i=i + 1), i + 1) for i in range(c["repeat"])])
    report(all(ids[int(n) - 1] in allowed for n, allowed in c["expect_at_any"].items()), c["name"], " ".join(ids))

for c in cases["sqli_attack"]:
    ids = logtest([web(c["path"])])
    report(ids[0] in c["expect_any_of"], "공격 " + c["name"], ids[0])

for c in cases["sqli_benign"]:
    ids = logtest([web(c["path"])])
    report(ids[0] != "100007", "정상 " + c["name"] + (" (알려진 오탐: 원본 100005)" if ids[0] == "100005" else ""), ids[0])

print(f"\n{'ALL PASS' if not fail else str(fail) + ' FAILED'}")
sys.exit(1 if fail else 0)
