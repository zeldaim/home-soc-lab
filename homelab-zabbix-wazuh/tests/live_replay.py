#!/usr/bin/env python3
"""실제 Wazuh 분석기(alerts.json)로 룰이 발동하는지 시험한다. logtest 가 아니다.

  python tests/live_replay.py [컨테이너 이름, 기본 zabbix-lab-wazuh-1]

wazuh/logs/{auth,access,messages}.log 에 시나리오 줄을 덧붙이면 Wazuh 의 로그 수집기가 읽어 분석한다 (ossec.conf 의 localfile).
시나리오마다 새 출발지 IP 를 써서 이전 실행의 빈도 카운터와 섞이지 않게 한다. 결과는 alerts.json 에서 IP 로 찾는다.
입력은 **실제 형식**이어야 한다: 커널 타임스탬프가 없는 단순화한 PORTSCAN 줄은 logtest 에서는 걸리지만 실제 분석기에는 도달하지 않았다.
Active Response 는 ar-test.sh(로그 한 줄 기록)가 실행됐는지만 본다. 표준 라이브러리만 쓴다.
"""
import json, random, re, subprocess, sys, time
from pathlib import Path

sys.stdout.reconfigure(encoding="utf-8")
C = sys.argv[1] if len(sys.argv) > 1 else "zabbix-lab-wazuh-1"
LOGS = Path(__file__).resolve().parents[1] / "wazuh" / "logs"
base = random.randint(20, 200)
ip = lambda n: f"10.77.{base}.{n}"
now = lambda: time.strftime("%b %d %H:%M:%S")
ap = lambda: time.strftime("%d/%b/%Y:%H:%M:%S +0900")
web = lambda src, path: f'{src} - - [{ap()}] "GET {path} HTTP/1.1" 200 512 "-" "curl/7.88.1"'

S = []   # (이름, 파일, 출발지, 줄들, 기대 룰 집합, 금지 룰 집합)
S.append(("SSH 존재하는 사용자 6회", "auth.log", ip(1), [f"{now()} localhost sshd[2301]: Failed password for root from {ip(1)} port {44520+i} ssh2" for i in range(6)], {"100001"}, set()))
S.append(("SSH 존재하지 않는 사용자 6회", "auth.log", ip(2), [f"{now()} localhost sshd[2302]: Failed password for invalid user admin from {ip(2)} port {45520+i} ssh2" for i in range(6)], {"100002"}, set()))
S.append(("포트스캔 (실제 iptables 형식)", "messages.log", ip(3), [f"{now()} localhost kernel: [12345.678901] PORTSCAN: IN=ens160 OUT= MAC= SRC={ip(3)} DST=192.168.190.128 LEN=44 PROTO=TCP SPT=40000 DPT=22 SYN"], {"100004"}, set()))
S.append(("SQLi UNION 6회 연속", "access.log", ip(4), [web(ip(4), f"/?id=1%27%20UNION%20SELECT%20{i},2,3--") for i in range(6)], {"100007", "100008"}, set()))
for n, (nm, path) in enumerate([("OR 1=1", "/?id=1%20OR%201=1"), ("' OR '1'='1", "/?id=1%27%20OR%20%271%27=%271"), (";DROP TABLE", "/?id=1;DROP%20TABLE%20users"),
                                ("admin'--", "/?name=admin%27--"), ("sleep()", "/?id=1%20AND%20SLEEP(5)")]):
    S.append((f"SQLi 단독 {nm}", "access.log", ip(10 + n), [web(ip(10 + n), path)], {"100007"}, set()))
for n, (nm, path) in enumerate([("정적 페이지", "/index.html"), ("상품 목록", "/products?category=shoes&page=2"), ("검색 android and ios", "/search?q=android+and+ios"),
                                ("검색 rock or pop", "/search?q=rock+or+pop"), ("정렬 파라미터", "/list?sort=price&order=asc")]):
    S.append((f"정상 {nm}", "access.log", ip(30 + n), [web(ip(30 + n), path)], set(), {"100007", "100005"}))
S.append(("정상 검색 select a hotel (원본 100005 알려진 오탐)", "access.log", ip(40), [web(ip(40), "/search?q=select+a+hotel+in+seoul")], set(), {"100007"}))

for _, f, _, lines, _, _ in S:
    with open(LOGS / f, "a", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines) + "\n")
time.sleep(25)

alerts = subprocess.run(["docker", "exec", C, "cat", "/var/ossec/logs/alerts/alerts.json"], capture_output=True, text=True, encoding="utf-8", errors="replace").stdout
ar = subprocess.run(["docker", "exec", C, "cat", "/var/ossec/logs/ar-test.log"], capture_output=True, text=True, encoding="utf-8", errors="replace").stdout
by_ip = {}
for line in alerts.splitlines():
    m = re.search(r"10\.77\.%d\.(\d+)" % base, line)
    rid = re.search(r'"rule":\{[^}]*?"id":"(\d+)"', line)
    if m and rid:
        by_ip.setdefault(f"10.77.{base}.{m.group(1)}", set()).add(rid.group(1))

fail = 0
for name, _, src, _, want, forbid in S:
    got = by_ip.get(src, set())
    ok = want <= got and not (forbid & got)
    note = " (알려진 오탐 100005)" if "100005" in got and "정상" in name else ""
    fail += not ok
    print(f"{'PASS' if ok else 'FAIL'}  {name}  [발동: {','.join(sorted(got)) or '-'}]{note}")

for name, src, rid in (("SSH 100001", ip(1), "100001"), ("SSH 100002", ip(2), "100002"), ("SQLi 연쇄 100008", ip(4), "100008")):
    hit = any(src in l and f'"id":"{rid}"' in l.replace(" ", "") for l in ar.splitlines())
    fail += not hit
    print(f"{'PASS' if hit else 'FAIL'}  Active Response 실행 확인: {name}")
print(f"\n{'ALL PASS' if not fail else str(fail) + ' FAILED'}")
sys.exit(1 if fail else 0)
