#!/usr/bin/env python3
"""공개 SQLi 페이로드 모음(SecLists)과 자연어 검색어로 SQLi 룰의 탐지율 · 오탐률을 잰다 (wazuh-logtest, 줄마다 다른 출발지 IP).

  python tests/sqli_corpus.py [컨테이너 이름]

공격 입력: SecLists Fuzzing/Databases/SQLi 의 Generic-SQLi.txt + quick-SQLi.txt (__TIME__ 은 5 로 바꿈). 단어 하나짜리 퍼징 토큰이나 LDAP 패턴도
섞여 있어서, 'SQL 구문' 부분집합(키워드 + 구분자/연산자가 있는 것)을 휴리스틱으로 따로 센다. 이 분류는 내 판단이다.
정상 입력: 파이썬 문서(pydoc_data.topics)의 문장 500개를 /search?q= 검색어로 쓴다. 자연어에 or · and · select · update 같은 단어가 섞여 있다.
기준: 'custom' = 개선 룰 100007/100008 이 걸림, 'any' = 레벨 3 이상 알림이 나옴(내장 룰 포함), 'builtin' = 100xxx 이 아닌 내장 룰만으로 알림.
"""
import random, re, subprocess, sys, urllib.request
from urllib.parse import quote, quote_plus

sys.stdout.reconfigure(encoding="utf-8")
C = sys.argv[1] if len(sys.argv) > 1 else "zabbix-lab-wazuh-1"
BASE = "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Fuzzing/Databases/SQLi/"
random.seed(7)

def fetch(name):
    return [l.rstrip("\r\n").replace("__TIME__", "5") for l in urllib.request.urlopen(BASE + name, timeout=60).read().decode("utf-8", "replace").splitlines() if l.strip()]

attacks = list(dict.fromkeys(fetch("Generic-SQLi.txt") + fetch("quick-SQLi.txt")))
KW = re.compile(r"\b(or|and|union|select|sleep|waitfor|benchmark|pg_sleep|drop|insert|update|delete|exec|execute|having|order\s+by|group\s+by)\b", re.I)
OP = re.compile(r"(--|#|;|=|'|\"|\(|\||%27|/\*)")
structured = [p for p in attacks if KW.search(p) and OP.search(p) and len(p) >= 6]

import pydoc_data.topics as T
sents = []
for txt in T.topics.values():
    for s in re.split(r"(?<=[.!?])\s+", re.sub(r"\s+", " ", txt)):
        w = s.split()
        if 3 <= len(w) <= 15 and re.fullmatch(r"[A-Za-z0-9 ,.'()-]+", s):
            sents.append(s.strip())
pool = sorted(set(sents))
sents = random.sample(pool, min(500, len(pool)))

def run(paths, tag):
    out = []
    for i in range(0, len(paths), 100):
        chunk = paths[i:i + 100]
        lines = [f'10.{(i + j) // 250 % 250}.{(i + j) % 250}.{9 if tag == "a" else 8} - - [14/Apr/2026:14:30:01 +0900] "GET {p} HTTP/1.1" 200 512 "-" "curl/7.88.1"' for j, p in enumerate(chunk)]
        r = subprocess.run(["docker", "exec", "-i", C, "/var/ossec/bin/wazuh-logtest"], input="\n".join(lines) + "\n", capture_output=True, text=True, timeout=600, encoding="utf-8", errors="replace")
        blocks = (r.stdout + r.stderr).split("**Phase 1: Completed pre-decoding.")[1:]
        for b in blocks:
            p3 = b.split("**Phase 3: Completed filtering (rules).")[-1]
            rid = re.search(r"id: '(\d+)'", p3); lv = re.search(r"level: '(\d+)'", p3)
            out.append((rid.group(1) if rid else "-", int(lv.group(1)) if lv else 0))
    return out

def rate(res, pick):
    n = sum(1 for r in res if pick(r)); return f"{n}/{len(res)} ({100 * n / len(res):.1f}%)"

custom = lambda r: r[0] in ("100007", "100008")
anyal = lambda r: r[1] >= 3
builtin = lambda r: r[1] >= 3 and not r[0].startswith("1000")

ra = run(["/?id=" + quote(p, safe="") for p in attacks], "a")
rs = [ra[attacks.index(p)] for p in structured]
rb = run(["/search?q=" + quote_plus(s) for s in sents], "b")
kw_in = sum(1 for s in sents if re.search(r"\b(or|and|select|union|update|insert|delete|drop)\b", s, re.I))

import json, os
if os.environ.get("CORPUS_DUMP"):
    json.dump({"attacks": [[a, *r] for a, r in zip(attacks, ra)], "benign": [[b, *r] for b, r in zip(sents, rb)]}, open(os.environ["CORPUS_DUMP"], "w", encoding="utf-8"), ensure_ascii=False)
print(f"공격 전체 {len(attacks)}개  | 개선 룰 {rate(ra, custom)} | 내장 룰만 {rate(ra, builtin)} | 아무 알림 {rate(ra, anyal)}")
print(f"공격 'SQL 구문' 부분집합 {len(structured)}개 | 개선 룰 {rate(rs, custom)} | 내장 룰만 {rate(rs, builtin)} | 아무 알림 {rate(rs, anyal)}")
print(f"정상 검색어 {len(sents)}개 (or/and/select 등 단어 포함 {kw_in}개) | 개선 룰 오탐 {rate(rb, custom)} | 내장 룰 오탐 {rate(rb, builtin)} | 아무 알림 {rate(rb, anyal)}")
miss = [p for p, r in zip(structured, rs) if not custom(r)]
print(f"\n'SQL 구문' 중 개선 룰이 놓친 {len(miss)}개 (앞 15개):")
for p in miss[:15]: print("  ", p[:90])
fp = [s for s, r in zip(sents, rb) if custom(r) or anyal(r)]
print(f"\n정상 중 알림이 난 {len(fp)}개 (앞 8개):")
for s in fp[:8]: print("  ", s[:90])
