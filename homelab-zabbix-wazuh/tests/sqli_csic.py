#!/usr/bin/env python3
"""CSIC 2010 HTTP 데이터셋(정상 36,000 · 이상 25,000 요청)으로 SQLi 룰(100007/100008)의 탐지율 · 오탐률을 잰다 (wazuh-logtest).

  python tests/sqli_csic.py <normalTrafficTraining.txt> <anomalousTrafficTest.txt> [컨테이너]

sqli_corpus.py 와 다른 점: 정상 쪽이 '문서 문장'이 아니라 웹 상점 애플리케이션을 향한 요청 기록이다 (이름 · 주소 · 장바구니 값 등).
한계: ① CSIC 는 실제 운영 서버 로그가 아니라 연구용으로 만든 합성 트래픽이다. ② 이상 요청에는 SQLi 외 XSS · 경로 탐색 등이 섞여 있고
유형 표지가 없어, 'SQLi 후보'는 키워드 + 구분자 휴리스틱으로 내가 가른다. ③ 접속 로그에는 POST 본문이 없으므로 GET(URL 의 쿼리)만 1차 결과로 쓰고,
POST 는 '본문이 URL 쿼리로 로그됐다면' 이라는 가정의 참고치로만 따로 낸다.
"""
import random, re, subprocess, sys
from urllib.parse import urlsplit

sys.stdout.reconfigure(encoding="utf-8")
NORMAL, ANOM = sys.argv[1], sys.argv[2]
C = sys.argv[3] if len(sys.argv) > 3 else "zabbix-lab-wazuh-1"
random.seed(11)
START = re.compile(r"^(GET|POST|PUT|DELETE|HEAD|OPTIONS|TRACE|CONNECT) (http\S+) HTTP/1\.[01]")

def parse(path):
    reqs, cur = [], None
    for ln in open(path, encoding="latin-1"):
        ln = ln.rstrip("\r\n")
        m = START.match(ln)
        if m:
            cur = {"m": m.group(1), "u": m.group(2), "body": []}; reqs.append(cur); continue
        if cur is not None and ln and not re.match(r"^[A-Za-z-]+: ", ln):
            cur["body"].append(ln)
    return reqs

def target(r, with_body=False):
    s = urlsplit(r["u"]); t = s.path + (("?" + s.query) if s.query else "")
    if with_body and r["body"]:
        t += ("&" if "?" in t else "?") + "".join(r["body"])
    return t

KW = re.compile(r"(\b(or|and|union|select|sleep|waitfor|benchmark|drop|insert|update|delete|exec|having|order\s+by|group\s+by|from|where)\b|--|%27|'|%22|;)", re.I)
OPS = re.compile(r"(--|#|;|=|'|\"|\(|\||%27|%23|/\*)")
def sqli_like(t): return bool(KW.search(t) and OPS.search(t.split("?", 1)[-1]))

from urllib.parse import unquote_plus
STRICT = re.compile(r"(union\s+(all\s+)?select|select\s.+\sfrom|delete\s+from|drop\s+(table|database)|insert\s+into|update\s+\w+\s+set|'\s*or\s*'|or\s*'?\w+'?\s*=\s*'?\w+|waitfor\s+delay|sleep\s*\(|benchmark\s*\(|'\s*--|;\s*(drop|delete|insert|update|select|shutdown))", re.I)
def strict_sqli(t): return bool(STRICT.search(unquote_plus(t.split("?", 1)[-1])))

def run(targets, tag):
    out = []
    for i in range(0, len(targets), 100):
        chunk = targets[i:i + 100]
        lines = [f'10.{(i + j) // 250 % 250}.{(i + j) % 250}.{9 if tag == "a" else 8} - - [14/Apr/2026:14:30:01 +0900] "GET {p} HTTP/1.1" 200 512 "-" "Mozilla/5.0"' for j, p in enumerate(chunk)]
        r = subprocess.run(["docker", "exec", "-i", C, "/var/ossec/bin/wazuh-logtest"], input="\n".join(lines) + "\n", capture_output=True, text=True, timeout=900, encoding="utf-8", errors="replace")
        for b in (r.stdout + r.stderr).split("**Phase 1: Completed pre-decoding.")[1:]:
            p3 = b.split("**Phase 3: Completed filtering (rules).")[-1]
            rid = re.search(r"id: '(\d+)'", p3); lv = re.search(r"level: '(\d+)'", p3)
            out.append((rid.group(1) if rid else "-", int(lv.group(1)) if lv else 0))
    return out

custom = lambda r: r[0] in ("100007", "100008")
anyal = lambda r: r[1] >= 3
def rate(res, pick): n = sum(1 for r in res if pick(r)); return f"{n}/{len(res)} ({100 * n / max(1, len(res)):.1f}%)"

nor, ano = parse(NORMAL), parse(ANOM)
print(f"파싱: 정상 {len(nor)}건 · 이상 {len(ano)}건 (메서드: 정상 {sorted({r['m'] for r in nor})}, 이상 {sorted({r['m'] for r in ano})})")
ng = [r for r in nor if r["m"] == "GET"]; ag = [r for r in ano if r["m"] == "GET"]
np_ = [r for r in nor if r["m"] == "POST"]; ap = [r for r in ano if r["m"] == "POST"]
print(f"GET: 정상 {len(ng)} · 이상 {len(ag)} / POST: 정상 {len(np_)} · 이상 {len(ap)}")
N = 1500
ng_s = random.sample(ng, min(N, len(ng)))
ag_sql = [r for r in ag if sqli_like(target(r))]
ag_oth = [r for r in ag if not sqli_like(target(r))]
ag_sql_s = random.sample(ag_sql, min(N, len(ag_sql)))
ag_oth_s = random.sample(ag_oth, min(500, len(ag_oth)))
rn = run([target(r) for r in ng_s], "b")
rs = run([target(r) for r in ag_sql_s], "a")
ro = run([target(r) for r in ag_oth_s], "a")
print(f"\n[GET] 정상 {len(rn)}건 표본 | 개선 룰 오탐 {rate(rn, custom)} | 아무 알림 {rate(rn, anyal)}")
print(f"[GET] 이상 중 SQLi 후보(휴리스틱) {len(ag_sql)}건 중 {len(rs)}건 표본 | 개선 룰 {rate(rs, custom)} | 아무 알림 {rate(rs, anyal)}")
print(f"[GET] 이상 중 SQLi 후보 아님 {len(ag_oth)}건 중 {len(ro)}건 표본 | 개선 룰 {rate(ro, custom)} | 아무 알림 {rate(ro, anyal)}  (XSS · 경로 탐색 등이라 안 걸려도 정상)")
fp = [target(r) for r, x in zip(ng_s, rn) if custom(x) or anyal(x)]
print(f"\n정상 중 알림이 난 {len(fp)}건 (앞 10개):")
for s in fp[:10]: print("  ", s[:110])
miss = [target(r) for r, x in zip(ag_sql_s, rs) if not custom(x)]
print(f"\nSQLi 후보 중 개선 룰이 놓친 {len(miss)}건 (앞 10개):")
for s in miss[:10]: print("  ", s[:110])
ag_strict = [r for r in ag if strict_sqli(target(r))]
ag_strict_s = random.sample(ag_strict, min(N, len(ag_strict)))
rst = run([target(r) for r in ag_strict_s], "a")
print(f"\n[GET] '엄격한 SQLi'(SQL 구문이 실제로 있는 것: union select · select..from · delete from · drop table · 'or' · ; drop 등, URL 디코딩 후) {len(ag_strict)}건 중 {len(rst)}건 표본 | 개선 룰 {rate(rst, custom)} | 아무 알림 {rate(rst, anyal)}")
miss2 = [unquote_plus(target(r)) for r, x in zip(ag_strict_s, rst) if not custom(x)]
print(f"엄격한 SQLi 중 개선 룰이 놓친 {len(miss2)}건 (앞 12개, 디코딩):")
for s_ in miss2[:12]: print("  ", s_[:120])
# POST: 본문이 URL 쿼리로 로그됐다는 가정 (참고치)
ps_n = random.sample(np_, min(800, len(np_))); ps_a = random.sample([r for r in ap if sqli_like(target(r, True))], min(800, len([r for r in ap if sqli_like(target(r, True))])))
rpn = run([target(r, True) for r in ps_n], "b"); rpa = run([target(r, True) for r in ps_a], "a")
print(f"\n[POST, 본문을 쿼리로 가정 - 참고] 정상 {len(rpn)}건 오탐 {rate(rpn, custom)} | SQLi 후보 {len(rpa)}건 탐지 {rate(rpa, custom)}")
