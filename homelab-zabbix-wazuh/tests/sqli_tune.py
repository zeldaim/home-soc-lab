#!/usr/bin/env python3
"""룰 보강용 분할 시험: CSIC 의 SQLi 후보를 반으로 가른다 (A=보강에 쓰는 쪽, B=건드리지 않고 재는 쪽).
python tests/sqli_tune.py <normal.txt> <anomalous.txt> [rules.xml]   (python re 로 룰 정규식을 직접 돌리는 빠른 근사; 최종 확인은 sqli_csic.py/wazuh-logtest)"""
import re, sys, random, hashlib
sys.stdout.reconfigure(encoding="utf-8")
sys.argv += [None] * 4
sys.path.insert(0, __file__.rsplit("tests", 1)[0] + "tests")
src = open(__file__.replace("sqli_tune.py", "sqli_csic.py"), encoding="utf-8").read()
# sqli_csic 의 parse/target/strict_sqli 만 재사용
ns = {}
exec(src.split("def run(")[0].replace("NORMAL, ANOM = sys.argv[1], sys.argv[2]", "NORMAL, ANOM = None, None").replace("C = sys.argv[3] if len(sys.argv) > 3 else \"zabbix-lab-wazuh-1\"", "C=None"), ns)
parse, target, strict_sqli = ns["parse"], ns["target"], ns["strict_sqli"]
N, A = sys.argv[1], sys.argv[2]
XML = sys.argv[3] or "wazuh/config/local_rules.xml"
x = open(XML, encoding="utf-8").read()
m = re.search(r'<rule id="100007".*?<url type="pcre2">(.*?)</url>', x, re.S)
RX = re.compile(m.group(1))
nor = [target(r) for r in parse(N) if r["m"] == "GET"]
ano = [target(r) for r in parse(A) if r["m"] == "GET"]
sq = [t for t in ano if strict_sqli(t)]
half = lambda t: int(hashlib.md5(t.encode()).hexdigest(), 16) % 2   # 안정적 분할
sa = [t for t in sq if half(t) == 0]; sb = [t for t in sq if half(t) == 1]
na = [t for t in nor if half(t) == 0]; nb = [t for t in nor if half(t) == 1]
hit = lambda t: bool(RX.search(t))
def rep(name, xs): n = sum(map(hit, xs)); print(f"{name}: {n}/{len(xs)} ({100*n/max(1,len(xs)):.1f}%)")
print("룰:", XML)
rep("A(보강용) 엄격 SQLi 탐지", sa); rep("B(보류) 엄격 SQLi 탐지", sb)
rep("정상 A 오탐", na); rep("정상 B 오탐", nb)
if "-v" in sys.argv:
    from urllib.parse import unquote_plus
    for t in [t for t in sa if not hit(t)][:40]: print("  missA", unquote_plus(t.split("?", 1)[-1])[:130])
