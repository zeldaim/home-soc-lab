# zabbix-lab — Zabbix 7.0 + FortiGate 모사 홈랩

`docker compose up -d` → http://127.0.0.1:8081 (Admin / 비밀번호는 `.env` 의 `ZBX_ADMIN_PASSWORD`, 커밋 금지).

## 구성
- `zbx-db`(PostgreSQL 15) · `zbx-server` · `zbx-web` (Zabbix 7.0.32)
- `snmpsim`: FortiGate 모사 SNMP 에이전트 (community `fortigate`). 값은 `snmpsim/make_fortigate.py normal|incident` 로 바꾸고 `docker compose restart snmpsim`.
- 템플릿: MagnoMonteCerqueira/fortinet-zabbix 의 4.4 템플릿을 7.0 으로 변환해 import (참고: Zabbix 7.0 에는 공식 "FortiGate by SNMP" 템플릿이 이미 있다).

## 변환 · 추가 (원본 대비)
- 7.0 에 없는 옛 모듈 템플릿 링크 3개(EtherLike-MIB · Generic · Interfaces SNMPv2)와, 그 모듈의 icmppingsec 항목을 쓰는 "ICMP response time" 그래프 제거.
- 트리거 식은 import 가 7.0 문법으로 자동 변환한다 (`{$CPU.UTIL.CRIT}` 같은 매크로는 유지됨).
- 보안 트리거 4개 추가: VPN 터널 감소(High) · IPS 심각 탐지 증가(High) · HA 모드 변경(Average) · SSL-VPN 사용자 초과(Warning, `{$SSLVPN.USERS.MAX}`=20).

## 검증 결과 (2026-12-20, 모사 장비)
normal → incident 로 바꾼 뒤 6개 트리거 모두 발화:
| 트리거 | 발화까지 | 비고 |
|---|---|---|
| VPN 터널 감소 · IPS 심각 증가 · HA 변경 · SSL-VPN 초과 | 수집 1주기 (1분 이내) | `change()` 트리거는 값이 같아지면 1분 뒤 자동 해소 |
| CPU 80% 초과 · 메모리 80% 초과 | 약 5분 | `min(5m)` 이라 5분 지속해야 함 |

## 한계
- 모사 데이터는 템플릿 항목 40개 중 6개만 값이 있다. 나머지는 '값 없음'.
- `change()` 보안 트리거는 1분 만에 자동 해소돼, 알림 채널이 그 사이 못 받으면 놓칠 수 있다 (개선: 수동 닫기 또는 `count()` 기반).

## Wazuh vs Zabbix 비교 (2026-12-20)
같은 장애 5가지를 Zabbix 는 SNMP 수치로, Wazuh 는 FortiGate 로그(`wazuh/fortigate_incidents.log`)로 본 결과.
Wazuh 는 4.9.0 매니저 단독, `wazuh/config/ossec.conf` 에서 취약점 탐지(vulnerability-detection)를 끄고 로그 수집(`/var/log/fgt-sim/fortigate.log`)을 추가했다.

| 장애 | Zabbix | Wazuh | 
|---|---|---|
| VPN 터널 다운 | High (터널 수 감소, 1분 내) | rule 81636, level 1, **알림 없음** |
| HA 전환 | Average (모드 변경) | rule 81642, level 3, 알림 (설명은 "member join") |
| IPS 심각 탐지 | High (카운터 증가) | rule 81629, level 6, 알림 ("attack dropped") |
| 관리자 로그인 실패 | **감지 못 함** (SNMP 에 없음) | rule 81606, level 4, 알림 |
| 메모리 부족 (conserve mode) | Average (80% 초과 5분 지속) | rule 81603, level 0, **알림 없음** |

읽는 법: Zabbix 는 장비 상태 수치(VPN 터널 수, CPU, 메모리), Wazuh 는 이벤트 로그(로그인 실패, 공격 차단)에 강하다. 서로의 사각지대를 메운다.

한계 (중요):
- Wazuh 입력은 **내가 FortiOS 형식을 흉내 내 직접 쓴 로그 5줄**이다. 실제 FortiGate 로그가 아니므로 logid · 문구에 따라 매칭 결과가 달라질 수 있다.
- HA 로그의 "member join" 설명은 샘플 문구 때문에 매칭된 것으로, 실제 failover 로그의 룰과 다를 수 있다.
- Wazuh 는 룰 매칭만 봤고 인덱서 · 대시보드 · 알림 전송은 구성하지 않았다.
- 기본값의 취약점 탐지를 켜 두면 CVE 피드로 컨테이너가 8GB 넘게 커진다 (이 홈랩에서 두 번 겪음).

## 토폴로지
![topology](docs/img/topology.png)

(아래는 같은 구조의 텍스트 버전, GitHub 에서 그림으로 렌더링된다)

```mermaid
flowchart LR
  subgraph host["Windows 호스트 (Docker Desktop)"]
    subgraph net["docker network: zabbix-lab_default"]
      SIM["snmpsim<br/>FortiGate 모사<br/>UDP 161, community fortigate"]
      ZS["zbx-server<br/>Zabbix 7.0"]
      DB[("zbx-db<br/>PostgreSQL 15")]
      ZW["zbx-web<br/>nginx + PHP"]
      WZ["wazuh<br/>manager 4.9.0<br/>취약점 탐지 OFF"]
    end
    LOG[["wazuh/logs/fortigate.log<br/>(FortiGate 형식 로그)"]]
  end
  USER(("브라우저<br/>127.0.0.1:8081"))
  SIM -- "SNMP v2c 폴링 1분" --> ZS
  ZS <--> DB
  ZW <--> ZS
  ZW <--> DB
  USER --> ZW
  LOG -- "localfile 수집" --> WZ
  WZ --> ALERT["alerts.json<br/>(룰 매칭 알림)"]
```
- Zabbix 쪽은 **수치**(CPU · 메모리 · VPN 터널 수 · IPS 카운터), Wazuh 쪽은 **이벤트 로그**를 본다.
- 웹 화면은 `127.0.0.1` 에만 열려 있다 (외부 노출 없음).

## 시험 로그 출처
- `wazuh/fortigate_incidents.log`: 직접 만든 5줄 샘플.
- Wazuh 공식 테스트 로그 32건(`ruleset/testing/tests/fortigate.ini`, 커뮤니티 제공 FortiGate 3.0~6.0 로그, 기대 룰 번호 포함)을 4.9.0 매니저로 돌려 32/32 룰 일치 확인. 라이선스 때문에 레포에는 복사하지 않고 아래 주소에서 받는다:
  `https://raw.githubusercontent.com/wazuh/wazuh/v4.9.0/ruleset/testing/tests/fortigate.ini`

## home-soc-lab 시나리오 재현 (2026-12-20)
`zeldaim/home-soc-lab` 의 탐지 룰(100001 · 100004 · 100005 · 100006, 재현 중 발견한 공백을 메우려 100002 추가)을 이 홈랩의 Wazuh 4.9.0 에 `wazuh/config/local_rules.xml` 로 올리고, 공격 로그를 `wazuh-logtest` 세션으로 재생했다. 로그는 직접 만든 샘플이다 (`wazuh/attacks/attack_samples.json`). 상세 결과와 해석은 `home-soc-lab/docs/replay-2026-12-20.md`.

## 화면 캡처 (장애 상태, 2026-12-20)
| 문제 목록: 트리거 6개 발화 (4개는 1분 뒤 RESOLVED) | 최신 데이터: 항목 40개 중 6개만 값이 있음 |
|---|---|
| ![problems](docs/img/zabbix-problems.png) | ![latest](docs/img/zabbix-latest-data.png) |

문제 목록 맨 아래 "Zabbix agent is not available" 은 기본 호스트 `Zabbix server` 에 에이전트 컨테이너를 따로 띄우지 않아서 나는 것으로, 이 실습과 무관하다.

## RTU 연동 시험 (2026-12-20)
`reservoir-rtu-lab` 의 **실제 `modbus/sidecar_proxy.py`** 를 컨테이너 `rtu-sidecar` 에서 돌리고, 그 뒤에 RTU 대역(`rtu-real/rtu_stub.py`, 수위를 돌려주는 Modbus 스텁)을, 앞에는 트래픽 생성기(`rtu-real/traffic.py`)를 둔다. 지표는 사이드카 코드가 만들고, Zabbix 의 `RTU Sidecar by HTTP` 템플릿이 읽는다 (템플릿과 결과는 `reservoir-rtu-lab` 의 `monitoring/zabbix/`, 브랜치 `feat/zabbix-rtu-template`).

- 모드 바꾸기: `echo incident > rtu-real/state/mode` (normal · incident · dry). 트래픽 생성기가 1초마다 읽는다.
- 사이드카 코드 위치는 `.env` 의 `RTU_REPO_DIR` (기본 `../reservoir-rtu-lab`). 지표 포트(9102)는 컨테이너 네트워크 안에서만 열린다.
- 한계: 실제 RTU 장치(ESP32)는 쓰지 않았다. 프록시 모드는 서버의 안전 모드 · 차단 지시를 받지 않아 그 두 경보는 시험하지 못했다.
- `rtu-metrics-sim`(nginx 로 고정 지표 제공)은 초기 시험용으로 남겨 두었다. 실제 사이드카를 쓰면 필요 없다.

## 실제 분석기 · 코퍼스 · 게이트웨이 확인 (2026-12-21)
- `python tests/live_replay.py`: logtest 가 아니라 **실제 Wazuh 분석기**(`alerts.json`)로 확인한다. 시나리오 15개 + Active Response 3개, 18/18 통과. 입력은 `wazuh/logs/*.log` 에 덧붙이고 Wazuh 로그 수집기가 읽는다 (`ossec.conf` 의 localfile).
- **logtest 와 실제가 달랐던 점:** 커널 타임스탬프가 없는 단순화한 PORTSCAN 줄(`kernel: PORTSCAN: IN=...`)은 logtest 에서는 100004 가 걸리지만 실제 분석기에는 3번 모두 도달하지 않았다. 실제 iptables 형식(`kernel: [12345.678901] PORTSCAN: ... SYN`)은 3번 모두 100004 가 발화했다. 도달하지 않는 원인은 확인하지 못했다.
- `python tests/sqli_corpus.py`: SecLists SQLi 페이로드 344개 + 자연어 검색어 389개로 SQLi 룰을 잰다 (수치는 `home-soc-lab/docs/replay-2026-12-20.md`).
- Active Response: 연쇄 룰(100001 · 100002 · 100008)이 발화하면 시험용 명령 `wazuh/active-response/ar-test.sh` 가 실행된다. **iptables 차단이 아니라 실행 경로만** 확인한 것이다.
- `rtu-gateway`: 실제 `gateway.py` 를 가짜 관제 서버와 함께 돌려 RTU 템플릿의 `safe_mode` · `blocked_sources` 경보를 확인했다 (`rtu-real/gw_*.py`). 장치 비밀값 파일은 쓰지 않고 가짜 값으로 만든다.

## SQLi 룰 재측정: CSIC 2010 (2026-12-22)
`python tests/sqli_csic.py <normalTrafficTraining.txt> <anomalousTrafficTest.txt>` — 기존 `sqli_corpus.py` 의 "정상 = 문서 문장" 한계를, 웹 상점 앱을 향한 **요청 기록**(CSIC 2010 HTTP 데이터셋: 정상 36,000 · 이상 25,065)으로 바꿔 다시 쟀다. 룰은 튜닝하지 않고 현재 상태(100007/100008) 그대로, 실제 Wazuh 의 `wazuh-logtest` 로 쟀다.

| 대상 | 개선 룰(100007/100008) | 아무 알림(내장 룰 포함) |
|---|---|---|
| 정상 GET 1,500건(무작위 표본) 오탐 | **0 / 1,500** | 0 / 1,500 |
| 정상 POST 800건(본문을 쿼리로 가정) 오탐 | 0 / 800 | - |
| '엄격한 SQLi' GET 818건(전수) 탐지 | **552 / 818 (67.5%)** | 733 / 818 (89.6%) |
| SQLi 후보(느슨한 휴리스틱) GET 1,500건 표본 | 470 / 1,500 (31.3%) | 807 / 1,500 (53.8%) |
| SQLi 가 아닌 이상 GET 500건 표본(XSS · 경로 탐색 등) | 0 / 500 | 3 / 500 |

**읽는 법 · 한계 (중요)**
- CSIC 는 운영 서버의 실제 로그가 아니라 **연구용으로 만든 합성 트래픽**이다. "실제 접속 로그로 재측정"의 대체물이지 실제 로그 그 자체가 아니다.
- 이상 요청에는 유형 표지가 없어 'SQLi'를 내가 정규식으로 가른다. 느슨한 후보(2,083건)에는 XSS · SSI(`<!--#exec`) 가 섞여 있어 31.3% 는 과소 평가다. SQL 구문이 실제로 있는 '엄격한' 기준(818건)이 더 의미 있는 수치이며, 이 기준도 내 판단이다.
- 접속 로그에는 POST 본문이 없다. POST 수치는 "본문이 URL 쿼리로 로그됐다면"이라는 가정의 참고치다.
- 정상 GET 이 0/1,500 인 것은 좋지만, 표본이고 정상 쪽 입력이 단조롭다(웹 상점 한 곳).

**놓친 266건의 유형 (룰 공백):** 공백 없는 `'OR'a='a` · 따옴표 뒤 바로 `DELETE FROM`(`' DELETE FROM USERS`) · `'; DROP TABLE usuarios; SELECT ...` 같은 **스택드(;) 쿼리**. 룰 100007/100008 은 SecLists 페이로드로 다듬은 것이라 이 형태를 못 본다. 이번 데이터로 룰을 곧바로 고치면 같은 데이터로 튜닝해 다시 재는 셈이라 수치가 부풀므로, **고치지 않았다.** 고친다면 CSIC 를 둘로 나눠 한쪽으로 튜닝하고 다른 쪽으로 재야 한다.

## SQLi 룰 보강: 공백 없는 `'OR'a='a` · 따옴표 뒤 `DELETE FROM` · `;`/`%3B` 스택드 쿼리 (2026-12-23)
룰 100007 에 세 형태를 추가했다: ① `'or'`·`'and'`(따옴표로 둘러싼 연산자) ② 따옴표 뒤 `delete from`·`drop table|database`·`insert into`·`truncate table` ③ `;` 뿐 아니라 `%3B` 뒤의 `drop|delete|insert|update|select|truncate|shutdown`.
`python tests/sqli_tune.py <normal> <anomalous>` 는 SQLi 후보를 해시로 둘(A·B)로 갈라 파이썬 정규식으로 룰을 빠르게 잰다. 이 시험에서 보강 전→후:

| | 보강 전 | 보강 후 |
|---|---|---|
| A(보강 때 본 쪽) 엄격 SQLi | 249/379 (65.7%) | 379/379 |
| B(보지 않은 쪽) 엄격 SQLi | 303/439 (69.0%) | 439/439 |
| 정상 GET 28,000건 오탐 | 0 | 0 |

wazuh-logtest 재확인: 엄격 SQLi 818/818, 정상 GET 1,500 오탐 0, 정상 POST 800 오탐 0, `tests/replay.py` 전부 PASS, `sqli_corpus.py` 정상 검색어 오탐 0/389 유지.

**이 100% 를 일반화된 성능으로 읽으면 안 된다.** CSIC 공격은 몇 개의 템플릿(`'OR'a='a`, `' DELETE FROM USERS`, `'; DROP TABLE usuarios; SELECT …`)을 변형 없이 반복 생성한 것이라, A/B 로 갈라도 같은 템플릿이 양쪽에 들어간다. B 는 "보지 않은 데이터"이지 "보지 않은 공격 유형"이 아니다. 새 공격 형태에 대한 효과는 이 시험으로 알 수 없고, 엄격 SQLi 의 정의(내가 쓴 휴리스틱)도 이 규칙들과 겹친다.
느슨한 SQLi 후보 1,500건 표본 탐지율은 31.3% → 44.8% 로 올랐지만 이 후보군에는 SQLi 가 아닌 것도 섞여 있다.
