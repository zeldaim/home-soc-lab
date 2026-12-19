# 트러블슈팅 기록 (2026-04 ~ 05)

홈 SOC 랩을 만들면서 막힌 것, 원인, 해결, 교훈을 모았다. 원본은 작업 당시 노션에 남긴 일지이고, 여기에는 재현과 판단에 필요한 내용만 옮겼다.
환경: VMware Workstation · Rocky Linux 9 (Docker: Wazuh 4.9.0 single-node, ELK) · Kali Linux · Windows 10 (Sysmon + Wazuh agent)

> 가장 큰 교훈 하나: **룰이 안 뜰 때 실패의 대부분은 룰 문법이 아니라 "확인 없이 고치기"였다.** 고치기 전에 지금 상태를 측정하고(로그가 들어오나 → 부모 룰이 뜨나 → 내 룰이 뜨나), 고친 뒤에는 재시작하고 **새 이벤트로** 다시 잰다.

## 한눈에

| # | 영역 | 증상 | 근본 원인 | 상태 |
|---|---|---|---|---|
| 1 | 탐지 · T1190 | SQLi 커스텀 룰 100005 알럿 없음 | 룰 수정 후 매니저 미재시작 / 재시작 전 로그를 확인 | 해결 |
| 2 | 탐지 · T1110 | SSH 브루트포스 룰 100001 안 보임 | 파일 안의 100001 이 다른 내용(1.1.1.1 단순 탐지)으로 덮여 있었음, 기본 룰 5763 과 조건 겹침 | 해결 |
| 3 | 탐지 · T1046 | Nmap `-sS` 스캔이 로그조차 안 남음 | SYN 스캔은 앱 로그를 만들지 않음 → iptables 로깅 필요, 수집 설정 `log_format` 누락 · 중복 | 해결 |
| 4 | 탐지 · T1547 | Sysmon EventID 13 룰 미발동 | 레벨 0 부모가 있는 Sysmon 룰 체인이 4.9.0 live 분석에서 이어지지 않음 (Wazuh 에 제보 #35707 · #36029, 다른 사용자 재현) | FIM 으로 탐지 성공, Sysmon 경로는 열린 문제 |
| 5 | 운영 · 가용성 | 디스크 100%, Docker 초기화 | 장시간 Nmap → iptables 로그 폭증 → Wazuh queue 30GB 누적 | 해결 (재설치) |
| 6 | 운영 · 설치 | wazuh.indexer 재시작 반복 | 이전 설치의 볼륨에 남은 SSL 인증서 | 해결 (`down -v`) |
| 7 | 운영 · 접속 | Indexer 에 curl 응답 없음 | HTTP 로 요청(HTTPS 필요), 비밀번호의 `@` 를 쉘이 호스트로 해석 | 해결 |
| 8 | ELK | Logstash → Elasticsearch 연결 실패 | 컨테이너 안에서 `localhost` 는 자기 자신 | 해결 |
| 9 | ELK | Kibana "server is not ready yet" | 볼륨 삭제로 `.kibana` 인덱스가 없는데 설정이 옛 인덱스를 참조 | 해결 |
| 10 | ELK | 인덱스 쓰기 차단 | 디스크 flood-stage 워터마크(95%) → read-only | 해결 |
| 11 | Docker | 호스트에서 룰 파일 수정 실패 · XML 깨짐 | 룰은 컨테이너 안 경로, heredoc 의 `< >` 처리, 권한 | 해결 (절차화) |
| 12 | Terraform · Git | push 실패 (100MB 초과) | `.terraform/` provider 바이너리 커밋 | 해결 (`filter-branch`) |
| 13 | VM · 네트워크 | Rocky DHCP 실패, Kibana 외부 접속 불가, SCP 연결 리셋 | 어댑터 미연결 · DHCP 없는 네트워크, NAT 라 포트포워딩 필요, (추정) Windows 방화벽 | 일부 해결 |

---

## 1. SQLi 커스텀 룰 100005 미발동 (T1190)

**증상** Kali 에서 SQLi 요청을 보내면 Apache `access_log` 에는 남는데(`%27%20union%20select...`, 403), Wazuh `alerts.log` 에는 100005 가 없다.

**좁혀 간 순서**
1. 수집 설정: agent `ossec.conf` 에 `<log_format>apache</log_format>` + `/var/log/httpd/access_log` 있음
2. 룰 존재: 매니저 컨테이너 `local_rules.xml` 에 100005 있음
3. 부모 룰: `alerts.log` 에 31103(`SQL injection attempt.`) 발동 확인
4. → 부모는 뜨는데 자식만 안 뜸

**처음의 오진** 응답 코드가 403 이라 부모 룰이 안 뜬다고 봤다. 3번에서 부모가 뜨는 걸 확인해 기각.

**원인** 룰을 고친 뒤 매니저를 재시작하지 않았거나, 재시작한 뒤 **재시작 전 로그**를 보고 있었다. Wazuh 는 룰을 메모리에 올려 쓰고, 지난 로그를 다시 평가하지 않는다. 또 `local_rules.xml` 은 호스트가 아니라 매니저 **컨테이너 안**에 있어서 호스트에서 `sed` 하면 "그런 파일이 없습니다" 가 난다.

**해결** 컨테이너 안에서 룰 확인 → `wazuh-control restart` → **새** 공격 → `alerts.log` 에서 100005 확인.

**실제로 배포한 룰** (README 초안의 `url_match`/`if_group` 예시와 다르다 — 이것이 실제 값)
```xml
<group name="web,sqli,">
  <rule id="100005" level="10">
    <if_sid>31103</if_sid>
    <url>union|select|insert|drop|delete|update|cast|exec|declare|--|%27|%3B</url>
    <description>SQL Injection attempt detected</description>
    <mitre><id>T1190</id></mitre>
  </rule>
  <rule id="100006" level="12" frequency="5" timeframe="60">
    <if_matched_sid>100005</if_matched_sid>
    <same_source_ip />
    <description>SQL Injection Brute Attack - 5 attempts in 60s - MITRE T1190</description>
    <mitre><id>T1190</id></mitre>
  </rule>
</group>
```

**남은 점** 100005 는 `if_sid 31103` 에 매달려 있어서 **기본 룰 31103 이 안 잡는 페이로드는 100005 도 못 잡는다.** `detection-gaps.md` 의 "OR 기반 페이로드 미탐" 은 키워드 목록보다 이 의존 관계를 먼저 확인해야 한다(`wazuh-logtest` 에 실제 access_log 한 줄을 넣어 31103 이 뜨는지 본다). 100006(연쇄 · 차단)은 당시 기록에 "추가, 미검증" 으로 남아 있다.

**교훈** 룰 검증 순서 = 수정 → 재시작 → 새 트래픽 → 알럿 확인. 자식이 안 뜨면 자식보다 부모를 먼저 본다.

## 2. SSH 브루트포스 룰 100001 (T1110)

**증상** 대시보드에 5760(인증 실패) · 5763(기본 브루트포스) 은 뜨는데 커스텀 100001 은 없음.

**원인**
- `local_rules.xml` 의 100001 이 의도한 연쇄 룰이 아니라 예전 실습용 "1.1.1.1 에서 온 실패 단순 탐지" 로 남아 있었다. (`cat > local_rules.xml << EOF` 로 파일 전체를 덮어쓰는 방식이라 어떤 버전이 들어가 있는지 확인하지 않으면 엉킨다. 한때 100001 이 두 번 정의돼 `Rule ID '100001' is duplicated` 도 났다.)
- 기본 룰 5763 은 120초 8회, 커스텀은 60초 5회 — 같은 이벤트(5760)를 보는 겹치는 룰이다.

**해결** 100001 을 `if_matched_sid 5760` + `frequency 5 / timeframe 60` + `same_source_ip` 로 다시 쓰고 재시작 → `rule.id 100001, level 10` 확인.

**교훈** 룰 파일은 저장소에서 관리하고 통째로 배포한다. 컨테이너 안에서 손으로 덮어쓰면 "지금 뭐가 들어가 있는지" 를 잃는다. 커스텀 룰을 만들기 전에 같은 이벤트를 보는 기본 룰이 있는지 먼저 찾는다.

## 3. Nmap 스캔 탐지 (T1046)

**증상** Kali 에서 `nmap -sS` 는 성공하는데 Rocky 에 아무 로그도 없다.

**원인 1** SYN 스캔은 연결을 완성하지 않아서 sshd 같은 앱이 로그를 남기지 않는다. 탐지할 원천 로그가 없다.
**해결 1** iptables 에서 패킷을 `PORTSCAN:` 접두사로 로깅(rate limit `--limit 1/s`) → rsyslog 로 `/var/log/secure`.

**원인 2** 로그는 찍히는데 알럿이 없다. agent `ossec.conf` 의 `/var/log/secure` 블록에 `<log_format>` 이 빠져 있었고, `sed` 로 넣다가 실패해 손으로 고치는 과정에서 두 번 들어갔다. journald 형식으로 읽는 블록도 섞여 있었다.
**해결 2** `<log_format>syslog</log_format>` 하나로 정리, agent 재시작. 룰은 커널 로그 부모(4100) 아래에:
```xml
<rule id="100004" level="10">
  <if_sid>4100</if_sid>
  <match>PORTSCAN</match>
  <description>Nmap port scan detected via iptables</description>
  <mitre><id>T1046</id></mitre>
</rule>
```
`wazuh-logtest` 에 `... kernel: PORTSCAN: IN=eth0 ... PROTO=TCP` 를 넣어 `4100 → 100004 (level 10)` 확인 후 실제 스캔으로 재확인.

**교훈** "탐지할 로그가 존재하는가" 가 룰보다 먼저다. 네트워크 행위는 앱 로그가 아니라 방화벽 · 패킷 수준에서 만들어야 한다.

## 4. T1547.001 레지스트리 Run 키 — Sysmon EventID 13 (미완) · FIM (성공)

**증상** Run 키에 값을 추가하면 Sysmon 로그(EventID 13)는 Windows 에 남고 `archives.json` 까지 도착하는데, 0860 룰(92300) · 커스텀 룰이 한 번도 뜨지 않는다.

**좁혀 간 순서**
1. Windows: `Get-WinEvent ... Id -eq 13` 로 Sysmon 기록 확인
2. 매니저: `archives.json` 에 테스트 값(`EvilToday5`) 도착 확인 → 수집 · 전송은 정상
3. `wazuh-logtest` Phase 2: `win.system.eventID: 13`, `win.eventdata.targetObject: HKU\...\Run\...` — 필드명은 맞다 (처음엔 `win.` 접두사 문제로 오진)
4. Phase 3 가 안 나옴 → logtest 에 JSON 을 붙이면 `json` 디코더로 풀려서 `windows_eventchannel` 체인을 타지 않는 구조적 한계. 실제 알럿으로 검증해야 한다
5. `alerts.json` 에 92300 발동 0건 → 부모 체인을 거꾸로 추적: `60000 (windows_eventchannel) → 60004 (Sysmon 채널) → 61600 → 92300`
6. 61600 이 `win.system.severityValue` 를 `^INFORMATIONS$` 와 비교 — 실제 값은 `INFORMATION`. **여기서 막힘**
7. 수정 시도: 호스트로 복사 → sed → `docker cp` → 권한(`chown wazuh:wazuh`, `chmod 660`) → 재시작. 처음엔 컨테이너 안 파일이 안 바뀌어 있었고, 다시 복사해 반영 확인

8. 61600 을 고쳐도 알럿이 돌아오지 않았다. 부모 룰을 높은 레벨로 덮어쓰기, `decoded_as windows_eventchannel` 독립 룰, `if_sid 60004` 독립 룰, 60000 의 `<category>ossec</category>` 제거까지 모두 실패 → 같은 랩에서 Security 채널(60106 로그온)은 정상이라 **Sysmon 채널 체인에만** 생기는 문제로 범위를 좁혀 Wazuh 에 제보

**커뮤니티 제보**
- [wazuh/wazuh#35707](https://github.com/wazuh/wazuh/issues/35707) (2026-04-27) — EventID 13 이 archives 까지 오는데 알럿이 없음, 시도한 것 전부와 함께
- [wazuh/wazuh#36029](https://github.com/wazuh/wazuh/issues/36029) (2026-05-11) — Sysmon EventID 10 으로 다시 재현해 원인을 좁힌 보고:
  - 4.9.0 에서 기본 Sysmon 룰에 `if_sid` 로 매단 커스텀 룰은 live `analysisd` 에서 **0건**, 같은 룰이 4.7.5 에서는 1,032건
  - `if_group`(`sysmon_event_10`) 으로 바꾸면 바로 발동(11건) — 문서에 없는 동작 변화
  - `wazuh-logtest` 는 실패하는 `if_sid` 룰에 "Alert to be generated" 를 표시 — **logtest 와 실제 분석 결과가 다르다**
- 이후 다른 사용자들이 이어 확인:
  - #36029 댓글: 레벨 0 부모(61612)를 레벨 1 로 올리면 `if_sid` 연결이 살아남 → 레벨 0 부모가 live 상관분석에서 이어지지 않는 문제로 보임
  - [wazuh/wazuh#38098](https://github.com/wazuh/wazuh/issues/38098): #35707 을 인용해 EventID 13 · 11 에서 같은 증상을 재현. 이쪽에서는 `if_group=sysmon_event_13` 도 실패 → EventID 13 에는 `if_group` 우회도 통하지 않을 수 있다

**결과** EventID 13 Sysmon 경로는 아직 열린 문제다 (다음 시도: `if_group sysmon_event_13`, 레벨 0 부모를 `etc/rules` 에서 `overwrite="yes"` 로 레벨 1 로, 최신 Wazuh 에서 재확인). 탐지는 **Wazuh FIM 레지스트리 모니터링**으로 성공했다 (Wazuh 공식 블로그가 안내하는 방식).
```xml
<syscheck>
  <frequency>300</frequency>   <!-- 랩용. 운영은 43200 -->
  <windows_registry arch="both">HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\Run</windows_registry>
  <windows_registry arch="both">HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\RunOnce</windows_registry>
  <windows_registry arch="both">HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run</windows_registry>
</syscheck>
```
Run 키 추가 → 다음 스캔 주기에 rule **752** `Registry Value Entry Added to the System` 발생 (기본 매핑은 T1112).

| | Sysmon EventID 13 | FIM |
|---|---|---|
| 방식 | 실시간 이벤트 | 주기 스캔 (레지스트리는 realtime 미지원) |
| 탐지 지연 | 즉시 | 최대 `frequency` |
| 누가 바꿨나 | 프로세스(`image`)까지 보임 | 값 변경만 |
| 당시 상태 | 미완 | 성공 |

**고칠 점** 커스텀 룰 100220 을 Wazuh 기본 룰셋 파일(`ruleset/rules/0860-sysmon_id_13.xml`) 안에 넣었고, 61600 도 기본 룰셋 파일을 직접 고쳤다. 기본 룰셋은 업그레이드 때 덮어써진다. 커스텀은 `etc/rules/local_rules.xml` 에, 기본 룰을 바꿀 때는 `etc/rules/` 쪽에 `overwrite="yes"` 로 다시 정의해야 한다.

**교훈** 알럿이 없을 때는 파이프라인을 앞에서부터 끊어 본다: 원천(Windows 이벤트) → 수집(`archives.json`) → 디코딩(logtest Phase 2) → **부모 룰 체인** → 내 룰. 이번 병목은 내 룰이 아니라 부모 체인이었고, 범위를 좁히고 나니 내 설정이 아니라 도구 쪽 동작이었다. 그리고 **logtest 통과는 탐지 증명이 아니다** — 최종 확인은 실제 이벤트와 live `alerts.json` 으로.

## 5. 디스크 100% → Docker 초기화 (가용성)

**증상** Rocky 디스크 100%, 서비스 전부 이상.
**원인** Kali 에서 스캔을 오래 돌려 iptables 로그가 폭증 → Wazuh 가 처리 못 한 이벤트가 queue 볼륨에 **30GB** 쌓였다. 데이터가 `/var/lib/containerd/...overlayfs/snapshots/` 에 있어 일반 `rm` 으로 안 지워짐.
**해결** Docker · containerd 중지 → 데이터 디렉터리 삭제 · 재생성 → 재시작 → Wazuh 재설치 후 인증서 → 룰 → iptables(영구 적용) 순서로 복구.
**재발 방지** iptables rate limit 유지, 장시간 자동 스캔 금지, `du -sh /var/ossec/queue/` 모니터링.
**교훈** 공격 시뮬레이션은 탐지 시스템 자체를 마비시킬 수 있다. 로그 양은 곧 가용성 위험이고, 실제 공격자도 이걸 노린다(경보 폭주로 SIEM 을 눈멀게 하기).

같은 시기 VMware 쪽에서도 D 드라이브 여유 2GB 로 VM 강제 리셋 · 스냅샷 삭제 불가가 겹쳤다 (`.vmem` 정리로 복구).

## 6. Wazuh 재설치 시 indexer 재시작 반복

**원인** 이전 설치의 볼륨에 인증서 · 보안 설정이 남아 새 설치와 어긋남 (`ssl_config ... readFile` 실패).
**해결** `docker compose down -v` 로 볼륨까지 지우고 인증서 생성부터 다시.
**교훈** "내렸다 올렸다" 는 볼륨을 지우지 않는다. 깨끗한 재설치는 볼륨까지.

## 7. Wazuh Indexer 에 curl 접속 불가

**원인** ① HTTP 로 요청 → 로그에 `NotSslRecordException` (HTTPS 전용) ② 비밀번호의 `@` 를 curl 이 호스트 구분자로 해석 → `Could not resolve host`
**해결** `curl -k -u "admin:$PW" https://localhost:9200` 에 `read -s PW` 로 비밀번호를 변수로 넘김 → 200.
**디버깅 순서** `docker logs` → `curl -v`(401 인지 TLS 실패인지 구분) → 전달된 값 확인.

## 8. Logstash → Elasticsearch 연결 실패

**원인** Logstash 설정의 `hosts => localhost:9201` — 컨테이너 안의 `localhost` 는 Logstash 자신이다. (9201 은 Wazuh indexer 9200 과 충돌을 피하려고 호스트에 다시 매핑한 포트라 컨테이너끼리는 9200)
**해결** `hosts => elasticsearch:9200` (compose 서비스 이름). Filebeat 크래시, alerts.json 경로 문제도 같은 날 함께 정리.
**교훈** 컨테이너끼리는 서비스 이름 + 컨테이너 포트, 호스트에서는 매핑 포트.

## 9. Kibana "server is not ready yet"

**원인** Docker 재설치 때 Elasticsearch 볼륨이 지워져 `.kibana_8.12.0_001` 인덱스가 사라졌는데, 설정이 그 인덱스를 계속 기다림.
**해결** 없는 인덱스 참조를 지우자 Kibana 가 새 `.kibana` 인덱스를 만들고 초기화 완료.

## 10. Elasticsearch 디스크 워터마크

| 기본값 | 단계 | 동작 |
|---|---|---|
| 85% | low | 새 샤드 배치 중단 |
| 90% | high | 샤드 이동 시작 |
| 95% | flood-stage | 인덱스 read-only → `cluster_block_exception ... flood-stage watermark` |

**복구** 디스크 정리 → `index.blocks.read_only_allow_delete: null` → (랩 한정) 워터마크 완화 → `cluster.routing.allocation.enable: all` (`persistent`). ELK 재시작 후 인덱스가 yellow/red 일 때도 마지막 명령으로 복구했다.

## 11. Docker 안의 룰 파일 다루기

- 룰 · 설정은 매니저 **컨테이너 안** 경로다. 호스트에서 직접 못 고친다.
- `docker exec ... bash -c 'cat >> ... << EOF'` 로 XML 을 넣으면 따옴표 · `< >` 처리가 꼬여 태그가 깨진다 → **호스트 `/tmp` 에 파일 작성 → `docker cp` → 컨테이너 안에서 append** 로 나눴다.
- 복사 후 `chown wazuh:wazuh` + `chmod 660` 안 하면 Permission denied.
- 컨테이너 안에서 고친 설정이 재시작 때 사라지면 볼륨 원본(`/var/lib/docker/volumes/single-node_wazuh_etc/_data/...`)을 고쳐야 한다.
- 레벨 0 부모 룰이 자식을 가로막을 때 기본 룰을 바꾸려면 `overwrite="yes"`.

**다음엔** 룰 파일을 저장소에 두고 볼륨으로 마운트해 배포한다 (손으로 넣고 덮어쓰는 일 자체를 없앤다).

## 12. terraform-soc push 실패

**원인** `.terraform/` 의 provider 바이너리(수백 MB)가 커밋돼 GitHub 100MB 제한 초과. `.gitignore` 는 이미 커밋된 파일에는 소용없다.
**해결** `.gitignore` 추가 + `git filter-branch` 로 히스토리에서 제거. Actions 워크플로 push 는 PAT 에 `workflow` 권한이 있어야 했다. LocalStack 최신 버전은 유료화되어 3.0.0 으로 고정.
**남은 일** `terraform.tfstate` · `terraform.tfstate.backup` 도 같은 이유로 저장소에서 빼야 한다 (state 에는 리소스 정보와 비밀값이 평문으로 들어간다).

## 13. VM · 네트워크

- **Rocky DHCP 실패**: VM 어댑터 'Connected' 누락 · Custom 네트워크라 DHCP 서버 없음 → 어댑터 설정 재적용, NAT 로, `nmcli connection modify ens160 ipv4.method auto` + `nmcli connection up ens160`. 증상은 이미지 pull 실패(`lookup docker.elastic.co ... network is unreachable`)로 먼저 드러났다
- **Kibana 외부 접속 불가**: VMware NAT(VMnet8) 포트포워딩 추가
- **SCP(Windows → Rocky) 연결 리셋**: Rocky 쪽은 iptables policy ACCEPT · firewalld 꺼짐이라 22 는 열려 있었음. `127.0.0.1:2222` 포워딩은 되는데 즉시 끊김 → Windows 방화벽 인바운드 의심. VMware 네트워크 기본값 복원은 VM 전원을 꺼야 해서 **미해결**로 둠
- **Windows Defender**: 실습용 공격 도구를 위해 비활성화했는데 자동 복구됨 → Tamper Protection 을 먼저 꺼야 했다 (실습 VM 한정)

---

## 반복해서 나온 디버깅 순서

```text
1. 원천 로그가 생기나?          (앱 · 커널 · Windows 이벤트)
2. 에이전트가 읽나?             (ossec.conf localfile, log_format)
3. 매니저에 도착하나?           (archives.json, logall_json)
4. 디코딩이 맞나?               (wazuh-logtest Phase 2 필드명)
5. 부모 룰이 뜨나?              (if_sid 체인을 끝까지 거꾸로)
6. 내 룰이 뜨나?                (재시작 후 새 이벤트로)
```

## 자주 쓴 명령

```bash
# 매니저 상태 · 룰 검증 · 알럿
docker exec single-node-wazuh.manager-1 /var/ossec/bin/wazuh-control status
docker exec -it single-node-wazuh.manager-1 /var/ossec/bin/wazuh-logtest
docker exec single-node-wazuh.manager-1 tail -f /var/ossec/logs/alerts/alerts.json
docker exec single-node-wazuh.manager-1 grep -a '"id":"92300"' /var/ossec/logs/alerts/alerts.json | wc -l
docker exec single-node-wazuh.manager-1 grep -a "<테스트값>" /var/ossec/logs/archives/archives.json | tail -1

# 에이전트 연결
docker exec single-node-wazuh.manager-1 /var/ossec/bin/agent_control -l
sudo tcpdump -i any -n port 1514 -c 10                     # Rocky
Test-NetConnection -ComputerName <manager-ip> -Port 1514   # Windows

# queue 용량 (#5 재발 방지)
docker exec single-node-wazuh.manager-1 du -sh /var/ossec/queue/
```
