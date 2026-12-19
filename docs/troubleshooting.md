# 트러블슈팅 요약 (2026-04 ~ 05)

이 랩에서 막힌 것을 한눈에 보는 요약이다. **상세 기록(명령 · 화면 · 원인 추적)의 원본은 [soc-detection-notes](https://github.com/zeldaim/soc-detection-notes)** 에 있고, 여기서는 표와 링크만 둔다.
환경: VMware Workstation · Rocky Linux 9 (Docker: Wazuh 4.9.0 single-node, ELK) · Kali Linux · Windows 10 (Sysmon + Wazuh agent)

> 가장 큰 교훈: **룰이 안 뜰 때 실패의 대부분은 룰 문법이 아니라 "확인 없이 고치기"였다.** 고치기 전에 지금 상태를 측정하고, 고친 뒤에는 재시작하고 **새 이벤트로** 다시 잰다. logtest 통과는 탐지 증명이 아니다 — 최종 확인은 live `alerts.json`.


## 한눈에

| # | 증상 | 근본 원인 | 상태 | 상세 |
|---|---|---|---|---|
| 1 | SQLi 커스텀 룰 100005 알럿 없음 (T1190) | 룰 수정 후 매니저 미재시작 / 재시작 전 로그를 확인. 100005 는 기본 룰 31103 의 자식 | 해결 · 100006 과 자동 차단은 미검증 | [sqli-custom-rule-not-firing][snd-sqli] |
| 2 | SSH 브루트포스 룰 100001 안 보임 (T1110) | 파일 안의 100001 이 다른 내용으로 덮여 있었음, 기본 룰 5763 과 조건 겹침 | 해결 | [ssh-bruteforce-rule-100001][snd-ssh] |
| 3 | Nmap `-sS` 가 로그조차 안 남음 (T1046) | SYN 스캔은 앱 로그를 만들지 않음 → iptables 로깅, `localfile` 의 `log_format` 누락 · 중복 | 해결 | [T1046-nmap-portscan][snd-nmap] · [rule-xml-structure-error][snd-xml] |
| 4 | Sysmon EventID 13 룰 미발동 (T1547) | 레벨 0 부모가 있는 Sysmon 룰 체인이 4.9.0 live 분석에서 이어지지 않음 → Wazuh 에 제보 ([#35707](https://github.com/wazuh/wazuh/issues/35707), [#36029](https://github.com/wazuh/wazuh/issues/36029)), 다른 사용자 재현 ([#38098](https://github.com/wazuh/wazuh/issues/38098)) | FIM 으로 탐지 성공, Sysmon 경로는 열린 문제 | [T1547 6편: 제보와 이후][snd-t1547] |
| 5 | 디스크 100%, Docker 초기화 | 장시간 Nmap → iptables 로그 폭증 → Wazuh queue 30GB | 해결 (재설치, rate limit, queue 모니터링) | [disk-100-docker-reset][snd-disk] |
| 6 | wazuh.indexer 재시작 반복 | 이전 설치의 볼륨에 남은 SSL 인증서 | 해결 (`down -v`) | [wazuh-ssl-certificate-leftover][snd-ssl] |
| 7 | Indexer 에 curl 응답 없음 + VM 디스크 풀 | HTTP 로 요청(HTTPS 필요), 비밀번호 `@` 를 호스트로 해석 / D 드라이브 0바이트 | 해결 | [wazuh-indexer-disk-full][snd-idx] |
| 8 | Logstash → Elasticsearch 연결 실패 | 컨테이너 안의 `localhost` 는 자기 자신 → 서비스 이름 `elasticsearch:9200` | 해결 | [logstash-elasticsearch-connection][snd-ls] |
| 9 | Kibana "server is not ready yet" | 볼륨 삭제로 `.kibana` 인덱스가 없는데 설정이 옛 인덱스를 참조 | 해결 (참조 제거 → 새 인덱스 생성) | 아래 |
| 10 | Elasticsearch 인덱스 쓰기 차단 | 디스크 flood-stage 워터마크(95%) → read-only | 해결 | 아래 |
| 11 | Terraform push 실패 | `.terraform/` provider 바이너리 커밋 (100MB 초과) | 해결 (`.gitignore` + `filter-branch`) | 아래 |
| 12 | Rocky DHCP 실패 · Kibana 외부 접속 불가 · SCP 리셋 | VM 어댑터 미연결 · DHCP 없는 네트워크, NAT 포트포워딩, (추정) Windows 방화벽 | 일부 해결 | 아래 |

[snd-sqli]: https://github.com/zeldaim/soc-detection-notes/blob/main/troubleshooting/wazuh-rules/sqli-custom-rule-not-firing.md
[snd-ssh]: https://github.com/zeldaim/soc-detection-notes/blob/main/troubleshooting/wazuh-rules/ssh-bruteforce-rule-100001.md
[snd-nmap]: https://github.com/zeldaim/soc-detection-notes/blob/main/detection/T1046-nmap-portscan.md
[snd-xml]: https://github.com/zeldaim/soc-detection-notes/blob/main/troubleshooting/wazuh-rules/rule-xml-structure-error.md
[snd-t1547]: https://github.com/zeldaim/soc-detection-notes/blob/main/detection/T1547-persistence/06-upstream-reports.md
[snd-disk]: https://github.com/zeldaim/soc-detection-notes/blob/main/troubleshooting/infra/disk-100-docker-reset.md
[snd-ssl]: https://github.com/zeldaim/soc-detection-notes/blob/main/troubleshooting/infra/wazuh-ssl-certificate-leftover.md
[snd-idx]: https://github.com/zeldaim/soc-detection-notes/blob/main/troubleshooting/infra/wazuh-indexer-disk-full.md
[snd-ls]: https://github.com/zeldaim/soc-detection-notes/blob/main/troubleshooting/infra/logstash-elasticsearch-connection.md

## 반복해서 나온 디버깅 순서

```text
1. 원천 로그가 생기나?          (앱 · 커널 · Windows 이벤트)
2. 에이전트가 읽나?             (ossec.conf localfile, log_format)
3. 매니저에 도착하나?           (archives.json, logall_json)
4. 디코딩이 맞나?               (wazuh-logtest Phase 2 필드명)
5. 부모 룰이 뜨나?              (if_sid 체인을 끝까지 거꾸로)
6. 내 룰이 뜨나?                (재시작 후 새 이벤트로, live alerts.json 에서)
```

## soc-detection-notes 에 없는 짧은 기록

**9. Kibana "server is not ready yet"** — Kibana 는 시작할 때 `.kibana` 인덱스가 green 이 될 때까지 기다린다. Docker 재설치로 Elasticsearch 볼륨이 지워져 `.kibana_8.12.0_001` 이 사라졌는데 설정이 그 이름을 계속 찾았다. 없는 인덱스 참조를 지우자 Kibana 가 새 `.kibana` 를 만들고 초기화를 마쳤다.

**10. 디스크 워터마크** — 85% low(새 샤드 배치 중단) · 90% high(샤드 이동) · 95% flood-stage(인덱스 read-only, `cluster_block_exception`). 복구: 디스크 정리 → `index.blocks.read_only_allow_delete: null` → (랩 한정) 워터마크 완화 → `cluster.routing.allocation.enable: all` (`persistent`). ELK 재시작 후 인덱스가 yellow/red 일 때도 마지막 명령으로 복구했다.

**11. terraform-soc push** — `.gitignore` 는 이미 커밋된 파일에는 소용없어 `git filter-branch` 로 히스토리에서 `.terraform/` 을 뺐다. Actions 워크플로 push 는 PAT 에 `workflow` 권한이 필요했고, LocalStack 최신 버전 유료화로 3.0.0 에 고정했다. (`terraform.tfstate` 도 같은 이유로 저장소에서 빼야 한다)

**12. VM · 네트워크** — Rocky DHCP 실패는 이미지 pull 실패(`lookup docker.elastic.co ... network is unreachable`)로 먼저 드러났다: VM 어댑터 'Connected' 누락 · Custom 네트워크라 DHCP 서버 없음 → 어댑터 설정 재적용, NAT, `nmcli connection modify ens160 ipv4.method auto` + `nmcli connection up ens160`. Kibana 외부 접속은 VMware NAT(VMnet8) 포트포워딩으로 해결. SCP(Windows → Rocky `127.0.0.1:2222`) 는 포워딩은 되는데 즉시 리셋 — Windows 방화벽 인바운드로 추정, 네트워크 기본값 복원은 VM 을 꺼야 해서 미해결로 둠.
