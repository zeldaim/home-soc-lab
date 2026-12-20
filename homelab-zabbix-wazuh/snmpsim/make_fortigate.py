"""FortiGate 모사 SNMP 데이터(.snmprec)를 만든다. 사용: python make_fortigate.py [normal|incident]
normal   = 평상시 (CPU 20%, 메모리 40%, VPN 터널 5개, IPS 심각 탐지 3건, HA 모드 1)
incident = 장애/공격 상황 (CPU 95%, 메모리 90%, VPN 터널 2개, IPS 심각 탐지 9건, HA 모드 2, SSL-VPN 사용자 35명)
OID 는 fortinet-zabbix 템플릿 항목에서 가져왔다. 템플릿의 나머지 항목은 값이 없어 '지원 안 됨'으로 나온다.
"""
import sys
from pathlib import Path

F = "1.3.6.1.4.1.12356.101."
state = sys.argv[1] if len(sys.argv) > 1 else "normal"
inc = state == "incident"
rows = {
    "1.3.6.1.2.1.1.1.0": ("4", "FortiGate-60F sim (homelab)"),
    "1.3.6.1.2.1.1.2.0": ("6", "1.3.6.1.4.1.12356.101.1.601"),
    "1.3.6.1.2.1.1.3.0": ("67", "123456"),
    "1.3.6.1.2.1.1.5.0": ("4", "fgt-sim"),
    F + "4.1.3.0": ("66", "95" if inc else "20"),       # fgSysCpuUsage
    F + "4.1.4.0": ("66", "90" if inc else "40"),       # fgSysMemUsage
    F + "12.1.1.0": ("66", "2" if inc else "5"),        # fgVpnTunnelUpCount
    F + "12.2.3.1.2.1": ("66", "35" if inc else "4"),   # fgVpnSslStatsLoginUsers
    F + "9.2.1.1.3.1": ("65", "9" if inc else "3"),     # fgIpsCritSevDetections
    F + "13.1.1.0": ("2", "2" if inc else "1"),         # fgHaSystemMode
}
lines = [f"{o}|{t}|{v}" for o, (t, v) in sorted(rows.items(), key=lambda kv: tuple(int(x) for x in kv[0].split(".")))]
out = Path(__file__).parent / "data" / "fortigate.snmprec"
out.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
print(state, "->", out)
