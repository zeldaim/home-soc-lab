"""RTU 사이드카(modbus/sidecar.py Metrics.render)와 같은 형식의 /metrics 파일을 만든다. 사용: python make_metrics.py normal|incident
normal   = 수위 120cm, 안전 모드 꺼짐, 차단 0, 거부 카운터 기준값
incident = 수위 195cm(넘침), 안전 모드 켜짐, 차단 2, 거부 카운터 증가(안전 범위 위반 +3, 쓰기 제한 +2, 권한 없음 +1)
"""
import sys
from pathlib import Path

inc = (sys.argv[1] if len(sys.argv) > 1 else "normal") == "incident"
unsafe, rate, norole = (13, 4, 1) if inc else (10, 2, 0)
text = f'''# HELP rtu_modbus_requests_total Modbus requests by function code
# TYPE rtu_modbus_requests_total counter
rtu_modbus_requests_total{{fc="3"}} {240 if inc else 120}
rtu_modbus_requests_total{{fc="6"}} {30 if inc else 12}
# HELP rtu_modbus_denied_total Requests denied by the sidecar, by reason
# TYPE rtu_modbus_denied_total counter
rtu_modbus_denied_total{{reason="no_role"}} {norole}
rtu_modbus_denied_total{{reason="rate"}} {rate}
rtu_modbus_denied_total{{reason="unsafe:valve_close_at_overflow"}} {unsafe}
# TYPE rtu_level_cm gauge
rtu_level_cm {195 if inc else 120}
# TYPE rtu_safe_mode gauge
rtu_safe_mode {1 if inc else 0}
# TYPE rtu_blocked_sources gauge
rtu_blocked_sources {2 if inc else 0}
'''
out = Path(__file__).parent / "metrics"
out.write_text(text, encoding="utf-8", newline="\n")
print("normal" if not inc else "incident", "->", out)
