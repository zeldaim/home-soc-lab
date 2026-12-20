"""사이드카(127.0.0.1:5021)로 Modbus 요청을 계속 보낸다. /state/mode: normal = 읽기만(수위 120cm), incident = 수위 195cm + 위험한 쓰기, dry = 수위 15cm (고갈 시험).
출발지 127.0.0.1 = scada 역할, 127.0.0.2 = monitor(읽기 전용)."""
import socket, struct, time
from pathlib import Path

STATE = Path("/state")
tid = 0


def call(src, fc, payload):
    global tid
    tid = (tid + 1) & 0xFFFF
    s = socket.socket()
    s.settimeout(3)
    s.bind((src, 0))
    try:
        s.connect(("127.0.0.1", 5021))
        s.sendall(struct.pack(">HHHB", tid, 0, len(payload) + 2, 1) + bytes([fc]) + payload)
        s.recv(256)
    except OSError:
        pass
    finally:
        s.close()


def mode():
    try:
        return (STATE / "mode").read_text().strip()
    except Exception:
        return "normal"


def coil(src, addr, on):
    call(src, 5, struct.pack(">HH", addr, 0xFF00 if on else 0))


n = 0
while True:
    n += 1
    m = mode()
    (STATE / "level").write_text({"incident": "195", "dry": "15"}.get(m, "120"))
    call("127.0.0.2", 4, struct.pack(">HH", 0, 1))            # monitor 의 정상 읽기
    call("127.0.0.1", 3, struct.pack(">HH", 0, 2))            # scada 의 정상 읽기
    if m == "incident" and n % 10 == 0:                        # 10초마다 위험한 쓰기를 한 묶음
        coil("127.0.0.1", 0, False)                            # 수위 195cm 에서 밸브 닫기 -> unsafe:valve_close_at_overflow
        coil("127.0.0.2", 1, True)                             # 읽기 전용 신원의 쓰기 -> fc
        coil("127.0.0.1", 5, True)                             # 허용 안 된 주소 -> addr
        for _ in range(8):                                     # 분당 6회 초과 -> rate
            coil("127.0.0.1", 1, False)
    time.sleep(1)
