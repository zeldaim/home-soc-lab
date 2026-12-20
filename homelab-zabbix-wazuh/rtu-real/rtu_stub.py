"""RTU 대역 (시험용 스텁): Modbus TCP 서버. 입력/홀딩 레지스터 0 = 수위(cm, /state/level 파일), 코일은 항상 0, 쓰기는 그대로 되돌려 준다."""
import asyncio, struct
from pathlib import Path

LEVEL = Path("/state/level")


def level() -> int:
    try:
        return int(LEVEL.read_text().strip())
    except Exception:
        return 120


async def handle(r, w):
    try:
        while True:
            hdr = await r.readexactly(7)
            tid, pid, ln, uid = struct.unpack(">HHHB", hdr)
            pdu = await r.readexactly(ln - 1)
            fc, data = pdu[0], pdu[1:]
            if fc in (3, 4):
                start, count = struct.unpack(">HH", data[:4])
                regs = b"".join(struct.pack(">H", level() if (start + i) == 0 else 0) for i in range(count))
                out = bytes([fc, len(regs)]) + regs
            elif fc in (1, 2):
                _, count = struct.unpack(">HH", data[:4])
                n = (count + 7) // 8
                out = bytes([fc, n]) + bytes(n)
            elif fc in (5, 6):
                out = bytes([fc]) + data[:4]
            elif fc in (15, 16):
                out = bytes([fc]) + data[:4]
            else:
                out = bytes([fc | 0x80, 1])
            w.write(struct.pack(">HHHB", tid, 0, len(out) + 1, uid) + out)
            await w.drain()
    except (asyncio.IncompleteReadError, ConnectionError):
        pass
    finally:
        w.close()


async def main():
    srv = await asyncio.start_server(handle, "127.0.0.1", 5020)
    async with srv:
        await srv.serve_forever()

asyncio.run(main())
