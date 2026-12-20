"""게이트웨이 지표는 127.0.0.1:9103 에만 열린다. 컨테이너 네트워크의 Zabbix 가 읽도록 0.0.0.0:9102 로 그대로 전달한다 (읽기 전용 GET 만)."""
import socket, threading


def pipe(a, b):
    try:
        while (d := a.recv(4096)):
            b.sendall(d)
    except OSError:
        pass
    finally:
        for s in (a, b):
            try: s.close()
            except OSError: pass


def handle(c):
    try:
        u = socket.create_connection(("127.0.0.1", 9103), timeout=5)
    except OSError:
        c.close(); return
    threading.Thread(target=pipe, args=(c, u), daemon=True).start()
    threading.Thread(target=pipe, args=(u, c), daemon=True).start()


s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("0.0.0.0", 9102)); s.listen(16)
while True:
    c, _ = s.accept(); handle(c)
