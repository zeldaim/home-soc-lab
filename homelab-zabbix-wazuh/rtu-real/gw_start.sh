#!/bin/sh
# 게이트웨이 시험 기동: 코드만 복사하고(비밀값 파일은 복사하지 않는다) 가짜 값으로 secrets.h 를 새로 만든다.
set -e
pip install -q pymodbus==3.7.4
mkdir -p /work/firmware/rtu
cp -r /app/modbus /app/server /work/
cat > /work/firmware/rtu/secrets.h <<'EOF'
#define SITE_ID "site-test"
#define DEVICE_TOKEN "test"
#define DEVICE_SECRET "test"
EOF
python /real/gw_server.py &
python /real/metrics_relay.py &
exec python /work/modbus/gateway.py --server http://127.0.0.1:8090 --host 127.0.0.1 --port 5020 --metrics-port 9103 --honeypot-ports ''
