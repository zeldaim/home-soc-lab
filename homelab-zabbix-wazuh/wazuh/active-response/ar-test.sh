#!/bin/sh
# Active Response 시험용: 입력(JSON)을 로그 한 줄로 남긴다. 차단하지 않는다.
read INPUT
echo "$(date '+%F %T') AR-TEST ${INPUT}" >> /var/ossec/logs/ar-test.log
