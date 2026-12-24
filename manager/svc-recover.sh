#!/bin/sh
# master 계정 비상 복구: docker compose exec manager svc-recover [계정명, master 가 하나면 생략 가능]
cd /opt/manager && exec python -m app.recover "$@"
