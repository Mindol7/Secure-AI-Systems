# deploy/ · Lab 5 배포 설정 (12/7)

docker compose와 컨테이너 정의를 둡니다.
- 계획은 컨테이너 5개이고, DB 볼륨은 broker만 mount합니다.
- 그러면 web, access, monitor는 broker와 같은 컨테이너에 두거나 broker API를 거쳐야 합니다. 분할은 `docs/decisions/`에 먼저 정합니다.
- agent 쪽 컨테이너는 Ollama와 broker의 tool API에만 닿게 하고, 바깥 인터넷으로 나가는 연결은 막습니다.
