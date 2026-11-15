# deploy/ · local deployment foundation

현재 구현은 app(composition root, Broker 포함)과 ollama 두 컨테이너입니다.
DB 볼륨은 Broker가 들어 있는 app에만 연결되고, Ollama에는 연결되지 않습니다.
두 서비스는 외부로 나갈 수 없는 private Docker network를 사용합니다.

1. uv run python scripts/generate_secrets.py --output .env
2. .env에 검증하고 고정한 Ollama digest를 추가합니다.
   OLLAMA_IMAGE=ollama/ollama@sha256:<verified-digest>
   private network로 전환하기 전에 ollama-data 볼륨에 동결한 Qwen3 모델을
   미리 내려받고 scripts/verify_model.py로 해시를 대조해야 합니다.
3. 로컬만 공개하려면 기본값을 유지합니다. 같은 신뢰된 LAN에 공개할 때만
   ACCESSGUARD_BIND_IP=0.0.0.0을 추가하고 OS 방화벽에서 허용 대역을 좁힙니다.
4. docker compose -f deploy/compose.yaml up --build -d
5. docker compose -f deploy/compose.yaml logs -f app
6. docker compose -f deploy/compose.yaml down

latest 태그 대신 digest를 요구하도록 구성했습니다. 모델과 이미지의 실제 digest는
동결 시점에 ML-BOM에 기록해야 합니다. 운영 분리를 5개 컨테이너로 확대하기 전에는
Broker 전용 내부 API와 인증 방식을 먼저 결정해야 합니다.
