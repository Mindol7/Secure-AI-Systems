"""조립 지점 (composition root).

create_app(model_client, clock)를 여기에 둡니다. 모든 층을 이어 붙이는 유일한 곳입니다.
- 테스트와 평가에서는 고정 JSON을 내는 가짜 모델과 가짜 시계를 넣습니다.
  그래서 모델 없이 Broker 전수 시험, 120초 만료, 5분 감시 창을 시험할 수 있습니다.
- web/은 agent/를 import할 수 없으므로, agent loop를 부르는 함수도 여기서 넣어 줍니다.
"""
