"""Ollama 호출 · 담당: 조민혁

판독기와 제안기가 함께 쓰는 로컬 모델 호출 코드입니다.
- 모델과 실행 옵션은 config/model.lock.json의 고정 값을 씁니다.
- 테스트에서는 이 자리에 고정 JSON을 내는 가짜 client를 끼웁니다 (app.py).
"""
