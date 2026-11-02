"""② 프롬프트 조립 · 담당: 한주현

판독기와 제안기의 프롬프트를 만드는 유일한 곳입니다.
- 판독기: config/prompts/reader.v1.txt + datamarking된 사유
- 제안기: config/prompts/proposer.v1.txt + 작업 지시, 위험 신호, 남은 예산, 마지막 결과
제안기 프롬프트에는 사유 문장이 절대 들어가지 않습니다 (tests/architecture/의 canary 시험).
"""
