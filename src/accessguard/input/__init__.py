"""① 입력 확인 (Work-order check, Sanitizer) · 담당: 한주현

요청이 들어오면 가장 먼저 지나는 곳입니다.
- 작업 지시: 승인자 서명이 맞는지, 요청자와 승인자가 다른지 확인합니다.
- reason_text: NFKC 정규화, 500자 상한, datamarking으로 정제합니다.
정제된 사유는 판독기(agent/reader.py)에만 넘깁니다. 제안기로는 보내지 않습니다.
"""
