"""AccessGuard 앱 코드.

층(①–⑧)마다 하위 폴더가 하나씩 있습니다.
- 모델 쪽: input/ ①, agent/ ②③④
- 권한 쪽: broker/ ⑤⑦, approval/ ⑥, web/ ⑥, store/ ⑦, audit/ ⑧, monitor/ ⑧
- 평가 기준: access/
두 쪽은 서로 import하지 않습니다 (pyproject.toml의 import 금지 규칙).
"""
