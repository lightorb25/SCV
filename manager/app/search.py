"""목록 검색 규칙 (웹 화면의 ? 도움말과 동일).

  공백        AND   centos 취약          → 둘 다 들어간 행
  |           OR    centos|rocky         → 둘 중 하나 (centos | rocky 처럼 띄어도 됨)
  "..."       구문  "root 원격"          → 띄어쓰기 포함 그대로
  -단어       제외  -양호  -"테스트 서버"
대소문자 구분 없음, 부분 일치.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from sqlalchemy import and_, not_, or_

_TOKEN = re.compile(r'(-?)"([^"]*)"|(\S+)')


@dataclass
class Query:
    groups: list[list[str]] = field(default_factory=list)  # AND( OR(...) , ... )
    excludes: list[str] = field(default_factory=list)

    def __bool__(self) -> bool:
        return bool(self.groups or self.excludes)


def parse(q: str) -> Query:
    out = Query()
    join = False  # 다음 단어를 앞 OR 묶음에 붙일지
    for neg, phrase, word in _TOKEN.findall(q or ""):
        if word == "|":
            join = bool(out.groups)
            continue
        if not word:  # "구문" 또는 -"구문"
            negate, terms, trailing = bool(neg), [phrase.lower()], False
        else:
            negate = word.startswith("-") and len(word) > 1
            body = word[1:] if negate else word
            trailing = body.endswith("|") and not negate
            if body.startswith("|") and not negate:
                join = bool(out.groups)
            terms = [t.lower() for t in body.split("|")]
        terms = [t for t in terms if t]
        if not terms:
            join = join or trailing
            continue
        if negate:
            out.excludes.extend(terms)
        elif join and out.groups:
            out.groups[-1].extend(terms)
        else:
            out.groups.append(terms)
        join = trailing
    return out


def match(q: Query | str, text: str) -> bool:
    if isinstance(q, str):
        q = parse(q)
    t = (text or "").lower()
    return all(any(x in t for x in g) for g in q.groups) and not any(x in t for x in q.excludes)


def _like(col, term: str):
    esc = term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return col.ilike(f"%{esc}%", escape="\\")


def sql_filter(q: Query | str, *cols):
    """SQLAlchemy 조건: 각 단어가 cols 중 하나에 들어 있으면 일치."""
    if isinstance(q, str):
        q = parse(q)
    conds = [or_(*[_like(c, x) for x in g for c in cols]) for g in q.groups]
    conds += [not_(or_(*[_like(c, x) for c in cols])) for x in q.excludes]
    return and_(*conds) if conds else None
