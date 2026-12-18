// 목록 검색 규칙 (서버 manager/app/search.py 와 동일하게 동작)
//   공백 = AND, | = OR, "..." = 구문 그대로, -단어 = 제외. 대소문자 무시, 부분 일치.
export type Query = { groups: string[][]; excludes: string[] }

export function parseQuery(q: string): Query {
  const out: Query = { groups: [], excludes: [] }
  let join = false
  const re = /(-?)"([^"]*)"|(\S+)/g
  let m: RegExpExecArray | null
  while ((m = re.exec(q || '')) !== null) {
    const [, neg, phrase, word] = m
    if (word === '|') { join = out.groups.length > 0; continue }
    let negate: boolean, terms: string[], trailing: boolean
    if (word === undefined) { negate = !!neg; terms = [phrase.toLowerCase()]; trailing = false }
    else {
      negate = word.startsWith('-') && word.length > 1
      const body = negate ? word.slice(1) : word
      trailing = body.endsWith('|') && !negate
      if (body.startsWith('|') && !negate) join = out.groups.length > 0
      terms = body.split('|').map((t) => t.toLowerCase())
    }
    terms = terms.filter(Boolean)
    if (!terms.length) { join = join || trailing; continue }
    if (negate) out.excludes.push(...terms)
    else if (join && out.groups.length) out.groups[out.groups.length - 1].push(...terms)
    else out.groups.push(terms)
    join = trailing
  }
  return out
}

export function matchQuery(q: Query | string, text: string): boolean {
  const p = typeof q === 'string' ? parseQuery(q) : q
  const t = (text || '').toLowerCase()
  return p.groups.every((g) => g.some((x) => t.includes(x))) && !p.excludes.some((x) => t.includes(x))
}
