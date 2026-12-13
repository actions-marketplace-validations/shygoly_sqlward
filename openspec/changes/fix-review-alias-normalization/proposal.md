## Why
`reviewQuery` flags semantically identical queries as `REVIEW` when they differ only by table aliases or column qualifiers
(e.g. `COUNT(DISTINCT a.subject_id) FROM admissions a` vs the approved `COUNT(DISTINCT subject_id) FROM admissions`), as measured
on the public MIMIC-IV Demo 2.2 benchmark (sqlward issue #7). These unnecessary reviews erode trust in the reviewer.

## What Changes
- `query_facts` additionally returns alias-free `normProjections`, `normPredicate`, `normGroupBy`; `sameDefinition` compares normalized ASTs.
- Normalization applies only to a single flat SELECT whose tables are all distinct; self-joins, CTEs and subqueries keep the conservative behavior.
- `review()` compares the normalized forms (falling back to the original fields); displayed SQL is unchanged.

## Impact
No API or contract change: new fields are additive. Genuine differences (other column, predicate, aggregate) still return `REVIEW`.
