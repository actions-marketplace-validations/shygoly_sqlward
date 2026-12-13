## ADDED Requirements
### Requirement: Alias-insensitive metric comparison
The reviewer SHALL treat a query as equivalent to the approved metric SQL when they differ only by table aliases or column qualifiers in a single flat SELECT with distinct tables.

#### Scenario: Alias only
- **WHEN** `SELECT COUNT(DISTINCT a.subject_id) FROM admissions a` is reviewed against `SELECT COUNT(DISTINCT subject_id) FROM admissions`
- **THEN** the status is `MATCH`

#### Scenario: Real difference
- **WHEN** the counted column, predicate or aggregate differs
- **THEN** the status is `REVIEW` with the corresponding diagnostic

#### Scenario: Self-join
- **WHEN** the same table appears more than once
- **THEN** normalization is skipped and the conservative behavior is preserved
