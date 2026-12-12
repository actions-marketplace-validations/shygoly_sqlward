# Capability: Semantic Context & Compilation MCP Tools (`mcp-semantic-tools`)

## ADDED Requirements

### Requirement: Deterministic Byte-Budgeted Semantic Context Slicing
`SqlWard` SHALL provide an offline `retrieveSemanticContext` capability (exposed in WASM and `@szdatatalk/sqlward-mcp` as `sqlward_semantic_context`) that returns a compact, byte-budgeted subset of relevant semantic metrics, compatible dimensions, filter types, and sensitivity tiers without exposing raw physical SQL expressions by default.

#### Scenario: Context slice respects byte budget and prunes unreachable dimensions
- **WHEN** an agent calls `sqlward_semantic_context` with `queryHint: "monthly net revenue by region"` and `maxBytes: 4096`
- **THEN** the response SHALL stay within `4096` bytes, prioritize matching metrics and their reachable/allowed dimensions, and omit raw physical `expressionSql` bodies unless explicitly requested by administrative callers.

### Requirement: Offline MCP Semantic Query Compilation with Structured Disambiguation Hints
`@szdatatalk/sqlward-mcp` SHALL expose `sqlward_compile_semantic_query` backed by the offline WASM semantic compiler and SHALL return structured `inputRequired` repair candidates when a query fails due to disallowed dimensions, unknown object codes with close matches, or ambiguous multi-fact filters.

#### Scenario: Disallowed dimension returns structured repair candidates
- **WHEN** an MCP client invokes `sqlward_compile_semantic_query` pairing a metric with a dimension excluded from `allowedDimensions`
- **THEN** the tool response SHALL return `status: "ERROR"`, `sql: null`, diagnostic code `DISALLOWED_DIMENSION`, and an `inputRequired` payload listing the exact offending field and permitted `allowedDimensions`.

### Requirement: Strict Fail-Closed MCP Protocol Version Negotiation
`@szdatatalk/sqlward-mcp` SHALL validate `protocolVersion` during initialization and stateless `_meta` requests across supported MCP specification versions (`2024-11-05`, `2025-03-26`, `2026-07-28`) and SHALL reject unsupported protocol versions fail-closed.

#### Scenario: Unsupported MCP protocol version is rejected
- **WHEN** a client sends an MCP request declaring an unsupported `protocolVersion` (outside the server's explicit supported set) on a non-negotiation call
- **THEN** `@szdatatalk/sqlward-mcp` SHALL return a structured protocol-version error rather than silently executing under mismatched protocol assumptions.
