// Trusted metadata is supplied by the integration. The review never grants execution permission.
const cardinalities = ["one-to-one", "one-to-many", "many-to-one", "many-to-many"];

function catalogIndex(catalog) {
  if (!catalog?.version) throw new Error("A versioned catalog is required");
  const relations = new Map(Object.entries(catalog.relations ?? {}));
  if (relations.size > 2048 || (catalog.relationships?.length ?? 0) > 4096 ||
      (catalog.metrics?.length ?? 0) > 256) throw new Error("Catalog exceeds review limits");
  const metrics = new Map();
  for (const m of catalog.metrics ?? []) {
    if (!m.id || !m.grain || metrics.has(m.id) || !relations.has(m.baseTable) || !m.sql || !m.dialect) {
      throw new Error("Invalid or duplicate metric definition");
    }
    metrics.set(m.id, m);
  }
  const links = catalog.relationships ?? [];
  for (const [name, rel] of relations) {
    if (!Array.isArray(rel.columns) || !rel.columns.every(c => typeof c === "string")) {
      throw new Error("Missing columns for " + name);
    }
    for (const key of [...(rel.primaryKey ?? []), ...(rel.partitionKeys ?? [])]) {
      if (!rel.columns.includes(key)) throw new Error("Unknown catalog key on " + name);
    }
  }
  for (const link of links) {
    if (!cardinalities.includes(link.cardinality) ||
        ![link.left, link.right].every(k => relations.get(k?.table)?.columns.includes(k.column))) {
      throw new Error("Invalid catalog relationship");
    }
  }
  return { relations, metrics, links };
}

function route(start, goal, links) {
  const neighbors = new Map();
  for (const link of links) {
    for (const [a,b] of [[link.left,link.right],[link.right,link.left]]) {
      if (!neighbors.has(a.table)) neighbors.set(a.table, []);
      neighbors.get(a.table).push({ to: b.table, link });
    }
  }
  const previous = new Map([[start, null]]);
  const queue = [start];
  for (let i = 0; i < queue.length && !previous.has(goal); i++) {
    const from = queue[i];
    for (const {to, link} of neighbors.get(from) ?? []) {
      if (to && !previous.has(to)) {
        previous.set(to, { from, to, link });
        queue.push(to);
      }
    }
  }
  if (!previous.has(goal)) return null;
  const path = [];
  for (let step = previous.get(goal); step; step = previous.get(step.from)) path.push(step);
  return path.reverse();
}

function bind(ref, facts, relations) {
  const candidates = facts.tables.filter(t =>
    (!ref.qualifier || t.qualifier === ref.qualifier) && relations.get(t.name)?.columns.includes(ref.column));
  return candidates.length === 1 ? { table: candidates[0].name, column: ref.column } : null;
}

function sameKey(a, b) {
  return a && b && a.table === b.table && a.column === b.column;
}

function review(facts, reference, metric, index) {
  const diagnostics = [];
  const add = (code, location, hint, severity = "review", span) => {
    diagnostics.push({ code, location, hint, severity, ...(span ? { span } : {}) });
  };
  const bound = facts.columns.map(c => ({ ...c, source: facts.nested ? null : bind(c, facts, index.relations) }));
  for (const table of facts.tables) {
    if (!index.relations.has(table.name)) add("UNKNOWN_RELATION", "FROM", "Confirm this relation in the catalog.");
  }
  if (facts.nested) {
    add("NESTED_SCOPE", "SELECT", "Validate bindings in each nested query scope.");
  } else {
    for (const col of bound.filter(c => !c.source)) {
      add("UNRESOLVED_COLUMN", "column", "Confirm the column and qualify it with its source.", "review", col.span);
    }
  }

  if (!metric) add("METRIC_REQUIRED", "metric", "Select an approved metric and confirm its counting unit.");
  if (reference && !facts.sameDefinition) {
    if (JSON.stringify(facts.normProjections ?? facts.projections) !== JSON.stringify(reference.normProjections ?? reference.projections)) {
      add("PROJECTION_DIFFERS", "SELECT", "Compare aggregation, counting key and formula with the approved projection.");
    }
    if ((facts.normPredicate ?? facts.predicate) !== (reference.normPredicate ?? reference.predicate)) {
      add("PREDICATE_DIFFERS", "WHERE", "Check date field, exclusions and thresholds against the approved predicate.");
    }
    if (JSON.stringify(facts.normGroupBy ?? facts.groupBy) !== JSON.stringify(reference.normGroupBy ?? reference.groupBy)) {
      add("GROUPING_DIFFERS", "GROUP BY", "Restore the approved output grain or confirm the requested breakdown.");
    }
    add("METRIC_DEFINITION_DIFFERS", "statement", "Review the structural difference or retry with the approved SQL.");
  }
  if (facts.multipleFrom || facts.joins.some(j => j.cross)) {
    add("CARTESIAN_RISK", "FROM", "Confirm whether the Cartesian product is required.");
  }
  for (const join of facts.nested ? [] : facts.joins) {
    const keys = join.keys?.map(k => bind(k, facts, index.relations));
    const link = keys && index.links.find(l =>
      (sameKey(l.left, keys[0]) && sameKey(l.right, keys[1])) ||
      (sameKey(l.left, keys[1]) && sameKey(l.right, keys[0])));
    if (!link) {
      add("JOIN_CARDINALITY_UNKNOWN", "JOIN", "Supply the approved join keys and cardinality.");
      continue;
    }
    if (!join.multiplyingKind) continue;
    const repeated = [];
    if (["one-to-many", "many-to-many"].includes(link.cardinality)) repeated.push(link.left.table);
    if (["many-to-one", "many-to-many"].includes(link.cardinality)) repeated.push(link.right.table);
    for (const agg of facts.aggregates) {
      const sources = agg.columns.map(c => bind(c, facts, index.relations)?.table);
      if (agg.kind === "COUNT" && sources.length === 0) sources.push(metric?.baseTable);
      if (!sources.some(t => repeated.includes(t))) continue;
      if (agg.kind === "COUNT" && agg.distinct) continue;
      const amountDistinct = agg.kind === "SUM" && agg.distinct;
      add(amountDistinct ? "DISTINCT_MEASURE" : "FANOUT_RISK", agg.sql,
        amountDistinct ? "Equal-valued entities can collapse. Deduplicate by the entity key."
          : "Filter detail rows with EXISTS or aggregate them to the measure grain before joining.",
        "review", agg.columns[0]?.span);
    }
  }
  for (const table of facts.tables) {
    const partitions = index.relations.get(table.name)?.partitionKeys ?? [];
    if (partitions.length && !facts.filterKeys.some(c => {
      const key = bind(c, facts, index.relations);
      return key?.table === table.name && partitions.includes(key.column);
    })) add("PARTITION_FILTER_UNCONFIRMED", "WHERE", "Check partition pruning with the target engine.", "advisory");
  }
  return { status: diagnostics.some(d => d.severity === "review") ? "REVIEW" : "MATCH",
    diagnostics, bindings: bound, groupBy: facts.groupBy, projections: facts.projections, predicate: facts.predicate };
}

export function runQueryReview(request, parse) {
  const { catalog, metricId, sql, dialect = "postgres", targetDialect } = request;
  if (JSON.stringify(request).length > 1_048_576) throw new Error("Review input exceeds limit");
  const index = catalogIndex(catalog);
  const metric = index.metrics.get(metricId);
  if (metricId && !metric) throw new Error("Unknown metric ID");
  const definition = metric?.dialectSql?.[dialect] ?? (metric?.dialect === dialect ? metric.sql : null);
  const reference = definition ? parse({ sql: definition, dialect }) : null;
  if ((request.relatedTables?.length ?? 0) > 32) throw new Error("Too many requested paths");
  const paths = (request.relatedTables ?? []).map(to => ({ to, steps: metric ? route(metric.baseTable, to, index.links) : null }));
  const context = { catalogVersion: catalog.version, metricId: metric?.id ?? null,
    entityKey: index.relations.get(metric?.baseTable)?.primaryKey ?? [],
    grain: metric?.grain ?? null, baseTable: metric?.baseTable ?? null, approvedSql: definition,
    candidateMetrics: metric ? [] : [...index.metrics.values()].map(m => ({ id: m.id, grain: m.grain })),
    paths };
  if (sql === undefined) return { ...context, status: "CONTEXT" };
  const facts = parse({ sql, dialect, targetDialect, referenceSql: definition });
  const result = review(facts, reference, reference ? metric : null, index);
  if (request.previousSql) {
    const previous = review(parse({ sql: request.previousSql, dialect, referenceSql: definition }), reference, reference ? metric : null, index);
    result.repair = { before: previous.status, after: result.status,
      clearedCodes: [...new Set(previous.diagnostics.map(d => d.code))].filter(code => !result.diagnostics.some(d => d.code === code)) };
  }
  let targetSql = null;
  let translationStatus = null;
  if (targetDialect) {
    const variant = metric?.dialectSql?.[targetDialect] ?? (metric?.dialect === targetDialect ? metric.sql : null);
    if (variant && result.status === "MATCH") {
      parse({ sql: variant, dialect: targetDialect });
      targetSql = variant;
      translationStatus = "APPROVED_TARGET";
    } else {
      // Reparse unchanged SQL as a portability probe. Never imply equivalence.
      try {
        parse({ sql, dialect: targetDialect });
        targetSql = sql;
        translationStatus = "TARGET_PARSED";
      } catch {
        translationStatus = "TARGET_REVIEW_REQUIRED";
      }
    }
  }
  return { ...context, ...result, targetSql, translationStatus };
}

// Only an integrator with a reviewed source should supply history here. Always return candidates.
export function extractQueryCandidate({ sql, dialect = "postgres", sourceId, revision }, parse) {
  if (!sourceId || !revision) throw new Error("Reviewed source ID and revision required");
  const f = parse({ sql, dialect });
  return { status: "CANDIDATE", sourceId, revision, dialect, sql: f.sourceSql,
    relations: f.tables, joinKeys: f.joins.map(j => j.keys), projections: f.projections,
    predicate: f.predicate, groupBy: f.groupBy };
}
