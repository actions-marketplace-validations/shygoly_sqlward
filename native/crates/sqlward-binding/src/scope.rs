//! Relation scope for CTE / join / star / DML target binding.

use crate::{fold_ident, BindingError};
use sqlward_ir::{Ident, QualifiedName};
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelationBinding {
    pub fqn: String,
    /// Pre-fold spelling for case-collision detection on setting-dependent dialects.
    pub raw_fqn: Option<String>,
    /// Table name as typed, including the default schema spelling when it was applied.
    /// `None` for CTEs and any relation whose spelling is not known.
    pub as_written: Option<String>,
    pub alias: Option<String>,
    pub columns: Option<Vec<String>>,
    pub complete: bool,
}

#[derive(Debug, Default, Clone)]
pub struct ScopeEnv {
    /// alias or bare table name -> relation
    by_alias: BTreeMap<String, RelationBinding>,
    relations: Vec<RelationBinding>,
    ctes: BTreeMap<String, RelationBinding>,
    /// Starting indices in `relations` for nested correlated child scopes (innermost last).
    scope_boundaries: Vec<usize>,
}

impl ScopeEnv {
    pub fn push_relation(&mut self, rel: RelationBinding) {
        if let Some(alias) = &rel.alias {
            self.by_alias.insert(alias.clone(), rel.clone());
        }
        self.by_alias.insert(rel.fqn.clone(), rel.clone());
        // also register unqualified table name
        if let Some((_, name)) = rel.fqn.rsplit_once('.') {
            self.by_alias.insert(name.to_string(), rel.clone());
        }
        self.relations.push(rel);
    }

    pub fn define_cte(&mut self, name: String, rel: RelationBinding) {
        self.ctes.insert(name.clone(), rel.clone());
        self.by_alias.insert(name, rel);
    }

    pub fn resolve_table(&self, name: &str) -> Option<&RelationBinding> {
        self.ctes.get(name).or_else(|| self.by_alias.get(name))
    }

    /// Resolve a `FROM`/`JOIN` alias before falling back to CTEs (used for column qualifiers
    /// inside a SELECT whose FROM clause explicitly aliases a table or derived subquery).
    pub fn resolve_from_alias(&self, name: &str) -> Option<&RelationBinding> {
        self.relations
            .iter()
            .rev()
            .find(|r| {
                r.alias.as_deref() == Some(name)
                    || r.fqn == name
                    || r.fqn.rsplit_once('.').map(|(_, n)| n) == Some(name)
            })
            .or_else(|| self.resolve_table(name))
    }

    /// Resolve an unqualified column across relations in scope.
    /// Searches lexical scope layers from innermost to outermost so an inner subquery's
    /// FROM table cleanly shadows an outer table of the same name while preserving
    /// correlated fallback to outer scopes.
    /// Within each scope layer:
    /// - Single relation: returns that relation if its catalog is absent (single-table binding)
    ///   or if its catalog contains `col_name`; if its complete catalog does NOT contain
    ///   `col_name`, falls back to outer scope layers (for correlated references).
    /// - Multiple relations: returns `Some(rel)` ONLY when every relation in the layer has known
    ///   catalog/CTE columns and exactly one contains `col_name` (fail-closed `None` on ambiguity).
    pub fn resolve_unqualified_column(&self, col_name: &str) -> Option<&RelationBinding> {
        if self.relations.is_empty() {
            return None;
        }
        if self.scope_boundaries.is_empty() {
            return resolve_unqualified_in_slice(&self.relations, col_name, false);
        }
        let mut end = self.relations.len();
        for &start in self.scope_boundaries.iter().rev() {
            if start < end {
                let layer = &self.relations[start..end];
                match resolve_unqualified_in_layer(layer, col_name) {
                    LayerLookup::Found(rel) => return Some(rel),
                    LayerLookup::AmbiguousOrIncomplete => return None,
                    LayerLookup::NotFound => {}
                }
                end = start;
            }
        }
        if end > 0 {
            return resolve_unqualified_in_slice(&self.relations[..end], col_name, false);
        }
        None
    }

    /// Create a correlated child scope inheriting outer relations and CTEs while recording
    /// a lexical scope boundary so inner FROM relations shadow outer relations on unqualified lookup.
    pub fn child_correlated_scope(&self) -> Self {
        let mut child = self.clone();
        child.scope_boundaries.push(child.relations.len());
        child
    }

    pub fn ctes(&self) -> &BTreeMap<String, RelationBinding> {
        &self.ctes
    }

    /// Create a fresh child scope containing only the CTE definitions from `self`.
    pub fn with_only_ctes(&self) -> Self {
        let mut child = Self::default();
        for (k, v) in &self.ctes {
            child.define_cte(k.clone(), v.clone());
        }
        child
    }

    pub fn unique_base_table(&self) -> Option<&RelationBinding> {
        if self.relations.len() == 1 {
            Some(&self.relations[0])
        } else {
            None
        }
    }

    pub fn expand_star(
        &self,
        table: Option<&Ident>,
        dialect: &str,
    ) -> Result<Vec<(String, String)>, BindingError> {
        let rel = if let Some(t) = table {
            let key = fold_ident(&t.name, dialect, t.quoted)?;
            self.resolve_table(&key)
                .ok_or(BindingError::MissingCatalog(key))?
        } else {
            self.unique_base_table()
                .ok_or_else(|| BindingError::Ambiguous("star_without_unique_table".into()))?
        };
        let cols = rel.columns.as_ref().ok_or_else(|| {
            BindingError::MissingCatalog(format!("star_without_catalog:{}", rel.fqn))
        })?;
        if !rel.complete {
            return Err(BindingError::MissingCatalog(format!(
                "star_incomplete_catalog:{}",
                rel.fqn
            )));
        }
        Ok(cols.iter().map(|c| (rel.fqn.clone(), c.clone())).collect())
    }

    pub fn relations(&self) -> &[RelationBinding] {
        &self.relations
    }
}

enum LayerLookup<'a> {
    Found(&'a RelationBinding),
    NotFound,
    AmbiguousOrIncomplete,
}

fn resolve_unqualified_in_layer<'a>(
    layer: &'a [RelationBinding],
    col_name: &str,
) -> LayerLookup<'a> {
    if layer.is_empty() {
        return LayerLookup::NotFound;
    }
    if !layer.iter().all(|r| r.columns.is_some()) {
        return if layer.len() == 1 {
            LayerLookup::Found(&layer[0])
        } else {
            LayerLookup::AmbiguousOrIncomplete
        };
    }
    let mut matched: Option<&RelationBinding> = None;
    for rel in layer {
        if let Some(cols) = &rel.columns {
            if cols
                .iter()
                .any(|c| c == col_name || c.eq_ignore_ascii_case(col_name))
            {
                if matched.is_some() {
                    return LayerLookup::AmbiguousOrIncomplete;
                }
                matched = Some(rel);
            }
        }
    }
    match matched {
        Some(rel) => LayerLookup::Found(rel),
        None => LayerLookup::NotFound,
    }
}

fn resolve_unqualified_in_slice<'a>(
    slice: &'a [RelationBinding],
    col_name: &str,
    _allow_fallback: bool,
) -> Option<&'a RelationBinding> {
    if slice.len() == 1 {
        return Some(&slice[0]);
    }
    match resolve_unqualified_in_layer(slice, col_name) {
        LayerLookup::Found(rel) => Some(rel),
        LayerLookup::NotFound | LayerLookup::AmbiguousOrIncomplete => None,
    }
}

pub fn qualified_to_fqn(name: &QualifiedName, dialect: &str) -> Result<String, BindingError> {
    let mut parts = Vec::with_capacity(name.parts.len());
    for p in &name.parts {
        parts.push(fold_ident(&p.name, dialect, p.quoted)?);
    }
    Ok(parts.join("."))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlward_ir::Ident;

    #[test]
    fn join_scope_requires_qualifier_for_star() {
        let mut scope = ScopeEnv::default();
        scope.push_relation(RelationBinding {
            fqn: "a.t1".into(),
            raw_fqn: None,
            as_written: None,
            alias: Some("t1".into()),
            columns: Some(vec!["id".into()]),
            complete: true,
        });
        scope.push_relation(RelationBinding {
            fqn: "a.t2".into(),
            raw_fqn: None,
            as_written: None,
            alias: Some("t2".into()),
            columns: Some(vec!["id".into()]),
            complete: true,
        });
        let err = scope.expand_star(None, "postgres").unwrap_err();
        assert!(matches!(err, BindingError::Ambiguous(_)));
    }

    #[test]
    fn cte_shadows_base_name() {
        let mut scope = ScopeEnv::default();
        scope.push_relation(RelationBinding {
            fqn: "public.orders".into(),
            raw_fqn: None,
            as_written: None,
            alias: None,
            columns: Some(vec!["id".into()]),
            complete: true,
        });
        scope.define_cte(
            "orders".into(),
            RelationBinding {
                fqn: "cte.orders".into(),
                raw_fqn: None,
                as_written: None,
                alias: Some("orders".into()),
                columns: Some(vec!["x".into()]),
                complete: true,
            },
        );
        assert_eq!(scope.resolve_table("orders").unwrap().fqn, "cte.orders");
    }

    #[test]
    fn star_with_catalog_on_single_table() {
        let mut scope = ScopeEnv::default();
        scope.push_relation(RelationBinding {
            fqn: "ods.orders".into(),
            raw_fqn: None,
            as_written: None,
            alias: Some("o".into()),
            columns: Some(vec!["user_id".into(), "amount".into()]),
            complete: true,
        });
        let cols = scope.expand_star(None, "postgres").unwrap();
        assert_eq!(cols.len(), 2);
        assert_eq!(cols[0], ("ods.orders".into(), "user_id".into()));
    }

    #[test]
    fn dml_target_qualified_name() {
        let q = QualifiedName {
            parts: vec![
                Ident {
                    name: "dws".into(),
                    quoted: false,
                },
                Ident {
                    name: "order_summary".into(),
                    quoted: false,
                },
            ],
        };
        assert_eq!(
            qualified_to_fqn(&q, "postgres").unwrap(),
            "dws.order_summary"
        );
    }
}
