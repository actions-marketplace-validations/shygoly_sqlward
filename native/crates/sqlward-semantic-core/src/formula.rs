//! Bounded deterministic arithmetic formula parser for composable `DERIVED` metrics.
//!
//! Grammar:
//!   expr   := term (('+' | '-') term)*
//!   term   := factor (('*' | '/') factor)*
//!   factor := ('+' | '-') factor | NUMBER | IDENT | '(' expr ')'
//!
//! Security & soundness guarantees:
//! - Strict nesting depth cap (`MAX_FORMULA_DEPTH = 16`).
//! - Only numeric literals, arithmetic operators (`+`, `-`, `*`, `/`), parentheses, and
//!   metric object codes (`[A-Za-z_][A-Za-z0-9_.]*`) are permitted; arbitrary SQL tokens,
//!   function calls, string literals, comments, or semicolons fail closed.

use std::collections::BTreeSet;

pub const MAX_FORMULA_DEPTH: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FormulaBinOp {
    Add,
    Sub,
    Mul,
    Div,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FormulaExpr {
    Metric(String),
    Number(String),
    Neg(Box<FormulaExpr>),
    Binary {
        op: FormulaBinOp,
        left: Box<FormulaExpr>,
        right: Box<FormulaExpr>,
    },
}

impl FormulaExpr {
    /// Collect all distinct referenced metric object codes in deterministic sorted order.
    pub fn referenced_metrics(&self) -> Vec<String> {
        let mut out = BTreeSet::new();
        self.collect_metrics(&mut out);
        out.into_iter().collect()
    }

    fn collect_metrics(&self, out: &mut BTreeSet<String>) {
        match self {
            FormulaExpr::Metric(code) => {
                out.insert(code.clone());
            }
            FormulaExpr::Number(_) => {}
            FormulaExpr::Neg(inner) => inner.collect_metrics(out),
            FormulaExpr::Binary { left, right, .. } => {
                left.collect_metrics(out);
                right.collect_metrics(out);
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Ident(String),
    Number(String),
    Plus,
    Minus,
    Star,
    Slash,
    LParen,
    RParen,
}

fn tokenize(input: &str) -> Result<Vec<Token>, String> {
    let bytes = input.as_bytes();
    let mut i = 0;
    let mut tokens = Vec::new();

    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        match b {
            b'+' => {
                tokens.push(Token::Plus);
                i += 1;
            }
            b'-' => {
                tokens.push(Token::Minus);
                i += 1;
            }
            b'*' => {
                tokens.push(Token::Star);
                i += 1;
            }
            b'/' => {
                tokens.push(Token::Slash);
                i += 1;
            }
            b'(' => {
                tokens.push(Token::LParen);
                i += 1;
            }
            b')' => {
                tokens.push(Token::RParen);
                i += 1;
            }
            b'0'..=b'9' => {
                let start = i;
                let mut seen_dot = false;
                while i < bytes.len() {
                    let c = bytes[i];
                    if c.is_ascii_digit() {
                        i += 1;
                    } else if c == b'.' && !seen_dot {
                        seen_dot = true;
                        i += 1;
                    } else {
                        break;
                    }
                }
                let raw = &input[start..i];
                if raw.ends_with('.') {
                    return Err(format!("invalid numeric literal `{raw}` in metric formula"));
                }
                tokens.push(Token::Number(raw.to_string()));
            }
            b'a'..=b'z' | b'A'..=b'Z' | b'_' => {
                let start = i;
                while i < bytes.len() {
                    let c = bytes[i];
                    if c.is_ascii_alphanumeric() || c == b'_' || c == b'.' {
                        i += 1;
                    } else {
                        break;
                    }
                }
                let raw = &input[start..i];
                if raw.ends_with('.') || raw.contains("..") {
                    return Err(format!(
                        "invalid metric identifier `{raw}` in metric formula"
                    ));
                }
                // Reject SQL keywords or function-like invocations immediately
                let upper = raw.to_ascii_uppercase();
                if matches!(
                    upper.as_str(),
                    "SELECT"
                        | "FROM"
                        | "WHERE"
                        | "AND"
                        | "OR"
                        | "NOT"
                        | "CASE"
                        | "WHEN"
                        | "THEN"
                        | "ELSE"
                        | "END"
                        | "UNION"
                        | "NULL"
                        | "TRUE"
                        | "FALSE"
                ) {
                    return Err(format!(
                        "SQL keyword `{raw}` is not allowed inside metric formula"
                    ));
                }
                tokens.push(Token::Ident(raw.to_string()));
            }
            other => {
                return Err(format!(
                    "unexpected character `{}` in metric formula",
                    other as char
                ));
            }
        }
    }

    if tokens.is_empty() {
        return Err("metric formula cannot be empty".into());
    }
    Ok(tokens)
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
}

impl Parser {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn next(&mut self) -> Option<Token> {
        if self.pos < self.tokens.len() {
            let tok = self.tokens[self.pos].clone();
            self.pos += 1;
            Some(tok)
        } else {
            None
        }
    }

    fn parse_expr(&mut self, depth: usize) -> Result<FormulaExpr, String> {
        if depth > MAX_FORMULA_DEPTH {
            return Err(format!(
                "metric formula exceeds maximum nesting depth ({MAX_FORMULA_DEPTH})"
            ));
        }
        let mut left = self.parse_term(depth)?;
        while let Some(tok) = self.peek() {
            let op = match tok {
                Token::Plus => FormulaBinOp::Add,
                Token::Minus => FormulaBinOp::Sub,
                _ => break,
            };
            self.next();
            let right = self.parse_term(depth)?;
            left = FormulaExpr::Binary {
                op,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_term(&mut self, depth: usize) -> Result<FormulaExpr, String> {
        let mut left = self.parse_factor(depth)?;
        while let Some(tok) = self.peek() {
            let op = match tok {
                Token::Star => FormulaBinOp::Mul,
                Token::Slash => FormulaBinOp::Div,
                _ => break,
            };
            self.next();
            let right = self.parse_factor(depth)?;
            left = FormulaExpr::Binary {
                op,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_factor(&mut self, depth: usize) -> Result<FormulaExpr, String> {
        if depth > MAX_FORMULA_DEPTH {
            return Err(format!(
                "metric formula exceeds maximum nesting depth ({MAX_FORMULA_DEPTH})"
            ));
        }
        match self.next() {
            Some(Token::Plus) => self.parse_factor(depth + 1),
            Some(Token::Minus) => {
                let inner = self.parse_factor(depth + 1)?;
                Ok(FormulaExpr::Neg(Box::new(inner)))
            }
            Some(Token::Number(n)) => Ok(FormulaExpr::Number(n)),
            Some(Token::Ident(id)) => {
                // Reject function calls like SUM(x)
                if matches!(self.peek(), Some(Token::LParen)) {
                    return Err(format!(
                        "function call `{id}(...)` is not allowed in metric formula; reference child metric codes only"
                    ));
                }
                Ok(FormulaExpr::Metric(id))
            }
            Some(Token::LParen) => {
                let inner = self.parse_expr(depth + 1)?;
                match self.next() {
                    Some(Token::RParen) => Ok(inner),
                    _ => Err("unclosed `(` in metric formula".into()),
                }
            }
            Some(other) => Err(format!("unexpected token `{other:?}` in metric formula")),
            None => Err("unexpected end of metric formula".into()),
        }
    }
}

/// Parse a bounded arithmetic metric formula into a deterministic `FormulaExpr` AST.
pub fn parse_metric_formula(formula: &str) -> Result<FormulaExpr, String> {
    let tokens = tokenize(formula)?;
    let mut parser = Parser { tokens, pos: 0 };
    let ast = parser.parse_expr(0)?;
    if parser.pos < parser.tokens.len() {
        return Err(format!(
            "unexpected trailing token `{:?}` in metric formula",
            parser.tokens[parser.pos]
        ));
    }
    Ok(ast)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_nested_arithmetic_formula_and_extracts_metrics() {
        let ast = parse_metric_formula(
            "(gross_revenue - discount_amount - refund_amount) / completed_orders",
        )
        .unwrap();
        assert_eq!(
            ast.referenced_metrics(),
            vec![
                "completed_orders",
                "discount_amount",
                "gross_revenue",
                "refund_amount"
            ]
        );
    }

    #[test]
    fn rejects_function_calls_sql_keywords_and_excess_depth() {
        assert!(parse_metric_formula("SUM(gross_revenue)").is_err());
        assert!(parse_metric_formula("SELECT gross_revenue").is_err());
        let deep = format!("{}a{}", "(".repeat(20), ")".repeat(20));
        assert!(parse_metric_formula(&deep).is_err());
    }
}
