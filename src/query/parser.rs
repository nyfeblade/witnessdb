//! Recursive-descent parser for WQL (Witness Query Language).

use crate::engine::AggOp;
use crate::model::{CommitLane, MergePolicy, Polarity, Provenance, Role, SourceType, Value};
use crate::query::ast::Statement;
use crate::query::lexer::{tokenize_wql, Token};

pub fn parse_wql(input: &str) -> Result<Statement, String> {
    let tokens = tokenize_wql(input)?;
    let mut p = Parser { tokens, pos: 0 };
    let stmt = p.parse_stmt()?;
    if *p.peek() != Token::Eof {
        return Err(format!("unexpected trailing token {:?}", p.peek()));
    }
    Ok(stmt)
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
}

impl Parser {
    fn peek(&self) -> &Token {
        self.tokens.get(self.pos).unwrap_or(&Token::Eof)
    }

    fn next(&mut self) -> Token {
        let t = self.peek().clone();
        if self.pos < self.tokens.len() {
            self.pos += 1;
        }
        t
    }

    fn eat_kw(&mut self, kw: &str) -> bool {
        if let Token::Ident(s) = self.peek() {
            if s.eq_ignore_ascii_case(kw) {
                self.pos += 1;
                return true;
            }
        }
        false
    }

    fn expect_kw(&mut self, kw: &str) -> Result<(), String> {
        if self.eat_kw(kw) {
            Ok(())
        } else {
            Err(format!("expected keyword '{}', found {:?}", kw, self.peek()))
        }
    }

    fn expect_ident(&mut self) -> Result<String, String> {
        match self.next() {
            Token::Ident(s) => Ok(s),
            Token::Str(s) => Ok(s),
            Token::Star => Ok("*".to_string()),
            other => Err(format!("expected identifier, found {:?}", other)),
        }
    }

    fn expect_string(&mut self) -> Result<String, String> {
        match self.next() {
            Token::Str(s) | Token::Ident(s) => Ok(s),
            other => Err(format!("expected string, found {:?}", other)),
        }
    }

    fn parse_entity_attr(&mut self) -> Result<(String, String), String> {
        let e = self.expect_ident()?;
        if self.next() != Token::Dot {
            return Err(format!("expected '.' after entity '{}'", e));
        }
        let a = self.expect_ident()?;
        Ok((e, a))
    }

    fn parse_value(&mut self) -> Result<Value, String> {
        match self.next() {
            Token::Int(n) => Ok(Value::Int(n)),
            Token::Float(f) => Ok(Value::Float(f)),
            Token::Str(s) => Ok(Value::Str(s)),
            Token::Ident(s) if s.eq_ignore_ascii_case("true") => Ok(Value::Bool(true)),
            Token::Ident(s) if s.eq_ignore_ascii_case("false") => Ok(Value::Bool(false)),
            Token::Ident(s) if s.eq_ignore_ascii_case("null") => Ok(Value::Null),
            Token::Ident(s) => Ok(Value::Str(s)),
            Token::LBracket => {
                let mut items = Vec::new();
                if *self.peek() != Token::RBracket {
                    loop {
                        items.push(self.parse_value()?);
                        if *self.peek() == Token::Comma {
                            self.next();
                        } else {
                            break;
                        }
                    }
                }
                if self.next() != Token::RBracket {
                    return Err("expected ']' closing list value".to_string());
                }
                Ok(Value::List(items))
            }
            other => Err(format!("expected value literal, found {:?}", other)),
        }
    }

    fn parse_stmt(&mut self) -> Result<Statement, String> {
        let kw = match self.next() {
            Token::Ident(s) => s.to_ascii_uppercase(),
            other => return Err(format!("expected WQL command, found {:?}", other)),
        };

        match kw.as_str() {
            "ASK" => self.parse_ask(),
            "GET" => self.parse_get(),
            "AGG" => self.parse_agg(),
            "SEARCH" => self.parse_search(),
            "CRYSTALLIZE" => self.parse_crystallize(),
            "TRACE" => Ok(Statement::Trace {
                id: self.expect_ident()?,
            }),
            "EVAL" => {
                let _ = self.eat_kw("PROCEDURE");
                let proc_id = self.expect_ident()?;
                let as_of = if self.eat_kw("AT") {
                    Some(self.expect_string()?)
                } else {
                    None
                };
                Ok(Statement::EvalProcedure { proc_id, as_of })
            }
            "SOURCE" => self.parse_source(),
            "KEYSPEC" => self.parse_keyspec(),
            "ASSERT" => self.parse_assert(),
            "ACCEPT" => self.parse_accept(),
            "REJECT" => self.parse_reject(),
            "VERIFY" => self.parse_verify(),
            "REPLACE" => self.parse_replace(),
            "CONFLICT" => self.parse_conflict(),
            "PRECEDENCE" => self.parse_precedence(),
            "CLOSE" => self.parse_close(),
            "WATCH" => {
                let (entity, attribute) = self.parse_entity_attr()?;
                Ok(Statement::Watch { entity, attribute })
            }
            "BRANCH" => self.parse_branch(),
            "DIFF" => {
                let base = self.expect_ident()?;
                let head = self.expect_ident()?;
                Ok(Statement::Diff { base, head })
            }
            "MERGE" => {
                let source = self.expect_ident()?;
                let target = if self.eat_kw("INTO") {
                    Some(self.expect_ident()?)
                } else {
                    None
                };
                Ok(Statement::Merge { source, target })
            }
            "GAPS" => Ok(Statement::Gaps),
            "BRANCHES" => Ok(Statement::Branches),
            "LOG" => {
                let limit = if self.eat_kw("LIMIT") {
                    match self.next() {
                        Token::Int(n) => n.max(1) as usize,
                        other => return Err(format!("expected integer limit, found {:?}", other)),
                    }
                } else {
                    15
                };
                Ok(Statement::Log { limit })
            }
            "STATUS" => Ok(Statement::Status),
            other => Err(format!("unknown WQL command '{}'", other)),
        }
    }

    fn parse_query_modifiers(
        &mut self,
    ) -> Result<(Option<String>, Option<String>, Vec<String>, bool), String> {
        let mut as_of = None;
        let mut branch = None;
        let mut proposals = Vec::new();
        let mut include_evidence = true;
        loop {
            if self.eat_kw("AT") {
                as_of = Some(self.expect_string()?);
            } else if self.eat_kw("ON") {
                let _ = self.eat_kw("BRANCH");
                branch = Some(self.expect_ident()?);
            } else if self.eat_kw("WITH") {
                let _ = self.eat_kw("PROPOSAL");
                loop {
                    proposals.push(self.expect_ident()?);
                    if *self.peek() == Token::Comma {
                        self.next();
                    } else {
                        break;
                    }
                }
            } else if self.eat_kw("NO") {
                self.expect_kw("EVIDENCE")?;
                include_evidence = false;
            } else {
                break;
            }
        }
        Ok((as_of, branch, proposals, include_evidence))
    }

    fn parse_ask(&mut self) -> Result<Statement, String> {
        let (entity, attribute) = self.parse_entity_attr()?;
        match self.next() {
            Token::EqEq | Token::Eq => {}
            other => return Err(format!("expected '==' or '=', found {:?}", other)),
        }
        let expected = self.parse_value()?;
        let (as_of, branch, proposals, include_evidence) = self.parse_query_modifiers()?;
        Ok(Statement::Ask {
            entity,
            attribute,
            expected,
            as_of,
            branch,
            proposals,
            include_evidence,
        })
    }

    fn parse_get(&mut self) -> Result<Statement, String> {
        let (entity, attribute) = self.parse_entity_attr()?;
        let (as_of, branch, proposals, include_evidence) = self.parse_query_modifiers()?;
        Ok(Statement::Get {
            entity,
            attribute,
            as_of,
            branch,
            proposals,
            include_evidence,
        })
    }

    fn parse_agg(&mut self) -> Result<Statement, String> {
        let op_str = self.expect_ident()?.to_ascii_uppercase();
        let op = match op_str.as_str() {
            "COUNT" => AggOp::Count,
            "SUM" => AggOp::Sum,
            "MIN" => AggOp::Min,
            "MAX" => AggOp::Max,
            "AVG" => AggOp::Avg,
            _ => return Err(format!("unknown aggregate op '{}'", op_str)),
        };
        if self.next() != Token::LParen {
            return Err("expected '(' after aggregate op".to_string());
        }
        let attribute = self.expect_ident()?;
        if self.next() != Token::RParen {
            return Err("expected ')' after aggregate attribute".to_string());
        }
        let mut where_eq = Vec::new();
        if self.eat_kw("WHERE") {
            loop {
                let attr = self.expect_ident()?;
                match self.next() {
                    Token::EqEq | Token::Eq => {}
                    other => return Err(format!("expected '==' in WHERE, found {:?}", other)),
                }
                let val = self.parse_value()?;
                where_eq.push((attr, val));
                if !self.eat_kw("AND") {
                    break;
                }
            }
        }
        let mut as_of = None;
        let mut branch = None;
        loop {
            if self.eat_kw("AT") {
                as_of = Some(self.expect_string()?);
            } else if self.eat_kw("ON") {
                let _ = self.eat_kw("BRANCH");
                branch = Some(self.expect_ident()?);
            } else {
                break;
            }
        }
        Ok(Statement::Agg {
            op,
            attribute,
            where_eq,
            as_of,
            branch,
        })
    }

    fn parse_search(&mut self) -> Result<Statement, String> {
        let query = self.expect_string()?;
        let mut limit = 10usize;
        let mut branch = None;
        loop {
            if self.eat_kw("LIMIT") {
                if let Token::Int(n) = self.next() {
                    limit = n.max(1) as usize;
                } else {
                    return Err("expected integer after LIMIT".to_string());
                }
            } else if self.eat_kw("ON") {
                let _ = self.eat_kw("BRANCH");
                branch = Some(self.expect_ident()?);
            } else {
                break;
            }
        }
        Ok(Statement::Search {
            query,
            limit,
            branch,
        })
    }

    fn parse_crystallize(&mut self) -> Result<Statement, String> {
        let query = self.expect_string()?;
        let mut budget = 5usize;
        let mut stage = false;
        loop {
            if self.eat_kw("BUDGET") {
                if let Token::Int(n) = self.next() {
                    budget = n.max(1) as usize;
                } else {
                    return Err("expected integer after BUDGET".to_string());
                }
            } else if self.eat_kw("STAGE") {
                stage = true;
            } else {
                break;
            }
        }
        Ok(Statement::Crystallize {
            query,
            budget,
            stage,
        })
    }

    fn parse_source(&mut self) -> Result<Statement, String> {
        let name = self.expect_string()?;
        let mut url = String::new();
        let mut source_type = SourceType::OfficialDoc;
        let mut source_date = None;
        let mut label = None;
        let mut body = None;
        let mut role = Role::Reviewer;
        let mut author = "reviewer".to_string();
        loop {
            if self.eat_kw("URL") {
                url = self.expect_string()?;
            } else if self.eat_kw("TYPE") {
                source_type = SourceType::parse(&self.expect_ident()?)?;
            } else if self.eat_kw("DATE") {
                source_date = Some(self.expect_string()?);
            } else if self.eat_kw("LABEL") {
                label = Some(self.expect_string()?);
            } else if self.eat_kw("BODY") {
                body = Some(self.expect_string()?);
            } else if self.eat_kw("ROLE") {
                role = Role::parse(&self.expect_ident()?)?;
            } else if self.eat_kw("AS") {
                author = self.expect_string()?;
            } else {
                break;
            }
        }
        Ok(Statement::Source {
            name,
            url,
            source_type,
            source_date,
            label,
            body,
            role,
            author,
        })
    }

    fn parse_keyspec(&mut self) -> Result<Statement, String> {
        let name = self.expect_ident()?;
        self.expect_kw("ON")?;
        if self.next() != Token::LParen {
            return Err("expected '(' after KEYSPEC ... ON".to_string());
        }
        let mut fields = Vec::new();
        loop {
            fields.push(self.expect_ident()?);
            if *self.peek() == Token::Comma {
                self.next();
            } else {
                break;
            }
        }
        if self.next() != Token::RParen {
            return Err("expected ')' closing KEYSPEC fields".to_string());
        }
        let mut merge_policy = MergePolicy::MaterializeDispute;
        let mut min_provenance = Provenance::Reported;
        let mut recheck_days = None;
        let mut requires_approval = false;
        let mut role = Role::Reviewer;
        let mut author = "reviewer".to_string();
        loop {
            if self.eat_kw("MERGE") {
                merge_policy = MergePolicy::parse(&self.expect_ident()?)?;
            } else if self.eat_kw("MIN_PROV") {
                min_provenance = Provenance::parse(&self.expect_ident()?)?;
            } else if self.eat_kw("RECHECK") {
                if let Token::Int(n) = self.next() {
                    recheck_days = Some(n.max(1) as u32);
                } else {
                    return Err("expected integer days after RECHECK".to_string());
                }
            } else if self.eat_kw("APPROVAL") {
                requires_approval = true;
            } else if self.eat_kw("ROLE") {
                role = Role::parse(&self.expect_ident()?)?;
            } else if self.eat_kw("AS") {
                author = self.expect_string()?;
            } else {
                break;
            }
        }
        Ok(Statement::KeySpec {
            name,
            fields,
            merge_policy,
            min_provenance,
            recheck_days,
            requires_approval,
            role,
            author,
        })
    }

    fn parse_assert(&mut self) -> Result<Statement, String> {
        let (entity, attribute) = self.parse_entity_attr()?;
        let polarity = if self.eat_kw("NOT") {
            Polarity::Negative
        } else {
            Polarity::Positive
        };
        match self.next() {
            Token::Eq | Token::EqEq => {}
            other => return Err(format!("expected '=' in ASSERT, found {:?}", other)),
        }
        let value = self.parse_value()?;
        let mut lane = CommitLane::Lane0Axiomatic;
        let mut claim = None;
        let mut source_ids = Vec::new();
        let mut quote = None;
        let mut key_spec = None;
        let mut provenance = None;
        let mut start_date = None;
        let mut end_date = None;
        let mut source_date = None;
        let mut derived_from = Vec::new();
        let mut label = None;
        let mut role = Role::System;
        let mut author = "user".to_string();

        loop {
            if self.eat_kw("LANE") {
                let l = match self.next() {
                    Token::Int(n) => n.to_string(),
                    Token::Ident(s) => s,
                    other => return Err(format!("expected lane id, found {:?}", other)),
                };
                lane = CommitLane::parse(&l)?;
            } else if self.eat_kw("CLAIM") {
                claim = Some(self.expect_string()?);
            } else if self.eat_kw("SOURCE") {
                source_ids.push(self.expect_ident()?);
            } else if self.eat_kw("QUOTE") {
                quote = Some(self.expect_string()?);
            } else if self.eat_kw("KEY") {
                key_spec = Some(self.expect_ident()?);
            } else if self.eat_kw("PROV") {
                provenance = Some(Provenance::parse(&self.expect_ident()?)?);
            } else if self.eat_kw("START") {
                start_date = Some(self.expect_string()?);
            } else if self.eat_kw("END") {
                end_date = Some(self.expect_string()?);
            } else if self.eat_kw("DATE") {
                source_date = Some(self.expect_string()?);
            } else if self.eat_kw("DERIVED_FROM") {
                loop {
                    derived_from.push(self.expect_ident()?);
                    if *self.peek() == Token::Comma {
                        self.next();
                    } else {
                        break;
                    }
                }
            } else if self.eat_kw("LABEL") {
                label = Some(self.expect_string()?);
            } else if self.eat_kw("ROLE") {
                role = Role::parse(&self.expect_ident()?)?;
            } else if self.eat_kw("AS") {
                author = self.expect_string()?;
            } else {
                break;
            }
        }

        // If external sources or derived_from were specified without explicit LANE, default to Lane 1!
        if (!source_ids.is_empty() || !derived_from.is_empty())
            && lane == CommitLane::Lane0Axiomatic
        {
            lane = CommitLane::Lane1Autonomous;
        }

        Ok(Statement::Assert {
            entity,
            attribute,
            value,
            polarity,
            lane,
            claim,
            source_ids,
            quote,
            key_spec,
            provenance,
            start_date,
            end_date,
            source_date,
            derived_from,
            label,
            role,
            author,
        })
    }

    fn parse_accept(&mut self) -> Result<Statement, String> {
        let id = self.expect_ident()?;
        let mut hedged = None;
        let mut approval_id = None;
        let mut role = Role::Reviewer;
        let mut author = "reviewer".to_string();
        loop {
            if self.eat_kw("HEDGED") {
                let v = self.expect_ident()?;
                hedged = Some(v.eq_ignore_ascii_case("true") || v.eq_ignore_ascii_case("yes"));
            } else if self.eat_kw("APPROVAL") {
                approval_id = Some(self.expect_ident()?);
            } else if self.eat_kw("ROLE") {
                role = Role::parse(&self.expect_ident()?)?;
            } else if self.eat_kw("AS") {
                author = self.expect_string()?;
            } else {
                break;
            }
        }
        Ok(Statement::Accept {
            id,
            hedged,
            approval_id,
            role,
            author,
        })
    }

    fn parse_reject(&mut self) -> Result<Statement, String> {
        let id = self.expect_ident()?;
        let mut reason = "rejected".to_string();
        let mut merged_into = None;
        let mut role = Role::Reviewer;
        let mut author = "reviewer".to_string();
        loop {
            if self.eat_kw("REASON") {
                reason = self.expect_string()?;
            } else if self.eat_kw("MERGED_INTO") {
                merged_into = Some(self.expect_ident()?);
            } else if self.eat_kw("ROLE") {
                role = Role::parse(&self.expect_ident()?)?;
            } else if self.eat_kw("AS") {
                author = self.expect_string()?;
            } else {
                break;
            }
        }
        Ok(Statement::Reject {
            id,
            reason,
            merged_into,
            role,
            author,
        })
    }

    fn parse_verify(&mut self) -> Result<Statement, String> {
        let id = self.expect_ident()?;
        self.expect_kw("DATE")?;
        let date = self.expect_string()?;
        let mut role = Role::Maintainer;
        let mut author = "maintainer".to_string();
        loop {
            if self.eat_kw("ROLE") {
                role = Role::parse(&self.expect_ident()?)?;
            } else if self.eat_kw("AS") {
                author = self.expect_string()?;
            } else {
                break;
            }
        }
        Ok(Statement::Verify {
            id,
            date,
            role,
            author,
        })
    }

    fn parse_replace(&mut self) -> Result<Statement, String> {
        let old_id = self.expect_ident()?;
        self.expect_kw("WITH")?;
        let new_id = self.expect_ident()?;
        let mut role = Role::Maintainer;
        let mut author = "maintainer".to_string();
        loop {
            if self.eat_kw("ROLE") {
                role = Role::parse(&self.expect_ident()?)?;
            } else if self.eat_kw("AS") {
                author = self.expect_string()?;
            } else {
                break;
            }
        }
        Ok(Statement::Replace {
            old_id,
            new_id,
            role,
            author,
        })
    }

    fn parse_conflict(&mut self) -> Result<Statement, String> {
        let id_a = self.expect_ident()?;
        self.expect_kw("WITH")?;
        let id_b = self.expect_ident()?;
        let mut role = Role::Maintainer;
        let mut author = "maintainer".to_string();
        loop {
            if self.eat_kw("ROLE") {
                role = Role::parse(&self.expect_ident()?)?;
            } else if self.eat_kw("AS") {
                author = self.expect_string()?;
            } else {
                break;
            }
        }
        Ok(Statement::Conflict {
            id_a,
            id_b,
            role,
            author,
        })
    }

    fn parse_precedence(&mut self) -> Result<Statement, String> {
        let winner_source = self.expect_ident()?;
        self.expect_kw("OVER")?;
        let loser_source = self.expect_ident()?;
        let mut scope_entity = None;
        let mut scope_attr = None;
        let mut whole_db = false;
        let mut note = String::new();
        let mut role = Role::Reviewer;
        let mut author = "reviewer".to_string();
        loop {
            if self.eat_kw("ON") {
                let (e, a) = self.parse_entity_attr()?;
                scope_entity = Some(e);
                scope_attr = Some(a);
            } else if self.eat_kw("WHOLE_DB") {
                whole_db = true;
            } else if self.eat_kw("NOTE") {
                note = self.expect_string()?;
            } else if self.eat_kw("ROLE") {
                role = Role::parse(&self.expect_ident()?)?;
            } else if self.eat_kw("AS") {
                author = self.expect_string()?;
            } else {
                break;
            }
        }
        Ok(Statement::Precedence {
            winner_source,
            loser_source,
            scope_entity,
            scope_attr,
            whole_db,
            note,
            role,
            author,
        })
    }

    fn parse_close(&mut self) -> Result<Statement, String> {
        let _ = self.eat_kw("KEY");
        let key_spec = self.expect_ident()?;
        let mut scope_entity = None;
        let mut scope_attr = None;
        let mut note = String::new();
        let mut role = Role::Reviewer;
        let mut author = "reviewer".to_string();
        loop {
            if self.eat_kw("ON") {
                let (e, a) = self.parse_entity_attr()?;
                if e != "*" {
                    scope_entity = Some(e);
                }
                if a != "*" {
                    scope_attr = Some(a);
                }
            } else if self.eat_kw("NOTE") {
                note = self.expect_string()?;
            } else if self.eat_kw("ROLE") {
                role = Role::parse(&self.expect_ident()?)?;
            } else if self.eat_kw("AS") {
                author = self.expect_string()?;
            } else {
                break;
            }
        }
        Ok(Statement::Close {
            key_spec,
            scope_entity,
            scope_attr,
            note,
            role,
            author,
        })
    }

    fn parse_branch(&mut self) -> Result<Statement, String> {
        if self.eat_kw("FORK") {
            let new_branch = self.expect_ident()?;
            let from_branch = if self.eat_kw("FROM") {
                Some(self.expect_ident()?)
            } else {
                None
            };
            Ok(Statement::BranchFork {
                new_branch,
                from_branch,
            })
        } else if self.eat_kw("CHECKOUT") {
            Ok(Statement::BranchCheckout {
                branch: self.expect_ident()?,
            })
        } else {
            Err("expected BRANCH FORK <name> [FROM <base>] or BRANCH CHECKOUT <name>".to_string())
        }
    }
}
