//! Safe Open-World Procedure Evaluator.
//!
//! Enforces strict open-world control flow (generalized from Canonbase kb-spec.md item 13):
//! - A conditional branch is taken ONLY when its condition resolves to proven `YES`.
//! - An `otherwise` branch is taken ONLY when EVERY prior condition resolves to proven `NO`
//!   (never because a condition is `NOT_STATED`, `HEDGED`, or `DISPUTED`!).
//! - When a condition is `NOT_STATED`, `HEDGED`, or `DISPUTED`, execution suspends (`Waiting`)
//!   with the exact blocking predicate rather than silently falling through.

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::engine::resolver::{resolve, QueryContext};
use crate::json::Json;
use crate::model::{Confidentiality, Procedure, Verdict};
use crate::storage::ProllyTree;

#[derive(Clone, Debug)]
pub struct ExecutedStep {
    pub step_num: u32,
    pub actor: Option<String>,
    pub action: String,
    pub proof_rows: Vec<String>,
}

#[derive(Clone, Debug)]
pub enum ProcedureStatus {
    Completed,
    Waiting {
        at_step: u32,
        blocking_entity: String,
        blocking_attr: String,
        blocking_verdict: Verdict,
        reason: String,
    },
    IncompleteSpec {
        at_step: u32,
        reason: String,
    },
}

#[derive(Clone, Debug)]
pub struct ProcedureTrace {
    pub procedure_id: String,
    pub status: ProcedureStatus,
    pub steps_taken: Vec<ExecutedStep>,
    pub confidentiality: Confidentiality,
}

impl ProcedureTrace {
    pub fn to_json(&self) -> Json {
        let status_j = match &self.status {
            ProcedureStatus::Completed => Json::obj(vec![("state", Json::str("completed"))]),
            ProcedureStatus::Waiting {
                at_step,
                blocking_entity,
                blocking_attr,
                blocking_verdict,
                reason,
            } => Json::obj(vec![
                ("at_step", Json::Int(*at_step as i64)),
                ("blocking_attr", Json::str(blocking_attr)),
                ("blocking_entity", Json::str(blocking_entity)),
                ("blocking_verdict", Json::str(blocking_verdict.as_str())),
                ("reason", Json::str(reason)),
                ("state", Json::str("waiting")),
            ]),
            ProcedureStatus::IncompleteSpec { at_step, reason } => Json::obj(vec![
                ("at_step", Json::Int(*at_step as i64)),
                ("reason", Json::str(reason)),
                ("state", Json::str("incomplete_spec")),
            ]),
        };
        let steps_j = self
            .steps_taken
            .iter()
            .map(|s| {
                Json::obj(vec![
                    ("action", Json::str(&s.action)),
                    (
                        "actor",
                        s.actor.as_deref().map(Json::str).unwrap_or(Json::Null),
                    ),
                    (
                        "proof_rows",
                        Json::Array(s.proof_rows.iter().map(Json::str).collect()),
                    ),
                    ("step_num", Json::Int(s.step_num as i64)),
                ])
            })
            .collect();
        Json::obj(vec![
            ("confidentiality", self.confidentiality.to_json()),
            ("procedure_id", Json::str(&self.procedure_id)),
            ("status", status_j),
            ("steps_taken", Json::Array(steps_j)),
        ])
    }
}

pub fn eval_procedure(
    tree: &ProllyTree,
    proc: &Procedure,
    ctx: &QueryContext,
) -> Result<ProcedureTrace, String> {
    let by_num: HashMap<u32, _> = proc.steps.iter().map(|s| (s.step_num, s)).collect();
    let Some(first) = proc.steps.first() else {
        return Ok(ProcedureTrace {
            procedure_id: proc.id.clone(),
            status: ProcedureStatus::IncompleteSpec {
                at_step: 0,
                reason: "procedure has no steps".to_string(),
            },
            steps_taken: Vec::new(),
            confidentiality: Confidentiality::public(),
        });
    };

    let mut cur_num = first.step_num;
    let mut visited = HashSet::new();
    let mut steps_taken = Vec::new();
    let mut conf_join = Confidentiality::public();
    let empty_props = BTreeMap::new();

    loop {
        if !visited.insert(cur_num) {
            return Ok(ProcedureTrace {
                procedure_id: proc.id.clone(),
                status: ProcedureStatus::IncompleteSpec {
                    at_step: cur_num,
                    reason: "procedure step loop detected".to_string(),
                },
                steps_taken,
                confidentiality: conf_join,
            });
        }
        let Some(step) = by_num.get(&cur_num) else {
            return Ok(ProcedureTrace {
                procedure_id: proc.id.clone(),
                status: ProcedureStatus::IncompleteSpec {
                    at_step: cur_num,
                    reason: format!("referenced step {} does not exist", cur_num),
                },
                steps_taken,
                confidentiality: conf_join,
            });
        };

        if !step.branches.is_empty() {
            let mut chosen_next: Option<(u32, Vec<String>)> = None;
            let mut all_prior_proven_no = true;
            let mut first_blocking: Option<(String, String, Verdict)> = None;
            let mut otherwise_branch: Option<u32> = None;

            for b in &step.branches {
                if b.is_otherwise {
                    otherwise_branch = Some(b.next_step);
                    continue;
                }
                let res = resolve(
                    tree,
                    &b.entity,
                    &b.attribute,
                    Some(&b.expected),
                    &empty_props,
                    ctx,
                )?;
                conf_join = conf_join.join(&res.confidentiality);
                match res.verdict {
                    Verdict::Yes => {
                        let proofs = res.cited.iter().map(|c| c.id.clone()).collect();
                        chosen_next = Some((b.next_step, proofs));
                        break;
                    }
                    Verdict::No => {}
                    other => {
                        all_prior_proven_no = false;
                        if first_blocking.is_none() {
                            first_blocking = Some((b.entity.clone(), b.attribute.clone(), other));
                        }
                    }
                }
            }

            if let Some((next_step, proofs)) = chosen_next {
                steps_taken.push(ExecutedStep {
                    step_num: step.step_num,
                    actor: step.actor.clone(),
                    action: step.action.clone(),
                    proof_rows: proofs,
                });
                cur_num = next_step;
                continue;
            }

            if let Some(oth_next) = otherwise_branch {
                if all_prior_proven_no {
                    steps_taken.push(ExecutedStep {
                        step_num: step.step_num,
                        actor: step.actor.clone(),
                        action: format!("{} [took otherwise: all prior conditions proven NO]", step.action),
                        proof_rows: Vec::new(),
                    });
                    cur_num = oth_next;
                    continue;
                }
            }

            let (be, ba, bv) = first_blocking.unwrap_or_else(|| {
                (
                    "".to_string(),
                    "".to_string(),
                    Verdict::NotStated,
                )
            });
            return Ok(ProcedureTrace {
                procedure_id: proc.id.clone(),
                status: ProcedureStatus::Waiting {
                    at_step: step.step_num,
                    blocking_entity: be,
                    blocking_attr: ba,
                    blocking_verdict: bv,
                    reason: "open-world suspension: branch condition is not proven YES/NO"
                        .to_string(),
                },
                steps_taken,
                confidentiality: conf_join,
            });
        }

        steps_taken.push(ExecutedStep {
            step_num: step.step_num,
            actor: step.actor.clone(),
            action: step.action.clone(),
            proof_rows: Vec::new(),
        });

        if step.ends {
            return Ok(ProcedureTrace {
                procedure_id: proc.id.clone(),
                status: ProcedureStatus::Completed,
                steps_taken,
                confidentiality: conf_join,
            });
        }
        match step.next {
            Some(n) => cur_num = n,
            None => {
                return Ok(ProcedureTrace {
                    procedure_id: proc.id.clone(),
                    status: ProcedureStatus::IncompleteSpec {
                        at_step: step.step_num,
                        reason: "step has no next link and does not end".to_string(),
                    },
                    steps_taken,
                    confidentiality: conf_join,
                });
            }
        }
    }
}
