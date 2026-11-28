//! Results waiting for upload. In memory for now (the disk-backed JSONL buffer is v0.2):
//! bounded, oldest dropped first with a gap marker so the center knows data is missing.

use std::collections::{HashMap, VecDeque};

use yasp_model::{MonitorId, Outcome};
use yasp_proto::{CheckResult, Gap, MAX_BATCH, ResultBatch};

/// Bounded upload queue.
#[derive(Debug)]
pub struct Outbox {
    queue: VecDeque<CheckResult>,
    cap: usize,
    gaps: Vec<Gap>,
    last_outcome: HashMap<MonitorId, Outcome>,
}

impl Outbox {
    /// An outbox holding at most `cap` results.
    #[must_use]
    pub fn new(cap: usize) -> Self {
        Self {
            queue: VecDeque::new(),
            cap: cap.max(1),
            gaps: Vec::new(),
            last_outcome: HashMap::new(),
        }
    }

    /// Queues a result. Returns `true` if the monitor's outcome changed, meaning the caller
    /// should flush now instead of waiting for the next tick.
    pub fn push(&mut self, r: CheckResult) -> bool {
        if self.queue.len() >= self.cap
            && let Some(dropped) = self.queue.pop_front()
        {
            match self.gaps.last_mut() {
                Some(g) if g.last_seq + 1 == dropped.seq => g.last_seq = dropped.seq,
                _ => self.gaps.push(Gap {
                    first_seq: dropped.seq,
                    last_seq: dropped.seq,
                }),
            }
        }
        let changed = self.last_outcome.insert(r.monitor_id, r.outcome) != Some(r.outcome);
        self.queue.push_back(r);
        changed
    }

    /// The next batch to upload (oldest first, at most the protocol limit), or `None`.
    #[must_use]
    pub fn batch(&self) -> Option<ResultBatch> {
        if self.queue.is_empty() && self.gaps.is_empty() {
            return None;
        }
        Some(ResultBatch {
            results: self.queue.iter().take(MAX_BATCH).cloned().collect(),
            gaps: self.gaps.clone(),
        })
    }

    /// Forgets everything up to `acked_seq`, and the reported gaps.
    pub fn ack(&mut self, acked_seq: u64, gaps_sent: usize) {
        while self.queue.front().is_some_and(|r| r.seq <= acked_seq) {
            self.queue.pop_front();
        }
        self.gaps.drain(..gaps_sent.min(self.gaps.len()));
    }

    /// Results waiting.
    #[must_use]
    pub fn len(&self) -> usize {
        self.queue.len()
    }

    /// Nothing waiting.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.queue.is_empty() && self.gaps.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(m: u128, seq: u64, outcome: Outcome) -> CheckResult {
        CheckResult {
            monitor_id: MonitorId::from(uuid::Uuid::from_u128(m)),
            assignment_rev: 1,
            seq,
            started_at: 0,
            duration_ms: 1,
            outcome,
            error_kind: None,
            message: None,
            http_status: None,
            cert_expires_at: None,
        }
    }

    #[test]
    fn outcome_changes_request_a_flush() {
        let mut o = Outbox::new(10);
        assert!(o.push(r(1, 1, Outcome::Up)), "first result for a monitor");
        assert!(!o.push(r(1, 2, Outcome::Up)));
        assert!(o.push(r(1, 3, Outcome::Down)));
        assert!(o.push(r(2, 4, Outcome::Up)), "per monitor");
    }

    #[test]
    fn overflow_drops_oldest_with_merged_gaps() {
        let mut o = Outbox::new(3);
        for seq in 1..=6 {
            o.push(r(1, seq, Outcome::Up));
        }
        let b = o.batch().unwrap_or_else(|| panic!("empty"));
        assert_eq!(
            b.results.iter().map(|r| r.seq).collect::<Vec<_>>(),
            vec![4, 5, 6]
        );
        assert_eq!(
            b.gaps,
            vec![Gap {
                first_seq: 1,
                last_seq: 3
            }]
        );
        o.ack(5, b.gaps.len());
        assert_eq!(o.len(), 1);
        assert!(o.batch().is_some_and(|b| b.gaps.is_empty()));
        o.ack(6, 0);
        assert!(o.is_empty() && o.batch().is_none());
    }
}
