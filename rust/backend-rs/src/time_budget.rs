//! 与 `backend/src/timeBudget.ts` 的 `withinBudget` 对齐。

use std::future::Future;
use std::time::Duration;

#[derive(Debug, PartialEq, Eq)]
pub enum Budget<T> {
    Done(T),
    TimedOut,
}

pub async fn within_budget<T>(task: impl Future<Output = T>, budget_ms: u64) -> Budget<T> {
    if budget_ms == 0 {
        return Budget::TimedOut;
    }
    match tokio::time::timeout(Duration::from_millis(budget_ms), task).await {
        Ok(value) => Budget::Done(value),
        Err(_) => Budget::TimedOut,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    #[tokio::test]
    async fn returns_completed_work_before_deadline() {
        let result = within_budget(async { "ok" }, 100).await;
        assert_eq!(result, Budget::Done("ok"));
    }

    #[tokio::test]
    async fn returns_timeout_without_waiting_for_slow_work() {
        let started = Instant::now();
        let result = within_budget(
            async {
                tokio::time::sleep(Duration::from_millis(80)).await;
                "late"
            },
            10,
        )
        .await;
        assert_eq!(result, Budget::TimedOut);
        assert!(started.elapsed().as_millis() < 70);
    }
}
