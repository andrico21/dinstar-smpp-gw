//! The task supervisor (todo 33): every supervised task runs under a
//! [`Stage`] token; the first failure stops all stages in [`ORDER`], and the
//! stop never takes longer than `grace + 5 s`.
//!
//! The supervisor knows nothing about SMS: it is pure tokio. A task that
//! ends (with `Ok`, with `Err` or with a panic) is always taken out by
//! [`Supervisor::run`], so no task can die unnoticed. The session is
//! unbound only after the outbound stage has drained, because [`ORDER`]
//! stops [`Stage::Outbound`] before [`Stage::Session`].

use core::{fmt::Display, time::Duration};
use std::collections::HashMap;

use tokio::{
    task::{Id, JoinSet},
    time::timeout,
};
use tokio_util::sync::CancellationToken;
use tracing::{error, warn};

/// The stages of the supervised tasks, in the order of stopping.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Stage {
    /// The inbound side: signals, the store poll and the inbound workers.
    Intake,
    /// The outbound side: the send tasks and the transport submit.
    Outbound,
    /// The SMPP session: bind, enquire link and unbind.
    Session,
    /// Everything else: the health server, the metrics and the rest.
    Rest,
}

/// The stop order of the stages: [`Stage::Intake`] first, [`Stage::Rest`]
/// last.
const ORDER: [Stage; 4] = [Stage::Intake, Stage::Outbound, Stage::Session, Stage::Rest];

/// One ended task, remembered with its name and stage.
#[derive(Debug)]
struct Ended {
    /// The name the task was spawned with.
    name: &'static str,
    /// The stage the task ran in.
    stage: Stage,
    /// The task result: `Ok` when it ended early, `Err` with the reason.
    result: Result<(), String>,
}

/// Why [`Supervisor::run`] stopped.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SuperviseError {
    /// A supervised task ended with a failure.
    #[error("task {name} failed: {reason}")]
    Task {
        /// The name the task was spawned with.
        name: &'static str,
        /// The error text of the task.
        reason: String,
    },
}

/// The supervisor: four stage tokens, the task set and the name of every
/// task.
#[derive(Debug)]
pub struct Supervisor {
    /// The root token: cancelling it stops every stage without a failure.
    root: CancellationToken,
    /// The token of [`Stage::Intake`].
    intake: CancellationToken,
    /// The token of [`Stage::Outbound`].
    outbound: CancellationToken,
    /// The token of [`Stage::Session`].
    session: CancellationToken,
    /// The token of [`Stage::Rest`].
    rest: CancellationToken,
    /// The supervised tasks.
    tasks: JoinSet<Result<(), String>>,
    /// The name and stage of every task, by task id.
    names: HashMap<Id, (&'static str, Stage)>,
}

impl Supervisor {
    /// Builds a supervisor over `root`; the four stage tokens are new, not
    /// children of `root`.
    #[must_use]
    #[inline]
    pub fn new(root: CancellationToken) -> Self {
        Self {
            root,
            intake: CancellationToken::new(),
            outbound: CancellationToken::new(),
            session: CancellationToken::new(),
            rest: CancellationToken::new(),
            tasks: JoinSet::new(),
            names: HashMap::new(),
        }
    }

    /// The cancellation token of `stage`.
    #[must_use]
    #[inline]
    pub fn token(&self, stage: Stage) -> CancellationToken {
        match stage {
            Stage::Intake => self.intake.clone(),
            Stage::Outbound => self.outbound.clone(),
            Stage::Session => self.session.clone(),
            Stage::Rest => self.rest.clone(),
        }
    }

    /// Spawns `future` as the task `name` in `stage`.
    #[inline]
    pub fn spawn<F, E>(&mut self, name: &'static str, stage: Stage, future: F)
    where
        F: Future<Output = Result<(), E>> + Send + 'static,
        E: Display + 'static,
    {
        let handle = self
            .tasks
            .spawn(async move { future.await.map_err(|error| error.to_string()) });
        let _previous = self.names.insert(handle.id(), (name, stage));
    }

    /// Waits for the next task to end and returns it with its name and
    /// stage; an id that is not in `names` is reported as `"unknown"` in
    /// [`Stage::Rest`].
    // cancel-safe: `JoinSet::join_next_with_id` is cancel-safe.
    async fn next_ended(&mut self) -> Option<Ended> {
        let joined = self.tasks.join_next_with_id().await?;
        let (id, result) = match joined {
            Ok(ok) => (ok.0, ok.1),
            Err(join_error) => {
                let reason = if join_error.is_panic() {
                    "panicked"
                } else {
                    "aborted"
                };
                (join_error.id(), Err(reason.to_owned()))
            }
        };
        let (name, stage) = self.names.remove(&id).unwrap_or(("unknown", Stage::Rest));
        Some(Ended {
            name,
            stage,
            result,
        })
    }

    /// Stops every stage in [`ORDER`]: cancels the token of a stage, then
    /// waits for its tasks to end. Tasks of other stages that end meanwhile
    /// are taken out in the same way.
    // NOT cancel-safe: the stages that are left are not stopped; the caller
    // aborts their tasks.
    async fn stop(&mut self) {
        for stage in ORDER {
            self.token(stage).cancel();
            while self.names.values().any(|entry| entry.1 == stage) {
                match self.next_ended().await {
                    Some(ended) => {
                        if let Err(reason) = ended.result {
                            warn!(task = ended.name, stage = ?ended.stage, reason = reason.as_str(), "a task ended during the stop");
                        }
                    }
                    None => break,
                }
            }
        }
    }

    /// Runs until the root is cancelled or a task fails, then stops every
    /// stage in the fixed `ORDER`.
    ///
    /// The stop is bounded: it gets `grace + 4 s`, and when that is over
    /// every token is cancelled, every task is aborted and the rest is
    /// joined with a 1 s timeout, so the stop never takes longer than
    /// `grace + 5 s`.
    ///
    /// # Errors
    ///
    /// [`SuperviseError::Task`] when a supervised task ends with a failure
    /// (an `Err` result, a panic or an abort).
    // NOT cancel-safe: it runs to its end; dropped earlier, it aborts every
    // task.
    #[inline]
    pub async fn run(mut self, grace: Duration) -> Result<(), SuperviseError> {
        let root = self.root.clone();
        let outcome = tokio::select! {
            biased;
            () = root.cancelled() => None,
            ended = self.next_ended() => if let Some(first) = ended {
                Some(first)
            } else {
                root.cancelled().await;
                None
            },
        };
        let failure = match outcome {
            Some(ended) => {
                let reason = match &ended.result {
                    Ok(()) => "ended early",
                    Err(reason) => reason.as_str(),
                };
                error!(task = ended.name, reason, "a task ended");
                Some(SuperviseError::Task {
                    name: ended.name,
                    reason: reason.to_owned(),
                })
            }
            None => None,
        };
        let budget = grace.saturating_add(Duration::from_secs(4_u64));
        let stopped = timeout(budget, self.stop()).await;
        if stopped.is_err() {
            warn!("shutdown took too long");
            self.intake.cancel();
            self.outbound.cancel();
            self.session.cancel();
            self.rest.cancel();
            self.tasks.abort_all();
            let _rest = timeout(Duration::from_secs(1_u64), async {
                while self.tasks.join_next().await.is_some() {}
            })
            .await;
        }
        failure.map_or(Ok(()), Err)
    }
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::missing_errors_doc,
        clippy::missing_panics_doc,
        reason = "test code is not rendered API documentation"
    )]
    #![expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]

    use alloc::sync::Arc;
    use core::{convert::Infallible, error::Error, future::pending, time::Duration};
    use std::{
        panic,
        sync::{Mutex, PoisonError},
    };

    use tokio::time::{Instant, sleep};
    use tokio_util::sync::CancellationToken;

    use super::{Stage, SuperviseError, Supervisor};

    /// Pins that a task failing with `Err` stops every other stage and
    /// reports the task name and the error text.
    #[tokio::test(start_paused = true)]
    async fn a_task_failure_stops_all() -> Result<(), Box<dyn Error>> {
        let root = CancellationToken::new();
        let mut supervisor = Supervisor::new(root);
        let seen: Arc<Mutex<Vec<Stage>>> = Arc::new(Mutex::new(Vec::new()));
        supervisor.spawn("intake", Stage::Intake, async { Err::<(), &str>("boom") });
        for (name, stage) in [
            ("outbound", Stage::Outbound),
            ("session", Stage::Session),
            ("rest", Stage::Rest),
        ] {
            let token = supervisor.token(stage);
            let record = Arc::clone(&seen);
            supervisor.spawn(name, stage, async move {
                token.cancelled().await;
                record
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(stage);
                Ok::<(), Infallible>(())
            });
        }
        let result = supervisor.run(Duration::from_secs(1_u64)).await;
        let task = match result {
            Err(SuperviseError::Task { name, reason }) => Some((name, reason)),
            Ok(()) => None,
        };
        let (name, reason) = task.ok_or("the failure must be a task failure")?;
        assert_eq!(name, "intake", "the failed task name");
        assert_eq!(reason, "boom", "the failure reason");
        let ordered = seen.lock().unwrap_or_else(PoisonError::into_inner);
        assert_eq!(
            *ordered,
            vec![Stage::Outbound, Stage::Session, Stage::Rest],
            "the other stages saw their cancel"
        );
        Ok(())
    }

    /// Pins that a task returning `Ok` before the stop is reported as
    /// "ended early".
    #[tokio::test(start_paused = true)]
    async fn a_task_returning_ok_early_is_a_failure() -> Result<(), Box<dyn Error>> {
        let root = CancellationToken::new();
        let mut supervisor = Supervisor::new(root);
        supervisor.spawn("early", Stage::Rest, async { Ok::<(), Infallible>(()) });
        let result = supervisor.run(Duration::from_secs(1_u64)).await;
        let task = match result {
            Err(SuperviseError::Task { name, reason }) => Some((name, reason)),
            Ok(()) => None,
        };
        let (name, reason) = task.ok_or("the early end must be a task failure")?;
        assert_eq!(name, "early", "the early task name");
        assert_eq!(reason, "ended early", "the early reason");
        Ok(())
    }

    /// Pins that a task that panics is reported with the reason "panicked".
    #[tokio::test(start_paused = true)]
    async fn a_panic_is_a_failure() -> Result<(), Box<dyn Error>> {
        let root = CancellationToken::new();
        let mut supervisor = Supervisor::new(root);
        supervisor.spawn::<_, Infallible>("panicky", Stage::Rest, async {
            panic::resume_unwind(Box::new("boom"))
        });
        let result = supervisor.run(Duration::from_secs(1_u64)).await;
        let task = match result {
            Err(SuperviseError::Task { name, reason }) => Some((name, reason)),
            Ok(()) => None,
        };
        let (name, reason) = task.ok_or("the panic must be a task failure")?;
        assert_eq!(name, "panicky", "the panicking task name");
        assert_eq!(reason, "panicked", "the panic reason");
        Ok(())
    }

    /// Pins that a root cancel stops the four stages in [`ORDER`] and
    /// returns `Ok`.
    #[tokio::test(start_paused = true)]
    async fn a_root_cancel_stops_every_stage_in_order() -> Result<(), Box<dyn Error>> {
        let root = CancellationToken::new();
        let mut supervisor = Supervisor::new(root.clone());
        let seen: Arc<Mutex<Vec<Stage>>> = Arc::new(Mutex::new(Vec::new()));
        for (name, stage) in [
            ("intake", Stage::Intake),
            ("outbound", Stage::Outbound),
            ("session", Stage::Session),
            ("rest", Stage::Rest),
        ] {
            let token = supervisor.token(stage);
            let record = Arc::clone(&seen);
            supervisor.spawn(name, stage, async move {
                token.cancelled().await;
                record
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(stage);
                Ok::<(), Infallible>(())
            });
        }
        root.cancel();
        let result = supervisor.run(Duration::from_secs(1_u64)).await;
        assert!(result.is_ok(), "a root cancel is not a failure: {result:?}");
        let ordered = seen.lock().unwrap_or_else(PoisonError::into_inner);
        assert_eq!(
            *ordered,
            vec![Stage::Intake, Stage::Outbound, Stage::Session, Stage::Rest],
            "the stages stop in order"
        );
        Ok(())
    }

    /// Pins that the outbound stage drains before the session is unbound:
    /// the session task sees its cancel and pushes first, the outbound task
    /// finishes its 3 s drain after.
    #[tokio::test(start_paused = true)]
    async fn the_outbound_drains_before_the_session_unbinds() -> Result<(), Box<dyn Error>> {
        let root = CancellationToken::new();
        let mut supervisor = Supervisor::new(root.clone());
        let seen: Arc<Mutex<Vec<&'static str>>> = Arc::new(Mutex::new(Vec::new()));
        let outbound_token = supervisor.token(Stage::Outbound);
        let outbound_record = Arc::clone(&seen);
        supervisor.spawn("outbound", Stage::Outbound, async move {
            outbound_token.cancelled().await;
            sleep(Duration::from_secs(3_u64)).await;
            outbound_record
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push("outbound done");
            Ok::<(), Infallible>(())
        });
        let session_token = supervisor.token(Stage::Session);
        let session_record = Arc::clone(&seen);
        supervisor.spawn("session", Stage::Session, async move {
            session_token.cancelled().await;
            session_record
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push("session cancelled");
            Ok::<(), Infallible>(())
        });
        root.cancel();
        let result = supervisor.run(Duration::from_secs(5_u64)).await;
        assert!(result.is_ok(), "the drain must succeed: {result:?}");
        let ordered = seen.lock().unwrap_or_else(PoisonError::into_inner);
        assert_eq!(
            *ordered,
            vec!["outbound done", "session cancelled"],
            "the session is unbound only after the outbound drained"
        );
        Ok(())
    }

    /// Pins that a task ignoring its token is aborted after the grace: the
    /// stop takes at least 14 s and at most 15 s and returns `Ok`.
    #[tokio::test(start_paused = true)]
    async fn a_task_ignoring_its_token_is_aborted_after_the_grace() -> Result<(), Box<dyn Error>> {
        let root = CancellationToken::new();
        let mut supervisor = Supervisor::new(root.clone());
        supervisor.spawn("stubborn", Stage::Rest, async {
            pending::<Result<(), String>>().await
        });
        let started = Instant::now();
        root.cancel();
        let result = supervisor.run(Duration::from_secs(10_u64)).await;
        assert!(result.is_ok(), "the abort must succeed: {result:?}");
        let elapsed = started.elapsed();
        assert!(
            elapsed >= Duration::from_secs(14_u64),
            "the stop waited for the grace: {elapsed:?}"
        );
        assert!(
            elapsed <= Duration::from_secs(15_u64),
            "the stop is bounded: {elapsed:?}"
        );
        Ok(())
    }
}
