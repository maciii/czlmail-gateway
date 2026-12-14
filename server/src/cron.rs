//! Runs the gateway's periodic jobs and keeps their recent runs for the admin's task
//! center.

pub mod scheduler;

pub use scheduler::{
    Error, Run, RunFn, Scheduler, Status, Task, TaskError, TaskFuture, TaskOutput, prune_task,
};

#[cfg(test)]
mod scheduler_test;
