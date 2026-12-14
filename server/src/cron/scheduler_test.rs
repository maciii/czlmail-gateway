use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

use super::scheduler::{Error, Scheduler, Task, TaskError, prune_task};

#[tokio::test]
async fn scheduler_runs_and_records() {
    let mut s = Scheduler::new();
    let started = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let calls = Arc::new(AtomicUsize::new(0));
    {
        let (started, release, calls) = (started.clone(), release.clone(), calls.clone());
        s.add(Task::new("slow", Duration::from_secs(3600), move |_ctx| {
            let (started, release, calls) = (started.clone(), release.clone(), calls.clone());
            async move {
                if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                    started.notify_one();
                    release.notified().await;
                }
                Ok::<_, TaskError>("done".to_owned())
            }
        }));
    }
    s.add(prune_task("prune", Duration::from_secs(3600), || async {
        Err::<i64, TaskError>("boom".into())
    }));
    let ctx = CancellationToken::new();
    s.start(ctx.clone());

    started.notified().await;
    assert_eq!(s.run_now("slow").await, Err(Error::TaskRunning));
    release.notify_one();
    let mut res = Err(Error::TaskRunning);
    for _ in 0..100 {
        res = s.run_now("slow").await;
        if res.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let run = res.unwrap();
    assert!(
        run.ok && run.manual && run.result == "done",
        "manual run: {run:?}"
    );
    assert_eq!(s.run_now("nope").await, Err(Error::UnknownTask));
    for _ in 0..100 {
        if s.list()[1].last_run.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let st = s.list();
    assert!(
        st[0].history.len() == 2
            && st[0].history[0].manual
            && st[0].next_run_at.is_some()
            && st[0].interval_seconds == 3600,
        "slow status: {:?}",
        st[0]
    );
    let last = st[1].last_run.as_ref().unwrap();
    assert!(
        !last.ok && last.error == "boom" && last.result == "deleted 0",
        "prune status: {last:?}"
    );

    ctx.cancel();
    s.wait().await;
}

#[tokio::test]
async fn status_json_matches_go() {
    let mut s = Scheduler::new();
    s.add(Task::new("t", Duration::from_secs(60), |_ctx| async {
        Ok::<_, TaskError>("ok".to_owned())
    }));
    let v = serde_json::to_value(s.list()).unwrap();
    assert_eq!(
        v,
        serde_json::json!([{
            "name": "t", "intervalSeconds": 60, "running": false,
            "nextRunAt": null, "lastRun": null, "history": []
        }])
    );
    let run = s.run_now("t").await.unwrap();
    let json = serde_json::to_string(&run).unwrap();
    assert!(json.starts_with(r#"{"startedAt":""#), "{json}");
    assert!(
        json.ends_with(r#"Z","ok":true,"result":"ok","error":"","manual":true}"#),
        "{json}"
    );
}
