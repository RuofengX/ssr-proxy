use crate::controller::Controller;
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread;

#[derive(Debug, Clone)]
pub struct ProbeJob {
    pub id: u64,
    pub node: String,
    pub url: String,
    pub timeout_ms: u64,
}

#[derive(Debug, Clone)]
pub struct ProbeOutcome {
    pub id: u64,
    pub node: String,
    pub delay_ms: Option<u64>,
    pub error: Option<String>,
}

pub struct Prober {
    jobs: Sender<ProbeJob>,
    results: Receiver<ProbeOutcome>,
    pub workers: usize,
}

impl Prober {
    pub fn spawn(controller: Controller, workers: usize) -> Self {
        let workers = workers.clamp(1, 32);
        let (job_tx, job_rx) = mpsc::channel::<ProbeJob>();
        let (result_tx, result_rx) = mpsc::channel::<ProbeOutcome>();
        let shared_rx = Arc::new(Mutex::new(job_rx));
        for _ in 0..workers {
            let rx = Arc::clone(&shared_rx);
            let tx = result_tx.clone();
            let controller = controller.clone();
            thread::spawn(move || loop {
                let job = match rx.lock() {
                    Ok(guard) => guard.recv(),
                    Err(_) => break,
                };
                let Ok(job) = job else { break };
                let outcome = match controller.delay(&job.node, &job.url, job.timeout_ms) {
                    Ok(delay) => ProbeOutcome {
                        id: job.id,
                        node: job.node,
                        delay_ms: Some(delay),
                        error: None,
                    },
                    Err(err) => ProbeOutcome {
                        id: job.id,
                        node: job.node,
                        delay_ms: None,
                        error: Some(err),
                    },
                };
                if tx.send(outcome).is_err() {
                    break;
                }
            });
        }
        Self {
            jobs: job_tx,
            results: result_rx,
            workers,
        }
    }

    pub fn submit(&self, job: ProbeJob) -> bool {
        self.jobs.send(job).is_ok()
    }

    pub fn try_recv(&self) -> Option<ProbeOutcome> {
        self.results.try_recv().ok()
    }
}
