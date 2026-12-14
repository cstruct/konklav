//! `batch`.

use std::process::ExitCode;

use clap::Subcommand;
use konklav_api::Batch;
use konklav_cli::{Result, Session};
use serde_json::{Value, json};

use super::{Opts, cell, from_json, read_json, show, table};

#[derive(Subcommand)]
pub enum Batches {
    /// Apply a batch of writes from a JSON file (`@-` for standard input),
    /// all or nothing. Exits with 1 if any operation failed.
    Apply {
        /// The batch file, or `@-` for standard input.
        file: String,
        /// Makes retrying safe: Konklav applies a batch with a key it has
        /// seen once. A new key is made unless one is given here or in the
        /// file.
        #[arg(long)]
        idempotency_key: Option<String>,
    },
}

pub async fn batch(session: &mut Session, opts: Opts, command: Batches) -> Result<ExitCode> {
    let Batches::Apply {
        file,
        idempotency_key,
    } = command;
    let data = if file.starts_with('@') {
        file
    } else {
        format!("@{file}")
    };
    let mut batch: Batch = from_json(read_json(&data)?, "batch")?;
    if idempotency_key.is_some() {
        batch.idempotency_key = idempotency_key;
    }
    let results = session.apply_batch(&batch).await?;
    show(opts.json, &results, |v| {
        let rows: Vec<Value> = batch
            .operations
            .iter()
            .zip(v["results"].as_array().into_iter().flatten())
            .map(|(operation, result)| {
                let method = serde_json::to_value(operation.method).unwrap_or_default();
                json!({
                    "operation": format!("{} {}", cell(&method), operation.path),
                    "status": result["status"],
                })
            })
            .collect();
        table(&rows, &[("OPERATION", "operation"), ("STATUS", "status")])
    })?;
    let failed = results
        .results
        .iter()
        .any(|r| !(200..300).contains(&r.status));
    Ok(if failed {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    })
}
