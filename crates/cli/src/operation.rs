//! `torngat operation`: the operations of a project, which creates and deletes answer with, and the
//! wait for the end of one.

use std::process::ExitCode;
use std::time::Duration;

use clap::Subcommand;
use serde_json::Value;
use tokio::time::Instant;

use crate::common::{org_and_project, parse, place, print, print_json, project_path, show_list};
use crate::http::{ApiError, Client};
use crate::members::parse_wait;
use crate::tenancy::parse_uuid;
use crate::{Cli, Format, output};

/// The exit status of a wait whose operation was not done at the limit; 2 is that of a wrong command line.
const STILL_RUNNING: u8 = 3;
/// The exit status of a wait ended by Ctrl-C, as a shell gives it.
const INTERRUPTED: u8 = 128 + 2;
/// The time each address has to answer one question, so that one that does not answer does not hold a
/// wait far past its limit.
const ASK_WITHIN: Duration = Duration::from_secs(10);

#[derive(Subcommand, Debug)]
pub(crate) enum OperationCmd {
    /// The project's operations, the oldest first
    List,
    /// An operation as the API has it
    #[command(visible_alias = "show")]
    Get {
        /// The operation's id
        #[arg(value_parser = parse_uuid)]
        id: String,
    },
    /// Wait until an operation is done. Exits with 0 when it did what was asked; with 1 when it failed
    /// or was cancelled, or cannot be read; with 3 when it was not done in time. The operation goes on
    /// when the wait ends
    Wait {
        /// The operation's id
        #[arg(value_parser = parse_uuid)]
        id: String,
        /// How long to wait at most: 90s, 30m or 2h, up to 24h. With 0 it asks once
        #[arg(long, value_parser = parse_wait, default_value = "10m")]
        timeout: u64,
    },
}

/// Runs the command: its exit status, or why it failed.
pub(crate) async fn run(c: &Client, cli: &Cli, cmd: &OperationCmd) -> Result<ExitCode, String> {
    let all = format!("{}/operations", project_path(cli.project.as_deref())?);
    match cmd {
        OperationCmd::List => show_list(c, cli, &all, &output::OPERATIONS).await?,
        OperationCmd::Get { id } => {
            let op = ask(c, &format!("{all}/{id}")).await;
            print_json(&op.map_err(why_none)??);
        }
        OperationCmd::Wait { id, timeout } => {
            let limit = Duration::from_secs(*timeout);
            return wait(c, cli, &format!("{all}/{id}"), limit).await;
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// Waits until the operation at `path` (`/v1/<its name>`) is done, `limit` at most, and prints how it
/// ended: the exit status, or why it failed. For any command that began an operation.
///
/// What may pass (no connection, no leader, a busy API) is asked again until the limit. Neither the
/// limit nor Ctrl-C, which ends the wait too, ends the operation.
pub(crate) async fn wait(
    c: &Client,
    cli: &Cli,
    path: &str,
    limit: Duration,
) -> Result<ExitCode, String> {
    let name = place(path);
    let id = name.rsplit('/').next().unwrap_or(name);
    let goes_on = |why: &str| {
        let again = wait_command(name);
        note(&format!(
            "{why}. Operation {id} goes on without this command; to wait for it: {again}"
        ));
    };
    let mut last = None;
    let done = tokio::select! {
        done = until_done(c, path, id, limit, &mut last) => done?,
        Ok(()) = tokio::signal::ctrl_c() => {
            goes_on("interrupted");
            return Ok(ExitCode::from(INTERRUPTED));
        }
    };
    let json = cli.output == Some(Format::Json);
    if let Some(op) = last.as_ref().filter(|_| json) {
        print_json(op);
    }
    let Some(op) = last.filter(|_| done) else {
        goes_on(&format!("not known to be done after {} s", limit.as_secs()));
        return Ok(ExitCode::from(STILL_RUNNING));
    };
    if !op["error"].is_null() {
        let [code, message] = ["/error/code", "/error/message"].map(|p| output::field(&op, p));
        return Err(format!("operation {id} failed: {code}: {message}"));
    }
    if !json {
        let target = output::one_line(&output::field(&op, "/target"));
        print(&format!("operation {id} is done: {target}\n"));
    }
    Ok(ExitCode::SUCCESS)
}

/// Asks for the operation at `path` until it is done or `limit` is over: whether it is done. `last` is
/// the operation as it was read last. What it waits for, and why there is no answer, are told when
/// they change.
async fn until_done(
    c: &Client,
    path: &str,
    id: &str,
    limit: Duration,
    last: &mut Option<Value>,
) -> Result<bool, String> {
    let end = Instant::now() + limit;
    let mut told = None;
    let mut pauses = [1, 2].into_iter();
    loop {
        let now = match ask(c, path).await {
            Ok(op) => {
                let op = last.insert(op?);
                if op["done"] == true {
                    return Ok(true);
                }
                op["message"]
                    .as_str()
                    .map(|m| format!("operation {id}: {m}"))
            }
            Err(e) if e.may_pass() => Some(format!("no answer, asking again: {e}")),
            Err(e) => return Err(why_none(e)),
        };
        if now != told {
            now.iter().for_each(|text| note(text));
            told = now;
        }
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Ok(false);
        }
        let pause = Duration::from_secs(pauses.next().unwrap_or(5));
        tokio::time::sleep(pause.min(left)).await;
    }
}

/// The operation at `path`, as the API has it; or that the answer is not one.
async fn ask(c: &Client, path: &str) -> Result<Result<Value, String>, ApiError> {
    let answer = c.fetch("GET", path, None, ASK_WITHIN).await?;
    let op = parse(&answer.bytes().await?);
    Ok(op.and_then(|op| match op["done"].is_boolean() {
        true => Ok(op),
        false => Err("the answer is not an operation".into()),
    }))
}

/// Why an operation is not read: of a `404`, also what it can mean, as the API does not say which.
fn why_none(e: ApiError) -> String {
    match e.status {
        404 => format!(
            "{e}. There never was one with this id, it is another project's, or it was removed, as all \
             of a project's are with the project"
        ),
        _ => e.into(),
    }
}

fn note(text: &str) {
    eprintln!("note: {}", output::one_line(text));
}

/// The command that waits for the operation `name`, or that reads it when it is no project's.
pub(crate) fn wait_command(name: &str) -> String {
    if let ["orgs", org, "projects", project, "operations", id] =
        name.split('/').collect::<Vec<_>>()[..]
        && org_and_project(&format!("{org}/{project}")).is_some()
        && parse_uuid(id).is_ok()
    {
        return format!("torngat operation wait {id} --project {org}/{project}");
    }
    format!("torngat api GET /v1/{name}")
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::Command;
    use crate::tests::parsed;
    use clap::Parser as _;

    const ID: &str = "0192f0a0-0000-7000-8000-000000000001";

    #[test]
    fn the_command_to_wait_with_is_one_that_is_taken() {
        let line = wait_command(&format!("orgs/acme/projects/web/operations/{ID}"));
        let cli = Cli::try_parse_from(line.split(' ')).unwrap();
        assert_eq!(cli.project.as_deref(), Some("acme/web"));
        let Command::Operation(OperationCmd::Wait { id, timeout }) = cli.command else {
            panic!("{line}");
        };
        assert_eq!((id.as_str(), timeout), (ID, 600));
        for other in [
            format!("platform/operations/{ID}"),
            "orgs/acme/projects/web/operations/x".into(),
            format!("orgs/acme/projects/$(x)/operations/{ID}"),
        ] {
            assert_eq!(wait_command(&other), format!("torngat api GET /v1/{other}"));
        }
    }

    #[test]
    fn an_id_is_a_whole_uuid_and_a_limit_a_time() {
        for (limit, seconds) in [("0", 0), ("90s", 90), ("2h", 7200), ("24h", 86_400)] {
            let command = parsed(&["operation", "wait", ID, "--timeout", limit]);
            let Command::Operation(OperationCmd::Wait { timeout, .. }) = command else {
                panic!("{limit}");
            };
            assert_eq!(timeout, seconds);
        }
        for bad in [
            &["wait", "x"][..],
            &["get", "x"],
            &["get", "../instances/vm"],
            &["wait", ID, "--timeout", "25h"],
            &["wait", ID, "--timeout", "soon"],
        ] {
            let args = [&["torngat", "operation"], bad].concat();
            assert!(Cli::try_parse_from(args).is_err(), "{bad:?}");
        }
    }
}
