//! `torngat operation`: the operations of a project, which creates and deletes answer with, and the
//! wait for the end of one.

use std::process::ExitCode;
use std::time::Duration;

use clap::{Args, Subcommand};
use serde_json::Value;
use tokio::time::Instant;
use torngat_api::Name;

use crate::common::{
    Kind, org_and_project, parse, parse_name, place, print, print_json, project_path, show_list,
};
use crate::http::{ApiError, Client, settled};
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

/// How long a wait lasts at most, if it is not said.
const DEFAULT_LIMIT: &str = "10m";

// Of a command whose answer is an operation. Not a doc comment: clap would show it as that command's help.
#[derive(Args, Debug)]
pub(crate) struct WaitArgs {
    /// Wait until it is done, as `torngat operation wait` does, and exit as that does: with 0 when it
    /// is done, 1 when it failed or cannot be followed, 3 when it was not done in time
    #[arg(long)]
    wait: bool,
    /// How long to wait at most: 90s, 30m or 2h, up to 24h
    #[arg(long, requires = "wait", value_parser = parse_wait, default_value = DEFAULT_LIMIT)]
    timeout: u64,
}

impl WaitArgs {
    /// How long to wait at most, if at all.
    pub(crate) fn limit(&self) -> Option<Duration> {
        self.wait.then(|| Duration::from_secs(self.timeout))
    }
}

#[derive(Args, Debug)]
pub(crate) struct DeleteArgs {
    #[arg(value_parser = parse_name)]
    pub(crate) name: Name,
    #[command(flatten)]
    pub(crate) wait: WaitArgs,
}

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
        #[arg(long, value_parser = parse_wait, default_value = DEFAULT_LIMIT)]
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
            print_json(&op.map_err(why_none)?);
        }
        OperationCmd::Wait { id, timeout } => {
            let limit = Duration::from_secs(*timeout);
            return wait(c, cli, &format!("{all}/{id}"), None, limit).await;
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// [`wait`] for the operation that `answer` is, of a change to something of `kind`. Which one is said
/// first: nothing else would name it if the command is killed, or the operation cannot be read.
pub(crate) async fn follow(
    c: &Client,
    cli: &Cli,
    kind: &Kind,
    answer: &[u8],
    limit: Duration,
) -> Result<ExitCode, String> {
    let op = operation(answer);
    let id = op
        .as_ref()
        .and_then(|op| parse_uuid(op["id"].as_str()?).ok());
    let (Some(op), Some(id)) = (op, id) else {
        return Err(
            "the API took the request, but its answer is not an operation to wait for".into(),
        );
    };
    let path = format!("{}/operations/{id}", kind.within(cli.project.as_deref())?);
    if op["done"] != true {
        let (how, again) = way_back(place(&path));
        note(&format!("operation {id} began; to {how} again: {again}"));
    }
    wait(c, cli, &path, Some(op), limit).await
}

/// Waits until the operation at `path` (`/v1/<its name>`) is done, `limit` at most, and prints how it
/// ended: the exit status, or why it failed. `last` is the operation, if it was read already. As JSON
/// it is printed as it was read last, however the wait ends but by Ctrl-C.
///
/// What may pass (no connection, no leader, a busy API) is asked again until the limit. Neither the
/// limit nor Ctrl-C, which ends the wait too, ends the operation.
pub(crate) async fn wait(
    c: &Client,
    cli: &Cli,
    path: &str,
    mut last: Option<Value>,
    limit: Duration,
) -> Result<ExitCode, String> {
    let name = place(path);
    let id = name.rsplit('/').next().unwrap_or(name);
    let goes_on = |why: &str| {
        let (how, again) = way_back(name);
        note(&format!(
            "{why}. Operation {id} goes on without this command; to {how}: {again}"
        ));
    };
    let done = tokio::select! {
        done = until_done(c, path, id, limit, &mut last) => done,
        Ok(()) = tokio::signal::ctrl_c() => {
            goes_on("interrupted");
            return Ok(ExitCode::from(INTERRUPTED));
        }
    };
    let json = cli.output == Some(Format::Json);
    if let Some(op) = last.as_ref().filter(|_| json) {
        print_json(op);
    }
    let done = done?;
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
/// the operation as it was read last; one that is there already is looked at first. What it waits for, and
/// why there is no answer, are told when they change.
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
    let mut read = last.take();
    loop {
        let now = match read.take() {
            Some(op) => Ok(op),
            None => ask(c, path).await,
        };
        let now = match now {
            Ok(op) => {
                let op = last.insert(op);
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

/// The operation at `path`, as the API has it.
async fn ask(c: &Client, path: &str) -> Result<Value, ApiError> {
    let answer = c.fetch("GET", path, None, ASK_WITHIN).await?;
    operation(&answer.bytes().await?)
        .ok_or_else(|| settled("the answer is not an operation".into()))
}

fn operation(answer: &[u8]) -> Option<Value> {
    parse(answer).ok().filter(|op| op["done"].is_boolean())
}

/// Why an operation is not read: of a `404`, also what it can mean, as the API does not say which.
fn why_none(e: ApiError) -> String {
    match e.status {
        404 => format!(
            "{e}. There never was one with this id, it is another project's, or it was removed: it \
             ended more than 30 days ago, or its project was deleted"
        ),
        _ => e.into(),
    }
}

fn note(text: &str) {
    eprintln!("note: {}", output::one_line(text));
}

/// The command that waits for the operation `name`, or that reads it when it is no project's.
pub(crate) fn wait_command(name: &str) -> String {
    way_back(name).1
}

/// [`wait_command`], and what it does: one that reads does so once, and exits with 0 whatever it reads.
fn way_back(name: &str) -> (&'static str, String) {
    if let ["orgs", org, "projects", project, "operations", id] =
        name.split('/').collect::<Vec<_>>()[..]
        && org_and_project(&format!("{org}/{project}")).is_some()
        && parse_uuid(id).is_ok()
    {
        let wait = format!("torngat operation wait {id} --project {org}/{project}");
        return ("wait for it", wait);
    }
    ("read it", format!("torngat api GET /v1/{name}"))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::Command;
    use crate::tests::parsed;
    use clap::Parser as _;

    const ID: &str = "0192f0a0-0000-7000-8000-000000000001";

    /// What the flattened arguments say of themselves is not the help of the command.
    #[test]
    fn a_command_that_can_wait_has_a_help_of_its_own() {
        let cli = <Cli as clap::CommandFactory>::command();
        let instance = cli.find_subcommand("instance").unwrap();
        for (command, help) in [
            ("create", "Create an instance; its answer is an operation"),
            ("delete", "Delete an instance; its answer is an operation"),
        ] {
            let about = instance.find_subcommand(command).unwrap().get_about();
            assert_eq!(about.unwrap().to_string(), help);
        }
    }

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
