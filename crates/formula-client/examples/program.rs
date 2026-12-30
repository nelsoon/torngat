//! Asks the real formula program what its own vectors say, as the API will ask it: each result is the
//! one of the vector, but for those that the API's scan refuses, which are not sent and are counted; a
//! program that is gone is `Down`, and one that is started again answers.
//! `scripts/formulas-check.sh` runs it.
//!
//! `program PROGRAM TESTDATA`: the program, and `formulas/internal/formula/testdata`.

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Child, Command};
use std::time::Duration;

use serde::Deserialize;
use serde_json::Value;
use time::OffsetDateTime;
use torngat_api::Name;
use torngat_api::custom_constraint::ConstrainedKind;
use torngat_formula_client::{
    CallError, Checked, CheckedCondition, Down, Evaluated, Formulas, MAX_CONDITIONS, MAX_FORMULAS,
    NamedTag, Reason,
};

type Failure = Box<dyn std::error::Error>;

const VM: ConstrainedKind = ConstrainedKind::Instance;
/// The vectors that the program answers and the API's scan refuses before: CEL that a plain reader
/// could take for something else. Any other one that is not sent is a failure.
const REFUSED_BY_THE_SCAN: [&str; 3] = [
    "0x10 == 16 && -0x10 == -16",
    r#"'\u00e9' == 'é' && '\n' != 'n' && "it's" == 'it\'s'"#,
    "'''a' + '(((''' != ''",
];
/// For a loaded machine.
const WITHIN: Duration = Duration::from_secs(5);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Vector {
    formula: String,
    refused: Option<Reason>,
    #[serde(default)]
    reads: Vec<String>,
    /// On conditions alone.
    #[serde(default)]
    tags: Vec<NamedTag>,
    answer: Option<bool>,
    fails: Option<Reason>,
}

/// The program, stopped when this goes.
struct Running(Child);

impl Running {
    async fn start(program: &str, socket: &Path, views: &[&str]) -> Result<Self, Failure> {
        let mut running = Self(Command::new(program).arg(socket).args(views).spawn()?);
        for _ in 0..500 {
            if tokio::net::UnixStream::connect(socket).await.is_ok() {
                return Ok(running);
            }
            if let Some(status) = running.0.try_wait()? {
                return Err(format!("the program ended: {status}").into());
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        Err("the program does not serve its socket".into())
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        // Nothing to do about one that is gone.
        let _ = self.0.kill().and_then(|()| self.0.wait());
    }
}

/// The input of the vectors of conditions.
#[derive(Deserialize)]
struct Node {
    resource: Tags,
    request: Asked,
}

#[derive(Deserialize)]
struct Tags {
    tags: BTreeMap<Name, String>,
}

#[derive(Deserialize)]
struct Asked {
    #[serde(with = "time::serde::rfc3339")]
    time: OffsetDateTime,
}

fn vectors(testdata: &Path) -> Result<Vec<Vector>, Failure> {
    let mut vectors: Vec<Vector> = Vec::new();
    for file in std::fs::read_dir(testdata.join("vectors"))? {
        let file = std::fs::read(file?.path())?;
        vectors.extend(serde_json::from_slice::<Vec<Vector>>(&file)?);
    }
    if vectors.is_empty() {
        return Err("no vectors".into());
    }
    Ok(vectors)
}

/// The same for the program that serves conditions: its vectors, each tag that they name, and a full
/// request.
async fn conditions(program: &str, testdata: &Path, socket: &Path) -> Result<usize, Failure> {
    let on: Node = serde_json::from_slice(&std::fs::read(testdata.join("instance.json"))?)?;
    let (tags, now) = (on.resource.tags, on.request.time);
    let _running = Running::start(program, socket, &["conditions"]).await?;
    let mut formulas = Formulas::for_conditions(socket.to_owned());
    formulas.set_within(WITHIN);
    let by = || tokio::time::Instant::now() + WITHIN;
    let (mut holding, mut wrong) = (0, 0);
    for v in vectors(testdata)? {
        let one = [v.formula.as_str()];
        let checked = match formulas.check_conditions(&one).await {
            // A name in backticks: refused either way.
            Err(CallError::Unasked) if v.refused.is_some() => continue,
            said => said?.results,
        };
        let ran = formulas.evaluate_conditions(&one, &tags, now, by()).await?;
        let as_checked = match (&checked[..], v.refused) {
            ([CheckedCondition::Measured(m)], None) => m.names == v.reads && m.tags == v.tags,
            ([CheckedCondition::Failed(f)], Some(why)) => f.reason == why,
            _ => false,
        };
        if as_checked && has_run(&v, &ran.results) {
            holding += 1;
        } else {
            wrong += 1;
            eprintln!("not as its vector says: {:?}", v.formula);
        }
    }
    if wrong > 0 {
        return Err(format!("{wrong} vectors of conditions are wrong").into());
    }
    let many = ["has(resource.tags.env) && request.time > timestamp('2020-01-01T00:00:00Z')";
        MAX_CONDITIONS];
    let ran = formulas
        .evaluate_conditions(&many, &tags, now, by())
        .await?;
    if ran.results.len() != many.len() || !ran.results.iter().all(Evaluated::passes) {
        return Err("a full request on conditions does not pass".into());
    }
    Ok(holding)
}

/// Whether the one result is what `v` says.
fn has_run(v: &Vector, ran: &[Evaluated]) -> bool {
    match ran {
        [Evaluated::Truth(t)] => Some(t.value) == v.answer,
        [Evaluated::Failed(f)] => Some(f.reason) == v.refused.or(v.fails),
        _ => false,
    }
}

/// Whether the program says of `v` what `v` says; `None` for one that the scan refuses, which is not
/// sent.
async fn holds(formulas: &Formulas, v: &Vector, input: &Value) -> Result<Option<bool>, CallError> {
    let one = [v.formula.as_str()];
    let checked = match formulas.check(VM, &one).await {
        Err(CallError::Unasked) => {
            let stopped = v.refused.is_some() || REFUSED_BY_THE_SCAN.contains(&one[0]);
            return Ok((!stopped).then_some(false));
        }
        said => said?.results,
    };
    let ran = formulas.evaluate(VM, &one, input).await?.results;
    let as_checked = match (&checked[..], v.refused) {
        ([Checked::Measured(m)], None) => m.names == v.reads,
        ([Checked::Failed(f)], Some(why)) => f.reason == why,
        _ => false,
    };
    Ok(Some(as_checked && has_run(v, &ran)))
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Failure> {
    let args: Vec<String> = std::env::args().collect();
    let [_, program, testdata] = &args[..] else {
        return Err("usage: program PROGRAM TESTDATA".into());
    };
    let testdata = Path::new(testdata);
    let input: Value = serde_json::from_slice(&std::fs::read(testdata.join("instance.json"))?)?;
    let vectors = vectors(testdata)?;

    let dir = tempfile::tempdir()?;
    // As its unit's: the program refuses another.
    std::fs::set_permissions(dir.path(), PermissionsExt::from_mode(0o2750))?;
    let socket = dir.path().join("s");
    let running = Running::start(program, &socket, &[]).await?;
    let mut formulas = Formulas::new(socket.clone());
    formulas.set_within(WITHIN);
    let (mut wrong, mut unsent) = (0, 0);
    for v in &vectors {
        match holds(&formulas, v, &input).await {
            Ok(Some(true)) => {}
            Ok(None) => unsent += 1,
            said => {
                wrong += 1;
                eprintln!("not as its vector says: {:?} ({said:?})", v.formula);
            }
        }
    }
    if wrong > 0 {
        return Err(format!("{wrong} of {} vectors are wrong", vectors.len()).into());
    }

    let many = ["resource.spec.vcpus <= 8"; MAX_FORMULAS];
    let all_pass =
        |said: Vec<Evaluated>| said.len() == many.len() && said.iter().all(Evaluated::passes);
    if !all_pass(formulas.evaluate(VM, &many, &input).await?.results) {
        return Err("a full request does not pass".into());
    }
    let told = [
        "project.name == 'shop'",
        "project.name == 'x'",
        "1 / 0 == 1",
    ];
    for order in [[0, 1, 2], [2, 0, 1], [1, 2, 0], [2, 1, 0]] {
        let said = formulas
            .evaluate(VM, &order.map(|i| told[i]), &input)
            .await?;
        let places = said.results.iter().map(|r| match r {
            Evaluated::Truth(t) => usize::from(!t.value),
            Evaluated::Failed(_) => 2,
        });
        if !places.eq(order) {
            return Err(
                format!("the answers are not in the order asked: {:?}", said.results).into(),
            );
        }
    }
    drop(running);
    if formulas.evaluate(VM, &many, &input).await != Err(CallError::Down(Down::NoSocket)) {
        return Err("a program that is gone is not down".into());
    }
    let _again = Running::start(program, &socket, &[]).await?;
    if !all_pass(formulas.evaluate(VM, &many, &input).await?.results) {
        return Err("a program that was started again does not answer".into());
    }
    let conditions =
        conditions(program, &testdata.join("conditions"), &dir.path().join("c")).await?;
    println!("program: {conditions} vectors of conditions hold");
    println!(
        "program: {} vectors hold, {unsent} more were stopped by the scan and not sent; it comes back",
        vectors.len() - unsent
    );
    Ok(())
}
