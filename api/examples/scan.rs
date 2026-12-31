//! Tells of each formula on the standard input, one after the other with a zero byte at its end,
//! whether the plain scan lets it through: a line `1` or `0`. `formulas/internal/scancheck` compares
//! that with what CEL's own reader counts (`scripts/formulas-check.sh`).

use std::io::{Read, Write};

fn main() -> std::io::Result<()> {
    let mut all = String::new();
    std::io::stdin().read_to_string(&mut all)?;
    let said: String = all
        .split_terminator('\0')
        .map(
            |formula| match torngat_api::custom_constraint::scan(formula) {
                Ok(()) => "1\n",
                Err(_) => "0\n",
            },
        )
        .collect();
    std::io::stdout().write_all(said.as_bytes())
}
