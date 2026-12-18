//! A unit that serves the models of a project naming it (unit = "<name>").
//! Usage: model_unit <project root> <unit name>; the socket comes from
//! SEHA_UNIT_SOCKET and the token from SEHA_UNIT_TOKEN.

use std::path::Path;
use std::process::ExitCode;

use seha_core::unit::{Server, token_from_env};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let (Some(root), Some(name)) = (args.get(1), args.get(2)) else {
        eprintln!("usage: model_unit <root> <unit>");
        return ExitCode::from(2);
    };
    let run = || -> Result<(), String> {
        let mut u = Server::new(token_from_env()?);
        u.serve_models(Path::new(root), name, None)?;
        let sock = std::env::var("SEHA_UNIT_SOCKET").map_err(|_| "SEHA_UNIT_SOCKET is not set")?;
        u.serve(Path::new(&sock))
    };
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("model_unit: {e}");
            ExitCode::FAILURE
        }
    }
}
