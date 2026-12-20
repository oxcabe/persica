//! Prints one PHC string that holds an Argon2id verifier for a password.
//!
//! The password arrives as the first argument and the verifier is written to
//! standard output. The salt is drawn from the operating system, so the same
//! password produces another verifier on every run.
//!
//! ```sh
//! cargo run --example hash-password -- 'the password to commit'
//! ```
//!
//! The output is a development fixture. Do not commit the verifier for a
//! credential that a deployment uses, and do not commit the password beside it.
//!
//! The generator is an example rather than a library function, because it is
//! one of the two places in this crate that can reach an entropy source. The
//! salt is drawn from `getrandom`, a development dependency, and the library
//! receives the salt as a value.

#![allow(
    clippy::disallowed_methods,
    reason = "the generator draws a salt from the operating system, and the library receives the salt as a value"
)]

use std::io::{self, Write as _};
use std::process::ExitCode;

use carozo_crypto::{SALT_FLOOR, hash_password};

/// The status that a refused invocation returns.
const USAGE: u8 = 2;

fn main() -> ExitCode {
    let Some(password) = std::env::args().nth(1) else {
        eprintln!("usage: hash-password <password>");
        return ExitCode::from(USAGE);
    };

    let mut salt = [0_u8; SALT_FLOOR];
    getrandom::fill(&mut salt).expect("the operating system supplies entropy");

    let verifier = match hash_password(password.as_bytes(), &salt) {
        Ok(verifier) => verifier,
        Err(error) => {
            eprintln!("hash-password: {error}");
            return ExitCode::FAILURE;
        }
    };

    let mut stdout = io::stdout();
    if let Err(error) = writeln!(stdout, "{verifier}") {
        eprintln!("hash-password: {error}");
        return ExitCode::FAILURE;
    }

    ExitCode::SUCCESS
}
