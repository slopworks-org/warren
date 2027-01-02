//! Warren agent: registers a device with a Warren server and keeps its
//! WireGuard tunnel up.
//!
//! Size matters here (the agent runs on routers), so it uses only `std`,
//! blocking I/O and hand-written parsing. One thread runs the control loop,
//! another watches direct paths to LAN peers.

mod cli;
mod daemon;
mod dns;
mod error;
mod gateway;
mod http;
mod lan;
mod log;
mod mesh_probe;
mod openwrt_luci;
mod privilege;
mod relay;
mod routing;
mod selfupdate;
mod service;
mod state;
mod status;
#[cfg(test)]
mod test_util;
mod tunnel;
mod up;
mod update_files;
mod update_service;

use cli::{Args, Command};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};

static STOP: AtomicBool = AtomicBool::new(false);
static RELOAD: AtomicBool = AtomicBool::new(false);

/// True once SIGTERM or SIGINT arrived.
pub fn stopping() -> bool {
    STOP.load(Ordering::Relaxed)
}

/// True when SIGHUP requested an immediate routing policy reload.
pub fn reloading() -> bool {
    RELOAD.load(Ordering::Relaxed)
}

/// Clears and returns whether SIGHUP requested a routing policy reload.
pub fn take_reload() -> bool {
    RELOAD.swap(false, Ordering::Relaxed)
}

fn request_stop() {
    STOP.store(true, Ordering::Relaxed);
}

extern "C" fn on_signal(_: libc::c_int) {
    request_stop();
}

extern "C" fn on_reload(_: libc::c_int) {
    RELOAD.store(true, Ordering::Relaxed);
}

/// Installs SIGTERM/SIGINT/SIGHUP handlers without `SA_RESTART`. Blocking reads
/// also wake up every second (see `http`), so a stop or reload is noticed promptly.
fn install_signal_handlers() -> std::io::Result<()> {
    for (sig, handler) in [
        (libc::SIGTERM, on_signal as extern "C" fn(libc::c_int)),
        (libc::SIGINT, on_signal as extern "C" fn(libc::c_int)),
        (libc::SIGHUP, on_reload as extern "C" fn(libc::c_int)),
    ] {
        // SAFETY: sigaction is plain old data, so all-zero (no flags) is a
        // valid value; sigemptyset then initializes the mask properly. Each
        // handler only stores to an atomic, which is async-signal-safe.
        let r = unsafe {
            let mut sa: libc::sigaction = std::mem::zeroed();
            libc::sigemptyset(&raw mut sa.sa_mask);
            sa.sa_sigaction = handler as libc::sighandler_t;
            libc::sigaction(sig, &raw const sa, std::ptr::null_mut())
        };
        if r != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    let args = match Args::parse(std::env::args().skip(1)) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("warren: {e}");
            return ExitCode::from(2);
        }
    };
    let level = args.log_level.clone().or_else(|| std::env::var("WARREN_LOG").ok());
    if let Some(level) = level
        && !log::set_level(&level)
    {
        eprintln!("warren: unknown log level {level:?}");
        return ExitCode::from(2);
    }
    if let Err(e) = privilege::elevate(&args) {
        eprintln!("warren: {e}");
        return ExitCode::FAILURE;
    }
    let result = match args.command {
        Command::Service(action) => service::manage(action, &args),
        Command::ServiceHelp => {
            print!("{}", cli::SERVICE_HELP);
            Ok(())
        }
        Command::Up(opts) => up::run(&args, opts),
        Command::Run => install_signal_handlers()
            .map_err(error::Error::io("installing signal handlers"))
            .and_then(|()| update_service::run(&args)),
        Command::Status { json } => status::status(&args, json),
        Command::Routes { gateway, accept, manage_firewall, fwmark } => {
            routing::run(&args.paths, gateway, accept, manage_firewall, fwmark)
        }
        Command::Exit(cmd) => routing::run_exit(&args.paths, cmd),
        Command::Dns { accept, manage_os, listen } => dns::run(&args.paths, accept, manage_os, listen),
        Command::Update { check, json, remote, channel } => selfupdate::run(&args.paths, check, json, remote, channel),
        Command::Down => status::down(&args),
        Command::Version => {
            println!("warren {}", warren_proto::VERSION);
            Ok(())
        }
        Command::Help => {
            print!("{}", cli::HELP);
            Ok(())
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("warren: {e}");
            ExitCode::FAILURE
        }
    }
}
