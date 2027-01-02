//! Restart privileged commands through sudo before they access system state.

use crate::cli::{Args, Command, ExitCommand};
use std::os::unix::process::CommandExt;

fn needs_root(command: &Command) -> bool {
    !matches!(
        command,
        Command::ServiceHelp
            | Command::Help
            | Command::Version
            | Command::Update { check: true, remote: None, .. }
            | Command::Routes { gateway: None, accept: None, manage_firewall: None, fwmark: None }
            | Command::Exit(ExitCommand::Status | ExitCommand::List)
            | Command::Dns { accept: None, manage_os: None, listen: None }
    )
}

pub fn elevate(args: &Args) -> std::io::Result<()> {
    // SAFETY: geteuid takes no arguments and has no preconditions.
    if !needs_root(&args.command) || unsafe { libc::geteuid() } == 0 {
        return Ok(());
    }
    let executable = std::env::current_exe()?;
    let mut sudo = std::process::Command::new("/usr/bin/sudo");
    sudo.args(["-u", "root", "--"]).arg(executable).args(std::env::args_os().skip(1));
    // Preserve the supported logging setting without forwarding the user's environment.
    if args.log_level.is_none()
        && let Ok(level) = std::env::var("WARREN_LOG")
    {
        sudo.args(["--log-level", &level]);
    }
    eprintln!("warren: administrator privileges are required; requesting them through sudo");
    let error = sudo.exec();
    Err(std::io::Error::new(error.kind(), format!("could not start sudo: {error}; install sudo or run warren as root")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_operational_commands_require_root() {
        for command in [
            Command::Service(crate::cli::Service::Install),
            Command::Service(crate::cli::Service::Uninstall),
            Command::Service(crate::cli::Service::Restart),
            Command::Up(crate::cli::UpOptions::default()),
            Command::Run,
            Command::Status { json: false },
            Command::Status { json: true },
            Command::Down,
            Command::Routes { gateway: Some(true), accept: None, manage_firewall: None, fwmark: None },
            Command::Routes { gateway: None, accept: Some(false), manage_firewall: None, fwmark: None },
            Command::Routes { gateway: None, accept: None, manage_firewall: Some(false), fwmark: None },
            Command::Routes { gateway: None, accept: None, manage_firewall: None, fwmark: Some(1) },
            Command::Exit(ExitCommand::Advertise(true)),
            Command::Exit(ExitCommand::Use("home".into())),
            Command::Exit(ExitCommand::Off),
            Command::Dns { accept: Some(false), manage_os: None, listen: None },
            Command::Dns { accept: None, manage_os: Some(false), listen: None },
            Command::Dns { accept: None, manage_os: None, listen: Some(crate::dns::DnsListen::Auto) },
            Command::Update {
                check: false,
                json: false,
                remote: None,
                channel: Some(warren_proto::UpdateChannel::Main),
            },
        ] {
            assert!(needs_root(&command));
        }
        for command in [
            Command::ServiceHelp,
            Command::Help,
            Command::Version,
            Command::Routes { gateway: None, accept: None, manage_firewall: None, fwmark: None },
            Command::Exit(ExitCommand::Status),
            Command::Exit(ExitCommand::List),
            Command::Dns { accept: None, manage_os: None, listen: None },
            Command::Update {
                check: true,
                json: false,
                remote: None,
                channel: Some(warren_proto::UpdateChannel::Main),
            },
            Command::Update { check: true, json: true, remote: None, channel: None },
        ] {
            assert!(!needs_root(&command));
        }
    }
}
