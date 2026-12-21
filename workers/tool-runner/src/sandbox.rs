//! Second barrier, inside the container. The runner starts itself again in this
//! mode; it gives up its rights and then becomes the tool.
//!
//! The tool shares a user with the runner. Without Landlock it could read the
//! runner's credential from `/proc` and ask for jobs itself.

use std::convert::Infallible;
use std::error::Error;
use std::os::unix::process::CommandExt;
use std::process::Command;

use landlock::{
    ABI, Access, AccessFs, AccessNet, CompatLevel, Compatible, NetPort, Ruleset, RulesetAttr,
    RulesetCreatedAttr, RulesetStatus, Scope, path_beneath_rules,
};
use rustix::process::{Resource, Rlimit, setrlimit};

type BoxError = Box<dyn Error + Send + Sync>;

/// Nothing secret lives here. `/proc`, `/run` and the rest of `/etc` are absent.
const READABLE: [&str; 9] = [
    "/bin",
    "/lib",
    "/lib64",
    "/usr",
    "/etc/hosts",
    "/etc/resolv.conf",
    "/etc/ssl",
    "/dev/random",
    "/dev/urandom",
];
const MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_OPEN_FILES: u64 = 1024;

/// `sandbox <scratch> <port,port> <program> <argument>...`. Returns only on failure.
pub fn enter(arguments: &[String]) -> BoxError {
    match become_tool(arguments) {
        Ok(never) => match never {},
        Err(error) => error,
    }
}

fn become_tool(arguments: &[String]) -> Result<Infallible, BoxError> {
    let [scratch, ports, program, rest @ ..] = arguments else {
        return Err("sandbox needs a scratch folder, ports and a program".into());
    };
    let ports = ports
        .split(',')
        .map(str::parse)
        .collect::<Result<Vec<u16>, _>>()?;
    limit(Resource::Core, 0)?;
    limit(Resource::Fsize, MAX_FILE_BYTES)?;
    limit(Resource::Nofile, MAX_OPEN_FILES)?;
    restrict(scratch, program, &ports)?;
    Err(Command::new(program)
        .args(rest)
        .current_dir(scratch)
        .exec()
        .into())
}

fn limit(resource: Resource, value: u64) -> Result<(), BoxError> {
    let limits = Rlimit {
        current: Some(value),
        maximum: Some(value),
    };
    Ok(setrlimit(resource, limits)?)
}

/// File rules are required, so an old kernel is an error. TCP rules need Linux
/// 6.7 and signal rules 6.12; without them the container's network is the limit.
fn restrict(scratch: &str, program: &str, ports: &[u16]) -> Result<(), BoxError> {
    let newest = ABI::V6;
    let mut scratch_access = AccessFs::from_all(newest);
    scratch_access.remove(AccessFs::Execute);
    let status = Ruleset::default()
        .set_compatibility(CompatLevel::HardRequirement)
        .handle_access(AccessFs::from_all(ABI::V1))?
        .set_compatibility(CompatLevel::BestEffort)
        .handle_access(AccessFs::from_all(newest))?
        .handle_access(AccessNet::from_all(newest))?
        .scope(Scope::from_all(newest))?
        .create()?
        .add_rules(path_beneath_rules(READABLE, AccessFs::from_read(newest)))?
        .add_rules(path_beneath_rules([program], AccessFs::from_read(newest)))?
        .add_rules(path_beneath_rules(
            ["/dev/null"],
            AccessFs::ReadFile | AccessFs::WriteFile,
        ))?
        .add_rules(path_beneath_rules([scratch], scratch_access))?
        .add_rules(
            ports
                .iter()
                .map(|port| Ok::<_, BoxError>(NetPort::new(*port, AccessNet::ConnectTcp))),
        )?
        .restrict_self()?;
    if status.ruleset == RulesetStatus::NotEnforced || !status.no_new_privs {
        return Err("Landlock is not active on this kernel".into());
    }
    Ok(())
}
