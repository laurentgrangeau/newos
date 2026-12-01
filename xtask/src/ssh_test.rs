//! On-target SSH login test.
//!
//! Boots the full system under QEMU with a throwaway authorized key and a loopback port
//! forward, then drives the in-tree client against it. This is the only test that exercises
//! the real path end to end: TCP through `net-pd`, key exchange and user authentication
//! through `key-pd`, and shell input and output through `ssh-pd` and `shell-pd`.

use crate::error::XtaskError;
use std::fs::{self, File};
use std::io::{Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// First line the shell prints for `help`.
const HELP_FIRST_LINE: &str = "Typed Pipelines & CAOS:";
/// Last line the shell prints for `help`. Seeing it shows the whole multi-line reply arrived,
/// not just its first chunk.
const HELP_LAST_LINE: &str = "sys / gc / history / crash / clear / exit";
/// Start of the one-line reply to `sys`.
const SYS_LINE_PREFIX: &str = "NewOS ";
/// Commands sent in each authorized session.
const SHELL_INPUT: &str = "sys\nhelp\n";

/// What the client prints when the server's key is not the pinned one.
const HOST_KEY_MISMATCH: &str = "HOST KEY FINGERPRINT MISMATCH";

/// Commands sent back to back in the long-session scenario. Their output is larger than the
/// 64 KiB channel window, so the session only completes if window adjustments flow.
const BURST_COMMANDS: usize = 150;

/// A client that never speaks must be dropped no earlier and no later than this: the guest
/// allows 30 seconds for a login.
const SILENT_CLIENT_MIN: Duration = Duration::from_secs(15);
const SILENT_CLIENT_MAX: Duration = Duration::from_secs(90);

/// Protection domains the full QEMU profile runs; `domains` must list each.
const LISTED_DOMAINS: [&str; 6] = [
    "newos-supervisor-pd",
    "newos-shell-pd",
    "newos-worker-pd",
    "newos-net-pd",
    "newos-key-pd",
    "newos-ssh-pd",
];

/// What `net-pd` prints once its non-cacheable descriptor-ring page is mapped and verified.
const DMA_RING_PAGE_READY: &str = "[net-pd] DMA ring page ready";

/// Channel receive window the client announces; the burst output must exceed it.
const CHANNEL_WINDOW_BYTES: usize = 65_536;

const BOOT_TIMEOUT: Duration = Duration::from_secs(180);
const CLIENT_TIMEOUT: Duration = Duration::from_secs(240);
const CONNECT_ATTEMPTS: usize = 20;
const CONNECT_RETRY_DELAY: Duration = Duration::from_secs(3);

/// Kills and reaps the child when dropped, so no QEMU or client process outlives the test.
struct KillOnDrop(Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Throwaway key files generated for one test run.
pub struct Keys {
    /// Private key whose public half is embedded in the guest as the authorized key.
    pub authorized: PathBuf,
    /// Public half of [`Self::authorized`], in `authorized_keys` format.
    pub authorized_pub: PathBuf,
    /// Private key the guest has never seen.
    pub unauthorized: PathBuf,
}

/// Ask the OS for a currently free loopback TCP port.
pub fn free_loopback_port() -> Result<u16, XtaskError> {
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .map_err(|e| XtaskError::io("failed to bind a loopback port", e))?;
    listener
        .local_addr()
        .map(|addr| addr.port())
        .map_err(|e| XtaskError::io("failed to read the bound loopback port", e))
}

/// Create a fresh work directory and generate one authorized and one unauthorized key in it.
pub fn generate_keys(client: &Path, work: &Path) -> Result<Keys, XtaskError> {
    if work.exists() {
        fs::remove_dir_all(work).map_err(|e| XtaskError::io("failed to clean ssh-test dir", e))?;
    }
    fs::create_dir_all(work).map_err(|e| XtaskError::io("failed to create ssh-test dir", e))?;
    let keys = Keys {
        authorized: work.join("id_authorized"),
        authorized_pub: work.join("id_authorized.pub"),
        unauthorized: work.join("id_unauthorized"),
    };
    for key in [&keys.authorized, &keys.unauthorized] {
        let status = Command::new(client)
            .arg("keygen")
            .arg(key)
            .stdout(Stdio::null())
            .status()
            .map_err(|e| XtaskError::io("failed to run newos-ssh keygen", e))?;
        if !status.success() {
            return Err(XtaskError::Qemu(format!(
                "newos-ssh keygen failed for {}",
                key.display()
            )));
        }
    }
    Ok(keys)
}

/// Extract the host-key fingerprint (`SHA3-512:...`) that `key-pd` prints when it comes online.
fn parse_host_fingerprint(serial: &str) -> Option<&str> {
    let line = serial.lines().find(|l| l.contains("[key-pd] online"))?;
    let start = line.find("SHA3-512:")?;
    let rest = &line[start..];
    let end = rest
        .find(|c: char| c == ')' || c.is_whitespace())
        .unwrap_or(rest.len());
    let fingerprint = &rest[..end];
    (fingerprint.len() > "SHA3-512:".len()).then_some(fingerprint)
}

/// Check that the shell's replies to [`SHELL_INPUT`] arrived complete.
fn check_shell_output(stdout: &str) -> Result<(), String> {
    for (what, needle) in [
        ("reply to `sys`", SYS_LINE_PREFIX),
        ("first line of `help`", HELP_FIRST_LINE),
        ("last line of `help`", HELP_LAST_LINE),
    ] {
        if !stdout.contains(needle) {
            return Err(format!(
                "shell output over SSH is missing the {what} ({} bytes received)",
                stdout.len()
            ));
        }
    }
    Ok(())
}

/// A marker in the guest's serial log that means a domain or the kernel crashed.
fn guest_crash_marker(serial: &str) -> Option<&'static str> {
    ["PANIC", "FATAL", "isolated EL0 fault"]
        .into_iter()
        .find(|marker| serial.contains(marker))
}

struct ClientRun {
    exited_ok: bool,
    stdout: String,
    stderr: String,
}

/// Run the client once with `input` on stdin and collect what it printed.
fn run_client(
    client: &Path,
    key: &Path,
    fingerprint: &str,
    port: u16,
    input: &str,
    work: &Path,
    tag: &str,
) -> Result<ClientRun, XtaskError> {
    let out_path = work.join(format!("{tag}.stdout"));
    let err_path = work.join(format!("{tag}.stderr"));
    let stdout = File::create(&out_path).map_err(|e| XtaskError::io("create client stdout", e))?;
    let stderr = File::create(&err_path).map_err(|e| XtaskError::io("create client stderr", e))?;
    let child = Command::new(client)
        .arg("-i")
        .arg(key)
        .args(["--fingerprint", fingerprint, "-p", &port.to_string()])
        .arg("newos@127.0.0.1")
        .stdin(Stdio::piped())
        .stdout(stdout)
        .stderr(stderr)
        .spawn()
        .map_err(|e| XtaskError::io("failed to launch newos-ssh", e))?;
    let mut child = KillOnDrop(child);
    if let Some(mut stdin) = child.0.stdin.take() {
        // A client that already exited (for example on a refused key) closes the pipe.
        let _ = stdin.write_all(input.as_bytes());
    }
    let deadline = Instant::now() + CLIENT_TIMEOUT;
    let exited_ok = loop {
        match child.0.try_wait() {
            Ok(Some(status)) => break status.success(),
            Ok(None) if Instant::now() >= deadline => {
                return Err(XtaskError::Qemu(format!(
                    "newos-ssh ({tag}) did not finish within {}s",
                    CLIENT_TIMEOUT.as_secs()
                )));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(100)),
            Err(e) => return Err(XtaskError::io("failed waiting on newos-ssh", e)),
        }
    };
    let read = |path: &Path| {
        fs::read(path)
            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
            .map_err(|e| XtaskError::io("read client output", e))
    };
    Ok(ClientRun {
        exited_ok,
        stdout: read(&out_path)?,
        stderr: read(&err_path)?,
    })
}

fn read_serial(path: &Path) -> String {
    fs::read(path).map_or_else(
        |_| String::new(),
        |bytes| String::from_utf8_lossy(&bytes).into_owned(),
    )
}

/// Wait for the guest to print its host-key fingerprint, which `key-pd` does last of the
/// SSH domains.
fn wait_for_fingerprint(qemu: &mut KillOnDrop, serial_path: &Path) -> Result<String, XtaskError> {
    let deadline = Instant::now() + BOOT_TIMEOUT;
    loop {
        let serial = read_serial(serial_path);
        if let Some(fingerprint) = parse_host_fingerprint(&serial) {
            return Ok(fingerprint.to_string());
        }
        if let Ok(Some(status)) = qemu.0.try_wait() {
            return Err(XtaskError::Qemu(format!(
                "QEMU exited ({status}) before the guest's SSH service came online"
            )));
        }
        if Instant::now() >= deadline {
            return Err(XtaskError::Qemu(format!(
                "guest SSH service did not come online within {}s",
                BOOT_TIMEOUT.as_secs()
            )));
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// Log in with the authorized key and require the complete shell output.
///
/// Only a failed connection or handshake is retried (the guest may still be bringing its
/// network up). A session that was established but returned incomplete output fails at once:
/// retrying it would hide exactly the data loss this test exists to catch.
fn authorized_session(
    client: &Path,
    keys: &Keys,
    fingerprint: &str,
    port: u16,
    work: &Path,
    tag: &str,
    attempts: usize,
) -> Result<(), XtaskError> {
    let mut last_error = String::new();
    for attempt in 1..=attempts {
        let run = run_client(
            client,
            &keys.authorized,
            fingerprint,
            port,
            SHELL_INPUT,
            work,
            &format!("{tag}-{attempt}"),
        )?;
        if run.exited_ok {
            return check_shell_output(&run.stdout)
                .map_err(|why| XtaskError::Qemu(format!("ssh-test ({tag}): {why}")));
        }
        last_error = run
            .stderr
            .lines()
            .last()
            .unwrap_or("no error output")
            .to_string();
        std::thread::sleep(CONNECT_RETRY_DELAY);
    }
    Err(XtaskError::Qemu(format!(
        "ssh-test ({tag}): could not log in after {attempts} attempts: {last_error}"
    )))
}

/// A login that must be refused: the client has to fail, and no shell output may reach it.
fn refused_session(
    client: &Path,
    key: &Path,
    fingerprint: &str,
    port: u16,
    work: &Path,
    tag: &str,
) -> Result<ClientRun, XtaskError> {
    let run = run_client(client, key, fingerprint, port, SHELL_INPUT, work, tag)?;
    if run.exited_ok || run.stdout.contains(HELP_FIRST_LINE) || run.stdout.contains(SYS_LINE_PREFIX)
    {
        return Err(XtaskError::Qemu(format!(
            "ssh-test ({tag}): a login that must be refused was accepted"
        )));
    }
    Ok(run)
}

/// A well-formed fingerprint that differs from `fingerprint` in its first encoded character.
fn different_fingerprint(fingerprint: &str) -> String {
    let body_start = fingerprint.find(':').map_or(0, |i| i + 1);
    let (head, body) = fingerprint.split_at(body_start);
    let mut rest = body.chars();
    let swapped = if rest.next() == Some('A') { 'B' } else { 'A' };
    format!("{head}{swapped}{}", rest.as_str())
}

/// Connect, say nothing, and return how long the guest keeps the connection open.
fn silent_client_lifetime(port: u16) -> Result<Duration, XtaskError> {
    let mut stream = TcpStream::connect(("127.0.0.1", port))
        .map_err(|e| XtaskError::io("silent client could not connect", e))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(1)))
        .map_err(|e| XtaskError::io("silent client read timeout", e))?;
    let started = Instant::now();
    let mut buf = [0u8; 256];
    loop {
        match stream.read(&mut buf) {
            // Closed by the guest.
            Ok(0) => return Ok(started.elapsed()),
            // The guest's banner; it is not answered.
            Ok(_) => {}
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                if started.elapsed() > SILENT_CLIENT_MAX {
                    return Err(XtaskError::Qemu(format!(
                        "ssh-test (silent client): still connected after {}s",
                        SILENT_CLIENT_MAX.as_secs()
                    )));
                }
            }
            // Reset by the guest.
            Err(_) => return Ok(started.elapsed()),
        }
    }
}

/// Boot the guest with `qemu` and run the login scenarios against `port`.
#[allow(clippy::too_many_lines)] // One scenario after another against a single guest.
pub fn run(
    client: &Path,
    mut qemu: Command,
    work: &Path,
    keys: &Keys,
    port: u16,
) -> Result<(), XtaskError> {
    let serial_path = work.join("serial.log");
    let serial = File::create(&serial_path).map_err(|e| XtaskError::io("create serial log", e))?;
    // The guest console reads stdin: keep a pipe open and never write to it.
    let child = qemu
        .stdin(Stdio::piped())
        .stdout(serial)
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| XtaskError::io("failed to launch qemu-system-aarch64", e))?;
    let mut qemu = KillOnDrop(child);

    let fingerprint = wait_for_fingerprint(&mut qemu, &serial_path)?;
    println!("[ssh-test] guest SSH service online, host key {fingerprint}");

    // 1. The authorized key logs in and gets complete multi-line shell output.
    authorized_session(
        client,
        keys,
        &fingerprint,
        port,
        work,
        "login",
        CONNECT_ATTEMPTS,
    )?;
    println!("[ssh-test] authorized login and full shell output: OK");

    // 2. A key the guest has never seen is refused.
    refused_session(
        client,
        &keys.unauthorized,
        &fingerprint,
        port,
        work,
        "unauthorized",
    )?;
    println!("[ssh-test] unauthorized key refused: OK");

    // 3. The right key against the wrong pinned host fingerprint is refused by the client.
    let wrong_fingerprint = different_fingerprint(&fingerprint);
    let wrong_host = refused_session(
        client,
        &keys.authorized,
        &wrong_fingerprint,
        port,
        work,
        "wrong-host-key",
    )?;
    if !wrong_host.stderr.contains(HOST_KEY_MISMATCH) {
        return Err(XtaskError::Qemu(format!(
            "ssh-test (wrong-host-key): the client stopped, but not on the host key: {}",
            wrong_host.stderr.trim()
        )));
    }
    println!("[ssh-test] wrong host fingerprint refused: OK");

    // 4. After those failed sessions, a fresh authorized session still works and its output
    //    is complete (nothing left over from the earlier sessions corrupts it).
    authorized_session(client, keys, &fingerprint, port, work, "relogin", 3)?;
    println!("[ssh-test] second authorized login after refused sessions: OK");

    // The shell's `domains` command lists what the kernel reports, by image name. The client
    // stops reading after a short idle period, so a slow reply is retried like a login.
    let mut missing = String::new();
    for attempt in 1..=3 {
        let listing = run_client(
            client,
            &keys.authorized,
            &fingerprint,
            port,
            "domains\n",
            work,
            &format!("domains-{attempt}"),
        )?;
        missing = LISTED_DOMAINS
            .iter()
            .find(|name| !listing.stdout.contains(**name))
            .map_or_else(String::new, |name| {
                format!("`{name}` is not listed: {}", listing.stdout.trim())
            });
        if missing.is_empty() {
            break;
        }
    }
    if !missing.is_empty() {
        return Err(XtaskError::Qemu(format!("ssh-test (domains): {missing}")));
    }
    println!(
        "[ssh-test] `domains` lists all {} protection domains: OK",
        LISTED_DOMAINS.len()
    );

    // 5. A client that connects and never speaks holds the one session only for the login
    //    grace period; after that the guest drops it and serves the next client.
    let held = silent_client_lifetime(port)?;
    if held < SILENT_CLIENT_MIN {
        return Err(XtaskError::Qemu(format!(
            "ssh-test (silent client): dropped after {:.1}s, before the grace period",
            held.as_secs_f32()
        )));
    }
    authorized_session(client, keys, &fingerprint, port, work, "after-silent", 3)?;
    println!(
        "[ssh-test] silent client dropped after {:.0}s, next login served: OK",
        held.as_secs_f32()
    );

    // 6. A longer session: many commands back to back, and every reply must arrive whole.
    //    The output exceeds one channel window, so it also needs working window adjustments.
    let burst_input = "help\n".repeat(BURST_COMMANDS);
    let burst = run_client(
        client,
        &keys.authorized,
        &fingerprint,
        port,
        &burst_input,
        work,
        "burst",
    )?;
    let complete_replies = burst.stdout.matches(HELP_LAST_LINE).count();
    if !burst.exited_ok || complete_replies != BURST_COMMANDS {
        return Err(XtaskError::Qemu(format!(
            "ssh-test (burst): {complete_replies} of {BURST_COMMANDS} `help` replies arrived complete ({} bytes received)",
            burst.stdout.len()
        )));
    }
    if burst.stdout.len() <= CHANNEL_WINDOW_BYTES {
        return Err(XtaskError::Qemu(format!(
            "ssh-test (burst): {} bytes of output do not exceed the {CHANNEL_WINDOW_BYTES}-byte channel window",
            burst.stdout.len()
        )));
    }
    println!(
        "[ssh-test] {BURST_COMMANDS} commands in one session, {} bytes of output, all complete: OK",
        burst.stdout.len()
    );

    // The network domain maps one non-cacheable page for descriptor rings and checks it can
    // read back what it writes there.
    if !read_serial(&serial_path).contains(DMA_RING_PAGE_READY) {
        return Err(XtaskError::Qemu(format!(
            "ssh-test: guest serial log lacks `{DMA_RING_PAGE_READY}` (see {})",
            serial_path.display()
        )));
    }
    if let Some(marker) = guest_crash_marker(&read_serial(&serial_path)) {
        return Err(XtaskError::Qemu(format!(
            "ssh-test: guest serial log contains `{marker}` (see {})",
            serial_path.display()
        )));
    }
    println!("[xtask] ssh-test PASSED");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_different_fingerprint_keeps_the_shape_and_changes_one_character() {
        assert_eq!(different_fingerprint("SHA3-512:Qbcd"), "SHA3-512:Abcd");
        assert_eq!(different_fingerprint("SHA3-512:Abcd"), "SHA3-512:Bbcd");
        assert_eq!(different_fingerprint("Abcd"), "Bbcd");
    }

    #[test]
    fn fingerprint_is_parsed_from_the_key_pd_online_line() {
        let serial = "[    1.0] [ssh-pd] online (x)\n\
            [    1.6] newos λ [    1.6] [key-pd] online (virtio-rng-v2, hostkey=mldsa87@newos, authorized_keys=1, SHA3-512:AbC+/9==)\n\
            [    1.7] newos λ \n";
        assert_eq!(parse_host_fingerprint(serial), Some("SHA3-512:AbC+/9=="));
    }

    #[test]
    fn fingerprint_is_absent_until_key_pd_has_printed_it() {
        assert_eq!(parse_host_fingerprint(""), None);
        assert_eq!(
            parse_host_fingerprint("[ssh-pd] online (SHA3-512:zzz)"),
            None
        );
        assert_eq!(parse_host_fingerprint("[key-pd] online (no key yet)"), None);
        // A line cut off right after the prefix is not a fingerprint.
        assert_eq!(parse_host_fingerprint("[key-pd] online (SHA3-512:"), None);
        // A line still being written (no closing parenthesis) yields what is there so far.
        assert_eq!(
            parse_host_fingerprint("[key-pd] online (SHA3-512:abc"),
            Some("SHA3-512:abc")
        );
    }

    #[test]
    fn complete_shell_output_is_accepted() {
        let out = format!(
            "sys\n[cmd] sys\n{SYS_LINE_PREFIX}0.13.0 aarch64\nnewos  help\n{HELP_FIRST_LINE}\n  ...\n  {HELP_LAST_LINE}\n"
        );
        assert_eq!(check_shell_output(&out), Ok(()));
    }

    #[test]
    fn truncated_shell_output_is_rejected() {
        // What the client received before shell output was retried: 10 bytes.
        let err = check_shell_output("sNewOS 0hd").expect_err("must reject");
        assert!(err.contains("10 bytes"), "{err}");
        // Each missing part is reported.
        let no_tail = format!("{SYS_LINE_PREFIX}x\n{HELP_FIRST_LINE}\n");
        assert!(
            check_shell_output(&no_tail)
                .expect_err("must reject")
                .contains("last line of `help`")
        );
        let no_sys = format!("{HELP_FIRST_LINE}\n{HELP_LAST_LINE}\n");
        assert!(
            check_shell_output(&no_sys)
                .expect_err("must reject")
                .contains("reply to `sys`")
        );
        assert!(check_shell_output("").is_err());
    }

    #[test]
    fn crash_markers_are_detected_in_the_serial_log() {
        assert_eq!(
            guest_crash_marker("[net-pd] online\n[ssh-pd] online\n"),
            None
        );
        assert_eq!(guest_crash_marker("[ssh-pd] PANIC in EL0\n"), Some("PANIC"));
        assert_eq!(
            guest_crash_marker("[newos-hal] FATAL AArch64 EL1 sync exception\n"),
            Some("FATAL")
        );
        assert_eq!(
            guest_crash_marker("[newos-hal] isolated EL0 fault (pd=3)\n"),
            Some("isolated EL0 fault")
        );
    }

    #[test]
    fn free_loopback_port_returns_a_bindable_port() {
        let port = free_loopback_port().expect("port");
        assert_ne!(port, 0);
        assert!(TcpListener::bind(("127.0.0.1", port)).is_ok());
    }
}
