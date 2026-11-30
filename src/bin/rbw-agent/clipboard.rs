// Copying runs in a child process, `rbw-agent --clipboard [seconds]`, started
// with the graphical environment of the client that asks: the agent may have
// been started from ssh, a script or before the desktop, and a clipboard
// connection made then would be unusable, or on a display that is gone.
//
// On Wayland and X11 the program that copied has to stay alive to hand the
// value out, so the child keeps it until another program takes the
// clipboard or, with seconds, until then: if it still holds the clipboard at
// that point, it clears it. This happens even if the agent stops meanwhile.
// The value is marked as a secret for clipboard managers' history.

use anyhow::Context as _;
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _};

// what the child prints on stdout once it holds the clipboard
const READY: &str = "ok";

pub async fn copy(
    environment: &rbw::protocol::Environment,
    text: &str,
    clear_after: Option<u64>,
) -> anyhow::Result<()> {
    // /proc/self/exe still works after a package upgrade replaced the binary
    #[cfg(target_os = "linux")]
    let exe = std::path::PathBuf::from("/proc/self/exe");
    #[cfg(not(target_os = "linux"))]
    let exe = std::env::current_exe()?;

    let mut cmd = tokio::process::Command::new(exe);
    cmd.arg("--clipboard")
        .arg(clear_after.unwrap_or(0).to_string())
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::inherit())
        .kill_on_drop(true);
    // the client's display, not a stale one of the agent's; a client
    // without one (over ssh) uses the agent's, as before
    let vars = environment.env_vars();
    if vars
        .keys()
        .any(|k| k == "DISPLAY" || k == "WAYLAND_DISPLAY")
    {
        cmd.env_remove("DISPLAY").env_remove("WAYLAND_DISPLAY");
    }
    cmd.envs(vars);

    let mut child = cmd.spawn().context("couldn't start the clipboard")?;
    let mut stdin = child.stdin.take().context("no stdin")?;
    stdin.write_all(text.as_bytes()).await?;
    drop(stdin);

    let mut line = String::new();
    let stdout = child.stdout.take().context("no stdout")?;
    tokio::time::timeout(
        std::time::Duration::from_secs(10),
        tokio::io::BufReader::new(stdout).read_line(&mut line),
    )
    .await
    .context("the clipboard didn't answer")??;
    let line = line.trim_end();
    if line != READY {
        return Err(anyhow::anyhow!(
            "couldn't store value to clipboard: {}",
            if line.is_empty() { "no display" } else { line }
        ));
    }

    // reap it whenever it ends
    tokio::spawn(async move {
        let _ = child.wait().await;
    });
    Ok(())
}

pub fn helper(seconds: Option<&str>) -> anyhow::Result<()> {
    use std::io::{Read as _, Write as _};

    if let Err(e) = crate::debugger::disable_tracing() {
        log::warn!("{e}");
    }
    let seconds: u64 = seconds.unwrap_or("0").parse()?;
    let mut text = zeroize::Zeroizing::new(String::new());
    std::io::stdin().read_to_string(&mut text)?;

    let mut stdout = std::io::stdout();
    #[cfg(target_os = "linux")]
    if std::env::var_os("WAYLAND_DISPLAY").is_none()
        && std::env::var_os("DISPLAY").is_none()
    {
        writeln!(stdout, "no display")?;
        return Ok(());
    }
    let mut clipboard = match arboard::Clipboard::new() {
        Ok(clipboard) => clipboard,
        Err(e) => {
            writeln!(stdout, "{}", e.to_string().replace('\n', " "))?;
            return Ok(());
        }
    };
    writeln!(stdout, "{READY}")?;
    stdout.flush()?;

    serve(&mut clipboard, &text, seconds)
}

#[cfg(target_os = "linux")]
fn serve(
    clipboard: &mut arboard::Clipboard,
    text: &str,
    seconds: u64,
) -> anyhow::Result<()> {
    use arboard::SetExtLinux as _;

    if seconds == 0 {
        clipboard.set().wait().exclude_from_history().text(text)?;
        return Ok(());
    }
    let (done_w, done_r) = std::sync::mpsc::channel();
    let owned = zeroize::Zeroizing::new(text.to_string());
    std::thread::spawn(move || {
        let res = arboard::Clipboard::new().and_then(|mut c| {
            c.set().wait().exclude_from_history().text(owned.as_str())
        });
        let _ = done_w.send(res);
    });
    match done_r.recv_timeout(std::time::Duration::from_secs(seconds)) {
        // another program took the clipboard: nothing to clear
        Ok(res) => res.map_err(Into::into),
        // still ours: clearing it also ends the thread serving it
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            clipboard.clear()?;
            Ok(())
        }
        Err(e) => Err(e.into()),
    }
}

#[cfg(not(target_os = "linux"))]
fn serve(
    clipboard: &mut arboard::Clipboard,
    text: &str,
    seconds: u64,
) -> anyhow::Result<()> {
    clipboard.set_text(text)?;
    if seconds > 0 {
        std::thread::sleep(std::time::Duration::from_secs(seconds));
        if clipboard.get_text().is_ok_and(|t| t == text) {
            clipboard.clear()?;
        }
    }
    Ok(())
}
