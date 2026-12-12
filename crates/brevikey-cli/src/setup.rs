//! The `brevikey setup` wizard and helpers shared with `connect`/`serve`.

use std::io::{IsTerminal, Write};
use std::path::Path;
use std::process::Child;

use anyhow::{bail, Context, Result};
use brevikey_core::cloudflare::{self, CfApi, CloudSetup, SetupOptions, Zone};
use brevikey_core::daemon::Connection;
use brevikey_core::{cloudflared, BackupConfig, TokenInfo, Vault};
use serde_json::json;
use zeroize::Zeroizing;

use crate::{new_password, password, print_json};

#[derive(clap::Args)]
pub struct SetupArgs {
    /// Cloudflare API token (if not given, the wizard helps you create one).
    #[arg(long, env = "CLOUDFLARE_API_TOKEN", hide_env_values = true)]
    cf_token: Option<String>,
    /// Full public hostname, e.g. keys.mydomain.com.
    #[arg(long)]
    hostname: Option<String>,
    /// Also put Cloudflare Access (a Service Token) in front of the server. Agents then
    /// need its headers too, and apps that sign in other than claude.ai can't connect.
    #[arg(long)]
    access: bool,
    /// The default since 0.6.0; kept so older scripts still work (ignored).
    #[arg(long, hide = true)]
    no_access: bool,
    /// Only create the vault, without setting up Cloudflare.
    #[arg(long)]
    local_only: bool,
    /// R2 bucket for backups.
    #[arg(long, default_value = cloudflare::DEFAULT_BUCKET)]
    bucket: String,
    /// Local port of the MCP server.
    #[arg(long, default_value_t = 7878)]
    port: u16,
    /// Don't download cloudflared.
    #[arg(long)]
    no_download: bool,
}

fn step(n: u32, total: u32, msg: &str) {
    eprintln!("\n\x1b[1m[{n}/{total}] {msg}\x1b[0m");
}

fn ask(prompt: &str, default: Option<&str>) -> Result<String> {
    if !std::io::stdin().is_terminal() {
        return default
            .map(str::to_string)
            .with_context(|| format!("missing input in non-interactive mode: {prompt}"));
    }
    match default {
        Some(d) => eprint!("{prompt} [{d}]: "),
        None => eprint!("{prompt}: "),
    }
    std::io::stderr().flush()?;
    let mut s = String::new();
    std::io::stdin().read_line(&mut s)?;
    let s = s.trim().to_string();
    Ok(if s.is_empty() {
        default.unwrap_or_default().to_string()
    } else {
        s
    })
}

fn open_browser(url: &str) -> bool {
    // Over SSH or without a graphical session there's no browser in front of the user,
    // and xdg-open could start a text browser that hangs the terminal.
    let env = |k| std::env::var_os(k).is_some();
    if env("SSH_CONNECTION")
        || (cfg!(all(unix, not(target_os = "macos"))) && !env("DISPLAY") && !env("WAYLAND_DISPLAY"))
    {
        return false;
    }
    let mut cmd = if cfg!(target_os = "macos") {
        std::process::Command::new("open")
    } else if cfg!(windows) {
        // Not `cmd /C start`: cmd would split the URL at every `&`.
        let mut c = std::process::Command::new("rundll32");
        c.arg("url.dll,FileProtocolHandler");
        c
    } else {
        std::process::Command::new("xdg-open")
    };
    let Ok(mut child) = cmd
        .arg(url)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
    else {
        return false;
    };
    // Some xdg-open fallbacks run the browser in the foreground: still running means it opened.
    for _ in 0..20 {
        match child.try_wait() {
            Ok(Some(status)) => return status.success(),
            Ok(None) => std::thread::sleep(std::time::Duration::from_millis(100)),
            Err(_) => return false,
        }
    }
    true
}

/// Waits in the background for the browser to come back from this login (the
/// `state` must match) and sends the requested path (`/callback?code=…`).
/// `None` if the port is taken: the user pastes the address instead.
fn listen_for_login(state: &str) -> Option<std::sync::mpsc::Receiver<String>> {
    let addr = cloudflare::OAUTH_REDIRECT
        .trim_start_matches("http://")
        .split('/')
        .next()
        .unwrap_or_default();
    let listener = std::net::TcpListener::bind(addr).ok()?;
    let (tx, rx) = std::sync::mpsc::channel();
    let state = format!("state={state}");
    std::thread::spawn(move || {
        for mut conn in listener.incoming().flatten() {
            // Browsers open idle connections ahead of time: don't let one block the real one.
            let _ = conn.set_read_timeout(Some(std::time::Duration::from_secs(2)));
            let mut buf = [0u8; 4096];
            let n = std::io::Read::read(&mut conn, &mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let Some(path) = req.split_whitespace().nth(1) else {
                continue;
            };
            if !path.starts_with("/callback") || !path.contains(&state) {
                continue;
            }
            let page = callback_page(!path.contains("error="));
            let _ = write!(
                conn,
                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{page}",
                page.len()
            );
            // Close cleanly: unread request bytes would make the browser see a reset, not the page.
            let _ = conn.shutdown(std::net::Shutdown::Write);
            let _ = std::io::copy(&mut conn, &mut std::io::sink());
            eprintln!("\n  Cloudflare answered. Press Enter to continue.");
            let _ = tx.send(path.to_string());
            return;
        }
    });
    Some(rx)
}

/// Page the browser shows when it comes back from the login, in the landing's style.
fn callback_page(ok: bool) -> String {
    let (kind, icon, title, text) = if ok {
        (
            "ok",
            "✓",
            "Almost done",
            "Go back to the terminal and press Enter to finish the setup.",
        )
    } else {
        (
            "bad",
            "✕",
            "Not authorized",
            "Cloudflare didn't authorize BreviKey. Go back to the terminal to try again.",
        )
    };
    CALLBACK_PAGE
        .replace("{logo}", LOGO_64_PNG)
        .replace("{kind}", kind)
        .replace("{icon}", icon)
        .replace("{title}", title)
        .replace("{text}", text)
}

/// The logo at 64 px (site/public/favicon.png), inline so the page works offline.
pub(crate) const LOGO_64_PNG: &str = "iVBORw0KGgoAAAANSUhEUgAAAEAAAABACAYAAACqaXHeAAAUTUlEQVR42pVcbaxlZ1V+1vvuc7/nTmdGoLSA7cx0bJkKtJWCCDQWvxIsijpTSLCSJhgiUi0gCcQwHQ0JiRASIgmpwRgEojNKDIqJAWlKFUOkSEFA0kILtLQWZrgzc7/OOftdjz/er/Xuc4bGSW7Ouefuvc9e38961tojuMi/EyfoAODkSVEAOHETuwtX4DAUhwPDfhVPxyDBnuTaawSf3nhA0yscEIZ/N+8VIV7Hx+MCzLnm/IAQjynnKdh1P1Ti2+PJ4kP3npQ+y3ESAJIcw38y78Njx+hPn46y3fla3iiC1xLhFwgc8t4viwMIIL9qupIAoMT3mhXiAJV4HO3vkl5d+kH8XSUKynQNuvp5OTb9rt78HUDgFD0nO+rct+j8ZwL7j3/uj1b/EwCOnaI/fby111wFZOH/8DXjo50s/AkEvzEaAb0CPQFlIADmM5mEiR8moQVQJotJFZgCwLEIQQHUAXSEogqJLCTqsUEASvrdMx1L0DH9DYBA6JxwtAgsCKaTMSj8RB+23/XvbznwtXlKkHnC3/ma/g2dk/f7zq2OJ4F0CBQ4EQhEBFlYK5ixPo1ikG5UB15RLJn/VpRCqEgUzipJWI6ni69RuUQw7ymgOlCFqoB3K2sy7cdbfZjc+YU71v9iqIQStSduYnf6tIQ7bw13LS34u5WyOp6EHk5ERDon4oAq/NDyxa2NJaMw2VoSXdtFgTQJkd8XVx58nv9GF10+XoOgECFdG/b7nQgdHJx09JDJ7vle0a92a3vufuEHz911+riEm07c0zUeYCz/1pUl/96dcegBeoiT/AUYWJpzfodVSrZ0duNsYVctqq4NjyKoMOYKoHiCZvfPHiPGQ8CYD4qy63sVQhFI54JbW+8m58++7f7fP/C+7AmShX/bcf6cG+l9SmpgtHsWBkMB7ec2FJI/ZatBYmxTAPp8DAEvxTNyooPHjGBIytCkrJwDVExIZC9wMN7GmkTT+RRlcF456hz73Zu+9Lv77zt2il5OgO7smzHqngz3L4z80UkIAU5KgRpat7GyVYCzMV9jtLFsjmub2cVm9iQocp6ocR+S8JCqFKTkqEKIaxUYXwmKUbZokJVV3082v7Z54Yc3PHTHVRN3EqLdD8OtS0v+6Dj0gU58Ec4mK7DEO03CywmtJjemSiApY8ef6BUCdgC6aHHxgJjf6Wv+UBeTW0hJL16fJQnC5AYOc0X2lJxPfKwc6MT34wvBre87urLvJ26FSEonijcEgnDSxHtreSkuiOGPtzcj8XhfhQou3wCx2wPnduLP+V3g/A7xoy3Fxi6x2xOSjqM3Me+s6+f8IQUHQExFyUp3rRKiEQh0ArJnEN4OAPKWW3kkuPCAOLdEUYqIWAtTGIVHjfHo+gSc1BuwCU+s1Ql4YHsCBAiecxlwzUHgOc8E9q4JFMTZTeLhJ4gHHia+c4YYLQKLC0Q/EyKAihYl5BI5zAk2GQaTE5K5Se+kh+6ELlzXBRde3I380rQPCoEbJr3hTy552f1h6nlWUnXHKPyFHeDwFYLf/EXBdT8lGHXzocjOGPjc1wM+el+PRzeIPauCQAOABjFdqkASOlcdG0bVQ0o1EkWvsryyLOPtF3VB5LldPIEiUhNb9HowfzYEONnVBxaycZmFf+VNgttuceg6ICjQB6LzLQjte2BxBPzydR43HnF4zyen+Py3FXtXBVMaj5MKrXPGByywytC4JlxYBUZDEZ2D9rzaUXR/48bm5pv6nb/EJzibLmbLU7Z+kBjD53eAV93scPurHbwDpj3gHdB5wfd+AHz528SXHyYePUN0HeAcMJkS+1YF7751AS885LCxq3A+5pYA1jLZVAkDoqTeZxY6JIWEFBLm+AMdk8GjNWO8Z/wONwt8Sk4oNTm5nq91WLxga0wcPSK47RZBCPFLRh3wua8Qn/g3xXfPAjs9oaJYXAIOXyZ43Us9rr/SYdITC53gj28Z4faPBJzbJbqRCbsGBLXlslo9hwyb0pyTKTxBKBw6W+qkZvmmWZlFcg1MzdnYSwI0hIyA3/5VB0mNUeeBv/oXxZ9+LODB/1XQBSwuKZaW4vH/9T3FW/5mik89ELDQCSY9sX9V8PqXjLDZx1yiczpDeM7BGKlBSseEQe8QE2n0XlfixyQ0q8XGA4ymiwJ8dfsgsaZv98DRw4IjzwGmPTHqgH/9kuKvP6vYu5dYXIourYICcNaWY+Z/36en+OYTxMgLggK/dI3Hsw4IdkLCAaImIc5igVBKoWmyPMs95tyQK4rjDCJjKV+tB7DN8L5+YUh1OTcnEwWuvyZ1WyIYT4C/vU+xsprOQT6netKUQDcS7BL42P09RICgxMqC4IU/6bEVaLrILBwHHkETJsZQYgDRAFu4jNWr9aW8lpgBTadmfpJm1df46gXwi8DBy6P7eA889Djx2AYxWkhJrKtIz3rSVIjFReDLjwec3wVGCZBffalrFEYHBOP61SNZOkWaPMGBZ1tZOnRJeJoEZzO/ARxo4GZGfZaciJ8vLAGXrNUS9/gGsavEQqLGwtB9ze8OxPkJ8OSmYn0pZuGnrQrEI1WBGAoYlF6FzghKMDVhNFggXSOFQ1cypFrkN6j/xaVq12azbq4Y9FFpzgNdl5kDQc/I3alr63POK7kjzEiyJzA1DN6oA8QP22c2pMpsRbBAaSCDKZVdSMmbzuB9e8KgTx/yeHSzXJ0MyNEGJ7ByfjWWLdAhlJzhKbVBncZYDk3c0xgRrh5TGabUSSbFd+owqJ0oLmLJC2ZWxzYmpo0VlwWPJcvCXJFarojWepknrN5HkIRVgVW0k5qX2hDIn3HG8hRG77LeI4A6RVfimi1XZ3F2dftBJSjAB9iZEhMC3YhwPRoBpkpsKdER6DURHGoYYq00Fx0wZuIPM2UOYpsKp8CuEqMRsNTlRkdM718JFg7hrwVK5n2XW1aSczB9ZVuKll1LVjgPbE2JI88W/NqNDs/YJwCIA2vxmoDgJYc9Pvw7Dp2vimHKD0iWsb2RErjyEinnP+9pHqduWYF3wCMXFB/++hgPXlAsj1CIESTGUqyhjPCZQc5ekhNpZ+t6A4SG8W7Rl6uW3+4VVz3L4T23dVgaGSmyFQkcWBMcWBP8f//FUCDWF4EbLo0t5AueLnj55SMc/8wmHt1RLAxBkRhY7+ZRZPV4OCQg1EDGdIIhNNTU29IAOYKi2FXi11/ssDQCxlMiBCJota8IoZo+D0QfiGk/SHIEJn38W9D4o8yqFKjG0AlK7PaK/UsOrzk8wmavEG9wSba4JWecrRq1DOaK0mkSPKihvoZEhDNgKZer5GbdSHBgT3TtzgHOCdoMAIhIdE0S3sUe+uy24tHzROeBy9cFexejh6gyjx5KiIgIfLpqJ1G5l644uNR3EDVcm+piOAIa1BjiJwhOaxWwVHUFPixgJ9NcJRekcpeJEGly9iCoQZBRORs7xAe/MMW9D/fYmBLogPUV4pWHR3jj8xew3AmUdgIh5kosV1TYVp0DcqQCs8oUme4wGVABdIWyRprIDCxetDj4jIVyIjg/gsvNR4EEZ7aJO/5xjK8+GbC+LFgcRQWeHwN/fv8uvn424AM3L2PREaQYT5g/1WznirnMCpi6PeZmqwxoaOaUUS6HLmP5lsfjIOYL9i+tJGuukCpyvDNrufjeCfCBz0/w1ScDnrZHIB1LM+Mc8Mx1h888OsXd/z2Gc24uGLKaljJnZNvJFgK0NV7JYRZBCuHUTGhUKhvb8gAx4alwMLZiIUqbuzSWU0YW6PvniXu+E3DJKjBBvcHcn09IrC8Bn3xkiq0p0TlBqwPOjHLbBFfvp23vaXICmlxAB7jgfkypc/MrgA6Pl3kkJ0vsA8AjG4qtQmy0JTZ7oPeCM2PFY1uhTp0qQxmzgOEo2mtYyDt0+8oMFR4xGa5D6euHIMImkna8VWCrRyp5bBJepZGrAC4RE5kIaSi2jNnTRMiJXCSh2qsm4dBWggq1I+jJ3g1LoSHjhFQGnUNMHLluusEMztnlhlkmZiisvfE8a7lyn8PqcmR4xbMmLqOEiRKXrnhcvhpRoORrZbMLZ0PADk/FzgJr34GkIIU2VUORCBHL+mgTT2kCM+DiWjZnGJvSli4RBCWesSr4lUMdfrAb0Pk6B8yv3gvO9sSxQyMsdw5BUauAEaKdWZo6b9y+UF55pjjYUaglU+EKQ+IB9dKwu2q8IVeFIAC9aUByKzuTrmlUEtHcHdcv4GXP7vD4dqjtq49u8v1xwLFDi7j9qkUE1QKo2OAAacugwNynnQoRQbS4vibyIyuTwkjLAXB9IhlzFQh29yYnQGkpJ7VuJhfbNKrKyKBmz4LgQ69YweuPLmKHuXwJpkK84wXLeP+Ny/BS0l0FPyXxtKq2RtAi+GB3wCxSqLRj85hyuixwruttKbGMq1pElUjQ4GatX8sXGzjbK7HUAbdds1CmvVMSqyPg9sMLcAkuz4Bpg4ybJDhAexzMBdnkgnaEn/91dm0Fg9qvA6KkXkRq/HG2DJotopYYSZ9emGRPkjLvOz8llrrk5CI1AeZ3zD0C6yWz24PNboHYeWFpTtkuc6Xzu+BiW2vbYTWZ3058KzfA6pXKOXPOAZ9jqpkgAqOGVvOxWmSML3MGpyKDK9vhLNrpMIzlFWYDbYAh1Ck6hTbraWVXT2b7bAxWVCQf+1TrhwOPEENP55osM2eywRUEIAYaEkCApmkWq5Uzc4w6rSZodpxYPQAuNkPq2sRRZn4DwDKkyst2iMxvguYBmWENz9YxKTOLW5XGXAHY4swmN7EuW6bzNDPOM+1E2W1Dp2kqq8YlyzjZ8GsNjCzcvMzpBS4Gi4eNTMssa+oblExI0MaNsTwHW2tSvVaTB9iYz99dVnwy6Zou3bUZs11QLCB3sLKWPcC5yrldvB3mXEVo4u8UhDjBahc3MZ3HoIq0NFuxoQwaKrO7pJbQtXtNxYdqcuxsdwRXefYSS4NBhOZ9IdPQzHr/wIWHfiFSEq4TYJvE7311C1Mobtjb4a0HVxIStPVjeMmMR6RatmR6NqCcgwRt76qzpU+SS2darKyfunZnwC5UqLLNzJSLhD2HaCEe6iKd/ndP7GK7D3hysoC3HlzBHIlnFSpG4AKVOdhiZcNEc5Cju0xIlMaiGV2ZTk3MaCkpQPKwRC5WAGapMcvmIG1sdI5407OWoSCOrvkBBTbsMI1bi6HWB3uLMwofluiSA0o50jQauwjgaRanzPIR5/LZ6QukvOeguuc80gNY7QTvPLSMS0YxK1JtIkSix2aZR9sKN0vaZaeRcz2hUUCFulKGopjDs2f4W0rgYJfwqQqBsHVFTfyDd8AFEq+4fwMXQsDNBxbwoasvQa+a1tMzCJrNKTX7V8FtMhwqYd59ds2e/gwJwnZvwCRGZFZYgcBYwiIVmCmxQQaXWsOkWcAkehDf3OmxFRRXjH2t9zTXShg3CzkxNm0FZfmLCn9sHoqECPRHRQE+zc2d2Qucs9Obb9yLoAdwz5MBP/v0LnZenPNFuRanlFx3/2JDteiBDxxex6IHLlt06GmIMJorkHmdAf+0sRubpxnhbX4YrPzNcpdnOnj5hkIBR7HLkTMIcDA4BYAexJ4F4KOPTHBkr+C3nj26SDy0n+0dSckvPYg1L7j9shXMoqXZ8wOJP3vsPD5xdgdrnWA6IzwH8Z6hdEunMChE9UF50V+eu0rFPeBHfpnoSZdWZV3l2FRa2jm7IlMlCAJsK3H9fo9De3xCY2yeIMmvzhEbPfHpM1OIi8RF54Cb9y/EOR9Y9gtyacvn9yC+tj3FFzcnWPWD0X1SQqg1YU7SS3HonDCEXXp3nQDAz3zkwr2jlbWXhfEFhROf+wA13WH1irQjMBAOQmwqMbGZeLC0wMTMOAesjaTwdUGAc0EREoqPSh4Qnun8kROspEWrsjZrlKUVDVihm4fZsLLquLX5H3zBwZemRRb9MDu8XMccJKhKetZFyrYK2GeF1kaucvGwGyepguTylXhFmDS2byRQuIrhnRjB6tQqQNFbXG+PoZkflEQ8aMiowGgkdHI3ROhxgm5VvvuNbjR6tV9ZfYaGSYATN7sGw7oebzbHURarpCUkBWU0Vd+3m902ofb50ZdUaYLUvb6A2vE18HwOAMpAtJZOsS15wMqK5+bmN7DSvxn799MdOwp56A+OjN1I3qQI0M5BoayzwHbdtG5gYfD4CmvcGkXAelKzjhetmh+kKPfqpDC9QHVvZB5yDjgm5jDGAwIVqoR3BAlS3oQjR8Y4epe408clHDtF/8Xj6/dOd7ff7tfWPL0LhBIDAYYlUQVzl5WHY+oWjbF5RG74YIba54wGLa8Vlkb4p/ynSjgXsL63w/bOO3DdlffgFD2OSyhquunEPd29J3++f/7pcyf9JevvCtubUPYBznkkWFyaJDeotZYxalbt6u5henCpIVRsB6eoSbL+DWWMHY/RsjtUKwTNPtGgMYvYIcB7jz3r4MbGe3jdwXeA9JD47GD74GR6lOx5/7DxRo4W3+uWllbD1gbpJFDgEJ8kkzqMmGWL7DY3ZHhMHk+zHWYUt9WZiZGi5ffmAR42TEl0cogoqB579gom421Mx2/X5x/6YLb8xZ8dTgdc/fdnru2Wl9+Nzr0KS4vgdAL2YygDKcLGyqbkwT42U9glNgOKtoWtcW6trymb20pQiSw2Iy5DlAidEywsAktLwO4OGPgpjsfvxA2HvoJTpzyOHw9P/fC0ebz06n/eerF0fB2VN0P0oIxGi/TerMoMlhSbXT0bEmxiPE9orAICDBVnQqJRRnZ5mRP/GsDJdALnvkVxnyXCx/HTV3w++UVx+6dUQHyWNhW69Nj5c09xQfduHqFMDyqxT7tIyQYXW4gAAF4T0qiPzZdH4n1GIQFh5jH7kI4z50Ljei2AEACkY8LF7jd2l+ec8OGp2/kfXHvtJP0/AA533QXI/Mfn/w8OfFbUy/AcvwAAAABJRU5ErkJggg==";

const CALLBACK_PAGE: &str = r#"<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>BreviKey · {title}</title>
<link rel="icon" href="data:image/png;base64,{logo}">
<style>
  :root { --bg: #ffffff; --fg: #0e0d1a; --muted: #5d5b72; --card: #f4f3fb; --line: #e4e2f1;
    --accent: #6b5cff; --accent-2: #19b6c9; --bad: #e5484d; }
  @media (prefers-color-scheme: dark) {
    :root { --bg: #07070f; --fg: #eeedf8; --muted: #a09eb8; --card: #12111f; --line: #24223a; }
  }
  * { box-sizing: border-box; }
  body { margin: 0; min-height: 100vh; display: grid; place-items: center; padding: 24px;
    font: 17px/1.6 system-ui, -apple-system, "Segoe UI", sans-serif; color: var(--fg);
    background: radial-gradient(60% 50% at 50% 0%, color-mix(in srgb, var(--accent) 22%, transparent), transparent 70%) var(--bg); }
  .bad { --accent: var(--bad); --accent-2: #f0738a; }
  main { width: 100%; max-width: 440px; text-align: center; padding: 36px 32px; border-radius: 16px;
    background: var(--card); border: 1px solid var(--line);
    box-shadow: 0 30px 80px -20px color-mix(in srgb, var(--accent) 45%, transparent); }
  .logo { display: flex; align-items: center; justify-content: center; gap: 10px;
    font-weight: 800; font-size: 18px; letter-spacing: -0.02em; margin-bottom: 26px; }
  .logo img { border-radius: 7px; }
  .icon { display: grid; place-items: center; width: 64px; height: 64px; margin: 0 auto 18px; border-radius: 50%;
    font-size: 30px; font-weight: 700; color: #fff; background: linear-gradient(135deg, var(--accent), var(--accent-2)); }
  h1 { font-size: 28px; line-height: 1.15; letter-spacing: -0.03em; margin: 0 0 10px; }
  p { margin: 0; color: var(--muted); }
  .hint { margin-top: 22px; padding-top: 18px; border-top: 1px solid var(--line); font-size: 14px; }
</style>
<body class="{kind}">
<main>
  <div class="logo"><img src="data:image/png;base64,{logo}" alt="" width="28" height="28">BreviKey</div>
  <div class="icon" aria-hidden="true">{icon}</div>
  <h1>{title}</h1>
  <p>{text}</p>
  <p class="hint">You can close this tab.</p>
</main>
</body>
</html>
"#;

/// Retries `f` for up to `secs` seconds while its error is `transient`: a token that was
/// just created takes a while to be accepted by `service`.
fn retry_new_token<T>(
    secs: u64,
    service: &str,
    transient: impl Fn(&brevikey_core::Error) -> bool,
    mut f: impl FnMut() -> brevikey_core::Result<T>,
) -> brevikey_core::Result<T> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(secs);
    let mut told = false;
    loop {
        match f() {
            Err(e) if transient(&e) && std::time::Instant::now() < deadline => {
                if !std::mem::replace(&mut told, true) {
                    eprintln!("  • Waiting for {service} to accept the new token…");
                }
                std::thread::sleep(std::time::Duration::from_secs(3));
            }
            res => return res,
        }
    }
}

/// Signs in to Cloudflare in the browser. Returns a short-lived token.
fn cloudflare_login() -> Result<Zeroizing<String>> {
    let login = cloudflare::OAuthLogin::new();
    let rx = listen_for_login(login.state());
    if rx.is_some() && open_browser(&login.url) {
        eprintln!(
            "Sign in to Cloudflare in the browser that just opened, turn on \"API Tokens Write\" \
             (under Sensitive scopes) and click Authorize."
        );
    } else {
        eprintln!(
            "Open this link in a browser, sign in to Cloudflare, turn on \"API Tokens Write\" \
             (under Sensitive scopes) and click Authorize:\n\n  {}\n\n\
             If it ends on a page that doesn't load, copy that page's address and paste it here.",
            login.url
        );
    }
    eprintln!(
        "(Can't sign in? Create the token by hand and run `brevikey setup --cf-token <token>`;\n\
         see https://github.com/elvisbrevi/BreviKey/blob/main/docs/GUIDE.md)"
    );
    let redirect = loop {
        let line = ask("Address (or Enter once signed in)", None)?;
        if !line.is_empty() {
            break line;
        }
        if let Some(path) = rx.as_ref().and_then(|rx| rx.try_recv().ok()) {
            break path;
        }
        eprintln!("The browser hasn't come back yet.");
    };
    Ok(login.finish(&redirect)?)
}

/// Creates the API token BreviKey keeps for R2 backups. Returns its id and value.
fn create_api_token(login: &CfApi) -> Result<(String, Zeroizing<String>)> {
    loop {
        let name = ask("Name of the API token to create", Some("brevikey"))?;
        match login.create_token(&name) {
            Ok((id, token)) => {
                eprintln!("  • Token \"{name}\" created");
                return Ok((id, token));
            }
            // Cloudflare leaves this scope off on the login page unless the user turns it on.
            Err(brevikey_core::Error::CloudApi {
                status: 403,
                message,
                ..
            }) => bail!(
                "Cloudflare didn't let BreviKey create the token ({message}). On the login page, \
                 turn on \"API Tokens Write\" (under Sensitive scopes) and run the wizard again"
            ),
            Err(e) if std::io::stdin().is_terminal() => {
                eprintln!("Couldn't create \"{name}\": {e}")
            }
            Err(e) => return Err(e.into()),
        }
    }
}

/// Id of the Cloudflare token the vault's R2 backups use (the R2 access key id is the token id).
fn r2_token_id(vault: &mut Vault) -> Result<Option<String>> {
    Ok(match vault.backup_config()? {
        Some(BackupConfig::CloudflareR2 { access_key_id, .. }) => Some(access_key_id),
        _ => None,
    })
}

/// Tokens earlier setups created for this vault that its backups don't use, split into
/// the one this run created (`new`, deleted without asking) and older ones (deleted
/// only if the user agrees: a copy restored elsewhere may still use them).
fn unused_setup_tokens(ours: &[String], new: &str, in_use: Option<&str>) -> (bool, Vec<String>) {
    let unused = ours.iter().filter(|id| Some(id.as_str()) != in_use);
    let (new_unused, older): (Vec<_>, Vec<_>) = unused.cloned().partition(|id| id == new);
    (!new_unused.is_empty(), older)
}

/// Deletes the given tokens with the login and forgets the ones that are gone.
fn delete_setup_tokens(vault: &mut Vault, login: &CfApi, ids: &[String]) -> Result<()> {
    let mut gone = Vec::new();
    for id in ids {
        match login.delete_token(id) {
            Ok(()) => gone.push(id.clone()),
            Err(e) => eprintln!(
                "  • Warning: couldn't delete an unused BreviKey token ({e}); the next \
                 `brevikey setup` will offer it again"
            ),
        }
    }
    let ours = vault.setup_tokens()?;
    vault.set_setup_tokens(ours.into_iter().filter(|id| !gone.contains(id)).collect())?;
    Ok(())
}

/// Asks until the answer is one of `options` (compared ignoring case).
fn ask_choice(prompt: &str, default: &str, options: &[String]) -> Result<String> {
    loop {
        let a = ask(prompt, Some(default))?;
        if let Some(o) = options.iter().find(|o| o.eq_ignore_ascii_case(&a)) {
            return Ok(o.clone());
        }
        if !std::io::stdin().is_terminal() {
            bail!("invalid option \"{a}\" for: {prompt}");
        }
        eprintln!("Choose one of: {}", options.join(", "));
    }
}

/// Numbers `1..=n` as strings, for [`ask_choice`].
fn numbers(n: usize) -> Vec<String> {
    (1..=n).map(|i| i.to_string()).collect()
}

fn choose_account(api: &CfApi) -> Result<String> {
    let accounts = api.accounts()?;
    match accounts.len() {
        0 => bail!("the token can't see any Cloudflare account"),
        1 => Ok(accounts[0].id.clone()),
        n => {
            for (i, a) in accounts.iter().enumerate() {
                eprintln!("  {}) {}", i + 1, a.name);
            }
            let i: usize = ask_choice("Which account?", "1", &numbers(n))?.parse()?;
            Ok(accounts[i - 1].id.clone())
        }
    }
}

/// Picks the domain: one on the account, a new one (only with `login`, whose
/// token can add domains) or none (temporary URL). Returns the zone and the full hostname.
fn choose_domain(
    api: &CfApi,
    login: Option<&CfApi>,
    hostname: Option<&str>,
) -> Result<Option<(Zone, String)>> {
    let zones = api.zones()?;
    if let Some(h) = hostname {
        let z = zones
            .iter()
            .filter(|z| h == z.name || h.ends_with(&format!(".{}", z.name)))
            .max_by_key(|z| z.name.len())
            .with_context(|| format!("{h} doesn't belong to any of your domains"))?;
        return Ok(Some((z.clone(), h.to_string())));
    }
    let mut options = numbers(zones.len());
    for (i, z) in zones.iter().enumerate() {
        eprintln!("  {}) {}", i + 1, z.name);
    }
    if login.is_some() {
        eprintln!("  n) Add a domain you own to Cloudflare");
        options.push("n".into());
    }
    eprintln!("  0) No domain: temporary URL that changes every time the server starts");
    options.push("0".into());
    let default = if zones.is_empty() { "0" } else { "1" };
    let zone = match ask_choice("Which domain should BreviKey use?", default, &options)?.as_str() {
        "0" => return Ok(None),
        "n" => {
            let account = choose_account(api)?;
            let (name, (zone, ns)) = loop {
                let raw = ask("Domain (e.g. mydomain.com)", None)?;
                let name = raw
                    .trim_start_matches("https://")
                    .trim_start_matches("http://")
                    .trim_end_matches('/')
                    .to_ascii_lowercase();
                if !name.contains('.') {
                    eprintln!("Write the domain, like mydomain.com");
                    continue;
                }
                match login.unwrap_or(api).create_zone(&account, &name) {
                    Ok(z) => break (name, z),
                    Err(e) if std::io::stdin().is_terminal() => {
                        eprintln!("Couldn't add {name}: {e}")
                    }
                    Err(e) => return Err(e).context("couldn't add the domain"),
                }
            };
            eprintln!(
                "  • {name} added. At your registrar, change its nameservers to:\n      {}\n    \
                 BreviKey will answer there once Cloudflare activates it (usually minutes, up to 24 h).",
                ns.join("\n      ")
            );
            zone
        }
        n => zones[n.parse::<usize>()? - 1].clone(),
    };
    let sub = ask("Subdomain for BreviKey", Some("keys"))?;
    let host = if sub.is_empty() {
        zone.name.clone()
    } else {
        format!("{sub}.{}", zone.name)
    };
    Ok(Some((zone, host)))
}

pub fn run(args: SetupArgs, path: &Path, j: bool) -> Result<()> {
    let total = if args.local_only { 1 } else { 4 };

    // 1. Vault
    step(1, total, "Encrypted vault");
    let mut vault = if path.exists() {
        eprintln!("A vault already exists at {}", path.display());
        let pw = password("Master password: ")?;
        Vault::unlock(path, &pw)?
    } else {
        eprintln!("Choose a master password. It can't be recovered if you forget it.");
        let pw = new_password()?;
        let v = Vault::init(path, &pw)?;
        eprintln!("Vault created at {}", path.display());
        v
    };
    if args.local_only {
        if j {
            print_json(&json!({"ok": true, "path": path}));
        } else {
            println!("\nDone. Try `brevikey add` or open the `brevikey-gui` app.");
        }
        return Ok(());
    }

    // 2. Cloudflare account
    step(2, total, "Connect your Cloudflare account");
    let (token, login, created) = match args.cf_token {
        Some(t) => (Zeroizing::new(t), None, None),
        None => {
            if !std::io::stdin().is_terminal() {
                bail!("pass the token with --cf-token or CLOUDFLARE_API_TOKEN in non-interactive mode");
            }
            let login = CfApi::new(&cloudflare_login()?);
            let (id, token) = create_api_token(&login)?;
            // Recorded right away: if this run stops, the next one can still clean it up.
            let mut ours = vault.setup_tokens()?;
            ours.push(id.clone());
            vault.set_setup_tokens(ours)?;
            (token, Some(login), Some(id))
        }
    };
    let api = CfApi::new(&token);
    let wait = if login.is_some() { 30 } else { 0 };
    let token_id = retry_new_token(wait, "Cloudflare", |_| true, || api.verify())
        .context("the token isn't valid")?;

    // 3. Domain and Cloudflare resources
    step(3, total, "Domain");
    let (cloud, backup) = match choose_domain(&api, login.as_ref(), args.hostname.as_deref())? {
        Some((zone, hostname)) => {
            eprintln!("Setting up {hostname} (R2, tunnel, DNS)");
            let opts = SetupOptions {
                account_id: zone.account_id.clone(),
                zone,
                hostname,
                bucket: args.bucket,
                local_port: args.port,
                access: args.access,
            };
            let res = api.run_setup(&opts, |m| eprintln!("  • {m}"))?;
            (Some(res.cloud), res.backup)
        }
        None => {
            let account = choose_account(&api)?;
            eprintln!("  • Creating R2 bucket \"{}\"…", args.bucket);
            let backup = api
                .setup_backup(&account, &args.bucket, &token_id)
                .inspect_err(|e| {
                    eprintln!("  • Warning: couldn't set up R2 ({e}). You can configure it later.")
                })
                .ok();
            (None, backup)
        }
    };
    // Choosing no domain doesn't erase a fixed URL set up earlier.
    let cloud = match cloud {
        Some(c) => {
            vault.set_cloud_setup(Some(c.clone()))?;
            Some(c)
        }
        None => vault.cloud_setup()?.inspect(|c| {
            eprintln!(
                "  • Keeping the fixed URL set up earlier: {}",
                c.public_url()
            )
        }),
    };
    let keep_s3 = matches!(vault.backup_config()?, Some(BackupConfig::AwsS3 { .. }));
    if keep_s3 {
        eprintln!("  • Keeping your AWS S3 backup (the R2 bucket is created but unused)");
    }
    let mut backup_failed = false;
    if let Some(b) = backup.filter(|_| !keep_s3) {
        vault.set_backup_config(Some(b.clone()))?;
        eprintln!("  • R2 backup configured");
        // Seen live: R2 answers 401 for about a minute to the keys of a token just created.
        let first = brevikey_core::backup::BackupClient::new(&b).and_then(|c| {
            let bytes = vault.encrypted_bytes()?;
            retry_new_token(
                120,
                "R2",
                |e| e.to_string().contains("401"),
                || c.upload(&bytes),
            )
        });
        match &first {
            Ok(k) => eprintln!("  • First backup uploaded: {k}"),
            Err(e) => eprintln!(
                "  • Warning: the first backup failed ({e}); retry with `brevikey backup now`"
            ),
        }
        backup_failed = first.is_err();
    }

    if let (Some(login), Some(new)) = (&login, &created) {
        let in_use = r2_token_id(&mut vault)?;
        let ours = vault.setup_tokens()?;
        let (new_unused, older) = unused_setup_tokens(&ours, new, in_use.as_deref());
        if new_unused {
            eprintln!("  • The new API token isn't used by the backups: deleting it");
            delete_setup_tokens(&mut vault, login, std::slice::from_ref(new))?;
        }
        // Not while the new token's first backup is failing: the old one may be the only one that works.
        if !older.is_empty()
            && !backup_failed
            && crate::confirm(&format!(
                "Delete {} older API token(s) that `brevikey setup` created for this vault and \
                 its backups no longer use? (an install restored from this vault's backups \
                 would need `brevikey setup` again)",
                older.len()
            ))?
        {
            delete_setup_tokens(&mut vault, login, &older)?;
        }
    }

    // 4. cloudflared
    step(4, total, "cloudflared connector");
    match cloudflared::find() {
        Some(p) => eprintln!("  • Found at {}", p.display()),
        None if args.no_download => {
            eprintln!("  • Not found. Install it before `brevikey serve`.")
        }
        None => {
            eprintln!("  • Downloading cloudflared…");
            let p = cloudflared::ensure()?;
            eprintln!("  • Installed at {}", p.display());
        }
    }

    let url = cloud.map(|c| c.public_url());
    if j {
        print_json(&json!({"ok": true, "url": url}));
    } else {
        match url {
            Some(url) => println!("\n✅ All set. This server's fixed URL: {url}/mcp"),
            None => println!(
                "\n✅ All set. Without a domain the URL changes every time the server starts."
            ),
        }
        println!(
            "Turn it on with `brevikey server on`: it will give you the command to connect your agents."
        );
    }
    Ok(())
}

/// Prints how to connect an agent over MCP. With `token`, notes that it's new and won't be shown again.
pub fn print_connection(
    conn: &Connection,
    token: Option<(&TokenInfo, &str)>,
    j: bool,
) -> Result<()> {
    if j {
        let mut out = json!({
            "ok": true,
            "url": conn.url,
            "public": conn.public,
            "command": conn.claude_command(),
            "codex": conn.codex_config(),
            "gemini": conn.gemini_command(),
            "antigravity": conn.antigravity_config(),
            "config": conn.config(),
        });
        if let Some((info, plain)) = token {
            out["token"] = json!(plain);
            out["info"] = json!(info);
        }
        print_json(&out);
        return Ok(());
    }
    if let Some((info, _)) = token {
        println!(
            "\nToken '{}' ({}) created. It won't be shown again.",
            info.name, info.scope
        );
    }
    let pretty = |v: &serde_json::Value| serde_json::to_string_pretty(v).unwrap_or_default();
    if conn.public {
        // With Access headers only Anthropic's servers get through (see `setup --access`).
        let apps = if conn.headers.len() > 1 {
            "claude.ai"
        } else {
            "claude.ai, ChatGPT"
        };
        println!("\nURL for apps that sign in ({apps}: add a custom connector):\n");
        println!("  {}\n", conn.url);
        println!("Or on each machine, with this token:\n");
    } else {
        println!("\nOn this machine, with this token:\n");
    }
    println!("Claude Code:\n\n  {}\n", conn.claude_command());
    println!(
        "Codex (add to ~/.codex/config.toml):\n\n{}\n",
        conn.codex_config()
    );
    println!("Gemini CLI:\n\n  {}\n", conn.gemini_command());
    println!(
        "Antigravity (~/.gemini/config/mcp_config.json):\n\n{}\n",
        pretty(&conn.antigravity_config())
    );
    println!(
        "Others (Cursor, Claude Desktop…):\n\n{}\n",
        pretty(&conn.config())
    );
    if let Some(w) = conn.warning() {
        println!("Warning: {w}\n");
    }
    Ok(())
}

/// Starts a Quick Tunnel to `local_url` and waits for its public URL (up to 30 s). The
/// returned receiver gets the reason if cloudflared exits later.
pub fn start_quick_tunnel(
    local_url: &str,
) -> Result<(TunnelGuard, String, std::sync::mpsc::Receiver<String>)> {
    use std::io::BufRead;
    let bin = cloudflared::ensure().context("couldn't set up cloudflared")?;
    let mut child = cloudflared::quick_command(&bin, local_url)?
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .context("couldn't start cloudflared")?;
    let stderr = child.stderr.take().expect("piped stderr");
    let guard = TunnelGuard(child);
    let (url_tx, url_rx) = std::sync::mpsc::channel();
    let (closed_tx, closed_rx) = std::sync::mpsc::channel();
    // Keep reading after finding the URL: if nobody drains the pipe, cloudflared blocks.
    std::thread::spawn(move || {
        let mut last = String::new();
        let mut found = false;
        for line in std::io::BufReader::new(stderr)
            .lines()
            .map_while(|l| l.ok())
        {
            if let Some(url) = cloudflared::quick_url(&line).filter(|_| !found) {
                found = true;
                let _ = url_tx.send(Ok(url));
            } else if !line.trim().is_empty() {
                last = line;
            }
        }
        if last.is_empty() {
            last = "cloudflared exited without details".into();
        }
        if found {
            let _ = closed_tx.send(last);
        } else {
            let _ = url_tx.send(Err(last));
        }
    });
    let url = match url_rx.recv_timeout(std::time::Duration::from_secs(30)) {
        Ok(Ok(url)) => url,
        Ok(Err(last)) => anyhow::bail!("cloudflared couldn't create the Quick Tunnel: {last}"),
        Err(_) => anyhow::bail!("cloudflared didn't provide a public URL within 30 s"),
    };
    eprintln!("Quick Tunnel active: {url}/mcp (changes every time it's turned on)");
    Ok((guard, url, closed_rx))
}

/// A cloudflared process that is closed when dropped.
pub struct TunnelGuard(Child);

impl Drop for TunnelGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

pub fn start_tunnel(cloud: &CloudSetup) -> Result<TunnelGuard> {
    let bin = cloudflared::ensure().context("couldn't set up cloudflared")?;
    let child = cloudflared::run_command(&bin, &cloud.tunnel_token)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .context("couldn't start cloudflared")?;
    eprintln!("Cloudflare Tunnel active: {}/mcp", cloud.public_url());
    Ok(TunnelGuard(child))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_tokens_from_earlier_setups_that_backups_dont_use_are_offered() {
        let ids = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        // Backups moved to the new token: the older one is offered.
        assert_eq!(
            unused_setup_tokens(&ids(&["old", "new"]), "new", Some("new")),
            (false, ids(&["old"]))
        );
        // First setup.
        assert_eq!(
            unused_setup_tokens(&ids(&["new"]), "new", Some("new")),
            (false, vec![])
        );
        // Backups don't use the new token (S3, R2 failed): it goes, and the one in use stays.
        assert_eq!(
            unused_setup_tokens(&ids(&["old", "new"]), "new", Some("old")),
            (true, vec![])
        );
        assert_eq!(
            unused_setup_tokens(&ids(&["new"]), "new", None),
            (true, vec![])
        );
        // A token made by hand (not recorded) is never offered.
        assert_eq!(
            unused_setup_tokens(&ids(&["new"]), "new", Some("manual")),
            (true, vec![])
        );
    }

    #[test]
    fn callback_page_fills_every_placeholder() {
        for (ok, title) in [(true, "Almost done"), (false, "Not authorized")] {
            let page = callback_page(ok);
            assert!(page.contains(title));
            for p in ["{logo}", "{kind}", "{icon}", "{title}", "{text}"] {
                assert!(!page.contains(p), "{p} left in the page");
            }
        }
    }

    #[test]
    fn retry_stops_on_permanent_errors_and_after_success() {
        let is_401 = |e: &brevikey_core::Error| e.to_string().contains("401");
        let mut calls = 0;
        let r: brevikey_core::Result<()> = retry_new_token(60, "R2", is_401, || {
            calls += 1;
            Err(brevikey_core::Error::Backup("http status: 403".into()))
        });
        assert!(r.is_err());
        assert_eq!(calls, 1);

        let mut calls = 0;
        let r = retry_new_token(60, "R2", is_401, || {
            calls += 1;
            if calls < 2 {
                Err(brevikey_core::Error::Backup("http status: 401".into()))
            } else {
                Ok(calls)
            }
        });
        assert_eq!(r.unwrap(), 2);
    }
}
