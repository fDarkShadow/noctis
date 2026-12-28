use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use clap::builder::StyledStr;
use clap::{Parser, Subcommand};

/// Title shown above the top-level help (`noctis`, `noctis -h`, `noctis --help`).
/// Plain ASCII, 28 columns wide, so it renders the same in any terminal, pipe or log.
const BANNER: &str = concat!(
    r"                  _   _",
    "\n",
    r" _ __   ___   ___| |_(_)___",
    "\n",
    r"| '_ \ / _ \ / __| __| / __|",
    "\n",
    r"| | | | (_) | (__| |_| \__ \",
    "\n",
    r"|_| |_|\___/ \___|\__|_|___/   v",
    env!("CARGO_PKG_VERSION"),
);

/// What `noctis serve` prints on stderr once it listens, whatever the log level.
pub fn serve_banner(addr: SocketAddr, feeds_dir: Option<&Path>) -> String {
    let feeds_dir = feeds_dir.map_or_else(|| "none".to_string(), |d| d.display().to_string());
    format!("{BANNER}\n\nListening on http://{addr}\nFeeds directory: {feeds_dir}")
}

/// Where to report bugs, request features, contribute and give feedback.
pub const COMMUNITY_LINKS: [(&str, &str); 4] = [
    (
        "Report a bug / request a feature",
        "https://github.com/fDarkShadow/noctis/issues/new/choose",
    ),
    (
        "Contribute",
        "https://github.com/fDarkShadow/noctis/blob/main/CONTRIBUTING.md",
    ),
    (
        "Ask a question / share feedback",
        "https://github.com/fDarkShadow/noctis/discussions",
    ),
    ("Documentation", "https://noctis-scanner.dev/"),
];

/// "Get involved" block shown below the top-level help. The heading uses clap's own
/// header style, so it is bold like "Commands:" on a colour terminal and plain text
/// when colour is off (`NO_COLOR`, a pipe, `TERM=dumb`). Each label sits on its own
/// line with the URL indented below it, so no line is wider than 72 columns.
fn community_help() -> StyledStr {
    let header = *clap::builder::styling::Styles::default().get_header();
    let mut text = format!("{header}Get involved:{header:#}\n");
    for (i, (label, url)) in COMMUNITY_LINKS.iter().enumerate() {
        if i > 0 {
            text.push('\n');
        }
        text.push_str(&format!("  {label}\n      {url}"));
    }
    text.into()
}

#[derive(Parser, Debug)]
#[command(
    name = "noctis",
    about = "Vulnerability scanner — YAML-driven, Rust-native",
    version,
    before_help = BANNER,
    after_help = community_help()
)]
pub struct Cli {
    /// Log verbosity (-v INFO, -vv DEBUG, -vvv TRACE)
    #[arg(short, long, action = clap::ArgAction::Count, global = true)]
    pub verbose: u8,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Start the REST API daemon
    Serve(ServeArgs),
    /// Install or locate the detection feed set
    Feeds(FeedsArgs),
}

#[derive(Parser, Debug)]
pub struct FeedsArgs {
    /// Feeds directory [default: $NOCTIS_FEEDS_DIR, $XDG_DATA_HOME/noctis/feeds,
    /// ~/.local/share/noctis/feeds, %LOCALAPPDATA%\noctis\feeds on Windows]
    #[arg(long, global = true)]
    pub feeds_dir: Option<PathBuf>,

    #[command(subcommand)]
    pub command: FeedsCommand,
}

#[derive(Subcommand, Debug)]
pub enum FeedsCommand {
    /// Download the feed set of a GitHub Release and install it into the feeds directory
    Update {
        /// Release to take the feeds from: vX.Y.Z or "latest" [default: this binary's version]
        #[arg(long, conflicts_with = "archive")]
        tag: Option<String>,
        /// Install a noctis-feeds.tar.gz already on disk instead of downloading it
        /// (checked against <ARCHIVE>.sha256 when that file exists)
        #[arg(long, value_name = "ARCHIVE")]
        archive: Option<PathBuf>,
    },
    /// Print the feeds directory
    Path,
}

#[derive(Parser, Debug)]
pub struct ServeArgs {
    /// Address to listen on
    #[arg(long, default_value = "0.0.0.0")]
    pub host: String,

    /// Port to listen on
    #[arg(long, default_value_t = 8080)]
    pub port: u16,

    /// Enable the integrated OOB callback server (HTTP and LDAP/JNDI on the same port)
    #[arg(long)]
    pub oob: bool,

    /// OOB server host — must be reachable from scan targets
    #[arg(long, default_value = "127.0.0.1")]
    pub oob_host: String,

    /// OOB server listening port
    #[arg(long, default_value_t = 9090)]
    pub oob_port: u16,

    /// Feeds directory: relative `tests` entries of a scan request that match nothing
    /// from the working directory are looked up here (see `noctis feeds update`)
    /// [default: $NOCTIS_FEEDS_DIR, then the `noctis feeds path` default]
    #[arg(long)]
    pub feeds_dir: Option<PathBuf>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    fn top_help() -> String {
        Cli::command().render_help().to_string()
    }

    #[test]
    fn banner_is_plain_ascii_and_narrow() {
        assert!(BANNER.is_ascii());
        for line in BANNER.lines() {
            assert!(line.len() <= 40, "banner line too wide: {line:?}");
        }
        assert!(BANNER.ends_with(env!("CARGO_PKG_VERSION")));
    }

    #[test]
    fn top_level_help_shows_banner_and_links() {
        let help = top_help();
        assert!(
            help.starts_with(BANNER),
            "banner must open the help:\n{help}"
        );
        assert!(help.contains("Get involved:"));
        for (label, url) in COMMUNITY_LINKS {
            assert!(help.contains(label), "missing {label}");
            assert!(help.contains(url), "missing {url}");
            assert!(url.starts_with("https://"));
        }
        // the plain rendering (what a pipe or NO_COLOR gets) carries no escape codes,
        // while the styled one gives the heading clap's header style
        assert!(!help.contains('\x1b'));
        let styled = Cli::command().render_help().ansi().to_string();
        assert!(styled.contains("\x1b[1m\x1b[4mGet involved:\x1b[0m"));
        for line in help.lines() {
            assert!(
                line.chars().count() <= 80,
                "help line over 80 columns: {line:?}"
            );
        }
    }

    #[test]
    fn serve_banner_shows_address_and_feeds_directory() {
        let addr: SocketAddr = "0.0.0.0:8080".parse().unwrap();
        let out = serve_banner(addr, Some(Path::new("/srv/feeds")));
        assert!(out.starts_with(BANNER));
        assert!(out.contains("Listening on http://0.0.0.0:8080\n"));
        assert!(out.ends_with("Feeds directory: /srv/feeds"));
        assert!(serve_banner(addr, None).ends_with("Feeds directory: none"));
    }

    #[test]
    fn subcommand_help_has_no_banner() {
        let mut cmd = Cli::command();
        let serve = cmd
            .find_subcommand_mut("serve")
            .unwrap()
            .render_help()
            .to_string();
        assert!(!serve.contains("|_| |_|"));
        assert!(!serve.contains("Get involved:"));
    }
}
