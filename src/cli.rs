use clap::{CommandFactory, FromArgMatches, Parser, Subcommand};
use clap_complete::Shell;
use miette::Result;

use crate::commands;
use crate::output::OutputFormat;

const GLOBAL_OPTIONS: &str = "Global options";

/// The order `ak --help` lists commands in: what most people want first, then the
/// README's groups. A test holds every visible command to being here.
const ROOT_ORDER: &[&str] = &[
    // Core
    "instance",
    "auth",
    "repo",
    "artifact",
    "api",
    "pkg",
    "agent",
    "mcp",
    "setup",
    "doctor",
    "config",
    // Security & compliance
    "scan",
    "sign",
    "sbom",
    "license",
    "quality-gate",
    "quarantine",
    "curation",
    "attestation",
    "age-gate",
    "totp",
    // Organization
    "group",
    "permission",
    "profile",
    "label",
    "sso",
    "service-account",
    "repo-token",
    "project",
    // Workflow & lifecycle
    "promotion",
    "approval",
    "lifecycle",
    "migrate",
    "import",
    "builds",
    "bundle",
    "environment",
    "image-build",
    // Federation & integration
    "peer",
    "sync-policy",
    "webhook",
    "email-subscriptions",
    "dt",
    "analytics",
    "events",
    // Administration
    "admin",
    "monitoring",
    "system",
    "catalog",
    "search",
    "banner",
    // This tool
    "tui",
    "completion",
    "man-pages",
];

/// What people type, and the command it means. `ls` is in [`expand_shortcuts`],
/// because which command it means depends on its argument.
const SHORTCUTS: &[(&str, &[&str])] = &[
    ("rm", &["artifact", "delete"]),
    ("login", &["auth", "login"]),
    ("logout", &["auth", "logout"]),
    ("whoami", &["auth", "whoami"]),
    ("upload", &["artifact", "push"]),
    ("download", &["artifact", "pull"]),
];

/// Global options that take a value, so the word after one isn't the command.
const VALUE_OPTIONS: &[&str] = &["--format", "--instance", "--ca-cert", "--color"];

/// Turn a shortcut into the command it stands for. Doing it here keeps them out of
/// help, completions and man pages. Global options can come before it.
fn expand_shortcuts(args: Vec<std::ffi::OsString>) -> Vec<std::ffi::OsString> {
    let mut at = 1;
    while let Some(arg) = args.get(at).and_then(|arg| arg.to_str()) {
        if VALUE_OPTIONS.contains(&arg) {
            at += 2;
        } else if arg.starts_with('-') {
            at += 1;
        } else {
            break;
        }
    }
    let Some(word) = args.get(at).and_then(|arg| arg.to_str()) else {
        return args;
    };
    let replacement: &[&str] = if word == "ls" {
        // `ak ls` lists repositories, and `ak ls my-repo` what's in one.
        match args.get(at + 1).and_then(|arg| arg.to_str()) {
            Some(next) if !next.starts_with('-') => &["artifact", "list"],
            _ => &["repo", "list"],
        }
    } else {
        match SHORTCUTS.iter().find(|(name, _)| *name == word) {
            Some((_, command)) => command,
            None => return args,
        }
    };
    let mut expanded = args[..at].to_vec();
    expanded.extend(replacement.iter().map(std::ffi::OsString::from));
    expanded.extend_from_slice(&args[at + 1..]);
    expanded
}

/// Global options extracted before command dispatch.
#[derive(Debug)]
pub struct GlobalArgs {
    pub format: OutputFormat,
    pub instance: Option<String>,
    pub no_input: bool,
}

#[derive(Parser)]
#[command(
    name = "ak",
    about = "Artifact Keeper CLI — manage artifacts, repositories, and registries",
    version,
    long_about = None,
    after_help = "Exit codes:
  0   success
  1   anything else that failed, such as a file that can't be written
  2   bad arguments or a value that isn't valid
  3   network or TLS: no answer from the server
  4   not logged in, or not allowed (401, 403)
  5   not found (404)
  6   any other server error, or a server too old for the command
  7   the server answered 2xx, and its response says it failed or a check didn't pass
  22  `ak api --fail` on a failure status. `ak api` has its own table: `ak api --help`

Output:
  --format json is the server's response as sent, so its shape follows the server's
  version. For scripts that have to work across versions, -q prints the stable IDs."
)]
pub struct Cli {
    /// Output format. Without this, AK_FORMAT or `ak config set output_format`: table on a
    /// terminal, JSON on a pipe
    #[arg(long, global = true, env = "AK_FORMAT", help_heading = GLOBAL_OPTIONS)]
    pub format: Option<OutputFormat>,

    /// Suppress all output except primary identifiers (shorthand for --format quiet)
    #[arg(short, long, global = true, help_heading = GLOBAL_OPTIONS)]
    pub quiet: bool,

    /// Target instance: a name, or a URL such as https://registry.example.com (overrides
    /// the default)
    #[arg(long, global = true, env = "AK_INSTANCE", help_heading = GLOBAL_OPTIONS)]
    pub instance: Option<String>,

    /// Never prompt. Destructive and security-decision commands then need --yes, the
    /// only consent: without it they fail and send nothing. Everything else carries on
    /// without asking. AK_NO_INPUT takes 1, true or yes, and 0, false, no or empty to
    /// leave it off
    #[arg(
        long,
        global = true,
        help_heading = GLOBAL_OPTIONS,
        env = "AK_NO_INPUT",
        action = clap::ArgAction::SetTrue,
        value_parser = parse_no_input,
    )]
    pub no_input: bool,

    /// Path to a PEM file with additional root CA certificate(s) to trust,
    /// for instances behind a private/enterprise CA (may be a bundle with
    /// multiple certificates). TLS verification remains enabled.
    #[arg(long, global = true, env = "AK_CA_CERT", value_name = "PATH", help_heading = GLOBAL_OPTIONS)]
    pub ca_cert: Option<std::path::PathBuf>,

    /// Color output. Without this, AK_COLOR, NO_COLOR or `ak config set color`: auto
    #[arg(long, global = true, env = "AK_COLOR", help_heading = GLOBAL_OPTIONS)]
    pub color: Option<ColorMode>,

    #[command(subcommand)]
    pub command: Command,
}

/// `AK_NO_INPUT` as CI systems set it. clap's boolean parsers refuse an empty value,
/// which is what an unset variable in a pipeline's template becomes.
fn parse_no_input(value: &str) -> Result<bool, String> {
    match value.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "y" | "t" | "on" => Ok(true),
        "0" | "false" | "no" | "n" | "f" | "off" | "" => Ok(false),
        _ => Err("expected 1, true or yes, or 0, false, no or empty".to_string()),
    }
}

impl Cli {
    /// `Cli::parse`, with shortcuts expanded and `ak --help` in [`ROOT_ORDER`].
    pub fn parse_args() -> Self {
        let args = expand_shortcuts(std::env::args_os().collect());
        let mut command = Self::command();
        for (position, name) in ROOT_ORDER.iter().enumerate() {
            command = command.mut_subcommand(name, |sub| sub.display_order(position));
        }
        let matches = command.get_matches_from(args);
        Self::from_arg_matches(&matches).unwrap_or_else(|e| e.exit())
    }
}

#[derive(Clone, Copy, clap::ValueEnum)]
pub enum ColorMode {
    Auto,
    Always,
    Never,
}

/// The format in the config file. A file that can't be read isn't this command's
/// problem, and one that's needed will say so when it's loaded.
fn configured_format() -> Option<OutputFormat> {
    match crate::config::AppConfig::load()
        .ok()?
        .output_format
        .as_str()
    {
        "json" => Some(OutputFormat::Json),
        "yaml" => Some(OutputFormat::Yaml),
        "quiet" => Some(OutputFormat::Quiet),
        _ => None,
    }
}

fn configured_color() -> Option<ColorMode> {
    match crate::config::AppConfig::load().ok()?.color.as_str() {
        "always" => Some(ColorMode::Always),
        "never" => Some(ColorMode::Never),
        _ => None,
    }
}

/// Flag or AK_COLOR, then NO_COLOR, then the config file, and otherwise leave it to
/// the terminal.
fn apply_color(chosen: Option<ColorMode>) {
    let mode = chosen.or_else(|| {
        if std::env::var_os("NO_COLOR").is_some() {
            Some(ColorMode::Never)
        } else {
            configured_color()
        }
    });
    let colored = match mode {
        Some(ColorMode::Always) => true,
        Some(ColorMode::Never) => false,
        Some(ColorMode::Auto) | None => return,
    };
    console::set_colors_enabled(colored);
    console::set_colors_enabled_stderr(colored);
    // Errors are drawn by miette, which decides for itself otherwise.
    let _ = miette::set_hook(Box::new(move |_| {
        Box::new(miette::MietteHandlerOpts::new().color(colored).build())
    }));
}

#[derive(Subcommand)]
pub enum Command {
    /// Print the coverage registry and the command tree as JSON, for the coverage gate
    #[command(name = "__registry", hide = true)]
    Registry,

    /// Authenticate with an Artifact Keeper instance
    #[command(
        after_help = "Examples:\n  ak auth login\n  ak auth login https://registry.company.com\n  ak auth login --token\n  ak auth login --password\n  ak auth login --device --scope read:artifacts,write:artifacts\n  ak auth whoami\n  ak auth refresh\n  ak auth token revoke <id>\n  ak auth setup-status\n  ak auth logout"
    )]
    Auth {
        #[command(subcommand)]
        command: commands::auth::AuthCommand,
    },

    /// Manage Artifact Keeper instances (servers)
    #[command(
        after_help = "Examples:\n  ak instance add prod https://registry.company.com\n  ak instance list\n  ak instance use prod\n  ak instance info"
    )]
    Instance {
        #[command(subcommand)]
        command: commands::instance::InstanceCommand,
    },

    /// Browse and manage repositories
    #[command(
        after_help = "Examples:\n  ak repo list\n  ak repo list --pkg-format npm\n  ak repo show my-npm-repo\n  ak repo create my-pypi --pkg-format pypi --repo-type local\n  ak repo create pypi-proxy --pkg-format pypi --repo-type remote --upstream-url https://pypi.org"
    )]
    Repo {
        #[command(subcommand)]
        command: Box<commands::repo::RepoCommand>,
    },

    /// Upload, download, search, and manage artifacts
    #[command(
        after_help = "Examples:\n  ak artifact push my-repo ./package-1.0.tar.gz\n  ak artifact pull my-repo org/pkg/1.0/pkg-1.0.jar -o pkg.jar\n  ak artifact list my-repo\n  ak artifact search \"log4j\" --pkg-format maven\n  ak artifact copy src-repo/path dst-repo/path\n  ak artifact copy src/path dst/path --from-instance staging --to-instance prod"
    )]
    Artifact {
        #[command(subcommand)]
        command: commands::artifact::ArtifactCommand,
    },

    /// Configure local package managers to use Artifact Keeper
    #[command(
        after_help = "Examples:\n  ak setup auto\n  ak setup npm --repo my-npm-repo\n  ak setup pip\n  ak setup uv\n  ak setup docker\n  ak setup maven --repo libs-release"
    )]
    Setup {
        #[command(flatten)]
        options: commands::setup::SetupOptions,

        #[command(subcommand)]
        command: commands::setup::SetupCommand,
    },

    /// Trigger and view security scan results
    #[command(
        after_help = "Examples:\n  ak scan run my-repo org/pkg/1.0/pkg.jar\n  ak scan list --repo my-repo\n  ak scan show <scan-id>\n  ak scan proxy list <remote-repo>\n  ak scan finding ingest findings.json --artifact my-repo/pkg.jar --scanner acme"
    )]
    Scan {
        #[command(subcommand)]
        command: commands::scan::ScanCommand,
    },

    /// Diagnose configuration and connectivity issues
    #[command(
        after_help = "Checks each instance, or just the one --instance or AK_INSTANCE names: that it answers, its version and your login. Then what `ak setup` configures: npm, pip, uv, cargo, docker, maven, gradle, go, helm, nuget, yum and apt.\n\nExits 1 if a check fails, and 0 if there are only warnings. --format json puts the checks on stdout."
    )]
    Doctor,

    /// Migrate artifacts between instances in bulk
    #[command(
        after_help = "Examples:\n  ak migrate --from-instance staging --from-repo libs --to-repo libs-prod --dry-run\n  ak migrate --from-instance old --from-repo npm --to-instance new --to-repo npm"
    )]
    Migrate {
        /// Source instance name
        #[arg(long)]
        from_instance: String,

        /// Source repository key
        #[arg(long)]
        from_repo: String,

        /// Destination instance (defaults to current instance)
        #[arg(long)]
        to_instance: Option<String>,

        /// Destination repository key
        #[arg(long)]
        to_repo: String,

        /// Preview what would be migrated without transferring
        #[arg(long)]
        dry_run: bool,
    },

    /// Manage user groups
    #[command(
        after_help = "Examples:\n  ak group list\n  ak group show <group-id>\n  ak group create dev-team --description \"Development team\"\n  ak group add-member <group-id> <user-id>"
    )]
    Group {
        #[command(subcommand)]
        command: commands::group::GroupCommand,
    },

    /// Manage promotion approval workflows
    #[command(
        after_help = "Examples:\n  ak approval list\n  ak approval list --status pending\n  ak approval show <approval-id>\n  ak approval approve <approval-id> --comment \"Looks good\"\n  ak approval reject <approval-id> --comment \"Needs fixes\""
    )]
    Approval {
        #[command(subcommand)]
        command: commands::approval::ApprovalCommand,
    },

    /// Promote artifacts between repositories
    #[command(
        after_help = "Examples:\n  ak promotion promote <artifact-id> --from staging --to production\n  ak promotion rule list\n  ak promotion rule create my-rule --from <repo-id> --to <repo-id> --auto\n  ak promotion history --repo my-repo"
    )]
    Promotion {
        #[command(subcommand)]
        command: commands::promotion::PromotionCommand,
    },

    /// Manage artifact quality gates
    #[command(
        alias = "qg",
        after_help = "Examples:\n  ak quality-gate list\n  ak quality-gate show <gate-id>\n  ak quality-gate create strict --max-critical 0 --max-high 5 --action block\n  ak quality-gate check <artifact-id>\n  ak quality-gate delete <gate-id>\n  ak quality-gate checks --artifact <artifact-id>\n  ak quality-gate check-trigger --artifact <artifact-id>\n  ak quality-gate check-issues <check-id>\n  ak quality-gate health-dashboard\n  ak quality-gate artifact-health <artifact-id>\n  ak quality-gate repo-health <repo-key>\n  ak quality-gate suppress <issue-id> --reason \"false positive\"\n  ak quality-gate unsuppress <issue-id>"
    )]
    QualityGate {
        #[command(subcommand)]
        command: commands::quality_gate::QualityGateCommand,
    },

    /// Tag repositories and artifacts with key-value labels
    #[command(
        after_help = "Examples:\n  ak label repo list my-repo\n  ak label repo add my-repo env=production\n  ak label repo remove my-repo env\n  ak label artifact list <artifact-id>\n  ak label artifact add <artifact-id> env=production\n  ak label artifact set <artifact-id> env=production team=platform\n  ak label artifact remove <artifact-id> env"
    )]
    Label {
        #[command(subcommand)]
        command: commands::label::LabelCommand,
    },

    /// Manage lifecycle and retention policies
    #[command(
        after_help = "Examples:\n  ak lifecycle list\n  ak lifecycle show <policy-id>\n  ak lifecycle create cleanup-old --policy-type max_age_days --config '{\"days\": 90}'\n  ak lifecycle create keep-5 --policy-type max_versions --config '{\"keep\": 5}' --repo <repo-id>\n  ak lifecycle preview <policy-id>\n  ak lifecycle execute <policy-id>"
    )]
    Lifecycle {
        #[command(subcommand)]
        command: commands::lifecycle::LifecycleCommand,
    },

    /// Signing & key management
    #[command(
        after_help = "Examples:\n  ak sign key list\n  ak sign key create my-key --algorithm rsa4096 --type rsa --repo <repo>\n  ak sign config show <repo>\n  ak sign artifact my-repo/pkg.jar"
    )]
    Sign {
        #[command(subcommand)]
        command: commands::sign::SignCommand,
    },

    /// Software Bill of Materials operations
    #[command(
        after_help = "Examples:\n  ak sbom generate <artifact-id>\n  ak sbom list --repo <repo>\n  ak sbom components <sbom-id>\n  ak sbom cve history <artifact-id>\n  ak sbom proxy <remote-repo> --path <path>\n  ak sbom environment uv.lock"
    )]
    Sbom {
        #[command(subcommand)]
        command: commands::sbom::SbomCommand,
    },

    /// License compliance management
    #[command(
        after_help = "Examples:\n  ak license policy list\n  ak license policy create strict --allowed MIT,Apache-2.0\n  ak license check --licenses MIT,GPL-3.0"
    )]
    License {
        #[command(subcommand)]
        command: commands::license::LicenseCommand,
    },

    /// Manage federation peer instances
    #[command(
        after_help = "Examples:\n  ak peer list\n  ak peer list --status active --region us-east-1\n  ak peer show <peer-id>\n  ak peer register my-peer --url https://peer.example.com --api-key <key>\n  ak peer unregister <peer-id>\n  ak peer test <peer-id>\n  ak peer sync <peer-id>\n  ak peer tasks <peer-id>\n  ak peer identity\n  ak peer heartbeat <peer-id> --cache-used-bytes 1048576\n  ak peer connection list <peer-id>\n  ak peer subscription assign <peer-id> <repo-id> --mode pull\n  ak peer label set <peer-id> --label env=prod --label tier=gold\n  ak peer transfer init <peer-id> --artifact-id <artifact-id>"
    )]
    Peer {
        #[command(subcommand)]
        command: commands::peer::PeerCommand,
    },

    /// Manage SSO authentication providers (LDAP, OIDC, SAML)
    #[command(
        after_help = "Examples:\n  ak sso list\n  ak sso show <id> --type oidc\n  ak sso create ldap corp-ldap --server-url ldaps://ldap.corp.com --user-base-dn ou=users,dc=corp\n  ak sso test <id> --type ldap\n  ak sso toggle <id> --type ldap --enable"
    )]
    Sso {
        #[command(subcommand)]
        command: commands::sso::SsoCommand,
    },

    /// Manage sync policies for automated replication
    #[command(
        alias = "sp",
        after_help = "Examples:\n  ak sync-policy list\n  ak sync-policy create my-policy --mode push\n  ak sync-policy toggle <id> --enable\n  ak sync-policy preview --repo-selector '{\"match_keys\":[\"npm-*\"]}'"
    )]
    SyncPolicy {
        #[command(subcommand)]
        command: commands::sync_policy::SyncPolicyCommand,
    },

    /// Manage webhooks for event-driven integrations
    #[command(
        after_help = "Examples:\n  ak webhook list\n  ak webhook create deploy-hook --url https://ci.company.com/hook --events artifact.pushed,artifact.promoted\n  ak webhook test <id>\n  ak webhook deliveries <id>"
    )]
    Webhook {
        #[command(subcommand)]
        command: commands::webhook::WebhookCommand,
    },

    /// Manage fine-grained permission rules
    #[command(
        after_help = "Examples:\n  ak permission list\n  ak permission create --principal <user-id> --principal-type user --target <repo-id> --target-type repository --actions read,write\n  ak permission delete <permission-id>"
    )]
    Permission {
        #[command(subcommand)]
        command: commands::permission::PermissionCommand,
    },

    /// Manage your user profile
    #[command(
        after_help = "Examples:\n  ak profile update --display-name \"Alice Smith\"\n  ak profile change-password\n  ak auth token list\n  ak auth token create"
    )]
    Profile {
        #[command(subcommand)]
        command: commands::profile::ProfileCommand,
    },

    /// Dependency-Track integration
    #[command(
        alias = "dependency-track",
        after_help = "Examples:\n  ak dt status\n  ak dt project list\n  ak dt project findings <uuid>\n  ak dt metrics"
    )]
    Dt {
        #[command(subcommand)]
        command: commands::dt::DtCommand,
    },

    /// Administrative operations (backup, cleanup, users, plugins)
    #[command(
        after_help = "Examples:\n  ak admin backup list\n  ak admin backup create --type full\n  ak admin cleanup --audit-logs --old-backups\n  ak admin stats\n  ak admin users list\n  ak admin plugins list"
    )]
    Admin {
        #[command(subcommand)]
        command: commands::admin::AdminCommand,
    },

    /// Usage analytics and storage insights
    #[command(
        after_help = "Examples:\n  ak analytics downloads --from 2026-01-01\n  ak analytics storage\n  ak analytics growth\n  ak analytics top-stale --days 30 --limit 10"
    )]
    Analytics {
        #[command(subcommand)]
        command: commands::analytics::AnalyticsCommand,
    },

    /// Send any HTTP request to the instance, with its auth and TLS settings
    Api(commands::api::ApiArgs),

    /// Publish packages and use format APIs without the format's own client
    Pkg(commands::pkg::PkgArgs),

    /// Plugins for AI coding agents: publish, install, update
    #[command(
        after_help = "Examples:\n  ak agent plugins publish ./deploy-tools --repo plugins\n  ak agent plugins install deploy-tools --repo plugins --harness claude,cursor\n  ak agent plugins list --check-updates"
    )]
    Agent {
        #[command(subcommand)]
        command: commands::agent::AgentCommand,
    },

    /// Manage MCP Registry repositories: namespace proofs, a Remote registry's catalog
    /// and approvals, its sync and seed jobs, one version's status and purge, and server
    /// health
    #[command(
        after_help = "Examples:\n  ak mcp pending\n  ak mcp catalog list --repo mcp-official --queue\n  ak mcp catalog approve --repo mcp-official <id> --reason \"Vetted\"\n  ak mcp catalog bulk-approve --repo mcp-official 'io.github.acme/*' --dry-run\n  ak mcp seed start --repo mcp-official io.github.acme/weather@1.2.0 --wait\n  ak mcp sync start --repo mcp-official --wait\n  ak mcp health --repo mcp-local com.acme/weather 1.2.0\n  ak mcp version purge --repo mcp-local com.acme/weather 1.0.0 --yes\n  ak mcp namespace-proof create com.acme --method dns\n\nPublishing servers is mcp-publisher's job: it speaks the registry's /mcp/<repo>/v0.1 API."
    )]
    Mcp {
        #[command(subcommand)]
        command: commands::mcp::McpCommand,
    },

    /// Manage CLI configuration
    #[command(
        after_help = "Examples:\n  ak config list\n  ak config get default_instance\n  ak config set default_instance prod"
    )]
    Config {
        #[command(subcommand)]
        command: commands::config::ConfigCommand,
    },

    /// Manage two-factor authentication (TOTP)
    #[command(
        after_help = "Examples:\n  ak totp setup\n  ak totp enable --code 123456\n  ak totp disable --code 123456\n  ak totp status"
    )]
    Totp {
        #[command(subcommand)]
        command: commands::totp::TotpCommand,
    },

    /// Launch interactive TUI dashboard
    #[command(
        after_help = "Navigation:\n  hjkl/arrows  Move between panels and items\n  Tab          Next panel\n  Enter        Select / drill down\n  i            Toggle detail view\n  /            Search\n  r            Refresh\n  ?            Help\n  q            Quit"
    )]
    Tui,

    /// Generate shell completions
    #[command(
        after_help = "Examples:\n  ak completion bash > ~/.bash_completion.d/ak\n  ak completion zsh > ~/.zfunc/_ak\n  ak completion fish > ~/.config/fish/completions/ak.fish\n  ak completion powershell > ak.ps1"
    )]
    Completion {
        /// Shell to generate completions for
        shell: Shell,
    },

    /// Generate man pages
    #[command(
        after_help = "Examples:\n  ak man-pages ./man\n  sudo cp man/*.1 /usr/local/share/man/man1/"
    )]
    ManPages {
        /// Output directory for man pages
        #[arg(default_value = ".")]
        dir: String,
    },

    /// Manage age-gate (publish-age cooldown) for remote proxy repositories
    #[command(
        after_help = "Examples:\n  ak age-gate get npm-proxy\n  ak age-gate set npm-proxy --min-age-days 7 --enabled\n  ak age-gate reviews --status pending\n  ak age-gate review <review-id>\n  ak age-gate approve <review-id> --reason \"Vetted\"\n  ak age-gate reject <review-id> --reason \"Too new\""
    )]
    AgeGate {
        #[command(subcommand)]
        command: commands::age_gate::AgeGateCommand,
    },
    /// Manage repository email subscriptions (event notifications)
    #[command(
        name = "email-subscriptions",
        visible_alias = "email-subs",
        after_help = "Examples:\n  ak email-subscriptions list my-repo\n  ak email-subs subscribe my-repo --recipients ops@example.com --events artifact.uploaded,scan.completed\n  ak email-subscriptions unsubscribe my-repo <subscription-id>"
    )]
    EmailSubscriptions {
        #[command(subcommand)]
        command: commands::email_subscriptions::EmailSubscriptionsCommand,
    },
    /// Manage repository-scoped access tokens
    #[command(
        after_help = "Examples:\n  ak repo-token list my-repo\n  ak repo-token create my-repo ci-token --scopes read,write\n  ak repo-token show my-repo <token-id>\n  ak repo-token revoke my-repo <token-id>"
    )]
    RepoToken {
        #[command(subcommand)]
        command: commands::repo_token::RepoTokenCommand,
    },
    /// Track and inspect CI build records
    #[command(
        after_help = "Examples:\n  ak builds list\n  ak builds list --status success\n  ak builds show <build-id>\n  ak builds diff <build-a> <build-b>\n  ak builds create nightly --number 42 --vcs-branch main\n  ak builds update <build-id> --status success\n  ak builds add-artifacts <build-id> --artifact app.jar:com/example/app.jar:<sha256>:1024"
    )]
    Builds {
        #[command(subcommand)]
        command: commands::builds::BuildsCommand,
    },
    /// Manage service accounts and their tokens
    #[command(
        after_help = "Examples:\n  ak service-account list\n  ak service-account show <id>\n  ak service-account create ci-bot --description \"CI robot\"\n  ak service-account delete <id>\n  ak service-account token list <id>\n  ak service-account token create <id> deploy --scope read --scope write\n  ak service-account token revoke <id> <token-id>\n  ak service-account preview-selector --selector '{\"formats\":[\"npm\"]}'"
    )]
    ServiceAccount {
        #[command(subcommand)]
        command: commands::service_account::ServiceAccountCommand,
    },

    /// Import artifacts from a legacy registry (Artifactory/Nexus)
    #[command(
        after_help = "Examples:\n  ak import source add legacy https://artifactory.corp --source-type artifactory --username admin --password ***\n  ak import source list\n  ak import source test <connection-id>\n  ak import job create --source <connection-id> --job-type full\n  ak import assess run <job-id>\n  ak import job start <job-id>\n  ak import job status <job-id>\n  ak import job report <job-id>"
    )]
    Import {
        #[command(subcommand)]
        command: commands::import::ImportCommand,
    },

    /// Manage the quarantine hold on artifacts
    #[command(
        after_help = "Examples:\n  ak quarantine status <artifact-id>\n  ak quarantine hold <artifact-id> --reason \"Failed scan\"\n  ak quarantine release <artifact-id>\n  ak quarantine release-proxy <remote-repo> --path <path>\n  ak quarantine reject <artifact-id> --reason \"Malware detected\"\n  ak quarantine purge <artifact-id> --reason \"CVE\""
    )]
    Quarantine {
        #[command(subcommand)]
        command: commands::quarantine::QuarantineCommand,
    },
    /// Curate proxied/staged packages: rules, approvals, and quarantine actions
    #[command(
        after_help = "Examples:\n  ak curation packages --staging-repo <repo> --status pending\n  ak curation package <package-id>\n  ak curation approve <package-id>\n  ak curation block <package-id>\n  ak curation bulk-approve <id> <id> --reason \"Vetted\"\n  ak curation re-evaluate --staging-repo <repo> --default-action block\n  ak curation rules --staging-repo <repo>\n  ak curation create-rule 'lodash*' --action block --reason \"Banned\"\n  ak curation update-rule <rule-id> --disabled\n  ak curation delete-rule <rule-id>\n  ak curation stats --staging-repo <repo>\n  ak curation search <repo> --q left\n  ak curation sync <repo>\n  ak curation version create <repo>\n  ak curation version publish <repo> 1"
    )]
    Curation {
        #[command(subcommand)]
        command: commands::curation::CurationCommand,
    },
    /// Inspect server health, readiness, metrics, and alerting
    #[command(
        after_help = "Examples:\n  ak monitoring health\n  ak monitoring live\n  ak monitoring ready\n  ak monitoring metrics\n  ak monitoring alerts\n  ak monitoring suppress database --until 2026-07-10T00:00:00Z\n  ak monitoring check\n  ak monitoring health-log --limit 50 --service storage"
    )]
    Monitoring {
        #[command(subcommand)]
        command: commands::monitoring::MonitoringCommand,
    },
    /// Discover packages and browse repository trees
    #[command(
        name = "catalog",
        alias = "packages",
        after_help = "Examples:\n  ak catalog list\n  ak catalog list --repo npm-local --pkg-format npm\n  ak catalog show <package-id>\n  ak catalog versions <package-id>\n  ak catalog tree npm-local --path org/pkg\n  ak catalog tree npm-local --path org/pkg/1.0/pkg.tgz --content"
    )]
    Catalog {
        #[command(subcommand)]
        command: commands::packages::PackagesCommand,
    },

    /// Inspect instance configuration
    #[command(after_help = "Examples:\n  ak system config\n  ak system openapi")]
    System {
        #[command(subcommand)]
        command: commands::system::SystemCommand,
    },

    /// Manage projects: groups of repositories with shared members and a storage quota
    #[command(
        after_help = "Examples:\n  ak project list\n  ak project create payments --name Payments --quota-bytes 10737418240\n  ak project update payments --description 'Payments team'\n  ak project members add payments --principal <user-id> --actions read,write\n  ak project delete payments --yes"
    )]
    Project {
        #[command(subcommand)]
        command: commands::project::ProjectCommand,
    },

    /// Manage system-wide maintenance and downtime banners
    #[command(
        after_help = "Examples:\n  ak banner active\n  ak banner create 'Maintenance' --message 'Down at 09:00 UTC' --severity warning --ends-at 2026-12-01T10:00:00Z\n  ak banner update <id> --disable\n  ak banner delete <id> --yes"
    )]
    Banner {
        #[command(subcommand)]
        command: commands::banner::BannerCommand,
    },

    /// Search artifacts: by name, by checksum, what's recent and what's trending
    #[command(
        after_help = "Examples:\n  ak search quick nginx --limit 5\n  ak search checksum <sha256>\n  ak search suggest ngi\n  ak search recent\n  ak search trending --days 30"
    )]
    Search {
        #[command(subcommand)]
        command: commands::search::SearchCommand,
    },

    /// Follow the server's stream of change events
    #[command(after_help = "Examples:\n  ak events tail\n  ak --format json events tail --count 1")]
    Events {
        #[command(subcommand)]
        command: commands::events::EventsCommand,
    },

    /// Export and import repositories as offline bundles, and inspect bundle jobs
    #[command(
        after_help = "Examples:\n  ak bundle format\n  ak bundle validate-manifest manifest.json\n  ak bundle jobs list --direction export --status failed\n  ak bundle jobs items <job-id>"
    )]
    Bundle {
        #[command(subcommand)]
        command: commands::bundle::BundleCommand,
    },

    /// Store lockfiles as environments, and find which ones contain a component
    #[command(
        after_help = "Examples:\n  ak environment ingest my-repo uv.lock --name prod\n  ak environment list my-repo\n  ak environment lookup pkg:pypi/requests@2.31.0\n  ak environment advisories my-repo prod\n  ak environment advisory-transitions --since 2026-01-01T00:00:00Z"
    )]
    Environment {
        #[command(subcommand)]
        command: commands::environment::EnvironmentCommand,
    },

    /// Build container images on the server, and inspect pushed images
    #[command(
        name = "image-build",
        after_help = "Examples:\n  ak image-build settings my-images\n  ak image-build render my-images --base-image python:3.12-slim --pip requests\n  ak image-build create my-images team/app 1.0 --base-image python:3.12-slim --pip requests\n  ak image-build log my-images <build-id>\n  ak image-build inspect my-images team/app 1.0"
    )]
    ImageBuild {
        #[command(subcommand)]
        command: commands::image_build::ImageBuildCommand,
    },

    /// See which publishers and keys this server trusts for attestations
    #[command(after_help = "Examples:\n  ak attestation policy")]
    Attestation {
        #[command(subcommand)]
        command: commands::attestation::AttestationCommand,
    },
}

impl Cli {
    pub async fn execute(self) -> Result<()> {
        apply_color(self.color);

        // --quiet flag overrides --format
        let format = if self.quiet {
            OutputFormat::Quiet
        } else {
            match self.format {
                Some(format) => format,
                // `table` is what a config file holds unless someone changed it, so
                // it can't mean "even on a pipe". Table on a pipe takes --format table.
                None => configured_format()
                    .unwrap_or(OutputFormat::Table)
                    .resolve(false),
            }
        };

        // Record the custom CA path for all HTTP client construction sites
        // (SDK wrappers, raw chunked-upload HTTP, doctor, TUI). The AK_CA_CERT
        // env var is already folded into the flag by clap.
        if let Some(ca_cert) = self.ca_cert {
            crate::transport::set_ca_cert_override(ca_cert);
        }

        let global = GlobalArgs {
            format,
            // An empty AK_INSTANCE, as CI can set, is the same as none.
            instance: self.instance.filter(|instance| !instance.is_empty()),
            no_input: self.no_input,
        };

        match self.command {
            Command::Auth { command } => command.execute(&global).await,
            Command::Instance { command } => command.execute(&global).await,
            Command::Repo { command } => command.execute(&global).await,
            Command::Artifact { command } => command.execute(&global).await,
            Command::Api(args) => commands::api::execute(args, &global).await,
            Command::Pkg(args) => commands::pkg::execute(args, &global).await,
            Command::Agent { command } => command.execute(&global).await,
            Command::Mcp { command } => command.execute(&global).await,
            Command::Registry => {
                crate::registry::print_dump();
                Ok(())
            }
            Command::Setup { options, command } => command.execute(options, &global).await,
            Command::Scan { command } => command.execute(&global).await,
            Command::Doctor => commands::doctor::execute(&global).await,
            Command::Migrate {
                from_instance,
                from_repo,
                to_instance,
                to_repo,
                dry_run,
            } => {
                commands::migrate::execute(
                    &from_instance,
                    &from_repo,
                    to_instance.as_deref(),
                    &to_repo,
                    dry_run,
                    &global,
                )
                .await
            }
            Command::Group { command } => command.execute(&global).await,
            Command::Approval { command } => command.execute(&global).await,
            Command::Promotion { command } => command.execute(&global).await,
            Command::QualityGate { command } => command.execute(&global).await,
            Command::Label { command } => command.execute(&global).await,
            Command::Lifecycle { command } => command.execute(&global).await,
            Command::Sign { command } => command.execute(&global).await,
            Command::Sbom { command } => command.execute(&global).await,
            Command::License { command } => command.execute(&global).await,
            Command::Peer { command } => command.execute(&global).await,
            Command::Sso { command } => command.execute(&global).await,
            Command::SyncPolicy { command } => command.execute(&global).await,
            Command::Webhook { command } => command.execute(&global).await,
            Command::Permission { command } => command.execute(&global).await,
            Command::Profile { command } => command.execute(&global).await,
            Command::Dt { command } => command.execute(&global).await,
            Command::Admin { command } => command.execute(&global).await,
            Command::Analytics { command } => command.execute(&global).await,
            Command::Config { command } => command.execute(&global).await,
            Command::Totp { command } => command.execute(&global).await,
            Command::Tui => commands::tui::execute(&global).await,
            Command::Completion { shell } => commands::completion::execute(shell),
            Command::ManPages { dir } => commands::completion::generate_man_pages(&dir),
            Command::AgeGate { command } => command.execute(&global).await,
            Command::EmailSubscriptions { command } => command.execute(&global).await,
            Command::RepoToken { command } => command.execute(&global).await,
            Command::Builds { command } => command.execute(&global).await,
            Command::ServiceAccount { command } => command.execute(&global).await,
            Command::Import { command } => command.execute(&global).await,
            Command::Quarantine { command } => command.execute(&global).await,
            Command::Curation { command } => command.execute(&global).await,
            Command::Monitoring { command } => command.execute(&global).await,
            Command::Catalog { command } => command.execute(&global).await,
            Command::System { command } => command.execute(&global).await,
            Command::Project { command } => command.execute(&global).await,
            Command::Banner { command } => command.execute(&global).await,
            Command::Search { command } => command.execute(&global).await,
            Command::Events { command } => command.execute(&global).await,
            Command::Bundle { command } => command.execute(&global).await,
            Command::Environment { command } => command.execute(&global).await,
            Command::ImageBuild { command } => command.execute(&global).await,
            Command::Attestation { command } => command.execute(&global).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    fn parse(args: &[&str]) -> std::result::Result<Cli, clap::Error> {
        Cli::try_parse_from(args)
    }

    // ---- Global --ca-cert flag ----

    #[test]
    fn parse_ca_cert_flag() {
        let cli = parse(&["ak", "--ca-cert", "/etc/ssl/corp-ca.pem", "auth", "whoami"]).unwrap();
        assert_eq!(
            cli.ca_cert,
            Some(std::path::PathBuf::from("/etc/ssl/corp-ca.pem"))
        );
    }

    #[test]
    fn parse_ca_cert_flag_is_global() {
        // Global flags may appear after the subcommand.
        let cli = parse(&["ak", "repo", "list", "--ca-cert", "bundle.pem"]).unwrap();
        assert_eq!(cli.ca_cert, Some(std::path::PathBuf::from("bundle.pem")));
    }

    #[test]
    fn parse_ca_cert_defaults_to_none() {
        let _guard = crate::test_utils::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        unsafe { std::env::remove_var("AK_CA_CERT") };
        let cli = parse(&["ak", "auth", "whoami"]).unwrap();
        assert_eq!(cli.ca_cert, None);
    }

    #[test]
    fn parse_ca_cert_from_env() {
        let _guard = crate::test_utils::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        unsafe { std::env::set_var("AK_CA_CERT", "/env/ca.pem") };
        let cli = parse(&["ak", "auth", "whoami"]).unwrap();
        assert_eq!(cli.ca_cert, Some(std::path::PathBuf::from("/env/ca.pem")));

        // Explicit flag wins over the environment variable.
        let cli = parse(&["ak", "--ca-cert", "/flag/ca.pem", "auth", "whoami"]).unwrap();
        assert_eq!(cli.ca_cert, Some(std::path::PathBuf::from("/flag/ca.pem")));
        unsafe { std::env::remove_var("AK_CA_CERT") };
    }

    #[test]
    fn parse_ca_cert_requires_value() {
        assert!(parse(&["ak", "--ca-cert"]).is_err());
    }

    // ---- Basic command parsing ----

    #[test]
    fn parse_email_subscriptions_list() {
        let cli = parse(&["ak", "email-subscriptions", "list", "my-repo"]).unwrap();
        assert!(matches!(cli.command, Command::EmailSubscriptions { .. }));
    }

    #[test]
    fn parse_email_subscriptions_alias() {
        let cli = parse(&[
            "ak",
            "email-subs",
            "subscribe",
            "my-repo",
            "--recipients",
            "ops@example.com",
            "--events",
            "artifact.uploaded",
        ])
        .unwrap();
        assert!(matches!(cli.command, Command::EmailSubscriptions { .. }));
    }

    #[test]
    fn parse_auth_login() {
        let cli = parse(&["ak", "auth", "login"]).unwrap();
        assert!(matches!(cli.command, Command::Auth { .. }));
    }

    #[test]
    fn parse_auth_login_with_url() {
        let cli = parse(&["ak", "auth", "login", "https://example.com"]).unwrap();
        assert!(matches!(cli.command, Command::Auth { .. }));
    }

    #[test]
    fn parse_auth_login_token_flag() {
        let cli = parse(&["ak", "auth", "login", "--token"]).unwrap();
        assert!(matches!(cli.command, Command::Auth { .. }));
    }

    #[test]
    fn parse_auth_logout() {
        let cli = parse(&["ak", "auth", "logout"]).unwrap();
        assert!(matches!(cli.command, Command::Auth { .. }));
    }

    #[test]
    fn parse_auth_whoami() {
        let cli = parse(&["ak", "auth", "whoami"]).unwrap();
        assert!(matches!(cli.command, Command::Auth { .. }));
    }

    #[test]
    fn parse_auth_switch_is_gone() {
        assert!(parse(&["ak", "auth", "switch"]).is_err());
    }

    #[test]
    fn parse_auth_token_create() {
        let cli = parse(&["ak", "auth", "token", "create"]).unwrap();
        assert!(matches!(cli.command, Command::Auth { .. }));
    }

    #[test]
    fn parse_auth_token_list() {
        let cli = parse(&["ak", "auth", "token", "list"]).unwrap();
        assert!(matches!(cli.command, Command::Auth { .. }));
    }

    #[test]
    fn parse_instance_add() {
        let cli = parse(&["ak", "instance", "add", "prod", "https://prod.com"]).unwrap();
        assert!(matches!(cli.command, Command::Instance { .. }));
    }

    #[test]
    fn parse_instance_remove() {
        let cli = parse(&["ak", "instance", "remove", "prod"]).unwrap();
        assert!(matches!(cli.command, Command::Instance { .. }));
    }

    #[test]
    fn parse_instance_list() {
        let cli = parse(&["ak", "instance", "list"]).unwrap();
        assert!(matches!(cli.command, Command::Instance { .. }));
    }

    #[test]
    fn parse_instance_use() {
        let cli = parse(&["ak", "instance", "use", "prod"]).unwrap();
        assert!(matches!(cli.command, Command::Instance { .. }));
    }

    #[test]
    fn parse_instance_info() {
        let cli = parse(&["ak", "instance", "info"]).unwrap();
        assert!(matches!(cli.command, Command::Instance { .. }));
    }

    #[test]
    fn parse_repo_list() {
        let cli = parse(&["ak", "repo", "list"]).unwrap();
        assert!(matches!(cli.command, Command::Repo { .. }));
    }

    #[test]
    fn parse_repo_show() {
        let cli = parse(&["ak", "repo", "show", "my-repo"]).unwrap();
        assert!(matches!(cli.command, Command::Repo { .. }));
    }

    #[test]
    fn parse_repo_create() {
        let cli = parse(&["ak", "repo", "create", "my-repo", "--pkg-format", "npm"]).unwrap();
        assert!(matches!(cli.command, Command::Repo { .. }));
    }

    #[test]
    fn parse_repo_delete() {
        let cli = parse(&["ak", "repo", "delete", "my-repo"]).unwrap();
        assert!(matches!(cli.command, Command::Repo { .. }));
    }

    #[test]
    fn parse_artifact_push() {
        let cli = parse(&["ak", "artifact", "push", "my-repo", "file.tar.gz"]).unwrap();
        assert!(matches!(cli.command, Command::Artifact { .. }));
    }

    #[test]
    fn parse_artifact_pull() {
        let cli = parse(&["ak", "artifact", "pull", "my-repo", "org/pkg/1.0"]).unwrap();
        assert!(matches!(cli.command, Command::Artifact { .. }));
    }

    #[test]
    fn parse_artifact_list() {
        let cli = parse(&["ak", "artifact", "list", "my-repo"]).unwrap();
        assert!(matches!(cli.command, Command::Artifact { .. }));
    }

    #[test]
    fn parse_artifact_search() {
        let cli = parse(&["ak", "artifact", "search", "log4j"]).unwrap();
        assert!(matches!(cli.command, Command::Artifact { .. }));
    }

    #[test]
    fn parse_artifact_copy() {
        let cli = parse(&["ak", "artifact", "copy", "src/path", "dst/path"]).unwrap();
        assert!(matches!(cli.command, Command::Artifact { .. }));
    }

    #[test]
    fn parse_setup_auto() {
        let cli = parse(&["ak", "setup", "auto"]).unwrap();
        assert!(matches!(cli.command, Command::Setup { .. }));
    }

    #[test]
    fn parse_setup_npm() {
        let cli = parse(&["ak", "setup", "npm"]).unwrap();
        assert!(matches!(cli.command, Command::Setup { .. }));
    }

    #[test]
    fn parse_setup_npm_with_repo() {
        let cli = parse(&["ak", "setup", "npm", "--repo", "my-npm"]).unwrap();
        assert!(matches!(cli.command, Command::Setup { .. }));
    }

    #[test]
    fn parse_scan_run() {
        let cli = parse(&["ak", "scan", "run", "my-repo", "artifact/path"]).unwrap();
        assert!(matches!(cli.command, Command::Scan { .. }));
    }

    #[test]
    fn parse_scan_list() {
        let cli = parse(&["ak", "scan", "list"]).unwrap();
        assert!(matches!(cli.command, Command::Scan { .. }));
    }

    #[test]
    fn parse_scan_show() {
        let cli = parse(&["ak", "scan", "show", "scan-id"]).unwrap();
        assert!(matches!(cli.command, Command::Scan { .. }));
    }

    #[test]
    fn parse_doctor() {
        let cli = parse(&["ak", "doctor"]).unwrap();
        assert!(matches!(cli.command, Command::Doctor));
    }

    #[test]
    fn parse_tui() {
        let cli = parse(&["ak", "tui"]).unwrap();
        assert!(matches!(cli.command, Command::Tui));
    }

    #[test]
    fn parse_config_list() {
        let cli = parse(&["ak", "config", "list"]).unwrap();
        assert!(matches!(cli.command, Command::Config { .. }));
    }

    #[test]
    fn parse_config_get() {
        let cli = parse(&["ak", "config", "get", "output_format"]).unwrap();
        assert!(matches!(cli.command, Command::Config { .. }));
    }

    #[test]
    fn parse_config_set() {
        let cli = parse(&["ak", "config", "set", "color", "never"]).unwrap();
        assert!(matches!(cli.command, Command::Config { .. }));
    }

    #[test]
    fn parse_config_path() {
        let cli = parse(&["ak", "config", "path"]).unwrap();
        assert!(matches!(cli.command, Command::Config { .. }));
    }

    #[test]
    fn parse_admin_backup_list() {
        let cli = parse(&["ak", "admin", "backup", "list"]).unwrap();
        assert!(matches!(cli.command, Command::Admin { .. }));
    }

    #[test]
    fn parse_admin_metrics() {
        let cli = parse(&["ak", "admin", "metrics"]).unwrap();
        assert!(matches!(cli.command, Command::Admin { .. }));
    }

    #[test]
    fn parse_admin_users_list() {
        let cli = parse(&["ak", "admin", "users", "list"]).unwrap();
        assert!(matches!(cli.command, Command::Admin { .. }));
    }

    #[test]
    fn parse_admin_users_update() {
        let cli = parse(&[
            "ak",
            "admin",
            "users",
            "update",
            "some-id",
            "--email",
            "alice@new.com",
        ])
        .unwrap();
        assert!(matches!(cli.command, Command::Admin { .. }));
    }

    #[test]
    fn parse_admin_users_reset_password() {
        let cli = parse(&["ak", "admin", "users", "reset-password", "some-id"]).unwrap();
        assert!(matches!(cli.command, Command::Admin { .. }));
    }

    #[test]
    fn parse_admin_plugins_list() {
        let cli = parse(&["ak", "admin", "plugins", "list"]).unwrap();
        assert!(matches!(cli.command, Command::Admin { .. }));
    }

    #[test]
    fn parse_admin_reindex() {
        let cli = parse(&["ak", "admin", "reindex"]).unwrap();
        assert!(matches!(cli.command, Command::Admin { .. }));
    }

    #[test]
    fn parse_admin_stats() {
        let cli = parse(&["ak", "admin", "stats"]).unwrap();
        assert!(matches!(cli.command, Command::Admin { .. }));
    }

    #[test]
    fn parse_admin_settings_show() {
        let cli = parse(&["ak", "admin", "settings", "show"]).unwrap();
        assert!(matches!(cli.command, Command::Admin { .. }));
    }

    #[test]
    fn parse_admin_settings_update() {
        let cli = parse(&[
            "ak",
            "admin",
            "settings",
            "update",
            "--json",
            "{\"retention_days\":30}",
        ])
        .unwrap();
        assert!(matches!(cli.command, Command::Admin { .. }));
    }

    #[test]
    fn parse_admin_telemetry_show() {
        let cli = parse(&["ak", "admin", "telemetry", "show"]).unwrap();
        assert!(matches!(cli.command, Command::Admin { .. }));
    }

    #[test]
    fn parse_admin_telemetry_update() {
        let cli = parse(&[
            "ak",
            "admin",
            "telemetry",
            "update",
            "--enabled",
            "true",
            "--scrub-level",
            "full",
        ])
        .unwrap();
        assert!(matches!(cli.command, Command::Admin { .. }));
    }

    #[test]
    fn parse_admin_telemetry_crashes() {
        let cli = parse(&["ak", "admin", "telemetry", "crashes"]).unwrap();
        assert!(matches!(cli.command, Command::Admin { .. }));
    }

    #[test]
    fn parse_admin_telemetry_crashes_pending() {
        let cli = parse(&["ak", "admin", "telemetry", "crashes", "--pending"]).unwrap();
        assert!(matches!(cli.command, Command::Admin { .. }));
    }

    #[test]
    fn parse_admin_telemetry_submit() {
        let cli = parse(&[
            "ak",
            "admin",
            "telemetry",
            "submit",
            "00000000-0000-0000-0000-000000000001",
        ])
        .unwrap();
        assert!(matches!(cli.command, Command::Admin { .. }));
    }

    #[test]
    fn parse_completion_bash() {
        let cli = parse(&["ak", "completion", "bash"]).unwrap();
        assert!(matches!(cli.command, Command::Completion { .. }));
    }

    #[test]
    fn parse_completion_zsh() {
        let cli = parse(&["ak", "completion", "zsh"]).unwrap();
        assert!(matches!(cli.command, Command::Completion { .. }));
    }

    #[test]
    fn parse_completion_fish() {
        let cli = parse(&["ak", "completion", "fish"]).unwrap();
        assert!(matches!(cli.command, Command::Completion { .. }));
    }

    #[test]
    fn parse_man_pages() {
        let cli = parse(&["ak", "man-pages", "/tmp/man"]).unwrap();
        assert!(matches!(cli.command, Command::ManPages { .. }));
    }

    #[test]
    fn parse_migrate() {
        let cli = parse(&[
            "ak",
            "migrate",
            "--from-instance",
            "staging",
            "--from-repo",
            "libs",
            "--to-repo",
            "libs-prod",
        ])
        .unwrap();
        assert!(matches!(cli.command, Command::Migrate { .. }));
    }

    // ---- Global flags ----

    #[test]
    fn parse_format_json() {
        let cli = parse(&["ak", "--format", "json", "doctor"]).unwrap();
        assert!(matches!(cli.format, Some(OutputFormat::Json)));
    }

    #[test]
    fn parse_format_yaml() {
        let cli = parse(&["ak", "--format", "yaml", "doctor"]).unwrap();
        assert!(matches!(cli.format, Some(OutputFormat::Yaml)));
    }

    #[test]
    fn parse_format_quiet() {
        let cli = parse(&["ak", "--format", "quiet", "doctor"]).unwrap();
        assert!(matches!(cli.format, Some(OutputFormat::Quiet)));
    }

    #[test]
    fn parse_quiet_flag() {
        let cli = parse(&["ak", "-q", "doctor"]).unwrap();
        assert!(cli.quiet);
    }

    #[test]
    fn parse_instance_flag() {
        let cli = parse(&["ak", "--instance", "prod", "doctor"]).unwrap();
        assert_eq!(cli.instance, Some("prod".into()));
    }

    #[test]
    fn no_input_values() {
        for on in ["1", "true", "TRUE", "yes", "on"] {
            assert_eq!(parse_no_input(on), Ok(true), "{on}");
        }
        for off in ["0", "false", "no", "off", "", " "] {
            assert_eq!(parse_no_input(off), Ok(false), "{off}");
        }
        assert!(parse_no_input("maybe").is_err());
    }

    /// `-y` wherever `--yes` is, including on a command added later.
    #[test]
    fn every_yes_has_its_short_flag() {
        fn walk(command: &clap::Command, path: &str, missing: &mut Vec<String>) {
            for arg in command.get_arguments() {
                if arg.get_long() == Some("yes") && arg.get_short() != Some('y') {
                    missing.push(path.to_string());
                }
            }
            for sub in command.get_subcommands() {
                walk(sub, &format!("{path} {}", sub.get_name()), missing);
            }
        }
        let mut missing = Vec::new();
        walk(
            &<Cli as clap::CommandFactory>::command(),
            "ak",
            &mut missing,
        );
        assert!(missing.is_empty(), "no -y on: {missing:?}");
    }

    #[test]
    fn parse_no_input_flag() {
        let cli = parse(&["ak", "--no-input", "doctor"]).unwrap();
        assert!(cli.no_input);
    }

    #[test]
    fn parse_color_never() {
        let cli = parse(&["ak", "--color", "never", "doctor"]).unwrap();
        assert!(matches!(cli.color, Some(ColorMode::Never)));
    }

    #[test]
    fn parse_color_always() {
        let cli = parse(&["ak", "--color", "always", "doctor"]).unwrap();
        assert!(matches!(cli.color, Some(ColorMode::Always)));
    }

    // ---- Group command parsing ----

    #[test]
    fn parse_group_list() {
        let cli = parse(&["ak", "group", "list"]).unwrap();
        assert!(matches!(cli.command, Command::Group { .. }));
    }

    #[test]
    fn parse_group_show() {
        let cli = parse(&["ak", "group", "show", "some-id"]).unwrap();
        assert!(matches!(cli.command, Command::Group { .. }));
    }

    #[test]
    fn parse_group_create() {
        let cli = parse(&["ak", "group", "create", "dev-team"]).unwrap();
        assert!(matches!(cli.command, Command::Group { .. }));
    }

    #[test]
    fn parse_group_delete() {
        let cli = parse(&["ak", "group", "delete", "some-id"]).unwrap();
        assert!(matches!(cli.command, Command::Group { .. }));
    }

    #[test]
    fn parse_group_add_member() {
        let cli = parse(&["ak", "group", "add-member", "group-id", "user-id"]).unwrap();
        assert!(matches!(cli.command, Command::Group { .. }));
    }

    #[test]
    fn parse_group_remove_member() {
        let cli = parse(&["ak", "group", "remove-member", "group-id", "user-id"]).unwrap();
        assert!(matches!(cli.command, Command::Group { .. }));
    }

    // ---- Label command parsing ----

    #[test]
    fn parse_label_repo_list() {
        let cli = parse(&["ak", "label", "repo", "list", "my-repo"]).unwrap();
        assert!(matches!(cli.command, Command::Label { .. }));
    }

    #[test]
    fn parse_label_repo_add() {
        let cli = parse(&["ak", "label", "repo", "add", "my-repo", "env=prod"]).unwrap();
        assert!(matches!(cli.command, Command::Label { .. }));
    }

    #[test]
    fn parse_label_repo_remove() {
        let cli = parse(&["ak", "label", "repo", "remove", "my-repo", "env"]).unwrap();
        assert!(matches!(cli.command, Command::Label { .. }));
    }

    #[test]
    fn parse_label_artifact_list() {
        let cli = parse(&["ak", "label", "artifact", "list", "abc-123"]).unwrap();
        assert!(matches!(cli.command, Command::Label { .. }));
    }

    #[test]
    fn parse_label_artifact_add() {
        let cli = parse(&["ak", "label", "artifact", "add", "abc-123", "env=prod"]).unwrap();
        assert!(matches!(cli.command, Command::Label { .. }));
    }

    #[test]
    fn parse_label_artifact_set() {
        let cli = parse(&[
            "ak",
            "label",
            "artifact",
            "set",
            "abc-123",
            "env=prod",
            "team=platform",
        ])
        .unwrap();
        assert!(matches!(cli.command, Command::Label { .. }));
    }

    #[test]
    fn parse_label_artifact_remove() {
        let cli = parse(&["ak", "label", "artifact", "remove", "abc-123", "env"]).unwrap();
        assert!(matches!(cli.command, Command::Label { .. }));
    }

    // ---- Lifecycle command parsing ----

    #[test]
    fn parse_lifecycle_list() {
        let cli = parse(&["ak", "lifecycle", "list"]).unwrap();
        assert!(matches!(cli.command, Command::Lifecycle { .. }));
    }

    #[test]
    fn parse_lifecycle_show() {
        let cli = parse(&["ak", "lifecycle", "show", "policy-id"]).unwrap();
        assert!(matches!(cli.command, Command::Lifecycle { .. }));
    }

    #[test]
    fn parse_lifecycle_create() {
        let cli = parse(&[
            "ak",
            "lifecycle",
            "create",
            "my-policy",
            "--policy-type",
            "max_age_days",
            "--config",
            "{\"days\": 30}",
        ])
        .unwrap();
        assert!(matches!(cli.command, Command::Lifecycle { .. }));
    }

    #[test]
    fn parse_lifecycle_delete() {
        let cli = parse(&["ak", "lifecycle", "delete", "policy-id"]).unwrap();
        assert!(matches!(cli.command, Command::Lifecycle { .. }));
    }

    #[test]
    fn parse_lifecycle_preview() {
        let cli = parse(&["ak", "lifecycle", "preview", "policy-id"]).unwrap();
        assert!(matches!(cli.command, Command::Lifecycle { .. }));
    }

    #[test]
    fn parse_lifecycle_execute() {
        let cli = parse(&["ak", "lifecycle", "execute", "policy-id"]).unwrap();
        assert!(matches!(cli.command, Command::Lifecycle { .. }));
    }

    // ---- Quality gate command parsing ----

    #[test]
    fn parse_quality_gate_list() {
        let cli = parse(&["ak", "quality-gate", "list"]).unwrap();
        assert!(matches!(cli.command, Command::QualityGate { .. }));
    }

    #[test]
    fn parse_quality_gate_show() {
        let cli = parse(&["ak", "quality-gate", "show", "gate-id"]).unwrap();
        assert!(matches!(cli.command, Command::QualityGate { .. }));
    }

    #[test]
    fn parse_quality_gate_create() {
        let cli = parse(&[
            "ak",
            "quality-gate",
            "create",
            "strict",
            "--max-critical",
            "0",
            "--action",
            "block",
        ])
        .unwrap();
        assert!(matches!(cli.command, Command::QualityGate { .. }));
    }

    #[test]
    fn parse_quality_gate_update() {
        let cli = parse(&[
            "ak",
            "quality-gate",
            "update",
            "gate-id",
            "--max-critical",
            "1",
        ])
        .unwrap();
        assert!(matches!(cli.command, Command::QualityGate { .. }));
    }

    #[test]
    fn parse_quality_gate_delete() {
        let cli = parse(&["ak", "quality-gate", "delete", "gate-id"]).unwrap();
        assert!(matches!(cli.command, Command::QualityGate { .. }));
    }

    #[test]
    fn parse_quality_gate_check() {
        let cli = parse(&["ak", "quality-gate", "check", "artifact-id"]).unwrap();
        assert!(matches!(cli.command, Command::QualityGate { .. }));
    }

    // ---- Approval command parsing ----

    #[test]
    fn parse_approval_list() {
        let cli = parse(&["ak", "approval", "list"]).unwrap();
        assert!(matches!(cli.command, Command::Approval { .. }));
    }

    #[test]
    fn parse_approval_show() {
        let cli = parse(&["ak", "approval", "show", "some-id"]).unwrap();
        assert!(matches!(cli.command, Command::Approval { .. }));
    }

    #[test]
    fn parse_approval_approve() {
        let cli = parse(&["ak", "approval", "approve", "some-id", "--comment", "LGTM"]).unwrap();
        assert!(matches!(cli.command, Command::Approval { .. }));
    }

    #[test]
    fn parse_approval_reject() {
        let cli = parse(&["ak", "approval", "reject", "some-id"]).unwrap();
        assert!(matches!(cli.command, Command::Approval { .. }));
    }

    // ---- Promotion command parsing ----

    #[test]
    fn parse_promotion_promote() {
        let cli = parse(&[
            "ak",
            "promotion",
            "promote",
            "artifact-id",
            "--from",
            "staging",
            "--to",
            "prod",
        ])
        .unwrap();
        assert!(matches!(cli.command, Command::Promotion { .. }));
    }

    #[test]
    fn parse_promotion_rule_list() {
        let cli = parse(&["ak", "promotion", "rule", "list"]).unwrap();
        assert!(matches!(cli.command, Command::Promotion { .. }));
    }

    #[test]
    fn parse_promotion_rule_create() {
        let cli = parse(&[
            "ak",
            "promotion",
            "rule",
            "create",
            "my-rule",
            "--from",
            "src-id",
            "--to",
            "dst-id",
        ])
        .unwrap();
        assert!(matches!(cli.command, Command::Promotion { .. }));
    }

    #[test]
    fn parse_promotion_rule_delete() {
        let cli = parse(&["ak", "promotion", "rule", "delete", "rule-id"]).unwrap();
        assert!(matches!(cli.command, Command::Promotion { .. }));
    }

    #[test]
    fn parse_promotion_history() {
        let cli = parse(&["ak", "promotion", "history", "--repo", "my-repo"]).unwrap();
        assert!(matches!(cli.command, Command::Promotion { .. }));
    }

    // ---- Permission command parsing ----

    #[test]
    fn parse_permission_list() {
        let cli = parse(&["ak", "permission", "list"]).unwrap();
        assert!(matches!(cli.command, Command::Permission { .. }));
    }

    #[test]
    fn parse_permission_create() {
        let cli = parse(&[
            "ak",
            "permission",
            "create",
            "--principal",
            "00000000-0000-0000-0000-000000000001",
            "--principal-type",
            "user",
            "--target",
            "00000000-0000-0000-0000-000000000002",
            "--target-type",
            "repository",
            "--actions",
            "read,write",
        ])
        .unwrap();
        assert!(matches!(cli.command, Command::Permission { .. }));
    }

    #[test]
    fn parse_permission_delete() {
        let cli = parse(&["ak", "permission", "delete", "some-id"]).unwrap();
        assert!(matches!(cli.command, Command::Permission { .. }));
    }

    // ---- Profile command parsing ----

    #[test]
    fn parse_profile_show() {
        let cli = parse(&["ak", "profile", "show"]).unwrap();
        assert!(matches!(cli.command, Command::Profile { .. }));
    }

    #[test]
    fn parse_profile_update() {
        let cli = parse(&["ak", "profile", "update", "--display-name", "Alice Smith"]).unwrap();
        assert!(matches!(cli.command, Command::Profile { .. }));
    }

    #[test]
    fn parse_profile_update_email() {
        let cli = parse(&["ak", "profile", "update", "--email", "alice@example.com"]).unwrap();
        assert!(matches!(cli.command, Command::Profile { .. }));
    }

    #[test]
    fn parse_profile_change_password() {
        let cli = parse(&["ak", "profile", "change-password"]).unwrap();
        assert!(matches!(cli.command, Command::Profile { .. }));
    }

    #[test]
    fn parse_profile_tokens_list() {
        let cli = parse(&["ak", "profile", "tokens", "list"]).unwrap();
        assert!(matches!(cli.command, Command::Profile { .. }));
    }

    #[test]
    fn parse_profile_tokens_create() {
        let cli = parse(&[
            "ak",
            "profile",
            "tokens",
            "create",
            "ci-token",
            "--scopes",
            "read,write",
        ])
        .unwrap();
        assert!(matches!(cli.command, Command::Profile { .. }));
    }

    #[test]
    fn parse_profile_tokens_create_with_expiry() {
        let cli = parse(&[
            "ak",
            "profile",
            "tokens",
            "create",
            "deploy-token",
            "--scopes",
            "read",
            "--expires-in-days",
            "90",
        ])
        .unwrap();
        assert!(matches!(cli.command, Command::Profile { .. }));
    }

    #[test]
    fn parse_profile_tokens_revoke() {
        let cli = parse(&["ak", "profile", "tokens", "revoke", "some-id"]).unwrap();
        assert!(matches!(cli.command, Command::Profile { .. }));
    }

    // ---- Sign command parsing ----

    #[test]
    fn parse_sign_key_list() {
        parse(&["ak", "sign", "key", "list"]).unwrap();
    }

    #[test]
    fn parse_sign_key_list_with_repo() {
        parse(&[
            "ak",
            "sign",
            "key",
            "list",
            "--repo",
            "00000000-0000-0000-0000-000000000000",
        ])
        .unwrap();
    }

    #[test]
    fn parse_sign_key_create() {
        parse(&[
            "ak",
            "sign",
            "key",
            "create",
            "my-key",
            "--algorithm",
            "ed25519",
            "--type",
            "signing",
            "--repo",
            "00000000-0000-0000-0000-000000000000",
        ])
        .unwrap();
    }

    #[test]
    fn parse_sign_key_show() {
        parse(&[
            "ak",
            "sign",
            "key",
            "show",
            "00000000-0000-0000-0000-000000000000",
        ])
        .unwrap();
    }

    #[test]
    fn parse_sign_key_delete() {
        parse(&[
            "ak",
            "sign",
            "key",
            "delete",
            "00000000-0000-0000-0000-000000000000",
            "--yes",
        ])
        .unwrap();
    }

    #[test]
    fn parse_sign_key_revoke() {
        parse(&[
            "ak",
            "sign",
            "key",
            "revoke",
            "00000000-0000-0000-0000-000000000000",
        ])
        .unwrap();
    }

    #[test]
    fn parse_sign_key_rotate() {
        parse(&[
            "ak",
            "sign",
            "key",
            "rotate",
            "00000000-0000-0000-0000-000000000000",
        ])
        .unwrap();
    }

    #[test]
    fn parse_sign_key_export() {
        parse(&[
            "ak",
            "sign",
            "key",
            "export",
            "00000000-0000-0000-0000-000000000000",
        ])
        .unwrap();
    }

    #[test]
    fn parse_sign_config_show() {
        parse(&[
            "ak",
            "sign",
            "config",
            "show",
            "00000000-0000-0000-0000-000000000000",
        ])
        .unwrap();
    }

    #[test]
    fn parse_sign_config_update() {
        parse(&[
            "ak",
            "sign",
            "config",
            "update",
            "00000000-0000-0000-0000-000000000000",
            "--require-signatures",
        ])
        .unwrap();
    }

    #[test]
    fn parse_sign_config_export_key() {
        parse(&[
            "ak",
            "sign",
            "config",
            "export-key",
            "00000000-0000-0000-0000-000000000000",
        ])
        .unwrap();
    }

    // ---- SBOM command parsing ----

    #[test]
    fn parse_sbom_generate() {
        let cli = parse(&[
            "ak",
            "sbom",
            "generate",
            "00000000-0000-0000-0000-000000000001",
        ])
        .unwrap();
        assert!(matches!(cli.command, Command::Sbom { .. }));
    }

    #[test]
    fn parse_sbom_generate_with_options() {
        parse(&[
            "ak",
            "sbom",
            "generate",
            "00000000-0000-0000-0000-000000000001",
            "--sbom-format",
            "spdx",
            "--force",
        ])
        .unwrap();
    }

    #[test]
    fn parse_sbom_show() {
        let cli = parse(&["ak", "sbom", "show", "00000000-0000-0000-0000-000000000001"]).unwrap();
        assert!(matches!(cli.command, Command::Sbom { .. }));
    }

    #[test]
    fn parse_sbom_list() {
        let cli = parse(&["ak", "sbom", "list"]).unwrap();
        assert!(matches!(cli.command, Command::Sbom { .. }));
    }

    #[test]
    fn parse_sbom_list_with_filters() {
        parse(&[
            "ak",
            "sbom",
            "list",
            "--repo",
            "00000000-0000-0000-0000-000000000001",
            "--sbom-format",
            "cyclonedx",
        ])
        .unwrap();
    }

    #[test]
    fn parse_sbom_get() {
        let cli = parse(&["ak", "sbom", "get", "00000000-0000-0000-0000-000000000001"]).unwrap();
        assert!(matches!(cli.command, Command::Sbom { .. }));
    }

    #[test]
    fn parse_sbom_delete() {
        parse(&[
            "ak",
            "sbom",
            "delete",
            "00000000-0000-0000-0000-000000000001",
            "--yes",
        ])
        .unwrap();
    }

    #[test]
    fn parse_sbom_components() {
        parse(&[
            "ak",
            "sbom",
            "components",
            "00000000-0000-0000-0000-000000000001",
        ])
        .unwrap();
    }

    #[test]
    fn parse_sbom_export() {
        parse(&[
            "ak",
            "sbom",
            "export",
            "00000000-0000-0000-0000-000000000001",
            "--output",
            "/tmp/sbom.json",
            "--target-format",
            "cyclonedx",
        ])
        .unwrap();
    }

    #[test]
    fn parse_sbom_cve_history() {
        parse(&[
            "ak",
            "sbom",
            "cve",
            "history",
            "00000000-0000-0000-0000-000000000001",
        ])
        .unwrap();
    }

    #[test]
    fn parse_sbom_cve_trends() {
        parse(&["ak", "sbom", "cve", "trends", "--days", "60"]).unwrap();
    }

    #[test]
    fn parse_sbom_cve_update_status() {
        parse(&[
            "ak",
            "sbom",
            "cve",
            "update-status",
            "00000000-0000-0000-0000-000000000001",
            "--status",
            "acknowledged",
            "--reason",
            "Not exploitable in our config",
        ])
        .unwrap();
    }

    // ---- License command parsing ----

    #[test]
    fn parse_license_policy_list() {
        let cli = parse(&["ak", "license", "policy", "list"]).unwrap();
        assert!(matches!(cli.command, Command::License { .. }));
    }

    #[test]
    fn parse_license_policy_show() {
        let cli = parse(&["ak", "license", "policy", "show", "some-id"]).unwrap();
        assert!(matches!(cli.command, Command::License { .. }));
    }

    #[test]
    fn parse_license_policy_create() {
        let cli = parse(&[
            "ak",
            "license",
            "policy",
            "create",
            "strict",
            "--allowed",
            "MIT,Apache-2.0",
        ])
        .unwrap();
        assert!(matches!(cli.command, Command::License { .. }));
    }

    #[test]
    fn parse_license_policy_create_with_denied() {
        let cli = parse(&[
            "ak",
            "license",
            "policy",
            "create",
            "restrictive",
            "--allowed",
            "MIT",
            "--denied",
            "GPL-3.0,AGPL-3.0",
            "--allow-unknown",
            "--action",
            "block",
        ])
        .unwrap();
        assert!(matches!(cli.command, Command::License { .. }));
    }

    #[test]
    fn parse_license_policy_delete() {
        let cli = parse(&["ak", "license", "policy", "delete", "some-id", "--yes"]).unwrap();
        assert!(matches!(cli.command, Command::License { .. }));
    }

    #[test]
    fn parse_license_check() {
        let cli = parse(&["ak", "license", "check", "--licenses", "MIT,GPL-3.0"]).unwrap();
        assert!(matches!(cli.command, Command::License { .. }));
    }

    // ---- Error cases ----

    #[test]
    fn parse_no_command_fails() {
        assert!(parse(&["ak"]).is_err());
    }

    #[test]
    fn parse_unknown_command_fails() {
        assert!(parse(&["ak", "unknown-command"]).is_err());
    }

    #[test]
    fn parse_invalid_format_fails() {
        assert!(parse(&["ak", "--format", "xml", "doctor"]).is_err());
    }

    #[test]
    fn parse_missing_required_arg_fails() {
        // instance add requires name and url
        assert!(parse(&["ak", "instance", "add"]).is_err());
        assert!(parse(&["ak", "instance", "add", "name"]).is_err());
    }

    #[test]
    fn parse_repo_create_requires_format() {
        assert!(parse(&["ak", "repo", "create", "key"]).is_err());
    }

    // ---- Global args extraction ----

    #[test]
    fn default_format_is_table() {
        let cli = parse(&["ak", "doctor"]).unwrap();
        assert!(cli.format.is_none());
    }

    #[test]
    fn default_no_input_is_false() {
        let cli = parse(&["ak", "doctor"]).unwrap();
        assert!(!cli.no_input);
    }

    #[test]
    fn default_quiet_is_false() {
        let cli = parse(&["ak", "doctor"]).unwrap();
        assert!(!cli.quiet);
    }

    #[test]
    fn default_instance_is_none() {
        let cli = parse(&["ak", "doctor"]).unwrap();
        assert!(cli.instance.is_none());
    }

    #[test]
    fn default_color_is_auto() {
        let cli = parse(&["ak", "doctor"]).unwrap();
        assert!(cli.color.is_none());
    }

    // ---- DT (Dependency-Track) command parsing ----

    #[test]
    fn parse_dt_status() {
        let cli = parse(&["ak", "dt", "status"]).unwrap();
        assert!(matches!(cli.command, Command::Dt { .. }));
    }

    #[test]
    fn parse_dt_alias_dependency_track() {
        let cli = parse(&["ak", "dependency-track", "status"]).unwrap();
        assert!(matches!(cli.command, Command::Dt { .. }));
    }

    #[test]
    fn parse_dt_project_list() {
        let cli = parse(&["ak", "dt", "project", "list"]).unwrap();
        assert!(matches!(cli.command, Command::Dt { .. }));
    }

    #[test]
    fn parse_dt_project_show() {
        let cli = parse(&["ak", "dt", "project", "show", "some-uuid"]).unwrap();
        assert!(matches!(cli.command, Command::Dt { .. }));
    }

    #[test]
    fn parse_dt_project_components() {
        let cli = parse(&["ak", "dt", "project", "components", "some-uuid"]).unwrap();
        assert!(matches!(cli.command, Command::Dt { .. }));
    }

    #[test]
    fn parse_dt_project_findings() {
        let cli = parse(&["ak", "dt", "project", "findings", "some-uuid"]).unwrap();
        assert!(matches!(cli.command, Command::Dt { .. }));
    }

    #[test]
    fn parse_dt_project_findings_with_severity() {
        let cli = parse(&[
            "ak",
            "dt",
            "project",
            "findings",
            "some-uuid",
            "--severity",
            "HIGH",
        ])
        .unwrap();
        assert!(matches!(cli.command, Command::Dt { .. }));
    }

    #[test]
    fn parse_dt_project_violations() {
        let cli = parse(&["ak", "dt", "project", "violations", "some-uuid"]).unwrap();
        assert!(matches!(cli.command, Command::Dt { .. }));
    }

    #[test]
    fn parse_dt_project_metrics() {
        let cli = parse(&["ak", "dt", "project", "metrics", "some-uuid"]).unwrap();
        assert!(matches!(cli.command, Command::Dt { .. }));
    }

    #[test]
    fn parse_dt_project_metrics_history() {
        let cli = parse(&[
            "ak",
            "dt",
            "project",
            "metrics-history",
            "some-uuid",
            "--days",
            "90",
        ])
        .unwrap();
        assert!(matches!(cli.command, Command::Dt { .. }));
    }

    #[test]
    fn parse_dt_metrics() {
        let cli = parse(&["ak", "dt", "metrics"]).unwrap();
        assert!(matches!(cli.command, Command::Dt { .. }));
    }

    #[test]
    fn parse_dt_policies() {
        let cli = parse(&["ak", "dt", "policies"]).unwrap();
        assert!(matches!(cli.command, Command::Dt { .. }));
    }

    #[test]
    fn parse_dt_analyze() {
        let cli = parse(&[
            "ak",
            "dt",
            "analyze",
            "--project",
            "proj-uuid",
            "--vulnerability",
            "vuln-uuid",
            "--component",
            "comp-uuid",
            "--state",
            "NOT_AFFECTED",
        ])
        .unwrap();
        assert!(matches!(cli.command, Command::Dt { .. }));
    }

    #[test]
    fn parse_dt_analyze_with_optional_flags() {
        let cli = parse(&[
            "ak",
            "dt",
            "analyze",
            "--project",
            "proj-uuid",
            "--vulnerability",
            "vuln-uuid",
            "--component",
            "comp-uuid",
            "--state",
            "FALSE_POSITIVE",
            "--justification",
            "Not applicable",
            "--details",
            "This is a test env",
            "--suppressed",
            "true",
        ])
        .unwrap();
        assert!(matches!(cli.command, Command::Dt { .. }));
    }

    // ---- Enhanced scan command parsing ----

    #[test]
    fn parse_scan_dashboard() {
        parse(&["ak", "scan", "dashboard"]).unwrap();
    }

    #[test]
    fn parse_scan_scores() {
        parse(&["ak", "scan", "scores"]).unwrap();
    }

    #[test]
    fn parse_scan_config_list() {
        parse(&["ak", "scan", "config", "list"]).unwrap();
    }

    #[test]
    fn parse_scan_finding_ack() {
        parse(&[
            "ak",
            "scan",
            "finding",
            "ack",
            "some-id",
            "--reason",
            "False positive",
        ])
        .unwrap();
    }

    #[test]
    fn parse_scan_finding_revoke() {
        parse(&["ak", "scan", "finding", "revoke", "some-id"]).unwrap();
    }

    #[test]
    fn parse_scan_policy_list() {
        parse(&["ak", "scan", "policy", "list"]).unwrap();
    }

    #[test]
    fn parse_scan_policy_create() {
        parse(&[
            "ak",
            "scan",
            "policy",
            "create",
            "strict",
            "--max-severity",
            "HIGH",
            "--block-on-fail",
        ])
        .unwrap();
    }

    #[test]
    fn parse_scan_policy_delete() {
        parse(&["ak", "scan", "policy", "delete", "some-id", "--yes"]).unwrap();
    }

    #[test]
    fn parse_scan_security_show() {
        parse(&["ak", "scan", "security", "show", "my-repo"]).unwrap();
    }

    #[test]
    fn parse_scan_security_update() {
        parse(&[
            "ak",
            "scan",
            "security",
            "update",
            "my-repo",
            "--scanning-enabled",
        ])
        .unwrap();
    }

    // ---- Peer command parsing ----

    #[test]
    fn parse_peer_list() {
        let cli = parse(&["ak", "peer", "list"]).unwrap();
        assert!(matches!(cli.command, Command::Peer { .. }));
    }

    #[test]
    fn parse_peer_list_with_filters() {
        let cli = parse(&[
            "ak", "peer", "list", "--status", "online", "--region", "us-east",
        ])
        .unwrap();
        assert!(matches!(cli.command, Command::Peer { .. }));
    }

    #[test]
    fn parse_peer_show() {
        let cli = parse(&["ak", "peer", "show", "some-id"]).unwrap();
        assert!(matches!(cli.command, Command::Peer { .. }));
    }

    #[test]
    fn parse_peer_register() {
        let cli = parse(&[
            "ak",
            "peer",
            "register",
            "edge-1",
            "--url",
            "https://edge.example.com",
            "--api-key",
            "secret123",
        ])
        .unwrap();
        assert!(matches!(cli.command, Command::Peer { .. }));
    }

    #[test]
    fn parse_peer_register_with_region() {
        let cli = parse(&[
            "ak",
            "peer",
            "register",
            "edge-1",
            "--url",
            "https://edge.example.com",
            "--api-key",
            "secret123",
            "--region",
            "eu-west",
        ])
        .unwrap();
        assert!(matches!(cli.command, Command::Peer { .. }));
    }

    #[test]
    fn parse_peer_unregister() {
        let cli = parse(&["ak", "peer", "unregister", "some-id"]).unwrap();
        assert!(matches!(cli.command, Command::Peer { .. }));
    }

    #[test]
    fn parse_peer_unregister_with_yes() {
        let cli = parse(&["ak", "peer", "unregister", "some-id", "--yes"]).unwrap();
        assert!(matches!(cli.command, Command::Peer { .. }));
    }

    #[test]
    fn parse_peer_test() {
        let cli = parse(&["ak", "peer", "test", "some-id"]).unwrap();
        assert!(matches!(cli.command, Command::Peer { .. }));
    }

    #[test]
    fn parse_peer_sync() {
        let cli = parse(&["ak", "peer", "sync", "some-id"]).unwrap();
        assert!(matches!(cli.command, Command::Peer { .. }));
    }

    #[test]
    fn parse_peer_tasks() {
        let cli = parse(&["ak", "peer", "tasks", "some-id"]).unwrap();
        assert!(matches!(cli.command, Command::Peer { .. }));
    }

    #[test]
    fn parse_peer_tasks_with_status() {
        let cli = parse(&["ak", "peer", "tasks", "some-id", "--status", "pending"]).unwrap();
        assert!(matches!(cli.command, Command::Peer { .. }));
    }

    // ---- Webhook command parsing ----

    #[test]
    fn parse_webhook_list() {
        let cli = parse(&["ak", "webhook", "list"]).unwrap();
        assert!(matches!(cli.command, Command::Webhook { .. }));
    }

    #[test]
    fn parse_webhook_list_with_filters() {
        let cli = parse(&[
            "ak",
            "webhook",
            "list",
            "--repo",
            "some-uuid",
            "--enabled",
            "true",
        ])
        .unwrap();
        assert!(matches!(cli.command, Command::Webhook { .. }));
    }

    #[test]
    fn parse_webhook_show() {
        let cli = parse(&["ak", "webhook", "show", "some-id"]).unwrap();
        assert!(matches!(cli.command, Command::Webhook { .. }));
    }

    #[test]
    fn parse_webhook_create() {
        let cli = parse(&[
            "ak",
            "webhook",
            "create",
            "deploy-hook",
            "--url",
            "https://ci.example.com/hook",
            "--events",
            "artifact.pushed,artifact.promoted",
        ])
        .unwrap();
        assert!(matches!(cli.command, Command::Webhook { .. }));
    }

    #[test]
    fn parse_webhook_create_with_secret() {
        let cli = parse(&[
            "ak",
            "webhook",
            "create",
            "secure-hook",
            "--url",
            "https://ci.example.com/hook",
            "--events",
            "artifact.pushed",
            "--secret",
            "mysecret",
            "--repo",
            "some-uuid",
        ])
        .unwrap();
        assert!(matches!(cli.command, Command::Webhook { .. }));
    }

    #[test]
    fn parse_webhook_delete() {
        let cli = parse(&["ak", "webhook", "delete", "some-id"]).unwrap();
        assert!(matches!(cli.command, Command::Webhook { .. }));
    }

    #[test]
    fn parse_webhook_delete_with_yes() {
        let cli = parse(&["ak", "webhook", "delete", "some-id", "--yes"]).unwrap();
        assert!(matches!(cli.command, Command::Webhook { .. }));
    }

    #[test]
    fn parse_webhook_test() {
        let cli = parse(&["ak", "webhook", "test", "some-id"]).unwrap();
        assert!(matches!(cli.command, Command::Webhook { .. }));
    }

    #[test]
    fn parse_webhook_enable() {
        let cli = parse(&["ak", "webhook", "enable", "some-id"]).unwrap();
        assert!(matches!(cli.command, Command::Webhook { .. }));
    }

    #[test]
    fn parse_webhook_disable() {
        let cli = parse(&["ak", "webhook", "disable", "some-id"]).unwrap();
        assert!(matches!(cli.command, Command::Webhook { .. }));
    }

    #[test]
    fn parse_webhook_deliveries() {
        let cli = parse(&["ak", "webhook", "deliveries", "some-id"]).unwrap();
        assert!(matches!(cli.command, Command::Webhook { .. }));
    }

    #[test]
    fn parse_webhook_deliveries_with_status() {
        let cli = parse(&[
            "ak",
            "webhook",
            "deliveries",
            "some-id",
            "--status",
            "failed",
        ])
        .unwrap();
        assert!(matches!(cli.command, Command::Webhook { .. }));
    }

    #[test]
    fn parse_webhook_redeliver() {
        let cli = parse(&["ak", "webhook", "redeliver", "wh-id", "delivery-id"]).unwrap();
        assert!(matches!(cli.command, Command::Webhook { .. }));
    }

    // ---- SSO command parsing ----

    #[test]
    fn parse_sso_list() {
        let cli = parse(&["ak", "sso", "list"]).unwrap();
        assert!(matches!(cli.command, Command::Sso { .. }));
    }

    #[test]
    fn parse_sso_show() {
        let cli = parse(&["ak", "sso", "show", "some-id", "--type", "ldap"]).unwrap();
        assert!(matches!(cli.command, Command::Sso { .. }));
    }

    #[test]
    fn parse_sso_show_oidc() {
        let cli = parse(&["ak", "sso", "show", "some-id", "--type", "oidc"]).unwrap();
        assert!(matches!(cli.command, Command::Sso { .. }));
    }

    #[test]
    fn parse_sso_show_saml() {
        let cli = parse(&["ak", "sso", "show", "some-id", "--type", "saml"]).unwrap();
        assert!(matches!(cli.command, Command::Sso { .. }));
    }

    #[test]
    fn parse_sso_show_invalid_type() {
        assert!(parse(&["ak", "sso", "show", "some-id", "--type", "kerberos"]).is_err());
    }

    #[test]
    fn parse_sso_create_ldap() {
        let cli = parse(&[
            "ak",
            "sso",
            "create",
            "ldap",
            "corp-ldap",
            "--server-url",
            "ldaps://ldap.corp.com",
            "--user-base-dn",
            "ou=users,dc=corp",
        ])
        .unwrap();
        assert!(matches!(cli.command, Command::Sso { .. }));
    }

    #[test]
    fn parse_sso_create_oidc() {
        let cli = parse(&[
            "ak",
            "sso",
            "create",
            "oidc",
            "okta-sso",
            "--issuer-url",
            "https://company.okta.com",
            "--client-id",
            "abc123",
            "--client-secret",
            "secret",
        ])
        .unwrap();
        assert!(matches!(cli.command, Command::Sso { .. }));
    }

    #[test]
    fn parse_sso_create_saml() {
        let cli = parse(&[
            "ak",
            "sso",
            "create",
            "saml",
            "azure-ad",
            "--entity-id",
            "https://sts.windows.net/tenant",
            "--sso-url",
            "https://login.microsoft.com/saml2",
            "--certificate",
            "MIIC...",
        ])
        .unwrap();
        assert!(matches!(cli.command, Command::Sso { .. }));
    }

    #[test]
    fn parse_sso_delete() {
        let cli = parse(&["ak", "sso", "delete", "some-id", "--type", "ldap"]).unwrap();
        assert!(matches!(cli.command, Command::Sso { .. }));
    }

    #[test]
    fn parse_sso_delete_with_yes() {
        let cli = parse(&["ak", "sso", "delete", "some-id", "--type", "oidc", "--yes"]).unwrap();
        assert!(matches!(cli.command, Command::Sso { .. }));
    }

    #[test]
    fn parse_sso_test() {
        let cli = parse(&["ak", "sso", "test", "some-id"]).unwrap();
        assert!(matches!(cli.command, Command::Sso { .. }));
    }

    #[test]
    fn parse_sso_toggle_enable() {
        let cli = parse(&[
            "ak", "sso", "toggle", "some-id", "--type", "ldap", "--enable",
        ])
        .unwrap();
        assert!(matches!(cli.command, Command::Sso { .. }));
    }

    // ---- Sync policy command parsing ----

    #[test]
    fn parse_sync_policy_list() {
        let cli = parse(&["ak", "sync-policy", "list"]).unwrap();
        assert!(matches!(cli.command, Command::SyncPolicy { .. }));
    }

    #[test]
    fn parse_sync_policy_show() {
        let cli = parse(&["ak", "sync-policy", "show", "some-id"]).unwrap();
        assert!(matches!(cli.command, Command::SyncPolicy { .. }));
    }

    #[test]
    fn parse_sync_policy_create() {
        let cli = parse(&["ak", "sync-policy", "create", "my-policy", "--mode", "push"]).unwrap();
        assert!(matches!(cli.command, Command::SyncPolicy { .. }));
    }

    #[test]
    fn parse_sync_policy_toggle() {
        let cli = parse(&["ak", "sync-policy", "toggle", "some-id", "--enable"]).unwrap();
        assert!(matches!(cli.command, Command::SyncPolicy { .. }));
    }

    #[test]
    fn parse_sync_policy_delete() {
        let cli = parse(&["ak", "sync-policy", "delete", "some-id", "--yes"]).unwrap();
        assert!(matches!(cli.command, Command::SyncPolicy { .. }));
    }

    #[test]
    fn parse_sync_policy_evaluate() {
        let cli = parse(&["ak", "sync-policy", "evaluate"]).unwrap();
        assert!(matches!(cli.command, Command::SyncPolicy { .. }));
    }

    #[test]
    fn parse_sync_policy_preview() {
        let cli = parse(&["ak", "sync-policy", "preview"]).unwrap();
        assert!(matches!(cli.command, Command::SyncPolicy { .. }));
    }

    #[test]
    fn parse_sync_policy_alias_sp() {
        let cli = parse(&["ak", "sp", "list"]).unwrap();
        assert!(matches!(cli.command, Command::SyncPolicy { .. }));
    }

    #[test]
    fn parse_sync_policy_alias_sp_create() {
        let cli = parse(&["ak", "sp", "create", "my-policy", "--mode", "push"]).unwrap();
        assert!(matches!(cli.command, Command::SyncPolicy { .. }));
    }

    // ---- Analytics command parsing ----

    #[test]
    fn parse_analytics_downloads() {
        let cli = parse(&["ak", "analytics", "downloads"]).unwrap();
        assert!(matches!(cli.command, Command::Analytics { .. }));
    }

    #[test]
    fn parse_analytics_downloads_with_dates() {
        let cli = parse(&[
            "ak",
            "analytics",
            "downloads",
            "--from",
            "2026-01-01",
            "--to",
            "2026-01-31",
        ])
        .unwrap();
        assert!(matches!(cli.command, Command::Analytics { .. }));
    }

    #[test]
    fn parse_analytics_storage() {
        let cli = parse(&["ak", "analytics", "storage"]).unwrap();
        assert!(matches!(cli.command, Command::Analytics { .. }));
    }

    #[test]
    fn parse_analytics_growth() {
        let cli = parse(&["ak", "analytics", "growth"]).unwrap();
        assert!(matches!(cli.command, Command::Analytics { .. }));
    }

    #[test]
    fn parse_analytics_storage_trend() {
        let cli = parse(&["ak", "analytics", "storage-trend"]).unwrap();
        assert!(matches!(cli.command, Command::Analytics { .. }));
    }

    #[test]
    fn parse_analytics_top_stale() {
        let cli = parse(&["ak", "analytics", "top-stale"]).unwrap();
        assert!(matches!(cli.command, Command::Analytics { .. }));
    }

    #[test]
    fn parse_analytics_top_stale_custom() {
        let cli = parse(&[
            "ak",
            "analytics",
            "top-stale",
            "--days",
            "30",
            "--limit",
            "10",
        ])
        .unwrap();
        assert!(matches!(cli.command, Command::Analytics { .. }));
    }

    #[test]
    fn parse_analytics_repo_trend() {
        let cli = parse(&[
            "ak",
            "analytics",
            "repo-trend",
            "00000000-0000-0000-0000-000000000000",
        ])
        .unwrap();
        assert!(matches!(cli.command, Command::Analytics { .. }));
    }

    #[test]
    fn parse_analytics_snapshot() {
        let cli = parse(&["ak", "analytics", "snapshot"]).unwrap();
        assert!(matches!(cli.command, Command::Analytics { .. }));
    }

    // ---- TOTP command parsing ----

    #[test]
    fn parse_totp_setup() {
        let cli = parse(&["ak", "totp", "setup"]).unwrap();
        assert!(matches!(cli.command, Command::Totp { .. }));
    }

    #[test]
    fn parse_totp_enable() {
        let cli = parse(&["ak", "totp", "enable", "--code", "123456"]).unwrap();
        assert!(matches!(cli.command, Command::Totp { .. }));
    }

    #[test]
    fn parse_totp_disable() {
        let cli = parse(&[
            "ak",
            "totp",
            "disable",
            "--password",
            "placeholder",
            "--code",
            "654321",
        ])
        .unwrap();
        assert!(matches!(cli.command, Command::Totp { .. }));
    }

    #[test]
    fn parse_totp_status() {
        let cli = parse(&["ak", "totp", "status"]).unwrap();
        assert!(matches!(cli.command, Command::Totp { .. }));
    }

    #[test]
    fn parse_totp_enable_code_on_stdin() {
        assert!(parse(&["ak", "totp", "enable", "--code-stdin"]).is_ok());
    }

    #[test]
    fn parse_service_account_list() {
        let cli = parse(&["ak", "service-account", "list"]).unwrap();
        assert!(matches!(cli.command, Command::ServiceAccount { .. }));
    }

    #[test]
    fn parse_service_account_create() {
        let cli = parse(&["ak", "service-account", "create", "ci-bot"]).unwrap();
        assert!(matches!(cli.command, Command::ServiceAccount { .. }));
    }

    #[test]
    fn parse_service_account_token_create() {
        let cli = parse(&[
            "ak",
            "service-account",
            "token",
            "create",
            "acc1",
            "deploy",
            "--scope",
            "read",
        ])
        .unwrap();
        assert!(matches!(cli.command, Command::ServiceAccount { .. }));
    }

    // ---- ak --help and shortcuts ----

    #[test]
    fn root_order_names_every_visible_command_once() {
        let command = Cli::command();
        for sub in command.get_subcommands().filter(|sub| !sub.is_hide_set()) {
            assert!(
                ROOT_ORDER.contains(&sub.get_name()),
                "`{}` isn't in ROOT_ORDER",
                sub.get_name()
            );
        }
        for (at, name) in ROOT_ORDER.iter().enumerate() {
            assert!(
                command.find_subcommand(name).is_some(),
                "ROOT_ORDER names `{name}`, which isn't a command"
            );
            assert!(!ROOT_ORDER[..at].contains(name), "`{name}` is there twice");
        }
    }

    fn expanded(args: &[&str]) -> Vec<String> {
        expand_shortcuts(args.iter().map(std::ffi::OsString::from).collect())
            .into_iter()
            .map(|arg| arg.into_string().unwrap())
            .collect()
    }

    #[test]
    fn shortcuts_land_on_their_commands() {
        for (typed, meant) in [
            (&["ak", "ls"][..], &["ak", "repo", "list"][..]),
            (
                &["ak", "ls", "--per-page", "5"],
                &["ak", "repo", "list", "--per-page", "5"],
            ),
            (
                &["ak", "ls", "my-repo"],
                &["ak", "artifact", "list", "my-repo"],
            ),
            (
                &["ak", "rm", "r", "p", "--yes"],
                &["ak", "artifact", "delete", "r", "p", "--yes"],
            ),
            (
                &["ak", "login", "https://x"],
                &["ak", "auth", "login", "https://x"],
            ),
            (&["ak", "logout"], &["ak", "auth", "logout"]),
            (&["ak", "whoami"], &["ak", "auth", "whoami"]),
            (
                &["ak", "upload", "r", "f"],
                &["ak", "artifact", "push", "r", "f"],
            ),
            (
                &["ak", "download", "r", "f"],
                &["ak", "artifact", "pull", "r", "f"],
            ),
            (
                &["ak", "--format", "json", "--no-input", "whoami"],
                &["ak", "--format", "json", "--no-input", "auth", "whoami"],
            ),
            (
                &["ak", "--instance", "ls", "repo", "list"],
                &["ak", "--instance", "ls", "repo", "list"],
            ),
            (&["ak", "repo", "ls"], &["ak", "repo", "ls"]),
            (&["ak", "--help"], &["ak", "--help"]),
        ] {
            assert_eq!(expanded(typed), meant, "{typed:?}");
            assert!(
                typed.contains(&"--help")
                    || Cli::try_parse_from(expanded(typed)).is_ok()
                    || typed[1..] == ["repo", "ls"],
                "{typed:?} doesn't parse"
            );
        }
    }

    // ---- Packages command parsing ----

    #[test]
    fn parse_packages_list() {
        let cli = parse(&["ak", "packages", "list"]).unwrap();
        assert!(matches!(cli.command, Command::Catalog { .. }));
    }

    #[test]
    fn parse_packages_list_with_filters() {
        let cli = parse(&[
            "ak",
            "packages",
            "list",
            "--repo",
            "npm-local",
            "--pkg-format",
            "npm",
            "--search",
            "left-pad",
        ])
        .unwrap();
        assert!(matches!(cli.command, Command::Catalog { .. }));
    }

    #[test]
    fn parse_packages_show() {
        let cli = parse(&["ak", "packages", "show", "some-id"]).unwrap();
        assert!(matches!(cli.command, Command::Catalog { .. }));
    }

    #[test]
    fn parse_packages_versions() {
        let cli = parse(&["ak", "packages", "versions", "some-id"]).unwrap();
        assert!(matches!(cli.command, Command::Catalog { .. }));
    }

    #[test]
    fn parse_packages_tree() {
        let cli = parse(&["ak", "packages", "tree", "npm-local", "--path", "org/pkg"]).unwrap();
        assert!(matches!(cli.command, Command::Catalog { .. }));
    }

    #[test]
    fn parse_packages_tree_content() {
        let cli = parse(&[
            "ak",
            "packages",
            "tree",
            "npm-local",
            "--path",
            "org/pkg/1.0/pkg.tgz",
            "--content",
        ])
        .unwrap();
        assert!(matches!(cli.command, Command::Catalog { .. }));
    }

    #[test]
    fn parse_packages_tree_content_requires_path() {
        assert!(parse(&["ak", "packages", "tree", "npm-local", "--content"]).is_err());
    }

    // ---- Project and banner command parsing ----

    #[test]
    fn parse_project_members_add() {
        let cli = parse(&[
            "ak",
            "project",
            "members",
            "add",
            "payments",
            "--principal",
            "x",
            "--actions",
            "read,write",
        ])
        .unwrap();
        assert!(matches!(cli.command, Command::Project { .. }));
    }

    #[test]
    fn parse_project_members_add_needs_actions() {
        assert!(parse(&["ak", "project", "members", "add", "p", "--principal", "x"]).is_err());
    }

    #[test]
    fn parse_project_create_takes_a_negative_quota() {
        assert!(parse(&["ak", "project", "create", "p", "--quota-bytes", "-1"]).is_ok());
    }

    #[test]
    fn parse_banner_create() {
        let cli = parse(&[
            "ak",
            "banner",
            "create",
            "t",
            "--message",
            "m",
            "--severity",
            "critical",
        ])
        .unwrap();
        assert!(matches!(cli.command, Command::Banner { .. }));
    }

    #[test]
    fn parse_banner_rejects_an_unknown_severity() {
        assert!(
            parse(&[
                "ak",
                "banner",
                "create",
                "t",
                "--message",
                "m",
                "--severity",
                "x"
            ])
            .is_err()
        );
    }

    #[test]
    fn parse_banner_update_rejects_set_and_clear_together() {
        assert!(
            parse(&[
                "ak",
                "banner",
                "update",
                "i",
                "--link-url",
                "u",
                "--no-link-url"
            ])
            .is_err()
        );
        assert!(parse(&["ak", "banner", "update", "i", "--enable", "--disable"]).is_err());
    }

    // ---- Bundle and environment command parsing ----

    #[test]
    fn parse_bundle_export_needs_a_repo() {
        assert!(parse(&["ak", "bundle", "export"]).is_err());
        let cli = parse(&[
            "ak",
            "bundle",
            "export",
            "--repo",
            "a,b",
            "--media-profile",
            "bd_r",
        ])
        .unwrap();
        assert!(matches!(cli.command, Command::Bundle { .. }));
    }

    #[test]
    fn parse_bundle_jobs_items() {
        let cli = parse(&[
            "ak",
            "bundle",
            "jobs",
            "items",
            "i",
            "--status",
            "failed",
            "--per-page",
            "5",
        ])
        .unwrap();
        assert!(matches!(cli.command, Command::Bundle { .. }));
    }

    #[test]
    fn parse_environment_ingest() {
        let cli = parse(&[
            "ak",
            "environment",
            "ingest",
            "r",
            "-",
            "--filename",
            "uv.lock",
        ])
        .unwrap();
        assert!(matches!(cli.command, Command::Environment { .. }));
    }

    #[test]
    fn parse_attestation_policy() {
        let cli = parse(&["ak", "attestation", "policy"]).unwrap();
        assert!(matches!(cli.command, Command::Attestation { .. }));
    }

    #[test]
    fn parse_environment_lookup_needs_a_purl() {
        assert!(parse(&["ak", "environment", "lookup"]).is_err());
    }

    // ---- Image build command parsing ----

    #[test]
    fn parse_image_build_create() {
        let cli = parse(&[
            "ak",
            "image-build",
            "create",
            "r",
            "team/app",
            "1.0",
            "--base-image",
            "b",
            "--pip",
            "x",
            "--pip",
            "y",
        ])
        .unwrap();
        assert!(matches!(cli.command, Command::ImageBuild { .. }));
    }

    #[test]
    fn parse_image_build_inspect_needs_a_reference() {
        assert!(parse(&["ak", "image-build", "inspect", "r", "team/app"]).is_err());
    }

    // ---- System command parsing ----

    #[test]
    fn parse_system_config() {
        let cli = parse(&["ak", "system", "config"]).unwrap();
        assert!(matches!(cli.command, Command::System { .. }));
    }

    #[test]
    fn parse_system_health() {
        let cli = parse(&["ak", "system", "health"]).unwrap();
        assert!(matches!(cli.command, Command::System { .. }));
    }

    #[test]
    fn parse_system_info_alias() {
        let cli = parse(&["ak", "system", "info"]).unwrap();
        assert!(matches!(cli.command, Command::System { .. }));
    }
}
