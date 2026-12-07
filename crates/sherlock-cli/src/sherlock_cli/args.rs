//! Declarative command-line interface.
use clap::{Args, Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(
    name = "sherlock-cli",
    about = "Scan committed repository history with installed scanners. Detected values are masked by default; --explicit reveals values, including in JSON. Paths and other metadata can be sensitive. Findings are not persisted by scan. Pinned Gitleaks uses built-in rules and excludes repository custom rules and ignore files. With both scanners, --scanner-binary selects Gitleaks and --trufflehog-binary selects TruffleHog; with one scanner, --scanner-binary selects that scanner. Pinned scans require trusted direct scanner and Git binaries. Apply requires an explicitly approved pinned plan.",
    long_about = "Scan committed repository history with installed scanners. Detected values are masked by default; --explicit reveals values, including in JSON. Paths and other metadata can be sensitive. Findings are not persisted by scan. Pinned Gitleaks uses built-in rules and excludes repository custom rules and ignore files. With both scanners, --scanner-binary selects Gitleaks and --trufflehog-binary selects TruffleHog; with one scanner, --scanner-binary selects that scanner. Pinned scans require trusted direct scanner and Git binaries. Apply requires an explicitly approved pinned plan."
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Scan committed history. Values are masked unless --explicit is supplied.
    #[command(after_help = "Example: sherlock-cli scan --scanner gitleaks")]
    Scan(ScanArgs),
    /// Propose decisions for findings from the latest scan.
    #[command(
        after_help = "Example: sherlock-cli propose ID1 ID2 --decision redact\n          sherlock-cli propose --id FINDING_ID --decision redact\n          sherlock-cli propose"
    )]
    Propose(ProposeArgs),
    /// Create and review redaction plans.
    #[command(after_help = "Example: sherlock-cli plan list")]
    Plan(PlanArgs),
    /// Apply an approved pinned plan and verify the redacted branches.
    #[command(
        after_help = "Example: sherlock-cli apply PLAN_ID --scanner-binary /path/to/gitleaks --git-binary /path/to/git"
    )]
    Apply(ApplyArgs),
    /// List or inspect recorded operations.
    #[command(after_help = "Example: sherlock-cli history OPERATION_ID")]
    History(HistoryArgs),
    /// Show, inspect, or install the bundled agent skill.
    #[command(after_help = "Example: sherlock-cli skill reference planning")]
    Skill(SkillArgs),
}

#[derive(Args, Debug, Default)]
pub struct CommonArgs {
    /// Repository path (defaults to the current directory).
    #[arg(long, value_name = "PATH", overrides_with = "repo")]
    pub repo: Option<PathBuf>,
    /// Output versioned JSON.
    #[arg(long, overrides_with = "json")]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct StrictCommonArgs {
    /// Repository path (defaults to the current directory).
    #[arg(long, value_name = "PATH")]
    pub repo: Option<PathBuf>,
    /// Output versioned JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct ApplyCommonArgs {
    /// Repository path (defaults to the current directory).
    #[arg(long, value_name = "PATH")]
    pub repo: Option<PathBuf>,
    /// Output versioned JSON.
    #[arg(long, overrides_with = "json")]
    pub json: bool,
}

#[derive(Args, Debug, Default)]
pub struct BinaryArgs {
    /// Trusted direct scanner binary; selects Gitleaks for both or the selected single scanner. Requires --git-binary.
    #[arg(long, value_name = "PATH")]
    pub scanner_binary: Option<PathBuf>,
    /// Trusted direct TruffleHog binary when both scanners are selected.
    #[arg(long, value_name = "PATH")]
    pub trufflehog_binary: Option<PathBuf>,
    /// Trusted direct Git binary; required with --scanner-binary.
    #[arg(long, value_name = "PATH")]
    pub git_binary: Option<PathBuf>,
}

#[derive(ValueEnum, Clone, Copy, Debug)]
pub enum ScannerChoice {
    Gitleaks,
    Trufflehog,
    Both,
}
impl From<ScannerChoice> for sherlock_scan::Scanner {
    fn from(s: ScannerChoice) -> Self {
        match s {
            ScannerChoice::Gitleaks => Self::Gitleaks,
            ScannerChoice::Trufflehog => Self::TruffleHog,
            ScannerChoice::Both => Self::Both,
        }
    }
}

#[derive(ValueEnum, Clone, Copy, Debug)]
pub enum Decision {
    Redact,
    FalsePositive,
    AcceptedRisk,
    Unreviewed,
}
impl Decision {
    pub fn label(self) -> &'static str {
        match self {
            Self::Redact => "redact",
            Self::FalsePositive => "false-positive",
            Self::AcceptedRisk => "accepted-risk",
            Self::Unreviewed => "unreviewed",
        }
    }
    pub fn review(self) -> sherlock_domain::Review {
        match self {
            Self::Redact => sherlock_domain::Review::Redact,
            Self::FalsePositive => sherlock_domain::Review::FalsePositive,
            Self::AcceptedRisk => sherlock_domain::Review::AcceptedRisk,
            Self::Unreviewed => sherlock_domain::Review::Unreviewed,
        }
    }
}

#[derive(Args, Debug)]
pub struct ScanArgs {
    #[command(flatten)]
    pub common: CommonArgs,
    #[command(flatten)]
    pub binaries: BinaryArgs,
    /// Scanner selection; defaults to installed scanners.
    #[arg(long, value_enum, overrides_with = "scanner")]
    pub scanner: Option<ScannerChoice>,
    /// Reveal detected values in output, including JSON.
    #[arg(long, overrides_with = "explicit")]
    pub explicit: bool,
}
#[derive(Args, Debug)]
pub struct ProposeArgs {
    #[command(flatten)]
    pub common: CommonArgs,
    #[command(flatten)]
    pub binaries: BinaryArgs,
    /// Legacy single finding ID or unique prefix (may be combined with positional IDs).
    #[arg(long, overrides_with = "id")]
    pub id: Option<String>,
    /// Finding identifiers or unique prefixes.
    #[arg(value_name = "FINDING_ID")]
    pub ids: Vec<String>,
    /// Proposed decision.
    #[arg(long, value_enum, overrides_with = "decision")]
    pub decision: Option<Decision>,
}
#[derive(Args, Debug)]
pub struct PlanArgs {
    #[command(subcommand)]
    pub command: PlanCommand,
}
#[derive(Subcommand, Debug)]
pub enum PlanCommand {
    /// Create a reviewable plan. Pinned binaries are required for an executable plan.
    #[command(after_help = "Example: sherlock-cli plan create --ref refs/heads/main")]
    Create(PlanCreateArgs),
    /// Show a saved plan for review.
    #[command(after_help = "Example: sherlock-cli plan show PLAN_ID")]
    Show(PlanShowArgs),
    /// List saved plans for the repository.
    #[command(after_help = "Example: sherlock-cli plan list")]
    List(PlanListArgs),
    /// Delete a saved local plan.
    #[command(after_help = "Example: sherlock-cli plan delete PLAN_ID")]
    Delete(PlanDeleteArgs),
    /// Reset ordering for all saved plans after reviewing the loss of ordering information.
    #[command(
        after_help = "This affects plans for every repository. Existing plans are kept, but their creation order becomes unknown. Example: sherlock-cli plan reset-order --acknowledge-order-loss"
    )]
    ResetOrder(PlanResetOrderArgs),
}
#[derive(Args, Debug)]
pub struct PlanResetOrderArgs {
    /// Confirm that ordering of all existing plans will be lost.
    #[arg(long, required = true)]
    pub acknowledge_order_loss: bool,
    /// Output versioned JSON.
    #[arg(long)]
    pub json: bool,
}
#[derive(Args, Debug)]
pub struct PlanCreateArgs {
    #[command(flatten)]
    pub common: CommonArgs,
    #[command(flatten)]
    pub binaries: BinaryArgs,
    /// Branch name or full ref; repeat to select multiple branches.
    #[arg(long = "ref", value_name = "BRANCH")]
    pub refs: Vec<String>,
    /// Branch names or full refs. Omit in a terminal to choose local branches.
    #[arg(value_name = "BRANCH")]
    pub branches: Vec<String>,
}
#[derive(Args, Debug)]
pub struct PlanShowArgs {
    /// Plan ID or unique prefix.
    #[arg(value_name = "PLAN_ID")]
    pub id: String,
    /// Output versioned JSON.
    #[arg(long, overrides_with = "json")]
    pub json: bool,
}
#[derive(Args, Debug)]
pub struct PlanListArgs {
    #[command(flatten)]
    pub common: StrictCommonArgs,
}
#[derive(Args, Debug)]
pub struct PlanDeleteArgs {
    /// Plan ID or unique prefix.
    #[arg(value_name = "PLAN_ID")]
    pub id: String,
    #[command(flatten)]
    pub common: StrictCommonArgs,
}
#[derive(Args, Debug)]
pub struct ApplyArgs {
    /// Plan ID or unique prefix; defaults to the latest plan.
    #[arg(value_name = "PLAN_ID")]
    pub id: Option<String>,
    #[command(flatten)]
    pub common: ApplyCommonArgs,
    #[command(flatten)]
    pub binaries: BinaryArgs,
    /// Confirm non-interactively after human approval.
    #[arg(long, overrides_with = "yes")]
    pub yes: bool,
    /// Acknowledge conflicting review decisions when using --yes.
    #[arg(long, overrides_with = "acknowledge_conflicts")]
    pub acknowledge_conflicts: bool,
}
#[derive(Args, Debug)]
pub struct HistoryArgs {
    /// Operation ID or unique prefix.
    #[arg(value_name = "OPERATION_ID")]
    pub id: Option<String>,
    #[command(flatten)]
    pub common: CommonArgs,
}
#[derive(Args, Debug)]
pub struct SkillArgs {
    #[command(subcommand)]
    pub command: Option<SkillCommand>,
}
#[derive(Subcommand, Debug)]
pub enum SkillCommand {
    /// Print a focused skill reference.
    #[command(after_help = "Example: sherlock-cli skill reference planning")]
    Reference {
        #[arg(value_enum)]
        name: Reference,
    },
    /// Install the bundled skill.
    #[command(after_help = "Example: sherlock-cli skill install --project")]
    Install(InstallArgs),
}
#[derive(ValueEnum, Clone, Copy, Debug)]
pub enum Reference {
    Investigation,
    Planning,
    Execution,
}
impl Reference {
    pub fn label(self) -> &'static str {
        match self {
            Self::Investigation => "investigation",
            Self::Planning => "planning",
            Self::Execution => "execution",
        }
    }
}
#[derive(Args, Debug)]
#[command(group(clap::ArgGroup::new("scope").required(true).args(["project", "global"])))]
pub struct InstallArgs {
    /// Install for the current project.
    #[arg(long)]
    pub project: bool,
    /// Install for the current user.
    #[arg(long)]
    pub global: bool,
}
