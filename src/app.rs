mod automation;
mod investigation;
mod project;
mod rewrite;
mod tasks;
mod ui;

use eframe::egui::{self, Color32, RichText};
use sherlock_domain::{group_by_secret, Finding, Review};
use sherlock_scan::Scanner;
use std::{
    path::PathBuf,
    sync::mpsc::{self, Receiver},
};

use investigation::{mask_known_values, workspace_finding_matches, ReviewFilter};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Page {
    Discovery,
    Resolution,
    Apply,
}

use rewrite::{check_exact, scan_prepared, PreparedRewrite};

use tasks::{load_link_data, ResultMessage};

pub struct App {
    logo_light: Option<egui::TextureHandle>,
    logo_dark: Option<egui::TextureHandle>,
    project_root: Option<PathBuf>,
    project_input: String,
    recent_projects: Vec<String>,
    automatic_scan_pending: bool,
    scan_target: Option<PathBuf>,
    scan_stale: bool,
    monitor: automation::RepositoryMonitor,
    page: Page,
    inspection_open: bool,
    review_complete_confirm: bool,
    links_open: bool,
    branches_open: bool,
    rewrite_confirm: bool,
    conflict_acknowledged: bool,
    prepared: Option<PreparedRewrite>,
    verification_output: Option<String>,
    exact_locations: Vec<sherlock_git::ExactLocation>,
    exact_location_error: Option<String>,
    scanner_output: Option<String>,
    scanner_used: Option<Scanner>,
    completion_output: Option<String>,
    scanner_findings: Vec<Finding>,
    history_output: Option<Result<HistoryView, String>>,
    history_limit: usize,
    history_selected_commit: Option<String>,
    history_reference: Option<String>,
    rewritten_history: Option<Result<HistoryView, String>>,
    file_preview: Option<(usize, Result<sherlock_git::FilePreview, String>)>,
    file_comparison: Option<(usize, Result<sherlock_git::FileComparison, String>)>,
    file_reveal: bool,
    file_side_by_side: bool,
    diff_cache: Option<ui::resolution::diff::DiffCache>,
    file_search: String,
    linked_groups: Vec<Vec<usize>>,
    saved_links: Vec<sherlock_reviews::links::LinkEdge>,
    link_candidate: Option<usize>,
    link_repo: Option<PathBuf>,
    repo: String,
    scanner: Scanner,
    findings: Vec<Finding>,
    selected: Option<usize>,
    revealed: Option<usize>,
    bulk_selected: std::collections::BTreeSet<usize>,
    bulk_review: Option<Review>,
    bulk_confirm: bool,
    branches: Vec<sherlock_git::RefSnapshot>,
    branch_workspaces: std::collections::HashMap<String, Vec<usize>>,
    branch_snapshot_stale: bool,
    branch_load_attempted: bool,
    checked: Vec<bool>,
    status: String,
    receiver: Option<Receiver<ResultMessage>>,
    destination: String,
    scan_completed: bool,
    filter: ReviewFilter,
    search: String,
}
struct HistoryView {
    history: sherlock_git::SecretHistory,
    lines: Vec<sherlock_git::GraphLine>,
    truncated: bool,
    finding_indices: Vec<usize>,
}
impl Default for App {
    fn default() -> Self {
        Self {
            logo_light: None,
            logo_dark: None,
            project_root: None,
            project_input: String::new(),
            recent_projects: Vec::new(),
            automatic_scan_pending: false,
            scan_target: None,
            scan_stale: true,
            monitor: Default::default(),
            page: Page::Discovery,
            inspection_open: false,
            review_complete_confirm: false,
            links_open: false,
            branches_open: false,
            rewrite_confirm: false,
            conflict_acknowledged: false,
            prepared: None,
            verification_output: None,
            exact_locations: Vec::new(),
            exact_location_error: None,
            scanner_output: None,
            scanner_used: None,
            completion_output: None,
            scanner_findings: Vec::new(),
            history_output: None,
            history_limit: 500,
            history_selected_commit: None,
            history_reference: None,
            rewritten_history: None,
            file_preview: None,
            file_comparison: None,
            file_reveal: false,
            file_side_by_side: false,
            diff_cache: None,
            file_search: String::new(),
            linked_groups: Vec::new(),
            saved_links: Vec::new(),
            link_candidate: None,
            link_repo: None,
            repo: String::new(),
            scanner: Scanner::Both,
            findings: vec![],
            selected: None,
            revealed: None,
            bulk_selected: Default::default(),
            bulk_review: None,
            bulk_confirm: false,
            branches: vec![],
            branch_workspaces: Default::default(),
            branch_snapshot_stale: false,
            branch_load_attempted: false,
            checked: vec![],
            status: "Choose a repository to begin.".into(),
            receiver: None,
            destination: String::new(),
            scan_completed: false,
            filter: ReviewFilter::All,
            search: String::new(),
        }
    }
}
impl App {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        let mut app = Self::default();
        if let Some(storage) = cc.storage {
            app.recent_projects = eframe::get_value(storage, "recent_projects").unwrap_or_default();
            app.recent_projects.truncate(8);
        }
        app
    }
    fn logo(&mut self, ctx: &egui::Context, dark_mode: bool) -> &egui::TextureHandle {
        let texture = if dark_mode {
            &mut self.logo_dark
        } else {
            &mut self.logo_light
        };
        texture.get_or_insert_with(|| {
            let mut icon = eframe::icon_data::from_png_bytes(include_bytes!(
                "../assets/icons/sherlock-256.png"
            ))
            .expect("embedded Sherlock logo must be a valid PNG");
            // The original navy mark has too little contrast against the dark UI.
            if dark_mode {
                for pixel in icon.rgba.chunks_exact_mut(4) {
                    if pixel[0] < 60 && pixel[1] < 80 && pixel[2] < 100 {
                        pixel[..3].copy_from_slice(&[232, 230, 229]);
                    }
                }
            }
            ctx.load_texture(
                if dark_mode {
                    "sherlock-logo-dark"
                } else {
                    "sherlock-logo-light"
                },
                egui::ColorImage::from_rgba_unmultiplied(
                    [icon.width as usize, icon.height as usize],
                    &icon.rgba,
                ),
                egui::TextureOptions::LINEAR,
            )
        })
    }
    fn repo(&self) -> PathBuf {
        PathBuf::from(&self.repo)
    }
}
impl eframe::App for App {
    fn save(&mut self, storage: &mut dyn eframe::Storage) {
        eframe::set_value(storage, "recent_projects", &self.recent_projects);
    }

    fn update(&mut self, ctx: &egui::Context, _: &mut eframe::Frame) {
        self.poll_tasks(ctx);
        self.poll_automatic_scan(ctx);
        if self.page != Page::Resolution {
            self.file_reveal = false;
            self.inspection_open = false;
            self.links_open = false;
            self.branches_open = false;
            self.file_preview = None;
            self.file_comparison = None;
            self.diff_cache = None;
        }
        if self.page == Page::Discovery {
            self.rewrite_confirm = false;
        }
        let busy = self.receiver.is_some();
        if self.project_root.is_none() {
            self.render_project_welcome(ctx);
            return;
        }
        let mut known_values: Vec<String> = self
            .findings
            .iter()
            .chain(self.scanner_findings.iter())
            .map(|finding| finding.secret.clone())
            .filter(|value| !value.is_empty())
            .collect();
        known_values.sort_unstable_by_key(|value| std::cmp::Reverse(value.len()));
        known_values.dedup();
        if self.revealed != self.selected {
            self.revealed = None;
        }
        if self.selected.is_none() {
            self.bulk_selected.clear();
            self.bulk_confirm = false;
        }
        self.render_shell(ctx, busy, &known_values);
        self.render_discovery_sidebar(ctx, busy, &known_values);
        self.render_resolution(ctx, busy, &known_values);
        self.render_discovery_content(ctx, busy, &known_values);
    }
}
