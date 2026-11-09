use super::super::*;

impl App {
    pub(in crate::app) fn render_discovery_sidebar(
        &mut self,
        ctx: &egui::Context,
        busy: bool,
        known_values: &[String],
    ) {
        if self.page == Page::Discovery {
            egui::SidePanel::left("sidebar")
                .resizable(true)
                .default_width(260.0)
                .show(ctx, |ui| {
                    ui.add_space(12.0);
                    ui.heading("Scan workspace");
                    ui.label(RichText::new("Find secrets in Git history").weak());
                    ui.add_space(8.0);
                    ui.horizontal(|ui| { super::icons::show(ui, super::icons::Icon::Repository); ui.label("Current repository"); });
                    ui.label(mask_known_values(&self.repo, known_values));
                    ui.separator();
                    ui.label(RichText::new("SCAN SETTINGS").small().strong());
                    ui.label("Scanners");
                    let previous_scanner = self.scanner;
                    ui.add_enabled_ui(!busy, |ui| {
                        egui::ComboBox::from_id_salt("scanner")
                            .selected_text(self.scanner.label())
                            .show_ui(ui, |ui| {
                                ui.selectable_value(
                                    &mut self.scanner,
                                    Scanner::Both,
                                    "Both scanners",
                                );
                                ui.selectable_value(
                                    &mut self.scanner,
                                    Scanner::Gitleaks,
                                    "Gitleaks",
                                );
                                ui.selectable_value(
                                    &mut self.scanner,
                                    Scanner::TruffleHog,
                                    "TruffleHog",
                                );
                            });
                    });
                    if self.scanner != previous_scanner { self.request_scan(); }
                    ui.add_space(6.0);
                    let action_width = ui.available_width();
                    if ui.add_enabled(
                        !busy && !self.repo.is_empty(),
                        egui::Button::new(RichText::new("Scan repository").strong())
                            .fill(Color32::from_rgb(35, 104, 101))
                            .min_size(egui::vec2(action_width, 36.0)),
                    ).clicked() {
                        self.request_scan();
                    }
                    ui.label(RichText::new("Automatic scans cover committed Git history. Uncommitted files are not scanned.").small().weak());
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        super::icons::show(ui, super::icons::Icon::Refresh);
                        ui.label(RichText::new("REMOTES").small().strong());
                    });
                    if ui.add_enabled(
                        !busy && !self.repo.is_empty(),
                        egui::Button::new("Fetch all remotes")
                            .min_size(egui::vec2(action_width, 30.0)),
                    ).clicked() {
                        let p = self.repo();
                        self.branches.clear();
                        self.checked.clear();
                        self.status = "Fetching remotes…".into();
                        self.task(move || ResultMessage::Status(sherlock_git::fetch(&p)));
                    }
                    ui.add_space(16.0);
                    ui.label(
                    RichText::new(
                        "Fetch updates local remote-tracking refs. Scans and rewrites run locally.",
                    )
                    .small()
                    .weak(),
                );
                });
        }
    }

    pub(in crate::app) fn render_discovery_content(
        &mut self,
        ctx: &egui::Context,
        busy: bool,
        known_values: &[String],
    ) {
        if self.page == Page::Discovery {
            egui::CentralPanel::default().show(ctx, |ui| {
            ui.add_space(12.0);
            ui.horizontal(|ui| {
                super::icons::show(ui, super::icons::Icon::Finding);
                ui.heading("Scan results");
                ui.label(RichText::new(format!("{}", self.value_groups.len())).weak());
            });
            ui.label(RichText::new("Choose a finding to review its evidence, history, and redaction options.").weak());
            ui.add_space(8.0);
            if !self.findings.is_empty() {
                ui.horizontal_wrapped(|ui| {
                    ui.label("Classification");
                    egui::ComboBox::from_id_salt("discovery_filter")
                        .selected_text(match self.filter {
                            ReviewFilter::All => "All classifications",
                            ReviewFilter::Potential => "Not reviewed",
                            ReviewFilter::Redact => "Redact",
                            ReviewFilter::FalsePositive => "False positive",
                            ReviewFilter::AcceptedRisk => "Accepted risk",
                        })
                        .show_ui(ui, |ui| {
                            ui.selectable_value(&mut self.filter, ReviewFilter::All, "All classifications");
                            ui.selectable_value(&mut self.filter, ReviewFilter::Potential, "Not reviewed");
                            ui.selectable_value(&mut self.filter, ReviewFilter::Redact, "Redact");
                            ui.selectable_value(&mut self.filter, ReviewFilter::FalsePositive, "False positive");
                            ui.selectable_value(&mut self.filter, ReviewFilter::AcceptedRisk, "Accepted risk");
                        });
                });
                ui.add(egui::TextEdit::singleline(&mut self.search).hint_text("Search rule, path, commit, or scanner"));
            }
            ui.separator();
            let visible: Vec<usize> = self.findings.iter().enumerate()
                .filter(|(_, finding)| workspace_finding_matches(finding, &known_values, self.filter, &self.search))
                .map(|(i, _)| i).collect();
            if !self.findings.is_empty() {
                ui.label(RichText::new(format!("Showing {} of {} findings", visible.len(), self.findings.len())).weak());
                if self.selected.is_some_and(|index| !visible.contains(&index)) {
                    ui.label("The selected finding is hidden by the current filters; its details remain open.");
                }
            }
            egui::ScrollArea::vertical().show(ui, |ui| {
                if self.findings.is_empty() {
                    ui.add_space(60.0);
                    ui.vertical_centered(|ui| {
                        if busy {
                            ui.heading("Working…");
                            ui.label(mask_known_values(&self.status, &known_values));
                        } else if self.scan_completed {
                            ui.heading("No findings reported");
                            ui.label("The selected scanners did not report any findings. This does not guarantee the repository is free of secrets.");
                        } else {
                            ui.heading("Start an investigation");
                            if self.status.to_lowercase().contains("failed") || self.status.to_lowercase().contains("could not") {
                                super::visual::tag(ui, "Scan failed", ui.visuals().error_fg_color);
                                ui.label(mask_known_values(&self.status, known_values));
                                ui.label("Check the scanner installation, then retry the scan.");
                            } else {
                                ui.label("Select a scanner and run a scan on this repository.");
                            }
                        }
                    });
                } else {
                    if visible.is_empty() {
                        ui.label("No findings match these filters.");
                    }
                    for group in &self.value_groups {
                        let Some(&i) = group.iter().find(|index| visible.contains(index)) else { continue; };
                        let f = &self.findings[i];
                        let text = format!(
                            "{}   ·   {} finding(s)\n{}:{}   ·   {}{}",
                            mask_known_values(&f.rule, known_values), group.len(),
                            mask_known_values(&f.file, known_values), mask_known_values(&f.line, known_values),
                            mask_known_values(&f.commit, known_values).chars().take(10).collect::<String>(),
                            if f.secret.is_empty() { " · value unavailable" } else { "" }
                        );
                        if ui
                            .add_enabled(!busy, super::visual::selection(egui::Button::new(text).wrap().min_size(egui::vec2(ui.available_width(), 50.0)), self.selected.is_some_and(|selected| group.contains(&selected))))
                            .clicked()
                        {
                            self.history_output = None;
                            self.completion_output = None;
                            self.selected = Some(i);
                            self.revealed = None;
                            self.bulk_selected.clear();
                            self.bulk_confirm = false;
                            self.page = Page::Resolution;
                            self.branches.clear();
                            self.checked.clear();
                        }
                        super::visual::counts(ui, &self.findings, group);
                        ui.add_space(8.0);
                    }
                }
            });
        });
        }
    }
}
