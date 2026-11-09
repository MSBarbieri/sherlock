pub(in crate::app) mod diff;
mod files;
mod graph;
mod redaction;
mod related;
mod review;

use super::super::*;

impl App {
    pub(in crate::app) fn render_resolution(
        &mut self,
        ctx: &egui::Context,
        busy: bool,
        known_values: &[String],
    ) {
        if self.page == Page::Apply {
            egui::CentralPanel::default().show(ctx, |ui| {
                egui::ScrollArea::vertical()
                    .id_salt("apply_page_scroll")
                    .show(ui, |ui| {
                        ui.set_max_width(960.0);
                        ui.add_space(12.0);
                        self.render_rewrite_preparation(ui, busy, known_values);
                        self.render_rewrite_verification(ui, busy, known_values);
                    });
            });
            return;
        }
        if self.page != Page::Resolution {
            return;
        }
        let mut select_related = None;
        egui::TopBottomPanel::top("review_navigation").show(ctx, |ui| {
            if let Some(index) = self.selected {
                if let Some(finding) = self.findings.get(index) {
                    let count = self
                        .value_groups
                        .iter()
                        .find(|group| group.contains(&index))
                        .map_or(1, Vec::len);
                    ui.horizontal_wrapped(|ui| {
                        ui.weak("Secret workspace  /");
                        ui.strong(mask_known_values(&finding.rule, known_values));
                        ui.label(format!(
                            "{}:{} · {} finding(s)",
                            mask_known_values(&finding.file, known_values),
                            mask_known_values(&finding.line, known_values),
                            count
                        ));
                    });
                }
            } else {
                ui.weak("Secret workspace / Select a finding");
            }
            ui.horizontal_wrapped(|ui| {
                if ui
                    .add(super::visual::navigation(
                        "Overview",
                        !self.inspection_open && !self.branches_open,
                    ))
                    .clicked()
                {
                    self.inspection_open = false;
                    self.branches_open = false;
                    self.file_reveal = false;
                }
                if ui
                    .add_enabled(
                        !busy && self.selected.is_some(),
                        super::visual::navigation("History & preview", self.inspection_open),
                    )
                    .clicked()
                {
                    self.inspection_open = true;
                    self.branches_open = false;
                    if let Some(index) = self.selected {
                        let finding = self.findings[index].clone();
                        let repo = self.repo();
                        self.file_preview = None;
                        self.task(move || {
                            ResultMessage::FilePreview(
                                index,
                                sherlock_git::preview_file(
                                    &repo,
                                    &finding.commit,
                                    &finding.file,
                                    &finding.secret,
                                ),
                            )
                        });
                    }
                }
                if ui
                    .add_enabled(
                        !busy && self.selected.is_some(),
                        super::visual::navigation("Affected branches", self.branches_open),
                    )
                    .clicked()
                {
                    self.open_affected_branches();
                }
            });
        });
        if self.branches_open {
            if let Some(index) = self.selected {
                let finding = self.findings[index].clone();
                let related = self
                    .value_groups
                    .iter()
                    .find(|group| group.contains(&index))
                    .cloned()
                    .unwrap_or_else(|| vec![index]);
                egui::CentralPanel::default().show(ctx, |ui| {
                    ui.columns(2, |columns| {
                        columns[0].heading("Affected branches");
                        self.render_branch_selection(
                            &mut columns[0],
                            &finding,
                            &related,
                            busy,
                            known_values,
                        );
                        self.render_branch_history(
                            &mut columns[1],
                            &finding,
                            &related,
                            busy || self.receiver.is_some(),
                            known_values,
                        );
                    });
                });
            }
            self.render_review_complete(ctx, busy);
            return;
        }
        if self.page == Page::Resolution && !self.inspection_open {
            egui::SidePanel::left("workspace_list")
                .resizable(true)
                .default_width(310.0)
                .show(ctx, |ui| {
                    ui.heading("Secret workspaces");
                    ui.label(
                        RichText::new(format!("{} investigations", self.value_groups.len())).weak(),
                    );
                    ui.add_space(8.0);
                    ui.add(
                        egui::TextEdit::singleline(&mut self.search)
                            .hint_text("Search rule, path, commit, or scanner"),
                    );
                    egui::ComboBox::from_id_salt("workspace_filter")
                        .selected_text(match self.filter {
                            ReviewFilter::All => "All classifications",
                            ReviewFilter::Potential => "Not reviewed",
                            ReviewFilter::Redact => "Redact",
                            ReviewFilter::FalsePositive => "False positive",
                            ReviewFilter::AcceptedRisk => "Accepted risk",
                        })
                        .show_ui(ui, |ui| {
                            ui.selectable_value(
                                &mut self.filter,
                                ReviewFilter::All,
                                "All classifications",
                            );
                            ui.selectable_value(
                                &mut self.filter,
                                ReviewFilter::Potential,
                                "Not reviewed",
                            );
                            ui.selectable_value(&mut self.filter, ReviewFilter::Redact, "Redact");
                            ui.selectable_value(
                                &mut self.filter,
                                ReviewFilter::FalsePositive,
                                "False positive",
                            );
                            ui.selectable_value(
                                &mut self.filter,
                                ReviewFilter::AcceptedRisk,
                                "Accepted risk",
                            );
                        });
                    ui.separator();
                    egui::ScrollArea::vertical()
                        .id_salt("workspace_list_scroll")
                        .show(ui, |ui| {
                            let mut shown = 0;
                            for group in &self.value_groups {
                                let Some(&index) = group.iter().find(|&&i| {
                                    workspace_finding_matches(
                                        &self.findings[i],
                                        &known_values,
                                        self.filter,
                                        &self.search,
                                    )
                                }) else {
                                    continue;
                                };
                                shown += 1;
                                let finding = &self.findings[index];
                                let title = format!(
                                    "{}  ·  {} finding(s)\n{}:{}{}",
                                    mask_known_values(&finding.rule, known_values),
                                    group.len(),
                                    mask_known_values(&finding.file, known_values),
                                    mask_known_values(&finding.line, known_values),
                                    if finding.secret.is_empty() {
                                        "  ·  value unavailable"
                                    } else {
                                        ""
                                    }
                                );
                                if ui
                                    .add_enabled(
                                        !busy,
                                        super::visual::selection(
                                            egui::Button::new(title)
                                                .wrap()
                                                .min_size(egui::vec2(ui.available_width(), 40.0)),
                                            self.selected
                                                .is_some_and(|selected| group.contains(&selected)),
                                        ),
                                    )
                                    .clicked()
                                {
                                    select_related = Some(index);
                                    self.bulk_selected.clear();
                                }
                                super::visual::counts(ui, &self.findings, group);
                                ui.add_space(8.0);
                            }
                            if shown == 0 {
                                ui.label("No workspaces match these filters.");
                            }
                        });
                });
        }
        if self.page == Page::Resolution && self.inspection_open {
            self.render_inspection_workspace(ctx, busy, known_values);
            self.render_review_complete(ctx, busy);
            return;
        }
        if self.page == Page::Resolution && !self.inspection_open {
            egui::CentralPanel::default().show(ctx, |ui| {
                ui.add_space(12.0);
                ui.heading("Secret resolution");
                self.render_review_completion_action(ui, busy);
                ui.separator();
                egui::ScrollArea::vertical()
                    .id_salt("detail_content")
                    .show(ui, |ui| {
                        if let Some(index) = self.selected {
                            let f = self.findings[index].clone();
                            ui.horizontal(|ui| {
                                super::icons::show(ui, super::icons::Icon::Finding);
                                ui.label(
                                    RichText::new(mask_known_values(&f.rule, &known_values))
                                        .strong()
                                        .color(Color32::from_rgb(197, 184, 255)),
                                );
                            });
                            ui.horizontal(|ui| {
                                super::icons::show(ui, super::icons::Icon::File);
                                ui.label(format!(
                                    "{} · line {}",
                                    mask_known_values(&f.file, &known_values),
                                    mask_known_values(&f.line, &known_values)
                                ));
                            });
                            ui.horizontal(|ui| {
                                super::icons::show(ui, super::icons::Icon::Commit);
                                let commit = mask_known_values(&f.commit, known_values);
                                ui.label(format!(
                                    "Commit  {}",
                                    commit.chars().take(10).collect::<String>()
                                ))
                                .on_hover_text(commit);
                            });
                            ui.horizontal(|ui| {
                                if f.secret.is_empty() {
                                    ui.label("Secret value unavailable");
                                } else {
                                    ui.label(if self.revealed == Some(index) {
                                        f.secret.as_str()
                                    } else {
                                        "Secret  ••••••••••••"
                                    });
                                    if ui
                                        .button(if self.revealed == Some(index) {
                                            "Hide value"
                                        } else {
                                            "Reveal value"
                                        })
                                        .clicked()
                                    {
                                        self.revealed = if self.revealed == Some(index) {
                                            None
                                        } else {
                                            Some(index)
                                        };
                                    }
                                }
                            });
                            ui.add_space(12.0);
                            self.render_review_decision(ui, index, busy);
                            ui.label("Scanner evidence:");
                            for report in &f.evidence {
                                ui.label(format!(
                                    "{} · {}",
                                    mask_known_values(report.scanner, &known_values),
                                    mask_known_values(&report.rule, &known_values)
                                ));
                            }
                            let related = self
                                .value_groups
                                .iter()
                                .find(|group| group.contains(&index))
                                .cloned()
                                .unwrap_or_else(|| vec![index]);
                            self.render_related_findings(
                                ui,
                                index,
                                &f,
                                &related,
                                busy,
                                known_values,
                                &mut select_related,
                            );
                            self.render_overview_branches(ui, index, busy, known_values);
                            if ui
                                .add_enabled(
                                    !busy && self.receiver.is_none(),
                                    egui::Button::new(
                                        RichText::new("Review history and redaction preview")
                                            .strong(),
                                    )
                                    .fill(Color32::from_rgb(35, 104, 101)),
                                )
                                .clicked()
                            {
                                self.inspection_open = true;
                                self.file_preview = None;
                                self.file_comparison = None;
                                self.file_reveal = false;
                                let repo = self.repo();
                                let commit = f.commit.clone();
                                let file = f.file.clone();
                                let value = f.secret.clone();
                                self.status = "Loading historical file…".into();
                                self.task(move || {
                                    ResultMessage::FilePreview(
                                        index,
                                        sherlock_git::preview_file(&repo, &commit, &file, &value),
                                    )
                                });
                            }
                            if !f.secret.is_empty() {
                                ui.separator();
                                if ui
                                    .add_enabled(
                                        !busy,
                                        egui::Button::new("View previous completion"),
                                    )
                                    .clicked()
                                {
                                    let repo = self.repo();
                                    let value = f.secret.clone();
                                    self.completion_output = None;
                                    self.task(move || {
                                        ResultMessage::Completion(
                                            sherlock_reviews::links::LinkStore::standard()
                                                .and_then(|store| {
                                                    store.previously_completed(&repo, &value)
                                                }),
                                        )
                                    });
                                }
                                if let Some(record) = &self.completion_output {
                                    ui.label(mask_known_values(record, &known_values));
                                }
                            }
                        } else {
                            ui.label(
                                RichText::new(
                                    "Select a finding to inspect its commit and affected branches.",
                                )
                                .weak(),
                            );
                        }
                    });
            });
        }
        if self.page == Page::Resolution {
            self.render_review_complete(ctx, busy);
        }
        if let Some(index) = select_related {
            self.revealed = None;
            self.history_output = None;
            self.file_preview = None;
            self.file_comparison = None;
            self.file_reveal = false;
            self.diff_cache = None;
            self.completion_output = None;
            self.selected = Some(index);
            self.rewrite_confirm = false;
            self.inspection_open = false;
        }
    }

    fn render_overview_branches(
        &mut self,
        ui: &mut egui::Ui,
        index: usize,
        busy: bool,
        known_values: &[String],
    ) {
        ui.separator();
        let group_index = self
            .value_groups
            .iter()
            .position(|group| group.contains(&index));
        let count = self
            .branches
            .iter()
            .filter(|branch| {
                group_index.is_some_and(|group| {
                    self.branch_workspaces
                        .get(&branch.name)
                        .is_some_and(|groups| groups.contains(&group))
                })
            })
            .count();
        let heading =
            if !self.branch_load_attempted || self.receiver.is_some() || self.branch_snapshot_stale
            {
                "AFFECTED BRANCHES".to_owned()
            } else {
                format!("AFFECTED BRANCHES · {count}")
            };
        ui.label(RichText::new(heading).small().strong());
        let has_targets = self
            .findings
            .iter()
            .any(|finding| finding.review == Review::Redact && !finding.secret.is_empty());
        if has_targets
            && !busy
            && self.receiver.is_none()
            && !self.branch_load_attempted
            && (self.branches.is_empty() || self.branch_snapshot_stale)
        {
            self.load_affected_branches();
        }
        if !has_targets {
            ui.weak("Mark a finding Redact to identify affected branches.");
            return;
        }
        if self.receiver.is_some() && self.branch_load_attempted {
            ui.weak("Loading affected branches…");
        }
        if self.branch_snapshot_stale {
            ui.colored_label(
                ui.visuals().warn_fg_color,
                "Branch information needs to be refreshed before applying.",
            );
        }
        let mut shown = 0;
        for (i, branch) in self.branches.iter().enumerate() {
            if !group_index.is_some_and(|group| {
                self.branch_workspaces
                    .get(&branch.name)
                    .is_some_and(|groups| groups.contains(&group))
            }) {
                continue;
            }
            shown += 1;
            ui.horizontal(|ui| {
                ui.add_enabled(
                    !busy && self.receiver.is_none() && !self.branch_snapshot_stale,
                    egui::Checkbox::new(
                        &mut self.checked[i],
                        mask_known_values(&branch.name, known_values),
                    ),
                );
                let included = self.checked[i];
                super::visual::tag(
                    ui,
                    if included { "Included" } else { "Excluded" },
                    if included {
                        Color32::from_rgb(119, 202, 173)
                    } else {
                        ui.visuals().warn_fg_color
                    },
                );
            });
        }
        if shown == 0 && self.receiver.is_none() {
            ui.weak("No affected branches are available for values marked Redact in this workspace. Check Activity if loading failed.");
        }
        ui.weak("Inclusion applies to this branch across the repository-wide apply plan.");
        if ui
            .add_enabled(
                !busy && self.receiver.is_none(),
                egui::Button::new("View affected branches and history"),
            )
            .clicked()
        {
            self.open_affected_branches();
        }
    }

    fn render_inspection_workspace(
        &mut self,
        ctx: &egui::Context,
        busy: bool,
        known_values: &[String],
    ) {
        let Some(index) = self.selected else {
            self.inspection_open = false;
            return;
        };
        let finding = self.findings[index].clone();
        let related = self
            .value_groups
            .iter()
            .find(|group| group.contains(&index))
            .cloned()
            .unwrap_or_else(|| vec![index]);
        egui::SidePanel::left("inspection_navigation")
            .resizable(true)
            .default_width(400.0)
            .min_width(240.0)
            .show(ctx, |ui| {
                if ui.button("Back to finding details").clicked() {
                    self.inspection_open = false;
                    self.file_reveal = false;
                    self.diff_cache = None;
                }
                ui.add_space(6.0);
                self.render_review_completion_action(ui, busy);
                egui::ScrollArea::vertical()
                    .id_salt("inspection_navigation_scroll")
                    .show(ui, |ui| {
                        self.render_file_tree(ui, &finding, &related, busy, known_values);
                    });
            });
        egui::CentralPanel::default().show(ctx, |ui| {
            ui.add_space(8.0);
            self.render_file_preview(ui, &finding, &related, busy, known_values);
        });
    }

    fn render_review_completion_action(&mut self, ui: &mut egui::Ui, busy: bool) {
        if !self.findings.is_empty()
            && self
                .findings
                .iter()
                .all(|finding| finding.review != Review::Unreviewed)
            && ui
                .add_enabled(
                    !busy,
                    egui::Button::new("Review resolutions and next steps"),
                )
                .clicked()
        {
            self.review_complete_confirm = true;
        }
    }

    fn render_review_complete(&mut self, ctx: &egui::Context, busy: bool) {
        if !self.review_complete_confirm {
            return;
        }
        let redact = self
            .findings
            .iter()
            .filter(|f| f.review == Review::Redact)
            .count();
        let first_redact = self
            .findings
            .iter()
            .position(|f| f.review == Review::Redact && !f.secret.is_empty());
        egui::Window::new("Review resolutions")
            .collapsible(false)
            .resizable(false)
            .show(ctx, |ui| {
                ui.label(format!("All {} findings have saved review decisions. {} marked for redaction.", self.findings.len(), redact));
                if redact > 0 {
                    ui.label("Apply all values marked Redact together to new local branches. Selecting Redact does not change repository history.");
                } else {
                    ui.label("No findings are marked for redaction.");
                }
                if redact > 0 && first_redact.is_none() {
                    ui.label("The detected values for these findings are unavailable, so redaction cannot be prepared.");
                }
                ui.horizontal(|ui| {
                    if ui.add_enabled(!busy && first_redact.is_some(), egui::Button::new(RichText::new("Apply review").strong()).fill(Color32::from_rgb(35, 104, 101))).clicked() {
                        self.selected = first_redact;
                        self.review_complete_confirm = false;
                        self.open_affected_branches();
                        self.history_output = None;
                        self.rewrite_confirm = false;
                        self.file_preview = None;
                        self.file_comparison = None;
                        self.file_reveal = false;
                        self.diff_cache = None;
                        self.completion_output = None;
                    }
                    if ui.button("Close").clicked() { self.review_complete_confirm = false; }
                });
            });
    }
}
