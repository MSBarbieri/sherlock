use super::*;

impl App {
    pub(in crate::app) fn open_affected_branches(&mut self) {
        let entering = !self.branches_open || self.page != Page::Resolution;
        self.page = Page::Resolution;
        self.inspection_open = false;
        self.branches_open = true;
        self.file_reveal = false;
        if entering
            && self.receiver.is_none()
            && (self.branches.is_empty() || self.branch_snapshot_stale)
            && self
                .findings
                .iter()
                .any(|item| item.review == Review::Redact && !item.secret.is_empty())
        {
            self.load_affected_branches();
        } else if entering && self.receiver.is_none() && !self.branches.is_empty() {
            if self
                .history_reference
                .as_ref()
                .is_none_or(|name| !self.branches.iter().any(|branch| &branch.name == name))
            {
                self.history_reference = self.branches.first().map(|branch| branch.name.clone());
            }
            if let Some(selected) = self.selected {
                let related = self
                    .value_groups
                    .iter()
                    .find(|group| group.contains(&selected))
                    .cloned()
                    .unwrap_or_else(|| vec![selected]);
                self.load_history(&related);
            }
        }
    }

    pub(in crate::app) fn load_affected_branches(&mut self) {
        self.branch_load_attempted = true;
        let p = self.repo();
        let values: std::collections::HashSet<_> = self
            .findings
            .iter()
            .filter(|item| item.review == Review::Redact && !item.secret.is_empty())
            .map(|item| item.secret.as_str())
            .collect();
        let occurrences: Vec<Finding> = self
            .findings
            .iter()
            .filter(|item| values.contains(item.secret.as_str()))
            .cloned()
            .collect();
        let groups: Vec<Vec<Finding>> = self
            .value_groups
            .iter()
            .map(|group| group.iter().map(|&i| self.findings[i].clone()).collect())
            .collect();
        self.history_output = None;
        self.status = "Checking local and remote-tracking refs…".into();
        self.task(move || {
            ResultMessage::Branches((|| {
                let refs = sherlock_git::branches_for_findings(&p, &occurrences)?;
                let snapshots = sherlock_git::snapshot_refs(&p, &refs)?;
                let mut workspaces = std::collections::HashMap::<String, Vec<usize>>::new();
                for (index, group) in groups.iter().enumerate() {
                    let eligible: std::collections::HashSet<_> = group
                        .iter()
                        .filter(|f| f.review == Review::Redact && !f.secret.is_empty())
                        .map(|f| f.secret.as_str())
                        .collect();
                    let findings: Vec<_> = group
                        .iter()
                        .filter(|f| eligible.contains(f.secret.as_str()))
                        .cloned()
                        .collect();
                    if findings.iter().all(|finding| finding.commit.is_empty()) {
                        continue;
                    }
                    for name in sherlock_git::branches_for_findings(&p, &findings)? {
                        workspaces.entry(name).or_default().push(index);
                    }
                }
                Ok((snapshots, workspaces))
            })())
        });
    }

    pub(in crate::app) fn render_branch_selection(
        &mut self,
        ui: &mut egui::Ui,
        _f: &Finding,
        related: &[usize],
        busy: bool,
        known_values: &[String],
    ) {
        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            crate::app::ui::icons::show(ui, crate::app::ui::icons::Icon::Branch);
            ui.label(
                RichText::new(format!("BRANCHES TO INCLUDE · {}", self.branches.len()))
                    .small()
                    .strong(),
            );
            ui.add_space(8.0);
            crate::app::ui::icons::show(ui, crate::app::ui::icons::Icon::Refresh);
            if ui
                .add_enabled(!busy, egui::Button::new("Refresh"))
                .clicked()
            {
                self.load_affected_branches();
            }
        });
        ui.label(
            RichText::new(
                "Select branches to include, and choose a branch to inspect its history.",
            )
            .small()
            .weak(),
        );
        ui.add_space(4.0);
        if self.branches.is_empty() {
            if busy {
                ui.weak("Loading affected branches…");
            } else if !self
                .findings
                .iter()
                .any(|item| item.review == Review::Redact && !item.secret.is_empty())
            {
                ui.weak("Mark a finding Redact to find affected branches.");
            } else {
                ui.weak(
                    "No affected branches loaded. Check the activity message or refresh to retry.",
                );
            }
        }
        if !self.branches.is_empty() {
            ui.horizontal_wrapped(|ui| {
                if ui
                    .add_enabled(!busy, egui::Button::new("Select all"))
                    .clicked()
                {
                    self.checked.fill(true);
                }
                if ui
                    .add_enabled(!busy, egui::Button::new("Clear selection"))
                    .clicked()
                {
                    self.checked.fill(false);
                }
            });
        }
        if self.branch_snapshot_stale {
            ui.colored_label(
                ui.visuals().warn_fg_color,
                "Repository refs changed. Refresh affected branches and reload the graph before preparing a rewrite.",
            );
        }
        let mut focus_branch = None;
        egui::ScrollArea::vertical()
            .id_salt("affected_branch_list")
            .auto_shrink([false, true])
            .max_height((ui.available_height() - 120.0).max(100.0))
            .show(ui, |ui| {
                for (i, branch) in self.branches.iter().enumerate() {
                    ui.group(|ui| {
                        ui.set_min_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.add_enabled(!busy, egui::Checkbox::new(&mut self.checked[i], ""))
                                .on_hover_text("Include this branch in the apply plan");
                            let branch_name = mask_known_values(&branch.name, known_values);
                            let branch_label = crate::app::ui::visual::shortened(&branch_name, 45);
                            if ui
                                .add_enabled(
                                    !busy && !self.branch_snapshot_stale,
                                    crate::app::ui::visual::selection(
                                        egui::Button::new(branch_label)
                                            .min_size(egui::vec2(ui.available_width(), 0.0)),
                                        self.history_reference.as_deref()
                                            == Some(branch.name.as_str()),
                                    ),
                                )
                                .on_hover_text(format!("Inspect history: {branch_name}"))
                                .clicked()
                            {
                                focus_branch = Some(branch.name.clone());
                            }
                        });
                        ui.horizontal_wrapped(|ui| {
                            let included = self.checked[i];
                            crate::app::ui::visual::tag(
                                ui,
                                if included { "Included" } else { "Excluded" },
                                if included {
                                    Color32::from_rgb(119, 202, 173)
                                } else {
                                    ui.visuals().warn_fg_color
                                },
                            );
                            if self.history_reference.as_deref() == Some(branch.name.as_str()) {
                                ui.label(RichText::new("Viewing history").small().weak());
                            }
                        });
                        if let Some(groups) = self.branch_workspaces.get(&branch.name) {
                            let labels: Vec<String> = groups
                                .iter()
                                .filter_map(|group| {
                                    self.value_groups
                                        .get(*group)
                                        .and_then(|g| g.first())
                                        .and_then(|i| self.findings.get(*i))
                                        .map(|finding| {
                                            format!(
                                                "{} · {}:{}",
                                                mask_known_values(&finding.rule, known_values),
                                                mask_known_values(&finding.file, known_values),
                                                mask_known_values(&finding.line, known_values)
                                            )
                                        })
                                })
                                .collect();
                            if let Some(first) = labels.first() {
                                ui.label(
                                    RichText::new(if labels.len() > 1 {
                                        format!("{}  ·  +{} more", first, labels.len() - 1)
                                    } else {
                                        first.clone()
                                    })
                                    .small()
                                    .weak(),
                                )
                                .on_hover_text(labels.join("\n"));
                            }
                        }
                    });
                }
            });
        if let Some(reference) = focus_branch {
            self.history_reference = Some(reference);
            self.history_selected_commit = None;
            self.history_limit = 500;
            self.load_history(related);
        }
        if !self.branches.is_empty() {
            let selected_count = self.checked.iter().filter(|checked| **checked).count();
            let excluded_count = self.branches.len() - selected_count;
            ui.add_space(4.0);
            ui.label(
                RichText::new(format!(
                    "{selected_count} selected · {excluded_count} excluded"
                ))
                .small()
                .weak(),
            );
            if excluded_count > 0 {
                ui.label(RichText::new("Excluded refs will not get redacted branches and may still contain secrets.").color(ui.visuals().warn_fg_color));
            }
            if self
                .findings
                .iter()
                .any(|item| item.review == Review::Redact && item.commit.is_empty())
            {
                ui.label(RichText::new("Some findings have no commit, so their affected branches could not be identified.").color(ui.visuals().warn_fg_color));
            }
        }
    }

    pub(in crate::app) fn render_branch_history(
        &mut self,
        ui: &mut egui::Ui,
        _f: &Finding,
        related: &[usize],
        busy: bool,
        known_values: &[String],
    ) {
        ui.horizontal(|ui| {
            crate::app::ui::icons::show(ui, crate::app::ui::icons::Icon::Commit);
            ui.heading("Commit history");
        });
        if let Some(reference) = &self.history_reference {
            ui.label(format!(
                "Inspecting: {}",
                mask_known_values(reference, known_values)
            ));
            ui.weak("Shows the reference branch and available branches containing its tip, including merge descendants. Git ancestry does not identify squash or rebase merges.");
        } else {
            ui.weak(if busy {
                "Loading branch history…"
            } else {
                "Choose a branch to view its history."
            });
        }
        if self.history_output.is_none() && busy {
            ui.weak("Loading commit history…");
        }
        let mut expand_history = false;
        let mut navigate = None;
        if let Some(history) = &self.history_output {
            match history {
                Err(error) => {
                    ui.colored_label(
                        ui.visuals().warn_fg_color,
                        format!(
                            "History incomplete: {}",
                            mask_known_values(error, known_values)
                        ),
                    );
                }
                Ok(view) => {
                    ui.horizontal_wrapped(|ui| {
                        ui.colored_label(Color32::from_rgb(237, 180, 96), "Observed finding");
                        ui.label(
                            RichText::new("Diamond: merge · Circle: commit")
                                .small()
                                .weak(),
                        );
                    });
                    ui.label(RichText::new("Unmarked commits are not known to be clean. Moves and disappearances are not inferred.").small().weak());
                    if view.history.shallow {
                        ui.colored_label(ui.visuals().warn_fg_color, "This repository has incomplete shallow history. Obtain complete history before preparing a rewrite.");
                    }
                    if view.truncated {
                        ui.colored_label(
                            ui.visuals().warn_fg_color,
                            "Older ancestry is not shown until more history is loaded.",
                        );
                    }
                    if view.truncated
                        && ui
                            .add_enabled(!busy, egui::Button::new("Load more history"))
                            .clicked()
                    {
                        expand_history = true;
                    }
                    let reference = self.branches.iter().find(|branch| {
                        self.history_reference.as_deref() == Some(branch.name.as_str())
                    });
                    let reference_branches = reference.map(std::slice::from_ref).unwrap_or(&[]);
                    let reference_checked = if reference.is_some() {
                        &[true][..]
                    } else {
                        &[]
                    };
                    if let Some(commit) = super::super::graph::show(
                        ui,
                        view,
                        reference_branches,
                        reference_checked,
                        self.history_selected_commit.as_deref(),
                        known_values,
                        busy,
                        "history_graph",
                    ) {
                        self.history_selected_commit = Some(commit);
                    }
                    if let Some(commit) = self.history_selected_commit.as_ref().and_then(|id| {
                        view.history
                            .commits
                            .iter()
                            .find(|commit| &commit.commit == id)
                    }) {
                        ui.label(format!(
                            "Observed findings at {}",
                            mask_known_values(&commit.commit, known_values)
                        ));
                        for local_index in &commit.finding_indices {
                            let index = view.finding_indices[*local_index];
                            let item = &self.findings[index];
                            let label = format!(
                                "{}:{} · {}",
                                mask_known_values(&item.file, known_values),
                                mask_known_values(&item.line, known_values),
                                mask_known_values(&item.rule, known_values)
                            );
                            if ui.add_enabled(!busy, egui::Button::new(label)).clicked() {
                                navigate = Some(index);
                            }
                        }
                    }
                    for unplaced in &view.history.unplaced {
                        let finding = &self.findings[view.finding_indices[unplaced.finding_index]];
                        ui.label(format!(
                            "Unplaced finding · {}:{} · {}",
                            mask_known_values(&finding.file, known_values),
                            mask_known_values(&finding.line, known_values),
                            unplaced.reason
                        ));
                    }
                }
            }
        }
        if expand_history {
            self.history_limit = self.history_limit.saturating_add(500);
            self.load_history(related);
        }
        if let Some(index) = navigate {
            self.selected = Some(index);
            self.rewrite_confirm = false;
            self.revealed = None;
            self.file_preview = None;
            self.file_comparison = None;
            self.file_reveal = false;
            let finding = self.findings[index].clone();
            let repo = self.repo();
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
    pub(in crate::app) fn load_history(&mut self, related: &[usize]) {
        let repo = self.repo();
        let occurrences: Vec<Finding> = related.iter().map(|&i| self.findings[i].clone()).collect();
        let finding_indices = related.to_vec();
        let limit = self.history_limit;
        let reference = if self.branches_open {
            self.history_reference.clone()
        } else {
            None
        };
        self.history_output = None;
        self.status = "Loading reported commit history…".into();
        self.task(move || {
            ResultMessage::History((|| {
                let mut names = std::collections::BTreeSet::new();
                if let Some(reference) = reference {
                    let snapshots =
                        sherlock_git::snapshot_refs(&repo, std::slice::from_ref(&reference))?;
                    names.extend(sherlock_git::branches(&repo, &snapshots[0].tip)?);
                    names.insert(reference);
                } else {
                    let placed = sherlock_git::secret_history(&repo, &occurrences, &[])?;
                    for commit in &placed.commits {
                        names.extend(sherlock_git::branches(&repo, &commit.commit)?);
                    }
                }
                let names: Vec<_> = names.into_iter().collect();
                let history = sherlock_git::secret_history(&repo, &occurrences, &names)?;
                let (lines, truncated) = sherlock_git::history_graph_page(&repo, &history, limit)?;
                Ok(HistoryView {
                    history,
                    lines,
                    truncated,
                    finding_indices,
                })
            })())
        });
    }
}
