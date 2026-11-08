use super::*;

impl App {
    pub(in crate::app) fn render_rewrite_preparation(
        &mut self,
        ui: &mut egui::Ui,
        busy: bool,
        known_values: &[String],
    ) {
        let mut values: Vec<String> = self
            .findings
            .iter()
            .filter(|f| f.review == Review::Redact && !f.secret.is_empty())
            .map(|f| f.secret.clone())
            .collect();
        values.sort();
        values.dedup();
        let occurrences: Vec<Finding> = self
            .findings
            .iter()
            .filter(|f| values.contains(&f.secret))
            .cloned()
            .collect();
        let conflicts: Vec<&Finding> = occurrences
            .iter()
            .filter(|f| matches!(f.review, Review::FalsePositive | Review::AcceptedRisk))
            .collect();
        let unreviewed = self
            .findings
            .iter()
            .filter(|f| f.review == Review::Unreviewed && !values.contains(&f.secret))
            .count();
        let unavailable = self
            .findings
            .iter()
            .filter(|f| f.review == Review::Redact && f.secret.is_empty())
            .count();
        let selected_count = self.checked.iter().filter(|checked| **checked).count();
        ui.heading("Apply review");
        ui.label("Review the repository-wide changes before creating redacted branches.");
        ui.add_space(8.0);
        ui.heading("Overview");
        ui.label(format!(
            "{} distinct values marked Redact · {selected_count} selected branches",
            values.len()
        ));
        ui.label(format!("{unreviewed} unreviewed finding(s) with excluded values · {unavailable} Redact finding(s) with unavailable values"));
        ui.label("Every included value is replaced throughout each selected branch's supported history. One output branch is created per source branch.");
        ui.weak("Original branches remain sensitive; nothing is pushed. Findings without commits may not identify all affected branches.");
        ui.add_space(8.0);
        ui.strong("Values to redact");
        if values.is_empty() {
            ui.weak("No available values have a finding marked Redact. Review findings to add them to this plan.");
        }
        for (index, value) in values.iter().enumerate() {
            if let Some(finding) = self
                .findings
                .iter()
                .find(|f| f.secret == *value && f.review == Review::Redact)
            {
                let count = occurrences.iter().filter(|f| f.secret == *value).count();
                ui.label(format!(
                    "Value {} · {} · {}:{} · {} finding(s)",
                    index + 1,
                    mask_known_values(&finding.rule, known_values),
                    mask_known_values(&finding.file, known_values),
                    mask_known_values(&finding.line, known_values),
                    count
                ));
            }
        }
        ui.add_space(8.0);
        ui.strong("Source branches");
        if self.branches.is_empty() {
            ui.weak("Find affected branches and select the branches to include.");
        }
        if ui
            .add_enabled(
                !busy && !self.findings.is_empty(),
                egui::Button::new("Find or change affected branches →"),
            )
            .clicked()
        {
            if self.selected.is_none() {
                self.selected = Some(0);
            }
            self.page = Page::Resolution;
            self.inspection_open = false;
            self.links_open = false;
            self.branches_open = true;
            self.rewrite_confirm = false;
        }
        for (branch, selected) in self.branches.iter().zip(&self.checked) {
            ui.label(format!(
                "{} · {}",
                if *selected { "Included" } else { "Excluded" },
                mask_known_values(&branch.name, known_values)
            ));
        }
        if !conflicts.is_empty() {
            ui.colored_label(Color32::YELLOW, "Some findings for included values have conflicting classifications. Their matching text will still be replaced:");
            for item in &conflicts {
                ui.label(format!(
                    "{} · {}:{}",
                    item.review.label(),
                    mask_known_values(&item.file, known_values),
                    mask_known_values(&item.line, known_values)
                ));
            }
            ui.checkbox(
                &mut self.conflict_acknowledged,
                "I understand these conflicting classifications will also be affected",
            );
        }
        if self.branch_snapshot_stale {
            ui.colored_label(
                Color32::YELLOW,
                "Refresh affected branches before applying.",
            );
        }
        let ready = !busy
            && !values.is_empty()
            && selected_count > 0
            && !self.branch_snapshot_stale
            && (conflicts.is_empty() || self.conflict_acknowledged);
        if ui
            .add_enabled(ready, egui::Button::new("Review apply plan →"))
            .clicked()
        {
            self.rewrite_confirm = true;
        }
        if self.rewrite_confirm {
            ui.group(|ui| {
                ui.strong("Confirm local combined apply");
                ui.label(format!("Replace {} values across {selected_count} selected source branches, creating one new branch for each.", values.len()));
                ui.horizontal(|ui| {
                    if ui.button("Cancel").clicked() { self.rewrite_confirm = false; }
                    if ui.add_enabled(ready, egui::Button::new("Apply review locally")).clicked() {
                        self.rewrite_confirm = false;
                        let repo = self.repo();
                        let refs: Vec<_> = self.branches.iter().zip(&self.checked).filter(|(_, selected)| **selected).map(|(b, _)| b.clone()).collect();
                        let excluded_refs = self.branches.iter().zip(&self.checked).filter(|(_, selected)| !**selected).map(|(b, _)| b.name.clone()).collect();
                        let has_unplaced_findings = occurrences.iter().any(|item| item.commit.is_empty());
                        let values = values.clone();
                        let occurrences = occurrences.clone();
                        self.prepared = None;
                        self.verification_output = None;
                        self.exact_locations.clear();
                        self.exact_location_error = None;
                        self.rewritten_history = None;
                        self.scanner_output = None;
                        self.scanner_findings.clear();
                        self.scanner_used = None;
                        self.completion_output = None;
                        self.status = "Applying review to new local branches…".into();
                        self.task(move || ResultMessage::Rewrite((|| {
                            let result = sherlock_git::apply_review_locally(&repo, &occurrences, &refs)?;
                            Ok((PreparedRewrite { source: repo.clone(), destination: repo, source_refs: refs.iter().map(|r| r.name.clone()).collect(), commits: result.commits, excluded_refs, has_unplaced_findings, refs: result.refs, value: values[0].clone(), values }, result.status))
                        })()));
                    }
                });
            });
        }
    }
}
