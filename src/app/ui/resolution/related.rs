use super::*;

impl App {
    pub(super) fn render_related_findings(
        &mut self,
        ui: &mut egui::Ui,
        index: usize,
        f: &Finding,
        related: &[usize],
        busy: bool,
        known_values: &[String],
        select_related: &mut Option<usize>,
    ) {
        self.bulk_selected
            .retain(|selected| related.contains(selected));
        ui.separator();
        ui.label(
            RichText::new(format!("RELATED FINDINGS · {}", related.len()))
                .small()
                .strong(),
        );
        if f.secret.is_empty() {
            ui.label("No usable value was reported; this finding is kept separate.");
        } else {
            ui.label(format!("{} finding(s) in this scan", related.len()));
            ui.label(RichText::new("Exact values are grouped automatically. Classification applies to each finding.").small().weak());
        }
        egui::ScrollArea::vertical()
            .id_salt("related_findings")
            .max_height(180.0)
            .show(ui, |ui| {
                for related_index in related.iter().copied() {
                    let item = &self.findings[related_index];
                    let location = format!(
                        "{}:{} · {}",
                        if item.file.is_empty() {
                            "Unknown file".into()
                        } else {
                            mask_known_values(&item.file, &known_values)
                        },
                        if item.line.is_empty() {
                            "?".into()
                        } else {
                            mask_known_values(&item.line, &known_values)
                        },
                        if item.commit.is_empty() {
                            "Unknown commit".to_owned()
                        } else {
                            mask_known_values(&item.commit, &known_values)
                                .chars()
                                .take(10)
                                .collect()
                        }
                    );
                    ui.horizontal(|ui| {
                        let mut checked = self.bulk_selected.contains(&related_index);
                        if ui
                            .add_enabled(!busy, egui::Checkbox::new(&mut checked, ""))
                            .on_hover_text("Select finding for bulk review")
                            .changed()
                        {
                            if checked {
                                self.bulk_selected.insert(related_index);
                            } else {
                                self.bulk_selected.remove(&related_index);
                            }
                            self.bulk_confirm = false;
                            let mut reviews = self
                                .bulk_selected
                                .iter()
                                .map(|&i| self.findings[i].review.clone());
                            self.bulk_review = reviews
                                .next()
                                .filter(|first| reviews.all(|review| review == *first));
                        }
                        if ui
                            .add_enabled(
                                !busy,
                                crate::app::ui::visual::selection(
                                    egui::Button::new(location).wrap().min_size(egui::vec2(
                                        (ui.available_width() - 120.0).max(80.0),
                                        30.0,
                                    )),
                                    related_index == index,
                                ),
                            )
                            .on_hover_text(mask_known_values(&item.commit, known_values))
                            .clicked()
                        {
                            *select_related = Some(related_index);
                        }
                        crate::app::ui::visual::review_tag(ui, &item.review);
                    });
                }
            });
        ui.weak("Select findings with the checkboxes to change their review status together, or click a finding to review it individually.");
        if !self.bulk_selected.is_empty() {
            ui.horizontal_wrapped(|ui| {
                ui.label(format!("{} selected", self.bulk_selected.len()));
                let before = self.bulk_review.clone();
                ui.add_enabled_ui(!busy, |ui| {
                    egui::ComboBox::from_id_salt("bulk_review")
                        .selected_text(
                            self.bulk_review
                                .as_ref()
                                .map_or("Mixed decisions", Review::label),
                        )
                        .show_ui(ui, |ui| {
                            ui.selectable_value(
                                &mut self.bulk_review,
                                Some(Review::Unreviewed),
                                "Not reviewed",
                            );
                            ui.selectable_value(
                                &mut self.bulk_review,
                                Some(Review::Redact),
                                "Redact",
                            );
                            ui.selectable_value(
                                &mut self.bulk_review,
                                Some(Review::FalsePositive),
                                "False positive",
                            );
                            ui.selectable_value(
                                &mut self.bulk_review,
                                Some(Review::AcceptedRisk),
                                "Accepted risk",
                            );
                        });
                });
                if before != self.bulk_review {
                    self.bulk_confirm = false;
                }
                if ui
                    .add_enabled(
                        !busy && self.bulk_review.is_some(),
                        egui::Button::new("Review selection…"),
                    )
                    .clicked()
                {
                    self.bulk_confirm = true;
                }
            });
            if self.bulk_confirm {
                ui.label(format!("Apply '{}' to {} selected findings? Findings without complete identity will be skipped.", self.bulk_review.as_ref().unwrap().label(), self.bulk_selected.len()));
                ui.horizontal(|ui| {
                    if ui
                        .add_enabled(
                            !busy,
                            egui::Button::new(RichText::new("Confirm review").strong())
                                .fill(Color32::from_rgb(35, 104, 101)),
                        )
                        .clicked()
                    {
                        let selected: Vec<usize> = self.bulk_selected.iter().copied().collect();
                        let updates: Vec<Finding> = selected
                            .iter()
                            .map(|&i| {
                                let mut finding = self.findings[i].clone();
                                finding.review = self.bulk_review.clone().unwrap();
                                finding
                            })
                            .collect();
                        match sherlock_reviews::ReviewStore::standard()
                            .and_then(|store| store.save_many(&self.repo(), &updates))
                        {
                            Ok(result) => {
                                self.branch_snapshot_stale = true;
                                self.branch_load_attempted = false;
                                self.rewrite_confirm = false;
                                self.conflict_acknowledged = false;
                                for saved in &result.saved {
                                    self.findings[selected[*saved]].review =
                                        self.bulk_review.clone().unwrap();
                                }
                                if !self.findings.is_empty()
                                    && self
                                        .findings
                                        .iter()
                                        .all(|finding| finding.review != Review::Unreviewed)
                                {
                                    self.review_complete_confirm = true;
                                }
                                let failure = result
                                    .rejected
                                    .iter()
                                    .map(|(i, reason)| {
                                        let finding = &self.findings[selected[*i]];
                                        format!(
                                            "{}:{}: {}",
                                            mask_known_values(&finding.file, &known_values),
                                            mask_known_values(&finding.line, &known_values),
                                            reason
                                        )
                                    })
                                    .collect::<Vec<_>>()
                                    .join("; ");
                                self.status = format!(
                                    "Saved {} review(s); {} skipped. {}",
                                    result.saved.len(),
                                    result.rejected.len(),
                                    failure
                                );
                            }
                            Err(error) => self.status = format!("No reviews saved: {error}"),
                        }
                        self.bulk_confirm = false;
                    }
                    if ui.button("Cancel").clicked() {
                        self.bulk_confirm = false;
                    }
                });
            }
        }
    }
}
