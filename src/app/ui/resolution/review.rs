use super::*;

impl App {
    pub(super) fn render_review_decision(&mut self, ui: &mut egui::Ui, index: usize, busy: bool) {
        let finding = self.findings[index].clone();
        let id = egui::Id::new((
            "finding_review_draft",
            &self.repo,
            &finding.commit,
            &finding.file,
            &finding.line,
            &finding.secret,
            &finding.review.label(),
        ));
        let mut draft = ui
            .ctx()
            .data_mut(|data| data.get_temp::<Review>(id))
            .unwrap_or_else(|| finding.review.clone());
        ui.horizontal_wrapped(|ui| {
            ui.label("Saved review:");
            crate::app::ui::visual::review_tag(ui, &finding.review);
            ui.add_enabled_ui(!busy, |ui| {
                egui::ComboBox::from_id_salt(("finding_review_choice", index))
                    .selected_text(draft.label())
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut draft, Review::Unreviewed, "Not reviewed");
                        ui.selectable_value(&mut draft, Review::Redact, "Redact");
                        ui.selectable_value(&mut draft, Review::FalsePositive, "False positive");
                        ui.selectable_value(&mut draft, Review::AcceptedRisk, "Accepted risk");
                    });
            });
            if ui
                .add_enabled(
                    !busy && draft != finding.review,
                    egui::Button::new(RichText::new("Confirm review").strong())
                        .fill(Color32::from_rgb(35, 104, 101)),
                )
                .clicked()
            {
                let mut updated = finding.clone();
                updated.review = draft.clone();
                match sherlock_reviews::ReviewStore::standard()
                    .and_then(|store| store.save(&self.repo(), &updated))
                {
                    Ok(()) => {
                        self.findings[index].review = draft.clone();
                        self.branch_snapshot_stale = true;
                        self.branch_load_attempted = false;
                        self.rewrite_confirm = false;
                        self.conflict_acknowledged = false;
                        self.status = "Review decision saved locally.".into();
                        ui.ctx().data_mut(|data| data.remove::<Review>(id));
                        if self.inspection_open && draft != Review::Unreviewed {
                            let reviews: Vec<Review> =
                                self.findings.iter().map(|f| f.review.clone()).collect();
                            let next = crate::app::investigation::next_unreviewed(&reviews, index);
                            self.inspection_open = true;
                            if let Some(next) = next {
                                let finding = self.findings[next].clone();
                                let repo = self.repo();
                                self.selected = Some(next);
                                self.branches.clear();
                                self.checked.clear();
                                self.history_output = None;
                                self.rewrite_confirm = false;
                                self.file_preview = None;
                                self.file_comparison = None;
                                self.file_reveal = false;
                                self.diff_cache = None;
                                self.task(move || {
                                    ResultMessage::FilePreview(
                                        next,
                                        sherlock_git::preview_file(
                                            &repo,
                                            &finding.commit,
                                            &finding.file,
                                            &finding.secret,
                                        ),
                                    )
                                });
                            } else {
                                self.review_complete_confirm = true;
                            }
                        }
                    }
                    Err(error) => self.status = format!("Could not save review: {error}"),
                }
            }
        });
        if draft != self.findings[index].review {
            ui.ctx().data_mut(|data| data.insert_temp(id, draft));
            ui.weak("Selection is not saved until you confirm it.");
        } else {
            ui.ctx().data_mut(|data| data.remove::<Review>(id));
        }
        ui.label(RichText::new("A review applies to this finding. Redaction replaces the current exact value throughout selected branch history.").small().weak());
    }
}
