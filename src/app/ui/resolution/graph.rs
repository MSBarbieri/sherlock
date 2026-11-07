use super::*;

use std::collections::{HashMap, HashSet};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Scope {
    selected: bool,
    excluded: bool,
}

impl Scope {
    fn label(self) -> &'static str {
        match (self.selected, self.excluded) {
            (true, true) => "shared by selected and excluded branches",
            (true, false) => "selected branch ancestry",
            (false, true) => "excluded branch ancestry",
            _ => "scope unknown",
        }
    }
    fn color(self) -> Color32 {
        match (self.selected, self.excluded) {
            (true, true) => Color32::from_rgb(184, 155, 230),
            (true, false) => Color32::from_rgb(103, 194, 188),
            (false, true) => Color32::from_rgb(232, 164, 113),
            _ => Color32::from_rgb(120, 122, 132),
        }
    }
}

fn scopes(
    lines: &[sherlock_git::GraphLine],
    refs: &[sherlock_git::RefSnapshot],
    branches: &[sherlock_git::RefSnapshot],
    checked: &[bool],
) -> HashMap<String, Scope> {
    let parents: HashMap<_, _> = lines
        .iter()
        .filter_map(|row| row.commit.as_ref().map(|id| (id.as_str(), &row.parents)))
        .collect();
    let mut result: HashMap<String, Scope> = HashMap::new();
    // If any selected or excluded tip is unavailable, it could share ancestry
    // with any visible commit. Avoid claiming exclusive membership in that case.
    if branches.iter().enumerate().any(|(index, branch)| {
        checked.get(index).is_none()
            || !refs
                .iter()
                .any(|r| r.name == branch.name && r.tip == branch.tip)
            || !parents.contains_key(branch.tip.as_str())
    }) {
        return result;
    }
    for (index, branch) in branches.iter().enumerate() {
        let Some(&selected) = checked.get(index) else {
            continue;
        };
        // Never attribute a changed branch snapshot to the graph's older tip.
        if !refs
            .iter()
            .any(|r| r.name == branch.name && r.tip == branch.tip)
        {
            continue;
        }
        let mut pending = vec![branch.tip.as_str()];
        let mut seen = HashSet::new();
        while let Some(id) = pending.pop() {
            let Some(ancestors) = parents.get(id) else {
                continue;
            };
            if !seen.insert(id) {
                continue;
            }
            let scope = result.entry(id.to_owned()).or_default();
            if selected {
                scope.selected = true
            } else {
                scope.excluded = true
            }
            pending.extend(ancestors.iter().map(String::as_str));
        }
    }
    result
}

/// Render Git's graph cells as lines. Cell positions come from `git log --graph`,
/// so the presentation does not infer parent relationships from branch names.
pub(super) fn show(
    ui: &mut egui::Ui,
    view: &HistoryView,
    branches: &[sherlock_git::RefSnapshot],
    checked: &[bool],
    selected: Option<&str>,
    known_values: &[String],
    busy: bool,
    id: &str,
) -> Option<String> {
    let mut choose = None;
    let scopes = scopes(&view.lines, &view.history.refs, branches, checked);
    ui.horizontal_wrapped(|ui| {
        for scope in [
            Scope {
                selected: true,
                excluded: false,
            },
            Scope {
                selected: false,
                excluded: true,
            },
            Scope {
                selected: true,
                excluded: true,
            },
            Scope::default(),
        ] {
            ui.colored_label(scope.color(), format!("● {}", scope.label()));
        }
    });
    ui.weak("Commit colors show known ancestry, not findings or rewrite success. Gray connections show graph structure; missing or changed tips have unknown scope.");
    let lane_width = view
        .lines
        .iter()
        .map(|row| row.drawing.chars().count())
        .max()
        .unwrap_or(1) as f32
        * 8.0
        + 12.0;
    egui::ScrollArea::both()
        .id_salt(id)
        .max_height(360.0)
        .show(ui, |ui| {
            ui.spacing_mut().item_spacing.y = 0.0;
            let mut rows = view.lines.iter().peekable();
            while let Some(line) = rows.next() {
                let collapsible = |row: &sherlock_git::GraphLine| {
                    row.commit.as_ref().is_some_and(|commit| {
                        row.parents.len() == 1
                            && row.drawing.chars().all(|c| c == '*' || c == ' ')
                            && !view
                                .history
                                .commits
                                .iter()
                                .any(|item| item.commit == *commit)
                            && !view
                                .history
                                .refs
                                .iter()
                                .any(|reference| reference.tip == *commit)
                    })
                };
                if collapsible(line) {
                    let mut stretch = vec![line];
                    while rows.peek().is_some_and(|row| collapsible(row)) {
                        if rows
                            .peek()
                            .and_then(|row| row.commit.as_ref())
                            .and_then(|id| scopes.get(id))
                            .copied()
                            .unwrap_or_default()
                            != line
                                .commit
                                .as_ref()
                                .and_then(|id| scopes.get(id))
                                .copied()
                                .unwrap_or_default()
                        {
                            break;
                        }
                        stretch.push(rows.next().unwrap());
                    }
                    if stretch.len() > 1 {
                        let fold_id = ui.make_persistent_id((id, &line.commit));
                        let mut expanded =
                            ui.data_mut(|data| data.get_temp::<bool>(fold_id).unwrap_or(false));
                        let (rect, response) = ui.allocate_exact_size(
                            egui::vec2(ui.available_width().max(lane_width + 190.0), 32.0),
                            egui::Sense::click(),
                        );
                        if response.hovered() {
                            ui.painter()
                                .rect_filled(rect, 5.0, Color32::from_rgb(38, 36, 40));
                        }
                        let column = line
                            .drawing
                            .chars()
                            .position(|glyph| glyph == '*')
                            .unwrap_or(0);
                        let x = rect.left() + 10.0 + column as f32 * 8.0;
                        let color = line
                            .commit
                            .as_ref()
                            .and_then(|id| scopes.get(id))
                            .copied()
                            .unwrap_or_default()
                            .color();
                        ui.painter().line_segment(
                            [egui::pos2(x, rect.top()), egui::pos2(x, rect.bottom())],
                            egui::Stroke::new(1.8_f32, color),
                        );
                        ui.painter()
                            .circle_filled(egui::pos2(x, rect.center().y), 3.0, color);
                        let label = format!(
                            "{} {} commits without known findings",
                            if expanded { "▾" } else { "▸" },
                            stretch.len()
                        );
                        response.widget_info(|| {
                            egui::WidgetInfo::labeled(egui::WidgetType::Button, true, &label)
                        });
                        ui.painter().text(
                            egui::pos2(rect.left() + lane_width, rect.center().y),
                            egui::Align2::LEFT_CENTER,
                            label,
                            egui::FontId::proportional(11.0),
                            Color32::from_rgb(156, 158, 169),
                        );
                        if response.clicked() {
                            expanded = !expanded;
                            ui.data_mut(|data| data.insert_temp(fold_id, expanded));
                        }
                        if expanded {
                            for row in stretch {
                                draw_row(
                                    ui,
                                    view,
                                    row,
                                    lane_width,
                                    branches,
                                    checked,
                                    selected,
                                    known_values,
                                    &scopes,
                                    busy,
                                    &mut choose,
                                );
                            }
                        }
                        continue;
                    }
                }
                draw_row(
                    ui,
                    view,
                    line,
                    lane_width,
                    branches,
                    checked,
                    selected,
                    known_values,
                    &scopes,
                    busy,
                    &mut choose,
                );
            }
        });
    choose
}

#[allow(clippy::too_many_arguments)]
fn draw_row(
    ui: &mut egui::Ui,
    view: &HistoryView,
    row: &sherlock_git::GraphLine,
    lane_width: f32,
    branches: &[sherlock_git::RefSnapshot],
    checked: &[bool],
    selected: Option<&str>,
    known_values: &[String],
    scopes: &HashMap<String, Scope>,
    busy: bool,
    choose: &mut Option<String>,
) {
    let occurrence = row
        .commit
        .as_ref()
        .and_then(|id| view.history.commits.iter().find(|item| item.commit == *id));
    let tip_refs: Vec<_> = row
        .commit
        .as_ref()
        .map(|id| {
            view.history
                .refs
                .iter()
                .filter(|reference| reference.tip == *id)
                .collect()
        })
        .unwrap_or_default();
    let is_commit = row.commit.is_some();
    let height = if is_commit {
        if tip_refs.is_empty() {
            48.0
        } else {
            66.0
        }
    } else {
        15.0
    };
    let subject = if row.subject.is_empty() {
        "(no commit message)".to_owned()
    } else {
        mask_known_values(&row.subject, known_values)
    };
    let subject_width = ui
        .painter()
        .layout_no_wrap(
            subject.clone(),
            egui::FontId::proportional(13.0),
            Color32::WHITE,
        )
        .size()
        .x;
    let badges_width: f32 = tip_refs
        .iter()
        .map(|reference| {
            let short = reference
                .name
                .strip_prefix("refs/heads/")
                .or_else(|| reference.name.strip_prefix("refs/remotes/"))
                .unwrap_or(&reference.name);
            let label = format!("{} · selected", mask_known_values(short, known_values));
            ui.painter()
                .layout_no_wrap(label, egui::FontId::proportional(10.5), Color32::WHITE)
                .size()
                .x
                + 16.0
        })
        .sum();
    let width = ui
        .available_width()
        .max(lane_width + subject_width.max(badges_width).max(190.0) + 12.0);
    let (rect, response) = ui.allocate_exact_size(
        egui::vec2(width, height),
        if occurrence.is_some() && !busy {
            egui::Sense::click()
        } else {
            egui::Sense::hover()
        },
    );
    let painter = ui.painter();
    let is_selected = row.commit.as_deref().is_some_and(|id| Some(id) == selected);
    if is_commit && (response.hovered() || is_selected) {
        painter.rect_filled(
            rect.shrink2(egui::vec2(1.0, 1.0)),
            5.0,
            if is_selected {
                Color32::from_rgb(40, 67, 65)
            } else {
                Color32::from_rgb(38, 36, 40)
            },
        );
    }
    let center_y = rect.center().y;
    for (column, glyph) in row.drawing.chars().enumerate() {
        let x = rect.left() + 10.0 + column as f32 * 8.0;
        let color = if matches!(glyph, '*' | 'o') {
            row.commit
                .as_ref()
                .and_then(|id| scopes.get(id))
                .copied()
                .unwrap_or_default()
                .color()
        } else {
            Scope::default().color()
        };
        let stroke = egui::Stroke::new(1.8_f32, color);
        let segment = |a: (f32, f32), b: (f32, f32)| {
            painter.line_segment([egui::pos2(a.0, a.1), egui::pos2(b.0, b.1)], stroke)
        };
        match glyph {
            '|' => {
                segment((x, rect.top()), (x, rect.bottom()));
            }
            '/' => {
                segment((x + 8.0, rect.top()), (x - 8.0, rect.bottom()));
            }
            '\\' => {
                segment((x - 8.0, rect.top()), (x + 8.0, rect.bottom()));
            }
            '_' | '-' => {
                segment((x - 4.0, center_y), (x + 4.0, center_y));
            }
            '.' => {
                segment((x - 4.0, center_y), (x, center_y));
                segment((x, center_y), (x, rect.bottom()));
            }
            '*' | 'o' => {
                segment((x, rect.top()), (x, center_y));
                if !row.parents.is_empty() {
                    segment((x, center_y), (x, rect.bottom()));
                }
                if row
                    .drawing
                    .chars()
                    .nth(column + 1)
                    .is_some_and(|next| matches!(next, '-' | '_' | '.'))
                {
                    segment((x, center_y), (x + 4.0, center_y));
                }
                let node = egui::pos2(x, center_y);
                if occurrence.is_some() {
                    painter.circle_filled(node, 6.0, Color32::from_rgb(237, 180, 96));
                    painter.circle_stroke(node, 8.0, egui::Stroke::new(2.0_f32, color));
                } else if row.parents.len() > 1 {
                    let points = vec![
                        node + egui::vec2(0.0, -5.5),
                        node + egui::vec2(5.5, 0.0),
                        node + egui::vec2(0.0, 5.5),
                        node + egui::vec2(-5.5, 0.0),
                    ];
                    painter.add(egui::Shape::convex_polygon(
                        points,
                        Color32::from_rgb(30, 29, 32),
                        stroke,
                    ));
                } else {
                    painter.circle_filled(node, 4.2, Color32::from_rgb(29, 28, 31));
                    painter.circle_stroke(node, 4.2, stroke);
                }
            }
            _ => {}
        }
    }
    if let Some(id) = &row.commit {
        let scope = scopes.get(id).copied().unwrap_or_default();
        let text_x = rect.left() + lane_width;
        let clip = egui::Rect::from_min_max(egui::pos2(text_x, rect.top()), rect.max);
        let painter = painter.with_clip_rect(clip);
        painter.text(
            egui::pos2(text_x, rect.top() + 7.0),
            egui::Align2::LEFT_TOP,
            subject,
            egui::FontId::proportional(13.0),
            Color32::from_rgb(230, 228, 233),
        );
        let mut meta = mask_known_values(&id[..id.len().min(9)], known_values);
        if row.parents.len() > 1 {
            meta.push_str("  ·  merge");
        }
        meta.push_str("  ·  ");
        meta.push_str(scope.label());
        if let Some(found) = occurrence {
            meta.push_str(&format!("  ·  {} observed", found.finding_indices.len()));
        }
        painter.text(
            egui::pos2(text_x, rect.top() + 26.0),
            egui::Align2::LEFT_TOP,
            meta,
            egui::FontId::monospace(11.0),
            if occurrence.is_some() {
                Color32::from_rgb(237, 180, 96)
            } else {
                Color32::from_rgb(146, 148, 159)
            },
        );
        if !tip_refs.is_empty() {
            let mut x = text_x;
            for reference in &tip_refs {
                let state = branches
                    .iter()
                    .position(|branch| branch.name == reference.name && branch.tip == reference.tip)
                    .and_then(|i| checked.get(i))
                    .copied();
                let short = reference
                    .name
                    .strip_prefix("refs/heads/")
                    .or_else(|| reference.name.strip_prefix("refs/remotes/"))
                    .unwrap_or(&reference.name);
                let label = format!(
                    "{}{}",
                    mask_known_values(short, known_values),
                    match state {
                        Some(true) => " · selected",
                        Some(false) => " · excluded",
                        None => "",
                    }
                );
                let color = if state == Some(false) {
                    Color32::from_rgb(166, 163, 169)
                } else {
                    Color32::from_rgb(136, 211, 198)
                };
                let galley = painter.layout_no_wrap(label, egui::FontId::proportional(10.5), color);
                let badge = egui::Rect::from_min_size(
                    egui::pos2(x, rect.top() + 45.0),
                    galley.size() + egui::vec2(12.0, 4.0),
                );
                painter.rect_filled(
                    badge,
                    4.0,
                    if state == Some(false) {
                        Color32::from_rgb(55, 51, 54)
                    } else {
                        Color32::from_rgb(35, 65, 62)
                    },
                );
                painter.galley(badge.min + egui::vec2(6.0, 2.0), galley, color);
                x = badge.right() + 4.0;
            }
        }
        if response.clicked() {
            *choose = Some(id.clone());
        }
        let refs = tip_refs
            .iter()
            .map(|reference| mask_known_values(&reference.name, known_values))
            .collect::<Vec<_>>()
            .join("\n");
        let action = if occurrence.is_some() {
            "Select to inspect observed findings"
        } else {
            "No scanner observation at this commit"
        };
        response.widget_info(|| {
            egui::WidgetInfo::labeled(
                if occurrence.is_some() {
                    egui::WidgetType::Button
                } else {
                    egui::WidgetType::Label
                },
                !busy,
                format!(
                    "{} · {} · {} {}",
                    mask_known_values(&row.subject, known_values),
                    mask_known_values(&id[..id.len().min(9)], known_values),
                    action,
                    refs
                ),
            )
        });
        response.on_hover_text(format!(
            "{}\n{}\n{}{}",
            mask_known_values(&row.subject, known_values),
            action,
            scope.label(),
            if refs.is_empty() {
                String::new()
            } else {
                format!("\n{refs}")
            }
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(id: &str, parents: &[&str]) -> sherlock_git::GraphLine {
        sherlock_git::GraphLine {
            drawing: "*".into(),
            commit: Some(id.into()),
            parents: parents.iter().map(|s| s.to_string()).collect(),
            subject: String::new(),
        }
    }
    fn branch(name: &str, tip: &str) -> sherlock_git::RefSnapshot {
        sherlock_git::RefSnapshot {
            name: name.into(),
            tip: tip.into(),
        }
    }
    #[test]
    fn follows_merge_ancestry_and_reacts_to_selection() {
        let lines = vec![
            row("merge", &["left", "right"]),
            row("left", &["base"]),
            row("right", &["base"]),
            row("base", &[]),
        ];
        let refs = vec![branch("main", "merge"), branch("feature", "right")];
        let result = scopes(&lines, &refs, &refs, &[true, false]);
        assert_eq!(result["merge"].label(), "selected branch ancestry");
        assert_eq!(result["left"].label(), "selected branch ancestry");
        assert_eq!(
            result["right"].label(),
            "shared by selected and excluded branches"
        );
        assert_eq!(
            result["base"].label(),
            "shared by selected and excluded branches"
        );
        let result = scopes(&lines, &refs, &refs, &[false, true]);
        assert_eq!(result["left"].label(), "excluded branch ancestry");
        assert_eq!(
            result["base"].label(),
            "shared by selected and excluded branches"
        );
    }
    #[test]
    fn ignores_stale_and_missing_tips_and_stops_at_missing_history() {
        let lines = vec![row("tip", &["missing"]), row("other", &[])];
        let refs = vec![branch("main", "tip"), branch("old", "absent")];
        let branches = vec![branch("main", "changed"), branch("old", "absent")];
        assert!(scopes(&lines, &refs, &branches, &[true, false]).is_empty());
        let result = scopes(&lines, &refs, &refs[..1], &[true]);
        assert!(result["tip"].selected);
        assert!(!result.contains_key("missing"));
        assert!(!result.contains_key("other"));
    }
}
