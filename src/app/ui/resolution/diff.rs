use super::*;
use egui::{text::LayoutJob, FontId, TextFormat};
use similar::{ChangeTag, TextDiff};
use std::{
    hash::{Hash, Hasher},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc, OnceLock,
    },
};
use syntect::{easy::HighlightLines, highlighting::ThemeSet, parsing::SyntaxSet};

struct DiffRow {
    tag: ChangeTag,
    old: Option<usize>,
    new: Option<usize>,
    code: LayoutJob,
    reported: bool,
}

pub(in crate::app) struct DiffCache {
    key: u64,
    cancel: Arc<AtomicBool>,
    state: DiffState,
}

enum DiffState {
    Loading(mpsc::Receiver<PreparedDiff>),
    Ready(PreparedDiff),
    Failed,
}

struct PreparedDiff {
    rows: Vec<DiffRow>,
    pairs: Vec<(Option<usize>, Option<usize>)>,
}

fn pair_rows(rows: &[DiffRow]) -> Vec<(Option<usize>, Option<usize>)> {
    let mut pairs = Vec::new();
    let mut cursor = 0;
    while cursor < rows.len() {
        if rows[cursor].tag == ChangeTag::Equal {
            pairs.push((Some(cursor), Some(cursor)));
            cursor += 1;
        } else {
            let start = cursor;
            while cursor < rows.len() && rows[cursor].tag != ChangeTag::Equal {
                cursor += 1;
            }
            let old: Vec<_> = (start..cursor)
                .filter(|&i| rows[i].tag == ChangeTag::Delete)
                .collect();
            let new: Vec<_> = (start..cursor)
                .filter(|&i| rows[i].tag == ChangeTag::Insert)
                .collect();
            for i in 0..old.len().max(new.len()) {
                pairs.push((old.get(i).copied(), new.get(i).copied()));
            }
        }
    }
    pairs
}

impl Drop for DiffCache {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Relaxed);
    }
}

fn syntax_assets() -> &'static (SyntaxSet, ThemeSet) {
    static ASSETS: OnceLock<(SyntaxSet, ThemeSet)> = OnceLock::new();
    ASSETS.get_or_init(|| {
        (
            SyntaxSet::load_defaults_newlines(),
            ThemeSet::load_defaults(),
        )
    })
}

fn highlighted_line(
    highlighter: &mut HighlightLines<'_>,
    syntax: &SyntaxSet,
    text: &str,
) -> LayoutJob {
    let mut job = LayoutJob::default();
    let fallback = Color32::from_rgb(215, 218, 229);
    if let Ok(parts) = highlighter.highlight_line(text, syntax) {
        for (style, part) in parts {
            let part = part.trim_end_matches(['\r', '\n']);
            let color = style.foreground;
            job.append(
                part,
                0.0,
                TextFormat {
                    font_id: FontId::monospace(14.0),
                    color: Color32::from_rgb(color.r, color.g, color.b),
                    ..Default::default()
                },
            );
        }
    } else {
        job.append(
            text.trim_end_matches(['\r', '\n']),
            0.0,
            TextFormat {
                font_id: FontId::monospace(14.0),
                color: fallback,
                ..Default::default()
            },
        );
    }
    job
}

pub(super) fn render_diff(
    ui: &mut egui::Ui,
    cache: &mut Option<DiffCache>,
    id: &str,
    path: &str,
    original: &str,
    rewritten: &str,
    values: &[String],
    reveal: bool,
    side_by_side: bool,
    reported_lines: &[usize],
    focus_line: Option<usize>,
) {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    // The loaded strings are immutable until the inspection changes. Avoid
    // hashing whole files on every frame; a new load clears this cache.
    (
        id,
        path,
        original.as_ptr(),
        original.len(),
        rewritten.as_ptr(),
        rewritten.len(),
        values,
        reveal,
        reported_lines,
        focus_line,
    )
        .hash(&mut hasher);
    let key = hasher.finish();
    if cache.as_ref().is_none_or(|cached| cached.key != key) {
        let (sender, receiver) = mpsc::channel();
        let cancel = Arc::new(AtomicBool::new(false));
        let worker_cancel = Arc::clone(&cancel);
        let (path, original, rewritten, values, reported_lines) = (
            path.to_owned(),
            original.to_owned(),
            rewritten.to_owned(),
            values.to_vec(),
            reported_lines.to_vec(),
        );
        let ctx = ui.ctx().clone();
        std::thread::spawn(move || {
            if let Some(rows) = prepare_rows_cancellable(
                &path,
                &original,
                &rewritten,
                &values,
                reveal,
                &reported_lines,
                &worker_cancel,
            ) {
                let pairs = pair_rows(&rows);
                if !worker_cancel.load(Ordering::Relaxed) {
                    let _ = sender.send(PreparedDiff { rows, pairs });
                }
            }
            ctx.request_repaint();
        });
        *cache = Some(DiffCache {
            key,
            cancel,
            state: DiffState::Loading(receiver),
        });
    }
    let cache = cache.as_mut().expect("diff cache populated");
    if let DiffState::Loading(receiver) = &cache.state {
        match receiver.try_recv() {
            Ok(rows) => cache.state = DiffState::Ready(rows),
            Err(mpsc::TryRecvError::Disconnected) => cache.state = DiffState::Failed,
            Err(mpsc::TryRecvError::Empty) => {
                ui.spinner();
                ui.label("Preparing file comparison…");
                ui.ctx()
                    .request_repaint_after(std::time::Duration::from_millis(100));
                return;
            }
        }
    }
    let DiffState::Ready(prepared) = &cache.state else {
        ui.colored_label(
            Color32::YELLOW,
            "Could not prepare the file comparison. Select the file again to retry.",
        );
        return;
    };
    const PAGE_SIZE: usize = 200;
    let total = if side_by_side {
        prepared.pairs.len()
    } else {
        prepared.rows.len()
    };
    let page_count = total.max(1).div_ceil(PAGE_SIZE);
    let page_id = ui.make_persistent_id((id, key, side_by_side, "diff_page"));
    let target = focus_line
        .and_then(|line| prepared.rows.iter().position(|row| row.old == Some(line)))
        .or_else(|| {
            prepared
                .rows
                .iter()
                .position(|row| row.tag == ChangeTag::Delete)
        });
    let default_page = target
        .and_then(|row| {
            if side_by_side {
                prepared.pairs.iter().position(|pair| pair.0 == Some(row))
            } else {
                Some(row)
            }
        })
        .unwrap_or(0)
        / PAGE_SIZE;
    let mut page = ui
        .data_mut(|data| data.get_temp::<usize>(page_id).unwrap_or(default_page))
        .min(page_count - 1);
    if page_count > 1 {
        ui.horizontal(|ui| {
            if ui
                .add_enabled(page > 0, egui::Button::new("Previous page"))
                .clicked()
            {
                page -= 1;
            }
            ui.label(format!(
                "Page {} of {} · up to {PAGE_SIZE} diff lines per page",
                page + 1,
                page_count
            ));
            if ui
                .add_enabled(page + 1 < page_count, egui::Button::new("Next page"))
                .clicked()
            {
                page += 1;
            }
        });
        ui.data_mut(|data| data.insert_temp(page_id, page));
    }
    let page_start = page * PAGE_SIZE;
    let page_end = (page_start + PAGE_SIZE).min(total);
    if side_by_side {
        egui::ScrollArea::both()
            .id_salt(id)
            .auto_shrink([false, false])
            .show(ui, |ui| {
                let pairs = &prepared.pairs[page_start..page_end];
                let mut cursor = 0;
                while cursor < pairs.len() {
                    if pairs[cursor].0 == pairs[cursor].1 && pairs[cursor].0.is_some() {
                        let start = cursor;
                        while cursor < pairs.len()
                            && pairs[cursor].0 == pairs[cursor].1
                            && pairs[cursor].0.is_some()
                        {
                            cursor += 1;
                        }
                        let leading = if page_start + start == 0 {
                            0
                        } else {
                            3.min(cursor - start)
                        };
                        let trailing = if page_start + cursor == total {
                            0
                        } else {
                            3.min(cursor - start - leading)
                        };
                        for pair in &pairs[start..start + leading] {
                            render_row(ui, &prepared.rows[pair.0.unwrap()], true);
                        }
                        let hidden = &pairs[start + leading..cursor - trailing];
                        let count = hidden.len();
                        if count > 0 {
                            egui::CollapsingHeader::new(format!(
                                "{count} unchanged lines · expand"
                            ))
                            .id_salt((id, page_start + start, "paired"))
                            .show(ui, |ui| {
                                for pair in hidden {
                                    render_row(ui, &prepared.rows[pair.0.unwrap()], true);
                                }
                            });
                        }
                        for pair in &pairs[cursor - trailing..cursor] {
                            render_row(ui, &prepared.rows[pair.0.unwrap()], true);
                        }
                    } else {
                        let (old, new) = pairs[cursor];
                        ui.columns(2, |columns| {
                            if let Some(i) = old {
                                render_cell(
                                    &mut columns[0],
                                    &prepared.rows[i],
                                    prepared.rows[i].old,
                                );
                            }
                            if let Some(i) = new {
                                render_cell(
                                    &mut columns[1],
                                    &prepared.rows[i],
                                    prepared.rows[i].new,
                                );
                            }
                        });
                        cursor += 1;
                    }
                }
                if pairs.is_empty() {
                    ui.weak("This file is empty.");
                }
            });
        return;
    }
    let rows = &prepared.rows[page_start..page_end];
    egui::ScrollArea::both()
        .id_salt(id)
        .auto_shrink([false, false])
        .show(ui, |ui| {
            let mut cursor = 0;
            while cursor < rows.len() {
                if rows[cursor].tag != ChangeTag::Equal {
                    render_row(ui, &rows[cursor], false);
                    cursor += 1;
                    continue;
                }
                let start = cursor;
                while cursor < rows.len() && rows[cursor].tag == ChangeTag::Equal {
                    cursor += 1;
                }
                let end = cursor;
                let leading = if start == 0 { 0 } else { 3.min(end - start) };
                let trailing = if end == rows.len() {
                    0
                } else {
                    3.min(end - start - leading)
                };
                for row in &rows[start..start + leading] {
                    render_row(ui, row, side_by_side);
                }
                let hidden = &rows[start + leading..end - trailing];
                if !hidden.is_empty() {
                    egui::CollapsingHeader::new(format!(
                        "{} unchanged lines · expand",
                        hidden.len()
                    ))
                    .id_salt((id, page_start + start))
                    .show(ui, |ui| {
                        for row in hidden {
                            render_row(ui, row, side_by_side);
                        }
                    });
                }
                for row in &rows[end - trailing..end] {
                    render_row(ui, row, side_by_side);
                }
            }
            if rows.is_empty() {
                ui.weak("This file is empty.");
            }
        });
}

#[cfg(test)]
fn prepare_rows(
    path: &str,
    original: &str,
    rewritten: &str,
    values: &[String],
    reveal: bool,
    reported_lines: &[usize],
) -> Vec<DiffRow> {
    prepare_rows_cancellable(
        path,
        original,
        rewritten,
        values,
        reveal,
        reported_lines,
        &AtomicBool::new(false),
    )
    .unwrap()
}

fn prepare_rows_cancellable(
    path: &str,
    original: &str,
    rewritten: &str,
    values: &[String],
    reveal: bool,
    reported_lines: &[usize],
    cancel: &AtomicBool,
) -> Option<Vec<DiffRow>> {
    let (syntaxes, themes) = syntax_assets();
    let syntax = std::path::Path::new(path)
        .extension()
        .and_then(|ext| ext.to_str())
        .and_then(|ext| syntaxes.find_syntax_by_extension(ext))
        .unwrap_or_else(|| syntaxes.find_syntax_plain_text());
    let theme = &themes.themes["base16-ocean.dark"];
    let mut old_highlighter = HighlightLines::new(syntax, theme);
    let mut new_highlighter = HighlightLines::new(syntax, theme);
    let old_safe = if reveal {
        None
    } else {
        Some(masked_lines_cancellable(original, values, cancel)?)
    };
    let new_safe = if reveal {
        None
    } else {
        Some(masked_lines_cancellable(rewritten, values, cancel)?)
    };
    if cancel.load(Ordering::Relaxed) {
        return None;
    }
    let diff = TextDiff::configure()
        .timeout(std::time::Duration::from_secs(2))
        .diff_lines(original, rewritten);
    let mut rows = Vec::new();
    for change in diff.iter_all_changes() {
        if cancel.load(Ordering::Relaxed) {
            return None;
        }
        let raw = change.value();
        // Syntax parsing and layout never receive known values while masking is active.
        let safe = if reveal {
            raw.to_owned()
        } else {
            let old = change.old_index().and_then(|i| old_safe.as_ref()?.get(i));
            let new = change.new_index().and_then(|i| new_safe.as_ref()?.get(i));
            match (old, new) {
                // An equal line can be part of a secret on only one side.
                (Some(a), Some(b)) if a != b => "•••\n".to_owned(),
                (Some(a), _) | (_, Some(a)) => a.clone(),
                _ => String::new(),
            }
        };
        let old = change.old_index().map(|n| n + 1);
        let new = change.new_index().map(|n| n + 1);
        let code = match change.tag() {
            ChangeTag::Delete => highlighted_line(&mut old_highlighter, syntaxes, &safe),
            ChangeTag::Insert => highlighted_line(&mut new_highlighter, syntaxes, &safe),
            ChangeTag::Equal => {
                let result = highlighted_line(&mut old_highlighter, syntaxes, &safe);
                let _ = highlighted_line(&mut new_highlighter, syntaxes, &safe);
                result
            }
        };
        rows.push(DiffRow {
            tag: change.tag(),
            old,
            new,
            code,
            reported: old.is_some_and(|line| reported_lines.contains(&line)),
        });
    }
    Some(rows)
}

// Find every occurrence before replacing anything, so overlapping values and
// occurrences across line boundaries cannot expose each other's fragments.
#[cfg(test)]
fn masked_lines(text: &str, values: &[String]) -> Vec<String> {
    masked_lines_cancellable(text, values, &AtomicBool::new(false)).unwrap()
}

fn masked_lines_cancellable(
    text: &str,
    values: &[String],
    cancel: &AtomicBool,
) -> Option<Vec<String>> {
    let mut covered = vec![false; text.len()];
    for value in values.iter().filter(|value| !value.is_empty()) {
        for (start, _) in text.char_indices() {
            if start % 8192 == 0 && cancel.load(Ordering::Relaxed) {
                return None;
            }
            if text[start..].starts_with(value) {
                covered[start..start + value.len()].fill(true);
            }
        }
    }
    let mut lines = Vec::new();
    let mut line = String::new();
    let mut masking = false;
    for (index, ch) in text.char_indices() {
        if index % 8192 == 0 && cancel.load(Ordering::Relaxed) {
            return None;
        }
        if ch == '\n' {
            line.push(ch);
            lines.push(std::mem::take(&mut line));
            masking = false;
        } else if covered[index] {
            if !masking {
                line.push_str("•••");
                masking = true;
            }
        } else {
            line.push(ch);
            masking = false;
        }
    }
    if !line.is_empty() {
        lines.push(line);
    }
    Some(lines)
}

fn render_row(ui: &mut egui::Ui, row: &DiffRow, side_by_side: bool) {
    if side_by_side {
        ui.columns(2, |columns| {
            if row.tag != ChangeTag::Insert {
                render_cell(&mut columns[0], row, row.old);
            }
            if row.tag != ChangeTag::Delete {
                render_cell(&mut columns[1], row, row.new);
            }
        });
    } else {
        render_cell(ui, row, None);
    }
}

fn render_cell(ui: &mut egui::Ui, row: &DiffRow, single_number: Option<usize>) {
    let (background, gutter, sign) = match row.tag {
        ChangeTag::Delete => (
            Color32::from_rgb(58, 29, 32),
            Color32::from_rgb(239, 105, 110),
            "−",
        ),
        ChangeTag::Insert => (
            Color32::from_rgb(27, 53, 40),
            Color32::from_rgb(100, 213, 147),
            "+",
        ),
        ChangeTag::Equal => (
            Color32::from_rgb(27, 26, 29),
            Color32::from_rgb(133, 136, 148),
            " ",
        ),
    };
    egui::Frame::NONE.fill(background).inner_margin(egui::Margin::symmetric(8, 2)).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 4.0;
            let old = row.old.map_or_else(String::new, |n| n.to_string());
            let new = row.new.map_or_else(String::new, |n| n.to_string());
            if let Some(number) = single_number {
                ui.add_sized([46.0, 18.0], egui::Label::new(RichText::new(number.to_string()).monospace().color(gutter)));
            } else {
                ui.add_sized([46.0, 18.0], egui::Label::new(RichText::new(old).monospace().color(gutter)));
                ui.add_sized([46.0, 18.0], egui::Label::new(RichText::new(new).monospace().color(gutter)));
            }
            ui.label(RichText::new(sign).monospace().color(gutter));
            let response = ui.add(egui::Label::new(row.code.clone()).selectable(true));
            if row.tag == ChangeTag::Delete {
                response.on_hover_text(if row.reported { "A scanner reported the target value on this line; other changes may also be present." } else { "No scanner report for the target value on this line." });
            }
        });
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_overlapping_multiline_values_and_preserves_lines() {
        let text = "before abc\ndefghi after\nabc\ndefghi\n";
        let values = vec!["abc\ndef".into(), "defghi".into(), "c\ndefg".into()];
        assert_eq!(
            masked_lines(text, &values),
            ["before •••\n", "••• after\n", "•••\n", "•••\n"]
        );
    }

    #[test]
    fn diff_masks_both_sides_before_highlighting_and_keeps_line_numbers() {
        let original = "head\nsecret\npart\ntail\nsecret\npart\n";
        let rewritten = "head\n[REDACTED]\ntail\n[REDACTED]\n";
        let values = vec!["secret\npart".into(), "REDACTED".into()];
        let rows = prepare_rows("config.txt", original, rewritten, &values, false, &[2]);
        let displayed = rows
            .iter()
            .map(|row| row.code.text.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(!displayed.contains("secret"));
        assert!(!displayed.contains("part"));
        assert!(!displayed.contains("REDACTED"));
        assert!(rows.iter().any(|row| row.old == Some(2) && row.reported));
        assert!(rows.iter().any(|row| row.old == Some(6)));
        assert!(rows.iter().any(|row| row.new == Some(4)));
        let revealed = prepare_rows("config.txt", original, rewritten, &values, true, &[]);
        assert!(revealed.iter().any(|row| row.code.text.contains("secret")));
    }

    #[test]
    fn equal_line_is_masked_when_only_one_side_has_a_multiline_match() {
        let rows = prepare_rows(
            "x",
            "secret\nshared\n",
            "other\nshared\n",
            &["secret\nshared".into()],
            false,
            &[],
        );
        let equal = rows.iter().find(|row| row.tag == ChangeTag::Equal).unwrap();
        assert!(!equal.code.text.contains("shared"));
    }

    #[test]
    fn side_by_side_pairs_changes_before_paginating() {
        let original = (0..300).map(|i| format!("old {i}\n")).collect::<String>();
        let rewritten = (0..300).map(|i| format!("new {i}\n")).collect::<String>();
        let rows = prepare_rows("x", &original, &rewritten, &[], false, &[]);
        let pairs = pair_rows(&rows);
        assert_eq!(pairs.len(), 300);
        for &(old, new) in &pairs {
            assert!(old.is_some() && new.is_some());
            assert_eq!(rows[old.unwrap()].old, rows[new.unwrap()].new);
        }
    }

    #[test]
    fn cancelled_preparation_returns_no_rows() {
        let cancel = AtomicBool::new(true);
        assert!(prepare_rows_cancellable(
            "x",
            "secret\n",
            "safe\n",
            &["secret".into()],
            false,
            &[],
            &cancel
        )
        .is_none());
    }

    #[test]
    fn switching_files_discards_the_cancelled_preparation() {
        let cancel = Arc::new(AtomicBool::new(false));
        let worker_cancel = Arc::clone(&cancel);
        let (start_tx, start_rx) = mpsc::channel();
        let old = std::thread::spawn(move || {
            start_rx.recv().unwrap();
            prepare_rows_cancellable(
                "old",
                "old secret\n",
                "old safe\n",
                &["secret".into()],
                false,
                &[],
                &worker_cancel,
            )
        });
        cancel.store(true, Ordering::Relaxed);
        start_tx.send(()).unwrap();
        let current = prepare_rows(
            "new",
            "new secret\n",
            "new safe\n",
            &["secret".into()],
            false,
            &[],
        );
        assert!(old.join().unwrap().is_none());
        assert!(current.iter().any(|row| row.code.text.contains("new")));
        assert!(current.iter().all(|row| !row.code.text.contains("secret")));
    }

    #[test]
    fn large_file_preparation_measurement() {
        let original = (0..20_000)
            .map(|i| format!("line {i} content\n"))
            .collect::<String>();
        let rewritten = original.replace("line 10000 content", "line 10000 [REDACTED]");
        let start = std::time::Instant::now();
        let rows = prepare_rows(
            "x.txt",
            &original,
            &rewritten,
            &["content".into()],
            false,
            &[10001],
        );
        eprintln!("20,000-line diff prepared in {:?}", start.elapsed());
        assert!(rows
            .iter()
            .any(|row| row.old == Some(10001) && row.reported));
        assert!(rows.iter().all(|row| !row.code.text.contains("content")));
    }
}
