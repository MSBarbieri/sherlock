//! Shared visual treatments for review and apply surfaces.
use eframe::egui::{self, Color32, RichText, Stroke};
use sherlock_domain::{Finding, Review};

pub(super) fn review_color(review: &Review) -> Color32 {
    match review {
        Review::Unreviewed => Color32::from_rgb(238, 187, 100),
        Review::Redact => Color32::from_rgb(245, 139, 143),
        Review::FalsePositive => Color32::from_rgb(181, 185, 193),
        Review::AcceptedRisk => Color32::from_rgb(132, 187, 241),
    }
}

pub(super) fn tag(ui: &mut egui::Ui, label: &str, color: Color32) {
    egui::Frame::new()
        .fill(Color32::from_rgba_unmultiplied(
            color.r(),
            color.g(),
            color.b(),
            28,
        ))
        .stroke(Stroke::new(
            1.0_f32,
            Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 110),
        ))
        .corner_radius(5)
        .inner_margin(egui::Margin::symmetric(7, 3))
        .show(ui, |ui| {
            ui.label(RichText::new(label).small().strong().color(color));
        });
}

pub(super) fn review_tag(ui: &mut egui::Ui, review: &Review) {
    tag(ui, review.label(), review_color(review));
}

pub(super) fn counts(ui: &mut egui::Ui, findings: &[Finding], indices: &[usize]) {
    ui.horizontal_wrapped(|ui| {
        for review in [
            Review::Unreviewed,
            Review::Redact,
            Review::FalsePositive,
            Review::AcceptedRisk,
        ] {
            let count = indices
                .iter()
                .filter(|&&i| findings[i].review == review)
                .count();
            if count > 0 {
                tag(
                    ui,
                    &format!("{} {}", count, review.label()),
                    review_color(&review),
                );
            }
        }
    });
}

/// Consistent navigation control for both the rail and workspace tabs.
pub(super) fn navigation(label: &str, selected: bool) -> egui::Button<'_> {
    selection(
        egui::Button::new(label).min_size(egui::vec2(0.0, 30.0)),
        selected,
    )
}

pub(super) fn selection(button: egui::Button<'_>, selected: bool) -> egui::Button<'_> {
    if selected {
        button
            .fill(Color32::from_rgb(31, 64, 63))
            .stroke(Stroke::new(1.0_f32, Color32::from_rgb(75, 166, 157)))
    } else {
        button
    }
}

pub(super) fn shortened(text: &str, max_chars: usize) -> String {
    let chars: Vec<char> = text.chars().collect();
    if chars.len() <= max_chars {
        return text.to_owned();
    }
    let left = max_chars.saturating_sub(3) / 2;
    let right = max_chars.saturating_sub(3) - left;
    format!(
        "{}...{}",
        chars[..left].iter().collect::<String>(),
        chars[chars.len() - right..].iter().collect::<String>()
    )
}

pub(super) fn card(ui: &mut egui::Ui, label: &str, count: usize, warning: bool) {
    let color = if warning {
        ui.visuals().warn_fg_color
    } else {
        ui.visuals().text_color()
    };
    egui::Frame::group(ui.style())
        .inner_margin(10)
        .show(ui, |ui| {
            ui.set_min_width(110.0);
            ui.label(RichText::new(label).small().weak());
            ui.label(
                RichText::new(count.to_string())
                    .size(20.0)
                    .strong()
                    .color(color),
            );
        });
}
