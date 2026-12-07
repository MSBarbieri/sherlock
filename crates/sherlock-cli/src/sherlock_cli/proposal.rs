use sherlock_domain::{Finding, Review};
use std::collections::BTreeMap;

/// Collect changes locally; cancellation must not persist any choices.
pub fn choose(
    known: &[(String, &Finding)],
    previous: &BTreeMap<String, Review>,
    secrets: &[&str],
) -> Result<BTreeMap<String, Review>, String> {
    let mut pending = BTreeMap::new();
    let ids: Vec<&str> = known.iter().map(|(id, _)| id.as_str()).collect();
    loop {
        let action = cliclack::select(super::mask("Choose an action", secrets))
            .item(true, super::mask("Select findings", secrets), "")
            .item(false, super::mask("Finish", secrets), "")
            .interact()
            .map_err(|_| "Proposal cancelled; no changes saved.")?;
        if !action {
            return Ok(pending);
        }
        let mut picker =
            cliclack::multiselect(super::mask("Select findings for a decision", secrets))
                .max_rows(12);
        for (index, (id, finding)) in known.iter().enumerate() {
            let existing = pending.get(id).or_else(|| previous.get(id));
            let label = format!(
                "{} · {}:{} · accepted {} · proposed {}",
                super::short_id(id, &ids),
                finding.file,
                finding.line,
                finding.review.label(),
                existing.map(Review::label).unwrap_or("(none)")
            );
            let masked = super::mask(&label, secrets);
            let safe: String = masked
                .chars()
                .flat_map(|c| {
                    if c.is_control() {
                        c.escape_default().to_string().chars().collect::<Vec<_>>()
                    } else {
                        vec![c]
                    }
                })
                .collect();
            picker = picker.item(index, safe, "");
        }
        let selected = picker
            .interact()
            .map_err(|_| "Proposal cancelled; no changes saved.")?;
        let decision = cliclack::select(super::mask("Decision for selected findings", secrets))
            .item(0, super::mask("Redact", secrets), "")
            .item(1, super::mask("False positive", secrets), "")
            .item(2, super::mask("Accepted risk", secrets), "")
            .item(3, super::mask("Unreviewed", secrets), "")
            .interact()
            .map_err(|_| "Proposal cancelled; no changes saved.")?;
        for index in selected {
            let review = match decision {
                0 => Review::Redact,
                1 => Review::FalsePositive,
                2 => Review::AcceptedRisk,
                _ => Review::Unreviewed,
            };
            pending.insert(known[index].0.clone(), review);
        }
    }
}
