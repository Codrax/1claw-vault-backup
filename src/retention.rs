// Which snapshot files to keep: the newest N, plus the newest one of each
// day for the last D days. Everything else goes. The newest file is never
// pruned, whatever the settings.

use chrono::{DateTime, Duration, Utc};
use std::collections::HashSet;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Policy {
    pub keep_last: usize,
    pub daily_days: u32,
}

impl Default for Policy {
    fn default() -> Self {
        Self { keep_last: 7, daily_days: 0 }
    }
}

/// `times` in any order. Returns the indexes to delete, ascending.
pub fn to_prune(times: &[DateTime<Utc>], p: Policy, now: DateTime<Utc>) -> Vec<usize> {
    let mut order: Vec<usize> = (0..times.len()).collect();
    order.sort_by(|a, b| times[*b].cmp(&times[*a]));
    let mut keep: HashSet<usize> = order.iter().take(p.keep_last.max(1)).copied().collect();
    if p.daily_days > 0 {
        let since = now - Duration::days(p.daily_days as i64);
        let mut days = HashSet::new();
        for &i in &order {
            // newest first, so the first file seen for a day is that day's newest
            if times[i] >= since && days.insert(times[i].date_naive()) {
                keep.insert(i);
            }
        }
    }
    let mut out: Vec<usize> = (0..times.len()).filter(|i| !keep.contains(i)).collect();
    out.sort();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(s: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc)
    }

    #[test]
    fn keeps_last_n() {
        let times: Vec<_> = (1..=10).map(|d| t(&format!("2026-12-{d:02}T03:00:00Z"))).collect();
        let now = t("2026-12-11T00:00:00Z");
        let gone = to_prune(&times, Policy { keep_last: 7, daily_days: 0 }, now);
        assert_eq!(gone, vec![0, 1, 2]);
        // order of the input doesn't matter
        let mut rev = times.clone();
        rev.reverse();
        assert_eq!(to_prune(&rev, Policy { keep_last: 7, daily_days: 0 }, now), vec![7, 8, 9]);
    }

    #[test]
    fn never_prunes_everything() {
        let times = vec![t("2026-01-01T00:00:00Z"), t("2026-02-01T00:00:00Z")];
        assert_eq!(to_prune(&times, Policy { keep_last: 0, daily_days: 0 }, t("2026-12-11T00:00:00Z")), vec![0]);
        assert!(to_prune(&[], Policy::default(), t("2026-12-11T00:00:00Z")).is_empty());
    }

    #[test]
    fn daily_keeps_one_per_day() {
        // hourly backups over three days, plus an old one
        let mut times = vec![t("2026-11-01T12:00:00Z")];
        for d in 9..=11 {
            for h in [1, 9, 17] {
                times.push(t(&format!("2026-12-{d:02}T{h:02}:00:00Z")));
            }
        }
        let now = t("2026-12-11T18:00:00Z");
        let gone = to_prune(&times, Policy { keep_last: 2, daily_days: 7 }, now);
        let kept: Vec<String> = (0..times.len()).filter(|i| !gone.contains(i)).map(|i| times[i].format("%d %H").to_string()).collect();
        // last two (11th 17h + 9h), newest of the 10th and 9th; the November one is too old
        assert_eq!(kept, vec!["09 17", "10 17", "11 09", "11 17"]);
    }
}
