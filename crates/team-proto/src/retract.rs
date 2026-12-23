pub const DEFAULT_GRACE_WINDOW_MS: i64 = 7 * 24 * 60 * 60 * 1000;
pub const DEFAULT_DAILY_CAP: u32 = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActorRole {
    Developer,
    Maintainer,
    Owner,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetractDecision {
    ImmediateHardDelete,
    AnonymizePendingMaintainer,
}

pub fn evaluate_retract(
    role: ActorRole,
    is_merged_pr: bool,
    session_age_ms: i64,
    grace_window_ms: i64,
    author_daily_retracts: u32,
    daily_cap: u32,
) -> RetractDecision {
    match role {
        ActorRole::Maintainer | ActorRole::Owner => RetractDecision::ImmediateHardDelete,
        ActorRole::Developer => {
            if !is_merged_pr
                || (session_age_ms <= grace_window_ms && author_daily_retracts < daily_cap)
            {
                RetractDecision::ImmediateHardDelete
            } else {
                RetractDecision::AnonymizePendingMaintainer
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: i64 = 24 * 60 * 60 * 1000;

    fn dev(merged: bool, age: i64, used: u32) -> RetractDecision {
        evaluate_retract(
            ActorRole::Developer,
            merged,
            age,
            DEFAULT_GRACE_WINDOW_MS,
            used,
            DEFAULT_DAILY_CAP,
        )
    }

    #[test]
    fn unmerged_always_deletes() {
        assert_eq!(
            dev(false, 365 * DAY, 100),
            RetractDecision::ImmediateHardDelete
        );
    }

    #[test]
    fn merged_within_grace_deletes() {
        assert_eq!(dev(true, 7 * DAY, 0), RetractDecision::ImmediateHardDelete);
    }

    #[test]
    fn merged_older_than_grace_anonymizes() {
        assert_eq!(
            dev(true, 7 * DAY + 1, 0),
            RetractDecision::AnonymizePendingMaintainer
        );
    }

    #[test]
    fn merged_over_daily_cap_anonymizes() {
        assert_eq!(
            dev(true, DAY, DEFAULT_DAILY_CAP),
            RetractDecision::AnonymizePendingMaintainer
        );
        assert_eq!(
            dev(true, DAY, DEFAULT_DAILY_CAP - 1),
            RetractDecision::ImmediateHardDelete
        );
    }

    #[test]
    fn maintainer_and_owner_always_delete() {
        for role in [ActorRole::Maintainer, ActorRole::Owner] {
            let d = evaluate_retract(role, true, 365 * DAY, DEFAULT_GRACE_WINDOW_MS, 99, 10);
            assert_eq!(d, RetractDecision::ImmediateHardDelete);
        }
    }
}
