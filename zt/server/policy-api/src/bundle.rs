use std::collections::{BTreeMap, BTreeSet};

use zt::{
    broker::BrokerPair,
    policy::{Bundle, Rule, Target, BUNDLE_VERSION},
};

use crate::db::State;

/// Full-state bundles (with `seq`, `issued_at` and `expires_at` zeroed) for every approved
/// full Assistee: only the rules that target it, the global Denylist, and the Identity
/// snapshots of the Devices those rules name.
pub fn build_bundles(state: &State) -> BTreeMap<String, Bundle> {
    let approved: BTreeSet<&str> = state
        .devices
        .iter()
        .filter(|d| d.state == "approved")
        .map(|d| d.fingerprint.as_str())
        .collect();
    let mut out = BTreeMap::new();
    for assistee in state
        .devices
        .iter()
        .filter(|d| d.state == "approved" && d.role == "full")
    {
        let mut tags = assistee.host_tags.clone();
        tags.sort();
        tags.dedup();
        let mut rules: Vec<Rule> = Vec::new();
        for rule in state
            .rules
            .iter()
            .filter(|r| approved.contains(r.device.as_str()))
        {
            let targets: Vec<Target> = rule
                .targets
                .iter()
                .filter(|t| matches_assistee(t, &assistee.rustdesk_id, &tags))
                .cloned()
                .collect();
            if targets.is_empty() {
                continue;
            }
            let rule = Rule {
                subject: rule.subject.clone(),
                device: rule.device.clone(),
                targets,
                access: rule.access,
            };
            if !rules.contains(&rule) {
                rules.push(rule);
            }
        }
        let named: BTreeSet<&str> = rules.iter().map(|r| r.device.as_str()).collect();
        let snapshots = state
            .snapshots
            .iter()
            .filter(|s| named.contains(s.device.as_str()))
            .cloned()
            .collect();
        out.insert(
            assistee.rustdesk_id.clone(),
            Bundle {
                version: BUNDLE_VERSION,
                assistee_id: assistee.rustdesk_id.clone(),
                seq: 0,
                issued_at: 0,
                expires_at: 0,
                host_tags: tags,
                rules,
                denylist: state.denylist.clone(),
                snapshots,
            },
        );
    }
    out
}

fn matches_assistee(target: &Target, id: &str, tags: &[String]) -> bool {
    match target {
        Target::Id(t) => t == id,
        Target::Tag(t) => tags.contains(t),
    }
}

/// Every (Assistant Device, Assistee ID) pair some rule grants, with no Cooldown. Denylisted
/// Assistant Devices are left out.
pub fn broker_pairs(state: &State) -> Vec<BrokerPair> {
    let approved: BTreeSet<&str> = state
        .devices
        .iter()
        .filter(|d| d.state == "approved")
        .map(|d| d.fingerprint.as_str())
        .collect();
    let denied: BTreeSet<&str> = state.denylist.devices.iter().map(String::as_str).collect();
    let mut pairs = BTreeSet::new();
    for rule in &state.rules {
        if !approved.contains(rule.device.as_str()) || denied.contains(rule.device.as_str()) {
            continue;
        }
        for assistee in state
            .devices
            .iter()
            .filter(|d| d.state == "approved" && d.role == "full")
        {
            if rule
                .targets
                .iter()
                .any(|t| matches_assistee(t, &assistee.rustdesk_id, &assistee.host_tags))
            {
                pairs.insert(BrokerPair {
                    assistant_device: rule.device.clone(),
                    assistee_id: assistee.rustdesk_id.clone(),
                });
            }
        }
    }
    pairs.into_iter().collect()
}
