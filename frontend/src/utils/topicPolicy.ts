import type { RiskProfile, TopicKind, TopicPolicy } from '../types';

export const DEFAULT_TOPIC_POLICY: TopicPolicy = {
  enabled: false,
  restricted_topic_ids: [],
  allowed_topic_ids: [],
  off_topic_action: 'block',
  allow_small_talk: true,
  refusal_style: 'assistant_message',
  off_topic_message: 'Sorry, I can only help with topics within my supported scope.',
  restricted_message: 'Sorry, I cannot help with that request.',
  judge_enabled: false,
  per_topic_overrides: {},
};

export function getTopicPolicy(profile?: RiskProfile | null): TopicPolicy {
  const tp = profile?.topic_policy;
  return {
    ...DEFAULT_TOPIC_POLICY,
    ...tp,
    restricted_topic_ids: tp?.restricted_topic_ids ?? [],
    allowed_topic_ids: tp?.allowed_topic_ids ?? [],
    per_topic_overrides: tp?.per_topic_overrides ?? {},
  };
}

export function isTopicAssignedToProfile(
  profile: RiskProfile,
  topicId: string,
  kind: TopicKind
): boolean {
  const policy = getTopicPolicy(profile);
  const list = kind === 'restricted' ? policy.restricted_topic_ids : policy.allowed_topic_ids;
  return list.includes(topicId);
}

export type TopicAssignmentStatus = 'enforced' | 'assigned_disabled' | 'unassigned';

export function getTopicAssignmentStatus(
  profile: RiskProfile | undefined | null,
  topicId: string,
  kind: TopicKind
): TopicAssignmentStatus {
  if (!profile) return 'unassigned';
  const policy = getTopicPolicy(profile);
  if (!isTopicAssignedToProfile(profile, topicId, kind)) {
    return 'unassigned';
  }
  return policy.enabled ? 'enforced' : 'assigned_disabled';
}

export interface ProfileTopicBadge {
  enabled: boolean;
  shortLabel: string;
  detailLabel: string;
  assignedCount: number;
  restrictedCount: number;
  allowedCount: number;
}

export function formatProfileTopicBadge(profile: RiskProfile): ProfileTopicBadge {
  const policy = getTopicPolicy(profile);
  const restrictedCount = policy.restricted_topic_ids.length;
  const allowedCount = policy.allowed_topic_ids.length;
  const assignedCount = restrictedCount + allowedCount;

  if (policy.enabled) {
    let shortLabel = 'Topics On (0)';
    if (restrictedCount > 0 && allowedCount > 0) {
      shortLabel = `Topics: ${restrictedCount}R · ${allowedCount}A`;
    } else if (restrictedCount > 0) {
      shortLabel = `Topics: ${restrictedCount} blocked`;
    } else if (allowedCount > 0) {
      shortLabel = `Topics: ${allowedCount} allowed`;
    }

    const restrictedText = `${restrictedCount} restricted`;
    const allowedText = allowedCount === 0 ? 'Open allowlist' : `${allowedCount} allowed`;
    return {
      enabled: true,
      shortLabel,
      detailLabel: `${restrictedText} · ${allowedText}`,
      assignedCount,
      restrictedCount,
      allowedCount,
    };
  }

  const shortLabel = assignedCount > 0 ? `Topics Off (${assignedCount})` : 'Topics Off';
  const detailLabel =
    assignedCount > 0
      ? `Topic policy disabled (${assignedCount} topic(s) assigned but inactive)`
      : 'Topic policy disabled';

  return {
    enabled: false,
    shortLabel,
    detailLabel,
    assignedCount,
    restrictedCount,
    allowedCount,
  };
}

export function topicBandBadgeClass(
  band: string,
  kind: TopicKind,
  suppressed: boolean
): string {
  if (suppressed) return 'tag-neutral';
  if (band === 'clear') {
    return kind === 'restricted' ? 'tag-block' : 'tag-pass';
  }
  if (band === 'borderline') return 'tag-warn';
  return 'tag-neutral';
}

export function toggleTopicInPolicy(
  policy: TopicPolicy,
  topicId: string,
  kind: TopicKind,
  autoEnableWhenAdding = true
): { nextPolicy: TopicPolicy; added: boolean; autoEnabled: boolean } {
  const field = kind === 'restricted' ? 'restricted_topic_ids' : 'allowed_topic_ids';
  const list = policy[field] ?? [];
  const exists = list.includes(topicId);
  const nextList = exists ? list.filter((id) => id !== topicId) : [...list, topicId];
  const added = !exists;
  const autoEnabled = Boolean(added && autoEnableWhenAdding && !policy.enabled);

  return {
    nextPolicy: {
      ...policy,
      enabled: autoEnabled ? true : policy.enabled,
      [field]: nextList,
    },
    added,
    autoEnabled,
  };
}
