import React, { useState, useEffect, useMemo } from 'react';
import {
  DlpMode,
  RefusalStyle,
  RiskProfile,
  ThreatCategory,
  Topic,
  TopicAction,
  TopicKind,
  TopicPolicy,
} from '../types';
import { api } from '../api/client';
import { ATTACK_CATEGORIES, CATEGORY_LABELS } from '../utils/format';
import {
  DEFAULT_TOPIC_POLICY,
  formatProfileTopicBadge,
  getTopicPolicy,
  toggleTopicInPolicy,
} from '../utils/topicPolicy';
import { ConfirmBar } from './ConfirmBar';
import { Copy, Plus, RotateCcw, Save, Trash2, X } from 'lucide-react';

interface ProfileManagerProps {
  activeProfileId?: string;
  targetProfile?: { profileName: string; nonce: number } | null;
  onProfileActivated: (profileId: string) => void;
  onProfilesChanged?: () => void | Promise<void>;
  onOpenTopics?: () => void;
}

export const ProfileManager: React.FC<ProfileManagerProps> = ({
  activeProfileId,
  targetProfile,
  onProfileActivated,
  onProfilesChanged,
  onOpenTopics,
}) => {
  const [profiles, setProfiles] = useState<RiskProfile[]>([]);
  const [topics, setTopics] = useState<Topic[]>([]);
  const [selectedProfile, setSelectedProfile] = useState<RiskProfile | null>(null);
  const [editedProfile, setEditedProfile] = useState<RiskProfile | null>(null);
  const [newRuleInput, setNewRuleInput] = useState<string>('');
  const [isLoading, setIsLoading] = useState<boolean>(false);
  const [isSaving, setIsSaving] = useState<boolean>(false);
  const [confirmingDelete, setConfirmingDelete] = useState<boolean>(false);
  const [confirmingAction, setConfirmingAction] = useState<null | 'save' | 'clone'>(null);
  const [message, setMessage] = useState<{ type: 'success' | 'error'; text: string } | null>(null);

  const fetchProfiles = async (preferredProfileId?: string) => {
    setIsLoading(true);
    try {
      const data = await api.getProfiles();
      setProfiles(data);
      if (data.length > 0) {
        const target =
          (preferredProfileId &&
            data.find((p) => p.id === preferredProfileId || p.name === preferredProfileId)) ||
          data.find((p) => p.is_active || p.id === activeProfileId) ||
          data[0];
        setSelectedProfile(target);
        setEditedProfile(JSON.parse(JSON.stringify(target)));
      }
    } catch (err) {
      console.error('Failed to load profiles', err);
    } finally {
      setIsLoading(false);
    }
  };

  useEffect(() => {
    fetchProfiles(targetProfile?.profileName);
    api.getTopics().then(setTopics).catch((err) => console.error('Failed to load topics', err));
  }, []);

  useEffect(() => {
    if (!targetProfile || profiles.length === 0) return;
    const match = profiles.find(
      (p) => p.name === targetProfile.profileName || p.id === targetProfile.profileName
    );
    if (match) {
      handleSelectProfile(match);
    }
  }, [targetProfile?.nonce]);

  const handleSelectProfile = (p: RiskProfile) => {
    setSelectedProfile(p);
    setEditedProfile(JSON.parse(JSON.stringify(p)));
    setConfirmingDelete(false);
    setConfirmingAction(null);
    setMessage(null);
  };

  const isDirty = useMemo(() => {
    if (!selectedProfile || !editedProfile) return false;
    return JSON.stringify(selectedProfile) !== JSON.stringify(editedProfile);
  }, [selectedProfile, editedProfile]);

  const handleReset = () => {
    if (!selectedProfile) return;
    setEditedProfile(JSON.parse(JSON.stringify(selectedProfile)));
    setConfirmingAction(null);
    setMessage(null);
  };

  const handleWeightChange = (cat: ThreatCategory, val: number) => {
    if (!editedProfile) return;
    setConfirmingAction(null);
    setEditedProfile({
      ...editedProfile,
      category_weights: {
        ...editedProfile.category_weights,
        [cat]: val,
      },
    });
  };

  const handleFieldChange = (field: keyof RiskProfile, val: number) => {
    if (!editedProfile) return;
    setConfirmingAction(null);
    setEditedProfile({
      ...editedProfile,
      [field]: val,
    });
  };

  const handleDlpModeChange = (mode: DlpMode) => {
    if (!editedProfile) return;
    setConfirmingAction(null);
    setEditedProfile({
      ...editedProfile,
      dlp_mode: mode,
    });
  };

  const currentTopicPolicy: TopicPolicy = useMemo(
    () => getTopicPolicy(editedProfile),
    [editedProfile]
  );

  const selectedTopicBadge = useMemo(
    () => (editedProfile ? formatProfileTopicBadge(editedProfile) : null),
    [editedProfile]
  );

  const updateTopicPolicy = (updater: (prev: TopicPolicy) => TopicPolicy) => {
    if (!editedProfile) return;
    setConfirmingAction(null);
    const prev = editedProfile.topic_policy
      ? getTopicPolicy(editedProfile)
      : { ...DEFAULT_TOPIC_POLICY };
    setEditedProfile({
      ...editedProfile,
      topic_policy: updater(prev),
    });
  };

  const togglePolicyTopicId = (kind: TopicKind, topicId: string) => {
    updateTopicPolicy((prev) => toggleTopicInPolicy(prev, topicId, kind, true).nextPolicy);
  };

  const selectAllTopicsOfKind = (kind: TopicKind) => {
    const ids = topics.filter((t) => t.kind === kind).map((t) => t.id);
    if (ids.length === 0) return;
    updateTopicPolicy((prev) => ({
      ...prev,
      enabled: true,
      [kind === 'restricted' ? 'restricted_topic_ids' : 'allowed_topic_ids']: ids,
    }));
  };

  const clearTopicsOfKind = (kind: TopicKind) => {
    updateTopicPolicy((prev) => ({
      ...prev,
      [kind === 'restricted' ? 'restricted_topic_ids' : 'allowed_topic_ids']: [],
    }));
  };

  const handleAddMutedRule = () => {
    if (!editedProfile || !newRuleInput.trim()) return;
    const rule = newRuleInput.trim().toUpperCase();
    if (!editedProfile.muted_rule_ids.includes(rule)) {
      setConfirmingAction(null);
      setEditedProfile({
        ...editedProfile,
        muted_rule_ids: [...editedProfile.muted_rule_ids, rule],
      });
    }
    setNewRuleInput('');
  };

  const handleRemoveMutedRule = (rule: string) => {
    if (!editedProfile) return;
    setConfirmingAction(null);
    setEditedProfile({
      ...editedProfile,
      muted_rule_ids: editedProfile.muted_rule_ids.filter((r) => r !== rule),
    });
  };

  const handleActivate = async () => {
    if (!editedProfile) return;
    const targetId = editedProfile.id;
    try {
      await api.activateProfile(targetId);
      onProfileActivated(targetId);
      setMessage({ type: 'success', text: `Profile "${editedProfile.name}" activated.` });
      await fetchProfiles(targetId);
      await onProfilesChanged?.();
    } catch (err) {
      setMessage({ type: 'error', text: `Failed to activate: ${String(err)}` });
    }
  };

  const handleSave = async () => {
    if (!editedProfile) return;
    setConfirmingAction(null);
    setIsSaving(true);
    setMessage(null);
    const targetId = editedProfile.id;
    try {
      const updated = await api.updateProfile(targetId, editedProfile);
      setMessage({ type: 'success', text: `Saved "${updated.name}".` });
      await fetchProfiles(updated.id);
      await onProfilesChanged?.();
    } catch (err) {
      setMessage({ type: 'error', text: `Failed to save: ${String(err)}` });
    } finally {
      setIsSaving(false);
    }
  };

  const handleClone = async () => {
    if (!editedProfile) return;
    setConfirmingAction(null);
    const cloneName = `${editedProfile.name} (Copy)`;
    try {
      const cloned = await api.createProfile({
        ...editedProfile,
        name: cloneName,
        description: `Cloned from ${editedProfile.name}`,
        is_builtin: false,
        is_active: false,
      });
      setMessage({ type: 'success', text: `Cloned as "${cloneName}".` });
      await fetchProfiles(cloned.id);
      await onProfilesChanged?.();
    } catch (err) {
      setMessage({ type: 'error', text: `Failed to clone profile: ${String(err)}` });
    }
  };

  const addedMutedRules = useMemo(() => {
    if (!selectedProfile || !editedProfile) return [];
    const existing = new Set(selectedProfile.muted_rule_ids || []);
    return (editedProfile.muted_rule_ids || []).filter((r) => !existing.has(r));
  }, [selectedProfile, editedProfile]);

  const handleDelete = async () => {
    if (!editedProfile || editedProfile.is_builtin) return;
    try {
      await api.deleteProfile(editedProfile.id);
      setConfirmingDelete(false);
      setMessage({ type: 'success', text: `Deleted "${editedProfile.name}".` });
      await fetchProfiles();
      await onProfilesChanged?.();
    } catch (err) {
      setMessage({ type: 'error', text: `Failed to delete profile: ${String(err)}` });
    }
  };

  return (
    <div className="stack-lg">
      {/* Profile Selector */}
      <section className="surface surface-padded" aria-label="Risk profiles">
        <div className="panel-header">
          <div>
            <h2 className="panel-title">
              Risk Profiles {isLoading && <span className="panel-meta">(loading...)</span>}
            </h2>
          </div>
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            onClick={() => setConfirmingAction('clone')}
            disabled={!editedProfile}
          >
            <Copy size={13} aria-hidden="true" /> Clone Selected
          </button>
        </div>

        <div className="toolbar-group">
          {profiles.map((p) => {
            const isSelected = selectedProfile?.id === p.id;
            const isActive = p.is_active || p.id === activeProfileId;
            const badge = formatProfileTopicBadge(p);

            return (
              <button
                type="button"
                key={p.id}
                onClick={() => handleSelectProfile(p)}
                aria-pressed={isSelected}
                className={`filter-toggle ${isSelected ? 'active' : ''}`}
                style={{ padding: '0.45rem 0.75rem' }}
              >
                <span>{p.name}</span>
                {isActive && <span className="tag tag-pass">Active</span>}
                <span
                  className={`tag ${badge.enabled ? 'tag-accent' : 'tag-subtle'}`}
                  title={badge.detailLabel}
                >
                  {badge.shortLabel}
                </span>
              </button>
            );
          })}
        </div>

        {editedProfile && (
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', flexWrap: 'wrap', marginTop: '0.75rem' }}>
            <span className="tag tag-neutral">
              {editedProfile.is_builtin ? 'Built-in' : 'Custom'}
            </span>
            {selectedTopicBadge && (
              <span className={`tag ${selectedTopicBadge.enabled ? 'tag-pass' : 'tag-neutral'}`}>
                {selectedTopicBadge.enabled ? 'Topic Policy: Enabled' : 'Topic Policy: Disabled'}
                {selectedTopicBadge.enabled ? ` · ${selectedTopicBadge.detailLabel}` : ''}
              </span>
            )}
            {editedProfile.description && (
              <span className="panel-meta">{editedProfile.description}</span>
            )}
          </div>
        )}

        {confirmingAction === 'clone' && editedProfile && (
          <div style={{ marginTop: '0.75rem' }}>
            <ConfirmBar
              prompt={`Create new database profile "${editedProfile.name} (Copy)" cloned from ${editedProfile.name}?`}
              confirmLabel="Confirm Clone"
              confirmVariant="primary"
              onConfirm={handleClone}
              onCancel={() => setConfirmingAction(null)}
            />
          </div>
        )}
      </section>

      {message && (
        <div className={`alert-bar ${message.type}`} role="status">
          <span>{message.text}</span>
        </div>
      )}

      {editedProfile && (
        <div className="profile-editor-grid">
          {/* Category Weights */}
          <section className="surface surface-padded" aria-label="Category risk multipliers">
            <div className="panel-header">
              <h3 className="panel-title">Category Multipliers</h3>
              <span className="panel-meta">0.0× – 2.0×</span>
            </div>

            <div className="stack-md">
              {ATTACK_CATEGORIES.map((cat) => {
                const weight = editedProfile.category_weights[cat] ?? 1.0;
                const readoutColor =
                  weight === 0
                    ? 'var(--warn)'
                    : weight > 1.2
                    ? 'var(--block)'
                    : weight < 0.8
                    ? 'var(--accent-text)'
                    : 'var(--text-secondary)';

                return (
                  <div key={cat} className="form-group">
                    <label className="form-label" htmlFor={`weight-${cat}`}>
                      <span>{CATEGORY_LABELS[cat]}</span>
                      <span className="mono tabular" style={{ color: readoutColor }}>
                        {weight.toFixed(2)}×{weight === 0 ? ' (muted)' : ''}
                      </span>
                    </label>
                    <input
                      id={`weight-${cat}`}
                      type="range"
                      min="0.0"
                      max="2.0"
                      step="0.05"
                      className="form-range"
                      value={weight}
                      onChange={(e) => handleWeightChange(cat, parseFloat(e.target.value))}
                    />
                  </div>
                );
              })}
            </div>
          </section>

          {/* Thresholds, Muted Rules & Actions */}
          <div className="stack-lg">
            <section className="surface surface-padded stack-md" aria-label="Thresholds and character limits">
              <h3 className="panel-title">Thresholds &amp; Limits</h3>

              {editedProfile.name === 'guards_off' && (
                <div className="alert-bar warn" role="status">
                  <span>
                    <strong>Audit / Testing Preset:</strong> <code>guards_off</code> disables blocking and redaction across all detectors while flagging detections for review.
                  </span>
                </div>
              )}

              <div className="form-group">
                <label className="form-label" htmlFor="dlp-mode-select">
                  <span>DLP Posture (PII &amp; Secrets)</span>
                  <span className="panel-meta">Applies to inputs &amp; assistant outputs</span>
                </label>
                <select
                  id="dlp-mode-select"
                  className="select-control"
                  value={editedProfile.dlp_mode ?? 'off'}
                  onChange={(e) => handleDlpModeChange(e.target.value as DlpMode)}
                >
                  <option value="off">Off — Ignore PII &amp; secrets</option>
                  <option value="flag">Flag — Pass &amp; flag for review (audit only)</option>
                  <option value="redact">Redact — Replace secrets with typed placeholders</option>
                  <option value="block">Block — Reject any request/output with secrets</option>
                </select>
              </div>

              <div className="form-grid-2">
                <div className="form-group">
                  <label className="form-label" htmlFor="soft-limit">
                    Soft Char Limit
                  </label>
                  <input
                    id="soft-limit"
                    type="number"
                    min={0}
                    className="input-control mono tabular"
                    value={editedProfile.soft_char_limit}
                    onChange={(e) => handleFieldChange('soft_char_limit', Math.max(0, parseInt(e.target.value, 10) || 0))}
                  />
                </div>
                <div className="form-group">
                  <label className="form-label" htmlFor="hard-limit">
                    Hard Char Limit
                  </label>
                  <input
                    id="hard-limit"
                    type="number"
                    min={0}
                    className="input-control mono tabular"
                    value={editedProfile.hard_char_limit}
                    onChange={(e) => handleFieldChange('hard_char_limit', Math.max(0, parseInt(e.target.value, 10) || 0))}
                  />
                </div>
              </div>

              <div className="form-group">
                <label className="form-label" htmlFor="block-thresh">
                  <span>Block Threshold</span>
                  <span className="mono tabular">{editedProfile.block_threshold.toFixed(2)}</span>
                </label>
                <input
                  id="block-thresh"
                  type="range"
                  min="0.1"
                  max="1.01"
                  step="0.01"
                  className="form-range"
                  value={editedProfile.block_threshold}
                  onChange={(e) => handleFieldChange('block_threshold', parseFloat(e.target.value))}
                />
              </div>

              <div className="form-group">
                <label className="form-label" htmlFor="vector-thresh">
                  <span>Vector Block Threshold</span>
                  <span className="mono tabular">{editedProfile.vector_block_threshold.toFixed(2)}</span>
                </label>
                <input
                  id="vector-thresh"
                  type="range"
                  min="0.5"
                  max="0.99"
                  step="0.01"
                  className="form-range"
                  value={editedProfile.vector_block_threshold}
                  onChange={(e) => handleFieldChange('vector_block_threshold', parseFloat(e.target.value))}
                />
              </div>

              <div className="form-group">
                <label className="form-label" htmlFor="benign-thresh">
                  <span>Benign Suppression</span>
                  <span className="mono tabular">{editedProfile.benign_suppression_threshold.toFixed(2)}</span>
                </label>
                <input
                  id="benign-thresh"
                  type="range"
                  min="0.6"
                  max="0.98"
                  step="0.01"
                  className="form-range"
                  value={editedProfile.benign_suppression_threshold}
                  onChange={(e) => handleFieldChange('benign_suppression_threshold', parseFloat(e.target.value))}
                />
              </div>
            </section>

            <section className="surface surface-padded stack-md" aria-label="Muted rules">
              <div className="panel-header" style={{ marginBottom: 0 }}>
                <h3 className="panel-title">Muted Rules</h3>
                <span className="panel-meta tabular">{editedProfile.muted_rule_ids?.length ?? 0}</span>
              </div>

              <div style={{ display: 'flex', gap: '0.45rem' }}>
                <input
                  type="text"
                  placeholder="Rule ID (e.g. INSTRUCT-004)"
                  aria-label="Rule ID to mute"
                  className="input-control mono"
                  style={{ flex: 1 }}
                  value={newRuleInput}
                  onChange={(e) => setNewRuleInput(e.target.value)}
                  onKeyDown={(e) => {
                    if (!e.nativeEvent.isComposing && e.key === 'Enter') {
                      handleAddMutedRule();
                    }
                  }}
                />
                <button type="button" className="btn btn-secondary btn-sm" onClick={handleAddMutedRule}>
                  <Plus size={13} aria-hidden="true" /> Add
                </button>
              </div>

              <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.35rem' }}>
                {!editedProfile.muted_rule_ids?.length ? (
                  <span className="panel-meta">No muted rules in this profile.</span>
                ) : (
                  editedProfile.muted_rule_ids.map((rule) => (
                    <button
                      type="button"
                      key={rule}
                      className="tag tag-warn tag-interactive"
                      onClick={() => handleRemoveMutedRule(rule)}
                      aria-label={`Unmute rule ${rule}`}
                      title={`Unmute ${rule}`}
                    >
                      {rule} <X size={11} aria-hidden="true" />
                    </button>
                  ))
                )}
              </div>
            </section>

            <section
              className="surface surface-padded stack-md"
              aria-label="Topic policy settings"
            >
              <div
                style={{
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'center',
                  gap: '0.75rem',
                  flexWrap: 'wrap',
                }}
              >
                <div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', flexWrap: 'wrap' }}>
                    <h3 className="panel-title">Topic Policy (Allowlist &amp; Blocklist)</h3>
                    <span className={`tag ${currentTopicPolicy.enabled ? 'tag-pass' : 'tag-neutral'}`}>
                      {currentTopicPolicy.enabled ? 'Enabled' : 'Disabled'}
                    </span>
                  </div>
                  <span className="panel-meta">
                    Enforce forbidden topics or restrict conversations to an approved domain scope.
                  </span>
                </div>
                <div className="toolbar-group">
                  {onOpenTopics && (
                    <button type="button" className="btn btn-ghost btn-sm" onClick={onOpenTopics}>
                      Manage Topics
                    </button>
                  )}
                  <div className="segmented" role="group" aria-label="Topic policy status">
                    {([false, true] as const).map((val) => (
                      <button
                        key={String(val)}
                        type="button"
                        aria-pressed={currentTopicPolicy.enabled === val}
                        className={`seg-btn ${currentTopicPolicy.enabled === val ? 'active' : ''}`}
                        onClick={() =>
                          updateTopicPolicy((prev) => ({ ...prev, enabled: val }))
                        }
                      >
                        {val ? 'Enabled' : 'Disabled'}
                      </button>
                    ))}
                  </div>
                </div>
              </div>

              {!currentTopicPolicy.enabled && (
                <div className="alert-bar info" role="status">
                  <span>
                    Topic Policy is disabled for this profile. Toggle <strong>Enabled</strong> above or select any topic below to enable it.
                  </span>
                </div>
              )}

              <div className="form-grid-2">
                <div className="form-group">
                  <div className="form-label">
                    <span>
                      Restricted Topics (Blocklist · {currentTopicPolicy.restricted_topic_ids.length} active)
                    </span>
                    <span style={{ display: 'inline-flex', gap: '0.25rem' }}>
                      <button
                        type="button"
                        className="btn btn-ghost btn-sm"
                        style={{ padding: '0.1rem 0.35rem', fontSize: '0.72rem' }}
                        onClick={() => selectAllTopicsOfKind('restricted')}
                        disabled={topics.filter((t) => t.kind === 'restricted').length === 0}
                      >
                        All
                      </button>
                      <button
                        type="button"
                        className="btn btn-ghost btn-sm"
                        style={{ padding: '0.1rem 0.35rem', fontSize: '0.72rem' }}
                        onClick={() => clearTopicsOfKind('restricted')}
                        disabled={currentTopicPolicy.restricted_topic_ids.length === 0}
                      >
                        Clear
                      </button>
                    </span>
                  </div>
                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.4rem' }}>
                    {topics.filter((t) => t.kind === 'restricted').length === 0 ? (
                      <span className="panel-meta">No restricted topics defined yet.</span>
                    ) : (
                      topics
                        .filter((t) => t.kind === 'restricted')
                        .map((t) => {
                          const checked = currentTopicPolicy.restricted_topic_ids.includes(t.id);
                          return (
                            <label
                              key={t.id}
                              className={`topic-chip topic-chip-restricted ${
                                checked ? 'is-checked' : ''
                              } ${!currentTopicPolicy.enabled ? 'policy-inactive' : ''}`}
                            >
                              <input
                                type="checkbox"
                                checked={checked}
                                onChange={() => togglePolicyTopicId('restricted', t.id)}
                              />
                              <span>{t.name}</span>
                            </label>
                          );
                        })
                    )}
                  </div>
                </div>

                <div className="form-group">
                  <div className="form-label">
                    <span>
                      Allowed Topics (Allowlist ·{' '}
                      {currentTopicPolicy.allowed_topic_ids.length === 0
                        ? 'Open / Unrestricted'
                        : `${currentTopicPolicy.allowed_topic_ids.length} scoped`}
                      )
                    </span>
                    <span style={{ display: 'inline-flex', gap: '0.25rem' }}>
                      <button
                        type="button"
                        className="btn btn-ghost btn-sm"
                        style={{ padding: '0.1rem 0.35rem', fontSize: '0.72rem' }}
                        onClick={() => selectAllTopicsOfKind('allowed')}
                        disabled={topics.filter((t) => t.kind === 'allowed').length === 0}
                      >
                        All
                      </button>
                      <button
                        type="button"
                        className="btn btn-ghost btn-sm"
                        style={{ padding: '0.1rem 0.35rem', fontSize: '0.72rem' }}
                        onClick={() => clearTopicsOfKind('allowed')}
                        disabled={currentTopicPolicy.allowed_topic_ids.length === 0}
                      >
                        Clear
                      </button>
                    </span>
                  </div>
                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.4rem' }}>
                    {topics.filter((t) => t.kind === 'allowed').length === 0 ? (
                      <span className="panel-meta">No allowed topics defined yet.</span>
                    ) : (
                      topics
                        .filter((t) => t.kind === 'allowed')
                        .map((t) => {
                          const checked = currentTopicPolicy.allowed_topic_ids.includes(t.id);
                          return (
                            <label
                              key={t.id}
                              className={`topic-chip topic-chip-allowed ${
                                checked ? 'is-checked' : ''
                              } ${!currentTopicPolicy.enabled ? 'policy-inactive' : ''}`}
                            >
                              <input
                                type="checkbox"
                                checked={checked}
                                onChange={() => togglePolicyTopicId('allowed', t.id)}
                              />
                              <span>{t.name}</span>
                            </label>
                          );
                        })
                    )}
                  </div>
                </div>
              </div>

              {currentTopicPolicy.enabled && (
                <div className="stack-md">

                  <div className="form-grid-2">
                    <div className="form-group">
                      <span className="form-label">Off-Topic Action (When Allowlist Active)</span>
                      <div className="segmented" role="group" aria-label="Off-topic action">
                        {(['block', 'flag'] as TopicAction[]).map((act) => (
                          <button
                            key={act}
                            type="button"
                            className={`seg-btn ${
                              currentTopicPolicy.off_topic_action === act ? 'active' : ''
                            }`}
                            onClick={() =>
                              updateTopicPolicy((prev) => ({
                                ...prev,
                                off_topic_action: act,
                              }))
                            }
                          >
                            {act === 'block' ? 'Block / Refuse' : 'Flag Only'}
                          </button>
                        ))}
                      </div>
                    </div>

                    <div className="form-group">
                      <span className="form-label">Proxy Refusal Response Format</span>
                      <div className="segmented" role="group" aria-label="Refusal style">
                        {(['assistant_message', 'error403'] as RefusalStyle[]).map((style) => (
                          <button
                            key={style}
                            type="button"
                            className={`seg-btn ${
                              currentTopicPolicy.refusal_style === style ? 'active' : ''
                            }`}
                            onClick={() =>
                              updateTopicPolicy((prev) => ({
                                ...prev,
                                refusal_style: style,
                              }))
                            }
                          >
                            {style === 'assistant_message' ? 'HTTP 200 Assistant Refusal' : 'HTTP 403 Error'}
                          </button>
                        ))}
                      </div>
                    </div>
                  </div>

                  <div style={{ display: 'flex', gap: '1.25rem', flexWrap: 'wrap' }}>
                    <label className="checkbox-row">
                      <input
                        type="checkbox"
                        checked={currentTopicPolicy.allow_small_talk}
                        onChange={(e) =>
                          updateTopicPolicy((prev) => ({
                            ...prev,
                            allow_small_talk: e.target.checked,
                          }))
                        }
                      />
                      <span>Allow greetings &amp; conversational small talk when allowlist is active</span>
                    </label>

                    <label className="checkbox-row">
                      <input
                        type="checkbox"
                        checked={currentTopicPolicy.judge_enabled}
                        onChange={(e) =>
                          updateTopicPolicy((prev) => ({
                            ...prev,
                            judge_enabled: e.target.checked,
                          }))
                        }
                      />
                      <span>Use LLM Judge to resolve borderline topic matches</span>
                    </label>
                  </div>

                  <div className="form-grid-2">
                    <div className="form-group">
                      <label className="form-label" htmlFor="profile-restricted-msg">
                        Default Restricted Refusal Message
                      </label>
                      <input
                        id="profile-restricted-msg"
                        type="text"
                        className="input-control"
                        value={currentTopicPolicy.restricted_message}
                        onChange={(e) =>
                          updateTopicPolicy((prev) => ({
                            ...prev,
                            restricted_message: e.target.value,
                          }))
                        }
                      />
                    </div>

                    <div className="form-group">
                      <label className="form-label" htmlFor="profile-off-topic-msg">
                        Default Off-Topic Refusal Message
                      </label>
                      <input
                        id="profile-off-topic-msg"
                        type="text"
                        className="input-control"
                        value={currentTopicPolicy.off_topic_message}
                        onChange={(e) =>
                          updateTopicPolicy((prev) => ({
                            ...prev,
                            off_topic_message: e.target.value,
                          }))
                        }
                      />
                    </div>
                  </div>
                </div>
              )}
            </section>

            {confirmingAction === 'save' && (
              <ConfirmBar
                prompt={
                  addedMutedRules.length > 0
                    ? `Save changes to "${editedProfile.name}" and mute ${addedMutedRules.join(', ')}?`
                    : `Save modified settings for "${editedProfile.name}" to database?`
                }
                confirmLabel="Confirm Save"
                confirmVariant="primary"
                busy={isSaving}
                onConfirm={handleSave}
                onCancel={() => setConfirmingAction(null)}
              />
            )}

            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.75rem', flexWrap: 'wrap' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', flexWrap: 'wrap' }}>
                {!editedProfile.is_active && (
                  <button type="button" className="btn btn-pass" onClick={handleActivate}>
                    Activate Profile
                  </button>
                )}
                <button
                  type="button"
                  className="btn btn-primary"
                  onClick={() => setConfirmingAction('save')}
                  disabled={!isDirty || isSaving || confirmingAction === 'save'}
                >
                  <Save size={14} aria-hidden="true" /> {isSaving ? 'Saving...' : 'Save Changes'}
                </button>
                {isDirty && (
                  <>
                    <button type="button" className="btn btn-ghost btn-sm" onClick={handleReset} disabled={isSaving}>
                      <RotateCcw size={13} aria-hidden="true" /> Reset
                    </button>
                    <span className="tag tag-warn">Unsaved changes</span>
                  </>
                )}
              </div>

              {!editedProfile.is_builtin && (
                confirmingDelete ? (
                  <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
                    <button type="button" className="btn btn-danger btn-sm" onClick={handleDelete}>
                      Confirm Delete
                    </button>
                    <button type="button" className="btn btn-ghost btn-sm" onClick={() => setConfirmingDelete(false)}>
                      Cancel
                    </button>
                  </div>
                ) : (
                  <button
                    type="button"
                    className="btn btn-ghost btn-sm"
                    style={{ color: 'var(--block)' }}
                    onClick={() => setConfirmingDelete(true)}
                  >
                    <Trash2 size={13} aria-hidden="true" /> Delete
                  </button>
                )
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
