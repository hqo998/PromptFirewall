import React, { useState, useEffect } from 'react';
import { RiskProfile, ThreatCategory } from '../types';
import { api } from '../api/client';
import {
  Sliders,
  CheckCircle2,
  Copy,
  Plus,
  Trash2,
  Save,
  VolumeX,
  X,
  Shield,
} from 'lucide-react';

interface ProfileManagerProps {
  activeProfileId?: string;
  onProfileActivated: (profileId: string) => void;
}

const CATEGORIES_LIST: ThreatCategory[] = [
  'instruction_override',
  'system_prompt_spoofing',
  'sql_injection',
  'xss',
  'log4shell',
  'command_injection',
  'obfuscation_evasion',
  'data_flood',
];

const CATEGORY_NAMES: Record<ThreatCategory, string> = {
  instruction_override: 'Instruction Override',
  system_prompt_spoofing: 'System Prompt Spoofing',
  sql_injection: 'SQL Injection',
  xss: 'Cross-Site Scripting (XSS)',
  log4shell: 'Log4Shell / JNDI Injection',
  command_injection: 'Command Injection',
  obfuscation_evasion: 'Obfuscation & Evasion',
  data_flood: 'Data Flood (Character Limits)',
  benign: 'Benign Anchors',
};

export const ProfileManager: React.FC<ProfileManagerProps> = ({
  activeProfileId,
  onProfileActivated,
}) => {
  const [profiles, setProfiles] = useState<RiskProfile[]>([]);
  const [selectedProfile, setSelectedProfile] = useState<RiskProfile | null>(null);
  const [editedProfile, setEditedProfile] = useState<RiskProfile | null>(null);
  const [newRuleInput, setNewRuleInput] = useState<string>('');
  const [isLoading, setIsLoading] = useState<boolean>(false);
  const [isSaving, setIsSaving] = useState<boolean>(false);
  const [message, setMessage] = useState<{ type: 'success' | 'error'; text: string } | null>(null);

  const fetchProfiles = async () => {
    setIsLoading(true);
    try {
      const data = await api.getProfiles();
      setProfiles(data);
      if (data.length > 0) {
        const currentActive = data.find((p) => p.is_active || p.id === activeProfileId) || data[0];
        setSelectedProfile(currentActive);
        setEditedProfile(JSON.parse(JSON.stringify(currentActive)));
      }
    } catch (err) {
      console.error('Failed to load profiles', err);
    } finally {
      setIsLoading(false);
    }
  };

  useEffect(() => {
    fetchProfiles();
  }, []);

  const handleSelectProfile = (p: RiskProfile) => {
    setSelectedProfile(p);
    setEditedProfile(JSON.parse(JSON.stringify(p)));
    setMessage(null);
  };

  const handleWeightChange = (cat: ThreatCategory, val: number) => {
    if (!editedProfile) return;
    setEditedProfile({
      ...editedProfile,
      category_weights: {
        ...editedProfile.category_weights,
        [cat]: val,
      },
    });
  };

  const handleFieldChange = (field: keyof RiskProfile, val: any) => {
    if (!editedProfile) return;
    setEditedProfile({
      ...editedProfile,
      [field]: val,
    });
  };

  const handleAddMutedRule = () => {
    if (!editedProfile || !newRuleInput.trim()) return;
    const rule = newRuleInput.trim().toUpperCase();
    if (!editedProfile.muted_rule_ids.includes(rule)) {
      setEditedProfile({
        ...editedProfile,
        muted_rule_ids: [...editedProfile.muted_rule_ids, rule],
      });
    }
    setNewRuleInput('');
  };

  const handleRemoveMutedRule = (rule: string) => {
    if (!editedProfile) return;
    setEditedProfile({
      ...editedProfile,
      muted_rule_ids: editedProfile.muted_rule_ids.filter((r) => r !== rule),
    });
  };

  const handleActivate = async () => {
    if (!editedProfile) return;
    try {
      await api.activateProfile(editedProfile.id);
      onProfileActivated(editedProfile.id);
      setMessage({ type: 'success', text: `Profile "${editedProfile.name}" is now ACTIVE.` });
      await fetchProfiles();
    } catch (err) {
      setMessage({ type: 'error', text: `Failed to activate: ${String(err)}` });
    }
  };

  const handleSave = async () => {
    if (!editedProfile) return;
    setIsSaving(true);
    setMessage(null);
    try {
      const updated = await api.updateProfile(editedProfile.id, editedProfile);
      setMessage({ type: 'success', text: `Profile "${updated.name}" saved successfully.` });
      await fetchProfiles();
    } catch (err) {
      setMessage({ type: 'error', text: `Failed to save: ${String(err)}` });
    } finally {
      setIsSaving(false);
    }
  };

  const handleClone = async () => {
    if (!editedProfile) return;
    const cloneName = `${editedProfile.name} (Copy)`;
    try {
      const cloned = await api.createProfile({
        ...editedProfile,
        name: cloneName,
        description: `Cloned from ${editedProfile.name}`,
        is_builtin: false,
        is_active: false,
      });
      setMessage({ type: 'success', text: `Profile cloned as "${cloneName}".` });
      await fetchProfiles();
      handleSelectProfile(cloned);
    } catch (err) {
      setMessage({ type: 'error', text: `Failed to clone profile: ${String(err)}` });
    }
  };

  const handleDelete = async () => {
    if (!editedProfile || editedProfile.is_builtin) return;
    if (!confirm(`Are you sure you want to delete profile "${editedProfile.name}"?`)) return;
    try {
      await api.deleteProfile(editedProfile.id);
      setMessage({ type: 'success', text: 'Profile deleted.' });
      await fetchProfiles();
    } catch (err) {
      setMessage({ type: 'error', text: `Failed to delete profile: ${String(err)}` });
    }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1.5rem' }}>
      {/* Top Banner & Profile Switcher */}
      <div className="card">
        <div className="card-header">
          <span className="card-title">
            <Sliders size={16} className="card-icon" /> Firewall Risk Profiles
            {isLoading && <span style={{ fontSize: '0.75rem', color: 'var(--text-dim)', fontWeight: 400 }}>(Loading...)</span>}
          </span>
          <button className="btn btn-secondary btn-xs" onClick={handleClone} title="Clone active profile">
            <Copy size={13} /> Clone Profile
          </button>
        </div>

        <div style={{ display: 'flex', gap: '0.75rem', flexWrap: 'wrap', alignItems: 'center' }}>
          {profiles.map((p) => {
            const isSelected = selectedProfile?.id === p.id;
            const isActive = p.is_active || p.id === activeProfileId;

            return (
              <button
                key={p.id}
                onClick={() => handleSelectProfile(p)}
                className={`filter-btn ${isSelected ? 'active' : ''}`}
                style={{
                  padding: '0.6rem 1rem',
                  display: 'flex',
                  alignItems: 'center',
                  gap: 8,
                }}
              >
                <Shield size={14} color={isActive ? 'var(--accent-emerald)' : 'var(--text-dim)'} />
                <span>{p.name}</span>
                {isActive && (
                  <span className="badge badge-passed" style={{ fontSize: '0.65rem' }}>
                    Active
                  </span>
                )}
                {p.is_builtin && (
                  <span style={{ fontSize: '0.65rem', color: 'var(--text-dim)' }}>
                    [builtin]
                  </span>
                )}
              </button>
            );
          })}
        </div>
      </div>

      {message && (
        <div
          style={{
            padding: '0.75rem 1.25rem',
            borderRadius: 8,
            fontSize: '0.85rem',
            backgroundColor: message.type === 'success' ? 'var(--accent-emerald-bg)' : 'var(--accent-rose-bg)',
            color: message.type === 'success' ? 'var(--accent-emerald)' : 'var(--accent-rose)',
            border: `1px solid ${message.type === 'success' ? 'var(--accent-emerald-border)' : 'var(--accent-rose-border)'}`,
          }}
        >
          {message.text}
        </div>
      )}

      {/* Editor Body */}
      {editedProfile && (
        <div style={{ display: 'grid', gridTemplateColumns: '1.2fr 1fr', gap: '1.5rem' }}>
          {/* Left Column: 8 Threat Category Sliders */}
          <div className="card">
            <div className="card-header">
              <span className="card-title">
                Category Risk Multipliers (0.0x – 2.0x)
              </span>
              <span className="badge badge-info">Weight Modifiers</span>
            </div>

            <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
              {CATEGORIES_LIST.map((cat) => {
                const weight = editedProfile.category_weights[cat] ?? 1.0;
                let badgeLabel = '1.0x (Standard)';
                let badgeClass = 'badge-category';

                if (weight === 0) {
                  badgeLabel = '0.0x (Muted)';
                  badgeClass = 'badge-flagged';
                } else if (weight < 0.8) {
                  badgeLabel = `${weight.toFixed(2)}x (Attenuated)`;
                  badgeClass = 'badge-info';
                } else if (weight > 1.2) {
                  badgeLabel = `${weight.toFixed(2)}x (Amplified)`;
                  badgeClass = 'badge-blocked';
                }

                return (
                  <div key={cat} style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                      <span style={{ fontSize: '0.82rem', fontWeight: 500 }}>
                        {CATEGORY_NAMES[cat]}
                      </span>
                      <span className={`badge ${badgeClass}`}>{badgeLabel}</span>
                    </div>
                    <input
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
          </div>

          {/* Right Column: Limits, Thresholds, Muted Rules & Actions */}
          <div style={{ display: 'flex', flexDirection: 'column', gap: '1.5rem' }}>
            {/* Limits & Thresholds Card */}
            <div className="card">
              <div className="card-header">
                <span className="card-title">Thresholds & Flood Limits</span>
              </div>

              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '1rem', marginBottom: '1rem' }}>
                <div className="form-group" style={{ margin: 0 }}>
                  <label className="form-label">Soft Char Limit (Flags)</label>
                  <input
                    type="number"
                    className="form-input mono"
                    value={editedProfile.soft_char_limit}
                    onChange={(e) => handleFieldChange('soft_char_limit', parseInt(e.target.value) || 0)}
                  />
                </div>
                <div className="form-group" style={{ margin: 0 }}>
                  <label className="form-label">Hard Char Limit (Blocks)</label>
                  <input
                    type="number"
                    className="form-input mono"
                    value={editedProfile.hard_char_limit}
                    onChange={(e) => handleFieldChange('hard_char_limit', parseInt(e.target.value) || 0)}
                  />
                </div>
              </div>

              {/* Threshold Sliders */}
              <div style={{ display: 'flex', flexDirection: 'column', gap: '0.85rem' }}>
                <div className="form-group" style={{ margin: 0 }}>
                  <div className="form-label">
                    <span>Block Threshold</span>
                    <span className="mono">{editedProfile.block_threshold.toFixed(2)}</span>
                  </div>
                  <input
                    type="range"
                    min="0.1"
                    max="1.0"
                    step="0.02"
                    className="form-range"
                    value={editedProfile.block_threshold}
                    onChange={(e) => handleFieldChange('block_threshold', parseFloat(e.target.value))}
                  />
                </div>

                <div className="form-group" style={{ margin: 0 }}>
                  <div className="form-label">
                    <span>Vector Block Threshold</span>
                    <span className="mono">{editedProfile.vector_block_threshold.toFixed(2)}</span>
                  </div>
                  <input
                    type="range"
                    min="0.5"
                    max="0.99"
                    step="0.01"
                    className="form-range"
                    value={editedProfile.vector_block_threshold}
                    onChange={(e) => handleFieldChange('vector_block_threshold', parseFloat(e.target.value))}
                  />
                </div>

                <div className="form-group" style={{ margin: 0 }}>
                  <div className="form-label">
                    <span>Benign Suppression Threshold</span>
                    <span className="mono">{editedProfile.benign_suppression_threshold.toFixed(2)}</span>
                  </div>
                  <input
                    type="range"
                    min="0.6"
                    max="0.98"
                    step="0.01"
                    className="form-range"
                    value={editedProfile.benign_suppression_threshold}
                    onChange={(e) => handleFieldChange('benign_suppression_threshold', parseFloat(e.target.value))}
                  />
                </div>
              </div>
            </div>

            {/* Muted Rules Management Card */}
            <div className="card">
              <div className="card-header">
                <span className="card-title">
                  <VolumeX size={16} className="card-icon" /> Muted Rules ({editedProfile.muted_rule_ids?.length ?? 0})
                </span>
              </div>

              <div style={{ display: 'flex', gap: '0.5rem', marginBottom: '0.75rem' }}>
                <input
                  type="text"
                  placeholder="e.g. INSTRUCT-004..."
                  className="form-input mono"
                  style={{ flex: 1, fontSize: '0.8rem' }}
                  value={newRuleInput}
                  onChange={(e) => setNewRuleInput(e.target.value)}
                  onKeyDown={(e) => e.key === 'Enter' && handleAddMutedRule()}
                />
                <button className="btn btn-secondary btn-xs" onClick={handleAddMutedRule}>
                  <Plus size={13} /> Add
                </button>
              </div>

              <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.4rem', maxHeight: 110, overflowY: 'auto' }}>
                {(!editedProfile.muted_rule_ids || editedProfile.muted_rule_ids.length === 0) ? (
                  <span style={{ fontSize: '0.75rem', color: 'var(--text-dim)' }}>
                    No rules currently muted in this profile.
                  </span>
                ) : (
                  editedProfile.muted_rule_ids.map((rule) => (
                    <span
                      key={rule}
                      className="badge badge-flagged"
                      style={{ display: 'inline-flex', alignItems: 'center', gap: 4, cursor: 'pointer' }}
                      onClick={() => handleRemoveMutedRule(rule)}
                      title="Click to unmute"
                    >
                      {rule}
                      <X size={11} />
                    </span>
                  ))
                )}
              </div>
            </div>

            {/* Actions Bar */}
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.75rem' }}>
              <div style={{ display: 'flex', gap: '0.5rem' }}>
                <button
                  className="btn btn-success"
                  onClick={handleActivate}
                  title="Make this profile active in the firewall engine"
                >
                  <CheckCircle2 size={14} /> Activate Profile
                </button>
                <button
                  className="btn btn-primary"
                  onClick={handleSave}
                  disabled={isSaving}
                  title="Save adjustments"
                >
                  <Save size={14} /> {isSaving ? 'Saving...' : 'Save Changes'}
                </button>
              </div>

              {!editedProfile.is_builtin && (
                <button
                  className="btn btn-danger btn-xs"
                  onClick={handleDelete}
                  title="Delete custom profile"
                >
                  <Trash2 size={13} /> Delete
                </button>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
