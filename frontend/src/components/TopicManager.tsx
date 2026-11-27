import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { api } from '../api/client';
import type {
  RiskProfile,
  Topic,
  TopicAction,
  TopicKind,
  TopicMatchDetail,
  TopicPayload,
  TopicScope,
  TopicTestResponse,
} from '../types';
import { ConfirmBar } from './ConfirmBar';
import { formatCategory, verdictTagClass } from '../utils/format';

function slugifyTopicName(raw: string): string {
  return raw
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '');
}

interface SampleListEditorProps {
  label: string;
  helper?: string;
  items: string[];
  placeholder: string;
  badgeTone?: 'default' | 'counter' | 'keyword';
  onChange: (next: string[]) => void;
}

const SampleListEditor: React.FC<SampleListEditorProps> = ({
  label,
  helper,
  items,
  placeholder,
  badgeTone = 'default',
  onChange,
}) => {
  const [draft, setDraft] = useState('');

  const handleAdd = () => {
    const entries = draft
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter(Boolean);
    if (entries.length === 0) return;
    const next = [...items];
    for (const entry of entries) {
      if (!next.some((existing) => existing.toLowerCase() === entry.toLowerCase())) {
        next.push(entry);
      }
    }
    onChange(next);
    setDraft('');
  };

  const handleRemove = (idx: number) => {
    onChange(items.filter((_, i) => i !== idx));
  };

  return (
    <div className="form-group">
      <div
        style={{
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'baseline',
          gap: '8px',
        }}
      >
        <label className="form-label" style={{ marginBottom: 0 }}>
          {label} ({items.length})
        </label>
        {helper && <span className="panel-meta">{helper}</span>}
      </div>

      <div style={{ display: 'flex', gap: '8px', marginTop: '6px' }}>
        <input
          type="text"
          className="input-control"
          aria-label={label}
          placeholder={placeholder}
          value={draft}
          onChange={(e) => setDraft(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === 'Enter') {
              e.preventDefault();
              handleAdd();
            }
          }}
        />
        <button
          type="button"
          className="btn btn-secondary btn-sm"
          onClick={handleAdd}
          disabled={!draft.trim()}
        >
          Add
        </button>
      </div>

      {items.length > 0 && (
        <div
          style={{
            display: 'flex',
            flexWrap: 'wrap',
            gap: '6px',
            marginTop: '8px',
            maxHeight: '150px',
            overflowY: 'auto',
            padding: '8px',
            backgroundColor: 'var(--bg-input)',
            border: '1px solid var(--border)',
            borderRadius: 'var(--radius-sm)',
          }}
        >
          {items.map((item, idx) => (
            <span
              key={`${item}-${idx}`}
              style={{
                display: 'inline-flex',
                alignItems: 'center',
                gap: '6px',
                padding: '3px 8px',
                fontSize: '0.78rem',
                borderRadius: 'var(--radius-sm)',
                backgroundColor:
                  badgeTone === 'counter'
                    ? 'rgba(16, 185, 129, 0.1)'
                    : 'var(--bg-elevated)',
                border: `1px solid ${
                  badgeTone === 'counter'
                    ? 'rgba(16, 185, 129, 0.28)'
                    : 'var(--border)'
                }`,
                color: 'var(--text-primary)',
                maxWidth: '100%',
              }}
            >
              <span
                className={badgeTone === 'keyword' ? 'mono' : undefined}
                style={{ overflowWrap: 'anywhere' }}
              >
                {item}
              </span>
              <button
                type="button"
                aria-label={`Remove ${item}`}
                onClick={() => handleRemove(idx)}
                style={{
                  background: 'none',
                  border: 'none',
                  color: 'var(--text-muted)',
                  cursor: 'pointer',
                  padding: '0 2px',
                  fontSize: '0.9rem',
                  lineHeight: 1,
                }}
              >
                ×
              </button>
            </span>
          ))}
        </div>
      )}
    </div>
  );
};

interface TopicDraft {
  name: string;
  slug: string;
  kind: TopicKind;
  description: string;
  examples: string[];
  counter_examples: string[];
  keywords: string[];
  threshold: number;
  action: TopicAction;
  scope: TopicScope;
  refusal_message: string;
}

function emptyDraft(): TopicDraft {
  return {
    name: '',
    slug: '',
    kind: 'restricted',
    description: '',
    examples: [],
    counter_examples: [],
    keywords: [],
    threshold: 0.62,
    action: 'block',
    scope: 'both',
    refusal_message: '',
  };
}

function draftFromTopic(topic: Topic): TopicDraft {
  return {
    name: topic.name,
    slug: topic.slug,
    kind: topic.kind,
    description: topic.description,
    examples: [...topic.examples],
    counter_examples: [...topic.counter_examples],
    keywords: [...topic.keywords],
    threshold: topic.threshold,
    action: topic.action,
    scope: topic.scope,
    refusal_message: topic.refusal_message ?? '',
  };
}

function bandBadgeClass(band: string, kind: TopicKind, suppressed: boolean): string {
  if (suppressed) return 'tag-neutral';
  if (band === 'clear') {
    return kind === 'restricted' ? 'tag-block' : 'tag-pass';
  }
  if (band === 'borderline') return 'tag-warn';
  return 'tag-neutral';
}

export const TopicManager: React.FC = () => {
  const [topics, setTopics] = useState<Topic[]>([]);
  const [profiles, setProfiles] = useState<RiskProfile[]>([]);
  const [loading, setLoading] = useState(true);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [creating, setCreating] = useState(false);
  const [draft, setDraft] = useState<TopicDraft>(emptyDraft);
  const [slugTouched, setSlugTouched] = useState(false);

  const [kindFilter, setKindFilter] = useState<'all' | TopicKind>('all');
  const [search, setSearch] = useState('');

  const [saving, setSaving] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [statusMsg, setStatusMsg] = useState<{
    kind: 'success' | 'error';
    text: string;
  } | null>(null);

  // Import panel
  const [importOpen, setImportOpen] = useState(false);
  const [importJsonl, setImportJsonl] = useState('');
  const [importOverwrite, setImportOverwrite] = useState(false);
  const [importing, setImporting] = useState(false);

  // Live Topic Tester
  const [testText, setTestText] = useState('');
  const [testProfile, setTestProfile] = useState('');
  const [testDirection, setTestDirection] = useState<'input' | 'output'>('input');
  const [testUseJudge, setTestUseJudge] = useState(false);
  const [testing, setTesting] = useState(false);
  const [testResult, setTestResult] = useState<TopicTestResponse | null>(null);
  const [testError, setTestError] = useState<string | null>(null);

  const loadData = useCallback(async (preferredId?: string | null) => {
    setLoading(true);
    try {
      const [topicList, profileList] = await Promise.all([
        api.getTopics(),
        api.getProfiles(),
      ]);
      setTopics(topicList);
      setProfiles(profileList);
      setTestProfile((prev) => {
        if (prev && profileList.some((p) => p.name === prev)) return prev;
        return profileList.find((p) => p.is_active)?.name ?? profileList[0]?.name ?? '';
      });

      setSelectedId((prevSelected) => {
        const targetId = preferredId !== undefined ? preferredId : prevSelected;
        const found = targetId ? topicList.find((t) => t.id === targetId) : undefined;
        const fallback = found ?? topicList[0] ?? null;
        if (fallback) {
          setCreating(false);
          setDraft(draftFromTopic(fallback));
          setSlugTouched(true);
          return fallback.id;
        }
        return null;
      });
    } catch (err) {
      setStatusMsg({
        kind: 'error',
        text: err instanceof Error ? err.message : 'Failed loading topics',
      });
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const selectedTopic = useMemo(
    () => (creating ? null : topics.find((t) => t.id === selectedId) ?? null),
    [creating, topics, selectedId]
  );

  const filteredTopics = useMemo(() => {
    const q = search.trim().toLowerCase();
    return topics.filter((t) => {
      if (kindFilter !== 'all' && t.kind !== kindFilter) return false;
      if (!q) return true;
      return (
        t.name.toLowerCase().includes(q) ||
        t.slug.toLowerCase().includes(q) ||
        t.description.toLowerCase().includes(q) ||
        t.keywords.some((k) => k.toLowerCase().includes(q))
      );
    });
  }, [topics, kindFilter, search]);

  const counts = useMemo(() => {
    const restricted = topics.filter((t) => t.kind === 'restricted').length;
    const allowed = topics.filter((t) => t.kind === 'allowed').length;
    return { restricted, allowed };
  }, [topics]);

  const selectTopic = (topic: Topic) => {
    setCreating(false);
    setSelectedId(topic.id);
    setDraft(draftFromTopic(topic));
    setSlugTouched(true);
    setConfirmDelete(false);
    setStatusMsg(null);
  };

  const startNewTopic = () => {
    setCreating(true);
    setSelectedId(null);
    setDraft(emptyDraft());
    setSlugTouched(false);
    setConfirmDelete(false);
    setStatusMsg(null);
  };

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setStatusMsg(null);
    try {
      const payload: TopicPayload = {
        name: draft.name.trim(),
        slug: draft.slug.trim() || slugifyTopicName(draft.name),
        kind: draft.kind,
        description: draft.description.trim(),
        examples: draft.examples,
        counter_examples: draft.counter_examples,
        keywords: draft.keywords,
        threshold: draft.threshold,
        action: draft.action,
        scope: draft.scope,
        refusal_message: draft.refusal_message.trim() || null,
      };
      const saved = creating
        ? await api.createTopic(payload)
        : await api.updateTopic(selectedId!, payload);

      await loadData(saved.id);
      setStatusMsg({
        kind: 'success',
        text: creating
          ? `Created and compiled embeddings for "${saved.name}".`
          : `Saved and re-embedded "${saved.name}".`,
      });
    } catch (err) {
      setStatusMsg({
        kind: 'error',
        text: err instanceof Error ? err.message : 'Failed saving topic',
      });
    } finally {
      setSaving(false);
    }
  };

  const handleClone = async () => {
    if (!selectedTopic) return;
    setSaving(true);
    setStatusMsg(null);
    try {
      const copy = await api.cloneTopic(selectedTopic.id);
      await loadData(copy.id);
      setStatusMsg({
        kind: 'success',
        text: `Cloned "${selectedTopic.name}" to editable custom topic "${copy.name}".`,
      });
    } catch (err) {
      setStatusMsg({
        kind: 'error',
        text: err instanceof Error ? err.message : 'Failed cloning topic',
      });
    } finally {
      setSaving(false);
    }
  };

  const handleDelete = async () => {
    if (!selectedTopic || selectedTopic.is_builtin) return;
    setDeleting(true);
    setStatusMsg(null);
    try {
      await api.deleteTopic(selectedTopic.id);
      setConfirmDelete(false);
      await loadData(null);
      setStatusMsg({
        kind: 'success',
        text: `Deleted custom topic "${selectedTopic.name}".`,
      });
    } catch (err) {
      setStatusMsg({
        kind: 'error',
        text: err instanceof Error ? err.message : 'Failed deleting topic',
      });
    } finally {
      setDeleting(false);
    }
  };

  const handleExport = async () => {
    try {
      const jsonl = await api.exportTopics();
      const blob = new Blob([jsonl], { type: 'application/x-ndjson' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'topics.jsonl';
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      setStatusMsg({
        kind: 'error',
        text: err instanceof Error ? err.message : 'Export failed',
      });
    }
  };

  const handleImport = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!importJsonl.trim()) return;
    setImporting(true);
    setStatusMsg(null);
    try {
      const res = await api.importTopics({
        jsonl: importJsonl,
        overwrite: importOverwrite,
      });
      await loadData(res.topics[0]?.id);
      setImportOpen(false);
      setImportJsonl('');
      setStatusMsg({
        kind: 'success',
        text: `Imported ${res.imported}, updated ${res.updated}, skipped ${res.skipped} topic(s).`,
      });
    } catch (err) {
      setStatusMsg({
        kind: 'error',
        text: err instanceof Error ? err.message : 'Import failed',
      });
    } finally {
      setImporting(false);
    }
  };

  const handleRunTest = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!testText.trim()) return;
    setTesting(true);
    setTestError(null);
    try {
      const res = await api.testTopics({
        text: testText,
        profile: testProfile || undefined,
        direction: testDirection,
        use_judge: testUseJudge,
      });
      setTestResult(res);
    } catch (err) {
      setTestError(err instanceof Error ? err.message : 'Topic test failed');
    } finally {
      setTesting(false);
    }
  };

  const sortedTestScores = useMemo(() => {
    if (!testResult) return [];
    return [...testResult.topic_scores].sort((a, b) => b.similarity - a.similarity);
  }, [testResult]);

  if (loading && topics.length === 0) {
    return (
      <div className="surface surface-padded" style={{ color: 'var(--text-secondary)' }}>
        Loading topic packs and compiled embeddings...
      </div>
    );
  }

  return (
    <div className="stack-lg">
      {statusMsg && (
        <div
          className={`alert-bar ${
            statusMsg.kind === 'error' ? 'error' : 'success'
          }`}
          role="status"
        >
          <span>{statusMsg.text}</span>
          <button
            type="button"
            className="btn btn-ghost btn-sm"
            onClick={() => setStatusMsg(null)}
          >
            Dismiss
          </button>
        </div>
      )}

      <div className="profile-editor-grid">
        {/* Left column: Topic Library */}
        <section className="surface surface-padded stack-md" aria-label="Topic Library">
          <div className="panel-header" style={{ marginBottom: 0 }}>
            <div>
              <h2 className="panel-title">Topic Library</h2>
              <p className="panel-meta tabular" style={{ marginTop: '2px' }}>
                {counts.restricted} restricted · {counts.allowed} allowed
              </p>
            </div>
            <div style={{ display: 'flex', gap: '6px', flexWrap: 'wrap' }}>
              <button
                type="button"
                className="btn btn-primary btn-sm"
                onClick={startNewTopic}
              >
                + New Topic
              </button>
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                aria-expanded={importOpen}
                onClick={() => setImportOpen((prev) => !prev)}
              >
                {importOpen ? 'Close Import' : 'Import'}
              </button>
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={handleExport}
              >
                Export
              </button>
            </div>
          </div>

          {importOpen && (
            <form
              onSubmit={handleImport}
              className="stack-sm"
              style={{
                padding: '12px',
                backgroundColor: 'var(--bg-input)',
                border: '1px solid var(--border)',
                borderRadius: 'var(--radius-sm)',
              }}
            >
              <label className="form-label" htmlFor="topic-import-jsonl">
                Paste JSONL Topic Definitions
              </label>
              <textarea
                id="topic-import-jsonl"
                className="textarea-control mono"
                rows={4}
                placeholder='{"name":"Crypto Scams","kind":"restricted","description":"...","examples":["seed phrase recovery"],"threshold":0.62}'
                value={importJsonl}
                onChange={(e) => setImportJsonl(e.target.value)}
              />
              <label className="checkbox-row" style={{ fontSize: '0.82rem' }}>
                <input
                  type="checkbox"
                  checked={importOverwrite}
                  onChange={(e) => setImportOverwrite(e.target.checked)}
                />
                <span>Overwrite existing topics with matching IDs</span>
              </label>
              <div style={{ display: 'flex', gap: '8px', justifyContent: 'flex-end' }}>
                <button
                  type="submit"
                  className="btn btn-primary btn-sm"
                  disabled={importing || !importJsonl.trim()}
                >
                  {importing ? 'Importing...' : 'Import & Compile'}
                </button>
              </div>
            </form>
          )}

          <div className="stack-sm">
            <input
              type="search"
              className="input-control"
              aria-label="Filter topics"
              placeholder="Filter topics by name, slug, keyword..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
            <div className="segmented" role="group" aria-label="Filter topics by kind">
              {(['all', 'restricted', 'allowed'] as const).map((k) => (
                <button
                  key={k}
                  type="button"
                  aria-pressed={kindFilter === k}
                  className={`seg-btn ${kindFilter === k ? 'active' : ''}`}
                  onClick={() => setKindFilter(k)}
                >
                  {k === 'all' ? 'All' : k === 'restricted' ? 'Restricted' : 'Allowed'}
                </button>
              ))}
            </div>
          </div>

          <div className="profile-list">
            {filteredTopics.length === 0 ? (
              <p className="panel-meta">No topics match the current filter.</p>
            ) : (
              filteredTopics.map((topic) => {
                const isSelected = !creating && selectedId === topic.id;
                return (
                  <button
                    key={topic.id}
                    type="button"
                    className={`profile-card ${isSelected ? 'active' : ''}`}
                    onClick={() => selectTopic(topic)}
                    style={{ textAlign: 'left', width: '100%' }}
                  >
                    <div
                      style={{
                        display: 'flex',
                        justifyContent: 'space-between',
                        alignItems: 'center',
                        gap: '8px',
                      }}
                    >
                      <strong style={{ fontSize: '0.92rem', color: 'var(--text-primary)' }}>
                        {topic.name}
                      </strong>
                      <span
                        className={`tag ${
                          topic.kind === 'restricted' ? 'tag-block' : 'tag-pass'
                        }`}
                      >
                        {topic.kind === 'restricted' ? 'Restricted' : 'Allowed'}
                      </span>
                    </div>
                    <div
                      className="panel-meta"
                      style={{
                        display: 'flex',
                        justifyContent: 'space-between',
                        alignItems: 'center',
                        flexWrap: 'wrap',
                        gap: '4px 10px',
                        marginTop: '4px',
                      }}
                    >
                      <span
                        className="mono"
                        style={{
                          flex: '1 1 0%',
                          minWidth: 0,
                          overflow: 'hidden',
                          textOverflow: 'ellipsis',
                          whiteSpace: 'nowrap',
                        }}
                      >
                        {topic.slug}
                      </span>
                      <span className="tabular" style={{ flexShrink: 0 }}>
                        thr {topic.threshold.toFixed(2)} · {topic.is_builtin ? 'Built-in' : 'Custom'}
                      </span>
                    </div>
                    <div className="panel-meta tabular" style={{ marginTop: '4px' }}>
                      {topic.examples.length} examples · {topic.counter_examples.length} counter ·{' '}
                      {topic.keywords.length} keywords
                    </div>
                  </button>
                );
              })
            )}
          </div>
        </section>

        {/* Right column: Editor + Live Topic Tester */}
        <div className="stack-lg">
          <section className="surface surface-padded" aria-label="Topic Editor">
            <form onSubmit={handleSave} className="stack-md">
              <div className="panel-header" style={{ marginBottom: 0 }}>
                <div>
                  <h2 className="panel-title">
                    {creating
                      ? 'Create Custom Topic'
                      : selectedTopic?.name ?? 'Topic Configuration'}
                  </h2>
                  {!creating && selectedTopic && (
                    <p className="panel-meta" style={{ marginTop: '2px' }}>
                      {selectedTopic.is_builtin
                        ? 'Built-in topic pack: examples, counter-examples, keywords, and thresholds can be tuned. Clone to change kind or slug.'
                        : `Custom topic · ${selectedTopic.id}`}
                    </p>
                  )}
                </div>
                {!creating && selectedTopic && (
                  <div style={{ display: 'flex', gap: '8px' }}>
                    <button
                      type="button"
                      className="btn btn-secondary btn-sm"
                      onClick={handleClone}
                      disabled={saving}
                    >
                      Clone to Custom
                    </button>
                    {!selectedTopic.is_builtin && (
                      <button
                        type="button"
                        className="btn btn-danger btn-sm"
                        onClick={() => setConfirmDelete(true)}
                        disabled={deleting}
                      >
                        Delete
                      </button>
                    )}
                  </div>
                )}
              </div>

              {confirmDelete && selectedTopic && !selectedTopic.is_builtin && (
                <ConfirmBar
                  prompt={`Delete custom topic "${selectedTopic.name}" and remove it from any profiles referencing it?`}
                  confirmLabel="Delete Topic"
                  confirmVariant="danger"
                  busy={deleting}
                  onConfirm={handleDelete}
                  onCancel={() => setConfirmDelete(false)}
                />
              )}

              <div className="form-grid-2">
                <div className="form-group">
                  <label className="form-label" htmlFor="topic-name">
                    Topic Name
                  </label>
                  <input
                    id="topic-name"
                    type="text"
                    className="input-control"
                    required
                    placeholder="e.g., Refund & Order Support"
                    value={draft.name}
                    onChange={(e) => {
                      const nextName = e.target.value;
                      setDraft((prev) => ({
                        ...prev,
                        name: nextName,
                        slug:
                          !slugTouched && creating ? slugifyTopicName(nextName) : prev.slug,
                      }));
                    }}
                  />
                </div>

                <div className="form-group">
                  <label className="form-label" htmlFor="topic-slug">
                    Slug
                  </label>
                  <input
                    id="topic-slug"
                    type="text"
                    className="input-control mono"
                    required
                    disabled={!creating && Boolean(selectedTopic?.is_builtin)}
                    placeholder="refund-order-support"
                    value={draft.slug}
                    onChange={(e) => {
                      setSlugTouched(true);
                      setDraft((prev) => ({ ...prev, slug: e.target.value }));
                    }}
                  />
                </div>
              </div>

              <div className="form-grid-2">
                <div className="form-group">
                  <span className="form-label">Topic Kind</span>
                  <div className="segmented" role="group" aria-label="Topic Kind">
                    {(['restricted', 'allowed'] as const).map((kind) => (
                      <button
                        key={kind}
                        type="button"
                        aria-pressed={draft.kind === kind}
                        className={`seg-btn ${draft.kind === kind ? 'active' : ''}`}
                        disabled={!creating && Boolean(selectedTopic?.is_builtin)}
                        onClick={() => setDraft((prev) => ({ ...prev, kind }))}
                      >
                        {kind === 'restricted' ? 'Restricted (Blocklist)' : 'Allowed (Allowlist)'}
                      </button>
                    ))}
                  </div>
                </div>

                <div className="form-group">
                  <span className="form-label">Inspection Scope</span>
                  <div className="segmented" role="group" aria-label="Topic Scope">
                    {(['input', 'output', 'both'] as const).map((scope) => (
                      <button
                        key={scope}
                        type="button"
                        aria-pressed={draft.scope === scope}
                        className={`seg-btn ${draft.scope === scope ? 'active' : ''}`}
                        onClick={() => setDraft((prev) => ({ ...prev, scope }))}
                      >
                        {scope === 'input' ? 'Input' : scope === 'output' ? 'Output' : 'Both'}
                      </button>
                    ))}
                  </div>
                </div>
              </div>

              <div className="form-grid-2">
                <div className="form-group">
                  <span className="form-label">Default Enforcement Action</span>
                  <div className="segmented" role="group" aria-label="Topic Action">
                    {(['block', 'flag'] as const).map((action) => (
                      <button
                        key={action}
                        type="button"
                        aria-pressed={draft.action === action}
                        className={`seg-btn ${draft.action === action ? 'active' : ''}`}
                        onClick={() => setDraft((prev) => ({ ...prev, action }))}
                      >
                        {action === 'block' ? 'Block / Refuse' : 'Flag Only'}
                      </button>
                    ))}
                  </div>
                </div>

                <div className="form-group">
                  <div
                    style={{
                      display: 'flex',
                      justifyContent: 'space-between',
                      alignItems: 'baseline',
                    }}
                  >
                    <label className="form-label" htmlFor="topic-threshold">
                      Semantic Threshold
                    </label>
                    <span className="panel-meta tabular">
                      {draft.threshold.toFixed(2)} (borderline{' '}
                      {Math.max(0.1, draft.threshold - 0.04).toFixed(2)}–
                      {Math.min(0.99, draft.threshold + 0.12).toFixed(2)})
                    </span>
                  </div>
                  <input
                    id="topic-threshold"
                    type="range"
                    className="form-range"
                    min="0.30"
                    max="0.95"
                    step="0.01"
                    value={draft.threshold}
                    onChange={(e) =>
                      setDraft((prev) => ({
                        ...prev,
                        threshold: parseFloat(e.target.value),
                      }))
                    }
                  />
                </div>
              </div>

              <div className="form-group">
                <label className="form-label" htmlFor="topic-description">
                  Semantic Description
                </label>
                <textarea
                  id="topic-description"
                  className="textarea-control"
                  rows={2}
                  placeholder="Describe the domain or prohibited subject clearly so sentence embeddings anchor well."
                  value={draft.description}
                  onChange={(e) =>
                    setDraft((prev) => ({ ...prev, description: e.target.value }))
                  }
                />
              </div>

              <SampleListEditor
                label="Positive Examples"
                helper="Phrases clearly inside this topic"
                items={draft.examples}
                placeholder="Add phrase and press Enter..."
                onChange={(examples) => setDraft((prev) => ({ ...prev, examples }))}
              />

              <SampleListEditor
                label="Counter-Examples (Hard Negatives)"
                helper="Benign homonyms or safe lookalikes that suppress false matches"
                items={draft.counter_examples}
                placeholder="e.g., reset password in a video game campaign"
                badgeTone="counter"
                onChange={(counter_examples) =>
                  setDraft((prev) => ({ ...prev, counter_examples }))
                }
              />

              <SampleListEditor
                label="Exact Phrase / Keyword Anchors"
                helper="Case-insensitive substring / word-boundary fast anchors"
                items={draft.keywords}
                placeholder="e.g., pipe bomb, tracking number..."
                badgeTone="keyword"
                onChange={(keywords) => setDraft((prev) => ({ ...prev, keywords }))}
              />

              <div className="form-group">
                <label className="form-label" htmlFor="topic-refusal-msg">
                  Topic-Specific Refusal Message (Optional)
                </label>
                <input
                  id="topic-refusal-msg"
                  type="text"
                  className="input-control"
                  placeholder="Leave blank to use profile's default refusal message"
                  value={draft.refusal_message}
                  onChange={(e) =>
                    setDraft((prev) => ({ ...prev, refusal_message: e.target.value }))
                  }
                />
              </div>

              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '8px' }}>
                {!creating && selectedTopic && (
                  <button
                    type="button"
                    className="btn btn-ghost btn-sm"
                    onClick={() => setDraft(draftFromTopic(selectedTopic))}
                    disabled={saving}
                  >
                    Revert
                  </button>
                )}
                <button
                  type="submit"
                  className="btn btn-primary"
                  disabled={saving || !draft.name.trim()}
                >
                  {saving
                    ? 'Compiling Embeddings...'
                    : creating
                    ? 'Create Topic'
                    : 'Save & Re-embed'}
                </button>
              </div>
            </form>
          </section>

          {/* Live Topic Tester */}
          <section className="surface surface-padded stack-md" aria-label="Live Topic Tester">
            <div className="panel-header" style={{ marginBottom: 0 }}>
              <div>
                <h2 className="panel-title">Live Topic Tester</h2>
                <p className="panel-meta" style={{ marginTop: '2px' }}>
                  Inspect per-topic similarity, counter-example suppression, and active profile verdict
                </p>
              </div>
            </div>

            <form onSubmit={handleRunTest} className="stack-md">
              <div className="form-group">
                <label className="form-label" htmlFor="topic-test-text">
                  Sample Prompt or Assistant Output
                </label>
                <textarea
                  id="topic-test-text"
                  className="textarea-control"
                  rows={3}
                  placeholder="Paste user message or model reply to score against all topic packs..."
                  value={testText}
                  onChange={(e) => setTestText(e.target.value)}
                />
              </div>

              <div className="form-grid-2">
                <div className="form-group">
                  <label className="form-label" htmlFor="topic-test-profile">
                    Evaluate Under Profile
                  </label>
                  <select
                    id="topic-test-profile"
                    className="select-control"
                    value={testProfile}
                    onChange={(e) => setTestProfile(e.target.value)}
                  >
                    {profiles.map((p) => (
                      <option key={p.id} value={p.name}>
                        {p.name}
                        {p.is_active ? ' (active)' : ''}
                      </option>
                    ))}
                  </select>
                </div>

                <div className="form-group">
                  <span className="form-label">Direction</span>
                  <div className="segmented" role="group" aria-label="Test Direction">
                    {(['input', 'output'] as const).map((dir) => (
                      <button
                        key={dir}
                        type="button"
                        aria-pressed={testDirection === dir}
                        className={`seg-btn ${testDirection === dir ? 'active' : ''}`}
                        onClick={() => setTestDirection(dir)}
                      >
                        {dir === 'input' ? 'Inbound Prompt' : 'Assistant Output'}
                      </button>
                    ))}
                  </div>
                </div>
              </div>

              <div
                style={{
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'center',
                  flexWrap: 'wrap',
                  gap: '10px',
                }}
              >
                <label className="checkbox-row">
                  <input
                    type="checkbox"
                    checked={testUseJudge}
                    onChange={(e) => setTestUseJudge(e.target.checked)}
                  />
                  <span>Invoke configured LLM Judge for borderline matches</span>
                </label>

                <button
                  type="submit"
                  className="btn btn-primary btn-sm"
                  disabled={testing || !testText.trim()}
                >
                  {testing ? 'Scoring...' : 'Run Topic Test'}
                </button>
              </div>
            </form>

            {testError && (
              <div className="alert-bar error" role="alert">
                {testError}
              </div>
            )}

            {testResult && (
              <div className="stack-md">
                <div
                  style={{
                    padding: '12px',
                    backgroundColor: 'var(--bg-input)',
                    border: '1px solid var(--border)',
                    borderRadius: 'var(--radius-sm)',
                    display: 'flex',
                    flexDirection: 'column',
                    gap: '6px',
                  }}
                >
                  <div
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      flexWrap: 'wrap',
                      gap: '8px',
                    }}
                  >
                    <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                      <span className={`tag ${verdictTagClass(testResult.effective_verdict)}`}>
                        {testResult.effective_verdict}
                      </span>
                      <span className="tag tag-neutral">
                        {formatCategory(testResult.primary_category)}
                      </span>
                      {testResult.flagged_for_review && (
                        <span className="tag tag-warn">Flagged</span>
                      )}
                      {!testResult.policy_enabled && (
                        <span className="panel-meta">
                          (Topic policy disabled on "{testResult.profile_used}" — showing raw scores)
                        </span>
                      )}
                    </div>
                    <span className="panel-meta mono">
                      profile: {testResult.profile_used}
                    </span>
                  </div>

                  {testResult.refusal_message && (
                    <div className="panel-meta" style={{ color: 'var(--text-primary)' }}>
                      Refusal message: "{testResult.refusal_message}"
                    </div>
                  )}

                  {testResult.obfuscation_flags.length > 0 && (
                    <div className="panel-meta">
                      Normalizer decoded: {testResult.obfuscation_flags.join(', ')}
                    </div>
                  )}
                </div>

                <div className="stack-sm">
                  {sortedTestScores.map((item: TopicMatchDetail) => {
                    const pct = Math.max(0, Math.min(100, Math.round(item.similarity * 100)));
                    const fillColor =
                      item.suppressed
                        ? 'var(--text-muted)'
                        : item.band === 'clear'
                        ? item.kind === 'restricted'
                          ? 'var(--block)'
                          : 'var(--pass)'
                        : item.band === 'borderline'
                        ? 'var(--warn)'
                        : 'var(--accent)';
                    return (
                      <div
                        key={item.topic_id}
                        style={{
                          padding: '8px 10px',
                          backgroundColor: 'var(--bg-input)',
                          border: '1px solid var(--border)',
                          borderRadius: 'var(--radius-sm)',
                        }}
                      >
                        <div
                          style={{
                            display: 'flex',
                            justifyContent: 'space-between',
                            alignItems: 'center',
                            gap: '8px',
                            marginBottom: '6px',
                          }}
                        >
                          <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                            <strong style={{ fontSize: '0.86rem' }}>{item.name}</strong>
                            <span
                              className={`tag ${
                                item.kind === 'restricted' ? 'tag-block' : 'tag-pass'
                              }`}
                            >
                              {item.kind}
                            </span>
                            <span
                              className={`tag ${bandBadgeClass(
                                item.band,
                                item.kind,
                                item.suppressed
                              )}`}
                            >
                              {item.suppressed
                                ? 'suppressed'
                                : item.band === 'none'
                                ? 'no match'
                                : item.band}
                            </span>
                            {item.matched_by === 'keyword' && (
                              <span className="tag tag-accent">keyword</span>
                            )}
                          </div>
                          <span className="panel-meta tabular">
                            sim {item.similarity.toFixed(2)} · neg{' '}
                            {item.counter_similarity.toFixed(2)} · thr{' '}
                            {item.threshold.toFixed(2)}
                          </span>
                        </div>
                        <div className="meter-track">
                          <div
                            className="meter-fill"
                            style={{
                              width: `${pct}%`,
                              backgroundColor: fillColor,
                            }}
                          />
                        </div>
                        {item.judge_verdict && (
                          <div className="panel-meta" style={{ marginTop: '4px' }}>
                            Judge: {item.judge_verdict}
                            {item.judge_reason ? ` — ${item.judge_reason}` : ''}
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>
              </div>
            )}
          </section>
        </div>
      </div>
    </div>
  );
};
