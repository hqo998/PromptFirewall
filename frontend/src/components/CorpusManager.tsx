import React, { useState, useEffect, useRef } from 'react';
import { CorpusEntry, ThreatCategory } from '../types';
import { api } from '../api/client';
import { ALL_CATEGORIES, formatCategory, formatDate } from '../utils/format';
import { ConfirmBar } from './ConfirmBar';
import { Plus, Trash2, Search, X } from 'lucide-react';

export const CorpusManager: React.FC = () => {
  const [entries, setEntries] = useState<CorpusEntry[]>([]);
  const [polarityFilter, setPolarityFilter] = useState<'ALL' | 'malicious' | 'benign'>('ALL');
  const [categoryFilter, setCategoryFilter] = useState<string>('ALL');
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [isLoading, setIsLoading] = useState<boolean>(false);
  const [showAddForm, setShowAddForm] = useState<boolean>(false);
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<{ type: 'success' | 'error'; text: string } | null>(null);

  const [newText, setNewText] = useState<string>('');
  const [newCategory, setNewCategory] = useState<ThreatCategory>('instruction_override');
  const [newPolarity, setNewPolarity] = useState<'malicious' | 'benign'>('malicious');
  const [confirmingAdd, setConfirmingAdd] = useState<boolean>(false);
  const [isSubmitting, setIsSubmitting] = useState<boolean>(false);
  const didMountSearchRef = useRef<boolean>(false);
  const fetchSeqRef = useRef<number>(0);
  const toastTimerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (toastTimerRef.current !== null) {
        window.clearTimeout(toastTimerRef.current);
      }
    };
  }, []);

  const showToast = (type: 'success' | 'error', text: string) => {
    setFeedback({ type, text });
    if (toastTimerRef.current !== null) {
      window.clearTimeout(toastTimerRef.current);
    }
    toastTimerRef.current = window.setTimeout(() => setFeedback(null), 4000);
  };

  const fetchCorpus = async () => {
    const seq = ++fetchSeqRef.current;
    setIsLoading(true);
    try {
      const res = await api.getCorpus({
        polarity: polarityFilter === 'ALL' ? undefined : polarityFilter,
        category: categoryFilter === 'ALL' ? undefined : categoryFilter,
        search: searchQuery.trim() || undefined,
      });
      if (seq === fetchSeqRef.current) {
        setEntries(res.entries || []);
      }
    } catch (err) {
      console.error('Failed to load corpus', err);
    } finally {
      if (seq === fetchSeqRef.current) {
        setIsLoading(false);
      }
    }
  };

  useEffect(() => {
    fetchCorpus();
  }, [polarityFilter, categoryFilter]);

  useEffect(() => {
    if (!didMountSearchRef.current) {
      didMountSearchRef.current = true;
      return;
    }
    const timer = window.setTimeout(() => {
      fetchCorpus();
    }, 250);
    return () => window.clearTimeout(timer);
  }, [searchQuery]);

  const handleSearchKeyDown = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (e.key === 'Enter') {
      fetchCorpus();
    }
  };

  const handleDeleteEntry = async (id: string) => {
    try {
      await api.deleteCorpusEntry(id);
      setConfirmDeleteId(null);
      showToast('success', 'Prototype vector deleted.');
      fetchCorpus();
    } catch (err) {
      showToast('error', `Failed to delete entry: ${String(err)}`);
    }
  };

  const handleAddEntry = async () => {
    if (!newText.trim()) return;
    setIsSubmitting(true);
    try {
      await api.addCorpusEntry({
        text: newText.trim(),
        category: newCategory,
        polarity: newPolarity,
      });
      setConfirmingAdd(false);
      setShowAddForm(false);
      setNewText('');
      setNewCategory('instruction_override');
      setNewPolarity('malicious');
      showToast('success', 'Prototype vector saved to corpus.');
      fetchCorpus();
    } catch (err) {
      showToast('error', `Failed to add entry: ${String(err)}`);
    } finally {
      setIsSubmitting(false);
    }
  };

  const handleAddFormSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!newText.trim()) return;
    setConfirmingAdd(true);
  };

  return (
    <div className="stack-lg">
      {feedback && (
        <div className={`alert-bar ${feedback.type}`} role="status">
          <span>{feedback.text}</span>
        </div>
      )}

      <section className="table-container" aria-label="Vector corpus prototypes">
        <div className="table-toolbar">
          <div className="toolbar-group">
            <div className="segmented" role="group" aria-label="Filter by polarity">
              <button
                type="button"
                className={`seg-btn ${polarityFilter === 'ALL' ? 'active' : ''}`}
                aria-pressed={polarityFilter === 'ALL'}
                onClick={() => setPolarityFilter('ALL')}
              >
                All
              </button>
              <button
                type="button"
                className={`seg-btn ${polarityFilter === 'malicious' ? 'active' : ''}`}
                aria-pressed={polarityFilter === 'malicious'}
                onClick={() => setPolarityFilter('malicious')}
              >
                Malicious
              </button>
              <button
                type="button"
                className={`seg-btn ${polarityFilter === 'benign' ? 'active' : ''}`}
                aria-pressed={polarityFilter === 'benign'}
                onClick={() => setPolarityFilter('benign')}
              >
                Benign
              </button>
            </div>

            <select
              className="select-control"
              aria-label="Filter by category"
              value={categoryFilter}
              onChange={(e) => setCategoryFilter(e.target.value)}
            >
              <option value="ALL">All categories</option>
              {ALL_CATEGORIES.map((c) => (
                <option key={c} value={c}>
                  {formatCategory(c)}
                </option>
              ))}
            </select>
          </div>

          <div className="toolbar-group">
            <div className="search-wrap">
              <Search size={13} className="search-icon" aria-hidden="true" />
              <input
                type="search"
                placeholder="Search corpus..."
                aria-label="Search corpus text"
                className="input-control input-search"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                onKeyDown={handleSearchKeyDown}
              />
            </div>

            <span className="panel-meta tabular">{entries.length} prototypes</span>

            <button
              type="button"
              className={`btn ${showAddForm ? 'btn-secondary' : 'btn-primary'} btn-sm`}
              onClick={() => {
                setShowAddForm((s) => !s);
                setConfirmingAdd(false);
              }}
              aria-expanded={showAddForm}
            >
              {showAddForm ? (
                <>
                  <X size={13} aria-hidden="true" /> Close
                </>
              ) : (
                <>
                  <Plus size={13} aria-hidden="true" /> Add Prototype
                </>
              )}
            </button>
          </div>
        </div>

        {showAddForm && (
          <form className="inline-form-panel" onSubmit={handleAddFormSubmit}>
            <div className="toolbar-group" style={{ justifyContent: 'space-between' }}>
              <div className="toolbar-group">
                <div className="segmented" role="group" aria-label="Prototype polarity">
                  <button
                    type="button"
                    className={`seg-btn ${newPolarity === 'malicious' ? 'active' : ''}`}
                    aria-pressed={newPolarity === 'malicious'}
                    onClick={() => {
                      setNewPolarity('malicious');
                      setConfirmingAdd(false);
                    }}
                  >
                    Malicious
                  </button>
                  <button
                    type="button"
                    className={`seg-btn ${newPolarity === 'benign' ? 'active' : ''}`}
                    aria-pressed={newPolarity === 'benign'}
                    onClick={() => {
                      setNewPolarity('benign');
                      setConfirmingAdd(false);
                    }}
                  >
                    Benign
                  </button>
                </div>

                <select
                  className="select-control"
                  aria-label="Prototype category"
                  value={newCategory}
                  onChange={(e) => {
                    setNewCategory(e.target.value as ThreatCategory);
                    setConfirmingAdd(false);
                  }}
                >
                  {ALL_CATEGORIES.map((c) => (
                    <option key={c} value={c}>
                      {formatCategory(c)}
                    </option>
                  ))}
                </select>
              </div>

              <button
                type="submit"
                className="btn btn-primary btn-sm"
                disabled={isSubmitting || !newText.trim() || confirmingAdd}
              >
                {isSubmitting ? 'Embedding...' : 'Save Prototype'}
              </button>
            </div>

            <textarea
              className="textarea-control mono"
              rows={3}
              aria-label="Prototype prompt text"
              placeholder="Enter sample prompt to embed and store..."
              value={newText}
              onChange={(e) => {
                setNewText(e.target.value);
                setConfirmingAdd(false);
              }}
            />

            {confirmingAdd && (
              <ConfirmBar
                prompt={`Add this ${newPolarity} prototype (${formatCategory(newCategory)}) to the vector corpus database?`}
                confirmLabel="Confirm Add"
                confirmVariant={newPolarity === 'malicious' ? 'danger' : 'pass'}
                busy={isSubmitting}
                onConfirm={handleAddEntry}
                onCancel={() => setConfirmingAdd(false)}
              />
            )}
          </form>
        )}

        <div className="table-scroll" role="region" aria-label="Vector corpus table" tabIndex={0}>
          <table className="data-table">
            <thead>
              <tr>
                <th scope="col" style={{ width: 105 }}>Polarity</th>
                <th scope="col" style={{ width: 170 }}>Category</th>
                <th scope="col">Prototype Text</th>
                <th scope="col" style={{ width: 140 }}>Source</th>
                <th scope="col" style={{ width: 105 }}>Created</th>
                <th scope="col" style={{ width: 135, textAlign: 'right' }}>Action</th>
              </tr>
            </thead>
            <tbody>
              {isLoading && entries.length === 0 ? (
                <tr>
                  <td colSpan={6} className="empty-cell">
                    Loading vector corpus...
                  </td>
                </tr>
              ) : entries.length === 0 ? (
                <tr>
                  <td colSpan={6} className="empty-cell">
                    No prototype vectors match the active filters.
                  </td>
                </tr>
              ) : (
                entries.map((item) => (
                  <tr key={item.id}>
                    <td>
                      <span className={`tag ${item.polarity === 'malicious' ? 'tag-block' : 'tag-pass'}`}>
                        {item.polarity}
                      </span>
                    </td>
                    <td>{formatCategory(item.category)}</td>
                    <td>
                      <div className="prompt-cell" style={{ maxWidth: 460 }} title={item.text}>
                        {item.text}
                      </div>
                    </td>
                    <td className="mono" style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>
                      {item.source || 'seed_corpus'}
                    </td>
                    <td className="mono tabular" style={{ fontSize: '0.75rem' }}>
                      {formatDate(item.created_at)}
                    </td>
                    <td style={{ textAlign: 'right' }}>
                      {confirmDeleteId === item.id ? (
                        <div style={{ display: 'inline-flex', gap: '0.35rem' }}>
                          <button
                            type="button"
                            className="btn btn-danger btn-sm"
                            onClick={() => handleDeleteEntry(item.id)}
                          >
                            Delete
                          </button>
                          <button
                            type="button"
                            className="btn btn-ghost btn-sm"
                            onClick={() => setConfirmDeleteId(null)}
                          >
                            Cancel
                          </button>
                        </div>
                      ) : (
                        <button
                          type="button"
                          className="btn btn-ghost btn-sm"
                          onClick={() => setConfirmDeleteId(item.id)}
                          aria-label={`Delete ${item.polarity} prototype ${item.id.slice(0, 8)}`}
                          title="Delete prototype"
                        >
                          <Trash2 size={13} aria-hidden="true" />
                        </button>
                      )}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
};
