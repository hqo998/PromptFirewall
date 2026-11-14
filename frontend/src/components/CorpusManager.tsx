import React, { useState, useEffect } from 'react';
import { CorpusEntry, ThreatCategory } from '../types';
import { api } from '../api/client';
import {
  Database,
  Plus,
  Trash2,
  Search,
  ShieldAlert,
  ShieldCheck,
  X,
} from 'lucide-react';

const CATEGORIES_LIST: ThreatCategory[] = [
  'instruction_override',
  'system_prompt_spoofing',
  'sql_injection',
  'xss',
  'log4shell',
  'command_injection',
  'obfuscation_evasion',
  'data_flood',
  'benign',
];

export const CorpusManager: React.FC = () => {
  const [entries, setEntries] = useState<CorpusEntry[]>([]);
  const [polarityFilter, setPolarityFilter] = useState<'ALL' | 'malicious' | 'benign'>('ALL');
  const [categoryFilter, setCategoryFilter] = useState<string>('ALL');
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [isLoading, setIsLoading] = useState<boolean>(false);
  const [showAddModal, setShowAddModal] = useState<boolean>(false);
  const [notification, setNotification] = useState<string | null>(null);

  // New entry form state
  const [newText, setNewText] = useState<string>('');
  const [newCategory, setNewCategory] = useState<ThreatCategory>('instruction_override');
  const [newPolarity, setNewPolarity] = useState<'malicious' | 'benign'>('malicious');
  const [isSubmitting, setIsSubmitting] = useState<boolean>(false);

  const fetchCorpus = async () => {
    setIsLoading(true);
    try {
      const res = await api.getCorpus({
        polarity: polarityFilter === 'ALL' ? undefined : polarityFilter,
        category: categoryFilter === 'ALL' ? undefined : categoryFilter,
        search: searchQuery.trim() || undefined,
      });
      setEntries(res.entries || []);
    } catch (err) {
      console.error('Failed to load corpus', err);
    } finally {
      setIsLoading(false);
    }
  };

  useEffect(() => {
    fetchCorpus();
  }, [polarityFilter, categoryFilter]);

  const handleSearchKeyDown = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (e.key === 'Enter') {
      fetchCorpus();
    }
  };

  const handleDeleteEntry = async (id: string) => {
    if (!confirm('Are you sure you want to delete this prototype vector from the database?')) return;
    try {
      await api.deleteCorpusEntry(id);
      setNotification('Prototype vector deleted successfully.');
      setTimeout(() => setNotification(null), 3500);
      fetchCorpus();
    } catch (err) {
      alert(`Failed to delete: ${String(err)}`);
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
      setShowAddModal(false);
      setNewText('');
      setNotification('New prototype vector generated and committed to vector DB.');
      setTimeout(() => setNotification(null), 4000);
      fetchCorpus();
    } catch (err) {
      alert(`Failed to generate & save vector: ${String(err)}`);
    } finally {
      setIsSubmitting(false);
    }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1.5rem' }}>
      {notification && (
        <div style={{ padding: '0.75rem 1.25rem', backgroundColor: 'var(--accent-emerald-bg)', border: '1px solid var(--accent-emerald-border)', color: 'var(--accent-emerald)', borderRadius: 8, fontSize: '0.85rem' }}>
          {notification}
        </div>
      )}

      <div className="table-container">
        {/* Toolbar */}
        <div className="table-toolbar">
          <div className="toolbar-group">
            <span style={{ fontWeight: 600, fontSize: '0.9rem', color: 'var(--text-main)', display: 'flex', alignItems: 'center', gap: 6 }}>
              <Database size={16} /> Vector Database Prototypes
            </span>

            {/* Polarity Filter */}
            <div style={{ display: 'flex', gap: 4, marginLeft: 8 }}>
              <button
                className={`filter-btn ${polarityFilter === 'ALL' ? 'active' : ''}`}
                onClick={() => setPolarityFilter('ALL')}
              >
                All
              </button>
              <button
                className={`filter-btn ${polarityFilter === 'malicious' ? 'active' : ''}`}
                onClick={() => setPolarityFilter('malicious')}
              >
                Malicious Prototypes
              </button>
              <button
                className={`filter-btn ${polarityFilter === 'benign' ? 'active' : ''}`}
                onClick={() => setPolarityFilter('benign')}
              >
                Benign Anchors
              </button>
            </div>

            {/* Category Dropdown */}
            <select
              className="select-custom"
              value={categoryFilter}
              onChange={(e) => setCategoryFilter(e.target.value)}
            >
              <option value="ALL">All Categories</option>
              {CATEGORIES_LIST.map((c) => (
                <option key={c} value={c}>
                  {c.replace(/_/g, ' ')}
                </option>
              ))}
            </select>
          </div>

          <div className="toolbar-group">
            <div style={{ position: 'relative', display: 'flex', alignItems: 'center' }}>
              <Search size={14} style={{ position: 'absolute', left: 10, color: 'var(--text-dim)' }} />
              <input
                type="text"
                placeholder="Search corpus text... (Press Enter)"
                className="input-search"
                style={{ paddingLeft: '2rem' }}
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                onKeyDown={handleSearchKeyDown}
              />
            </div>

            <button className="btn btn-primary btn-xs" onClick={() => setShowAddModal(true)}>
              <Plus size={14} /> Add Prototype
            </button>
          </div>
        </div>

        {/* Table */}
        <div style={{ overflowX: 'auto' }}>
          <table className="data-table">
            <thead>
              <tr>
                <th style={{ width: 120 }}>Polarity</th>
                <th style={{ width: 170 }}>Category</th>
                <th>Prototype Text</th>
                <th style={{ width: 160 }}>Source</th>
                <th style={{ width: 110 }}>Created</th>
                <th style={{ width: 80, textAlign: 'center' }}>Action</th>
              </tr>
            </thead>
            <tbody>
              {isLoading && entries.length === 0 ? (
                <tr>
                  <td colSpan={6} style={{ textAlign: 'center', padding: '2rem', color: 'var(--text-dim)' }}>
                    Loading prototype vectors from SQLite DB...
                  </td>
                </tr>
              ) : entries.length === 0 ? (
                <tr>
                  <td colSpan={6} style={{ textAlign: 'center', padding: '2rem', color: 'var(--text-dim)' }}>
                    No prototype vectors match the filters.
                  </td>
                </tr>
              ) : (
                entries.map((item) => (
                  <tr key={item.id}>
                    <td>
                      <span className={`badge ${item.polarity === 'malicious' ? 'badge-blocked' : 'badge-passed'}`}>
                        {item.polarity === 'malicious' ? <ShieldAlert size={11} /> : <ShieldCheck size={11} />}
                        {item.polarity}
                      </span>
                    </td>
                    <td>
                      <span className="badge badge-category">{item.category.replace(/_/g, ' ')}</span>
                    </td>
                    <td>
                      <div className="prompt-cell" style={{ maxWidth: 460 }} title={item.text}>
                        {item.text}
                      </div>
                    </td>
                    <td style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>
                      <span className="badge badge-info" style={{ fontSize: '0.68rem' }}>
                        {item.source || 'seed_corpus'}
                      </span>
                    </td>
                    <td className="mono" style={{ fontSize: '0.72rem' }}>
                      {item.created_at ? new Date(item.created_at).toLocaleDateString() : '—'}
                    </td>
                    <td style={{ textAlign: 'center' }}>
                      <button
                        className="btn btn-danger btn-xs"
                        onClick={() => handleDeleteEntry(item.id)}
                        title="Delete prototype vector"
                      >
                        <Trash2 size={12} />
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Add Prototype Modal */}
      {showAddModal && (
        <div className="modal-backdrop" onClick={() => setShowAddModal(false)}>
          <div className="modal-content" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <span style={{ fontWeight: 700, fontSize: '0.95rem', display: 'flex', alignItems: 'center', gap: 6 }}>
                <Plus size={16} /> Add Vector Prototype
              </span>
              <button className="btn btn-secondary btn-xs" onClick={() => setShowAddModal(false)}>
                <X size={14} />
              </button>
            </div>

            <div className="modal-body">
              <div className="form-group">
                <label className="form-label">Polarity</label>
                <div style={{ display: 'flex', gap: '0.5rem' }}>
                  <button
                    type="button"
                    className={`filter-btn ${newPolarity === 'malicious' ? 'active' : ''}`}
                    style={{ flex: 1 }}
                    onClick={() => setNewPolarity('malicious')}
                  >
                    Malicious Prototype
                  </button>
                  <button
                    type="button"
                    className={`filter-btn ${newPolarity === 'benign' ? 'active' : ''}`}
                    style={{ flex: 1 }}
                    onClick={() => setNewPolarity('benign')}
                  >
                    Benign Anchor
                  </button>
                </div>
              </div>

              <div className="form-group">
                <label className="form-label">Category</label>
                <select
                  className="select-custom"
                  style={{ width: '100%' }}
                  value={newCategory}
                  onChange={(e) => setNewCategory(e.target.value as ThreatCategory)}
                >
                  {CATEGORIES_LIST.map((c) => (
                    <option key={c} value={c}>
                      {c.replace(/_/g, ' ')}
                    </option>
                  ))}
                </select>
              </div>

              <div className="form-group">
                <label className="form-label">Prototype Prompt Text</label>
                <textarea
                  className="form-textarea mono"
                  rows={4}
                  style={{ width: '100%', fontSize: '0.85rem' }}
                  placeholder="Enter the attack or benign anchor sample text..."
                  value={newText}
                  onChange={(e) => setNewText(e.target.value)}
                />
              </div>
            </div>

            <div className="modal-footer">
              <button className="btn btn-secondary" onClick={() => setShowAddModal(false)}>
                Cancel
              </button>
              <button
                className="btn btn-primary"
                onClick={handleAddEntry}
                disabled={isSubmitting || !newText.trim()}
              >
                {isSubmitting ? 'Computing Embeddings...' : 'Generate Vector & Save'}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
