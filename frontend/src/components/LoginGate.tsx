import React, { useState } from 'react';
import { api } from '../api/client';
import { BrandMark } from './BrandMark';
import { KeyRound, ShieldAlert } from 'lucide-react';

interface LoginGateProps {
  adminConfigured: boolean;
  onAuthenticated: () => void;
}

export const LoginGate: React.FC<LoginGateProps> = ({
  adminConfigured,
  onAuthenticated,
}) => {
  const [adminKey, setAdminKey] = useState('');
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!adminKey.trim() || isSubmitting) return;
    setIsSubmitting(true);
    setError(null);
    try {
      await api.login(adminKey.trim());
      setAdminKey('');
      onAuthenticated();
    } catch (err) {
      setError(
        err instanceof Error ? err.message : 'Authentication failed. Check your admin key.'
      );
    } finally {
      setIsSubmitting(false);
    }
  };

  return (
    <div
      className="app-container"
      style={{
        alignItems: 'center',
        justifyContent: 'center',
        padding: '1.5rem',
      }}
    >
      <section
        className="surface surface-padded stack-md"
        style={{ width: '100%', maxWidth: '420px' }}
        aria-label="Prompt Firewall operator sign in"
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem' }}>
          <span className="brand-icon" aria-hidden="true">
            <BrandMark size={20} />
          </span>
          <div>
            <h1 style={{ fontSize: '1.05rem', fontWeight: 600 }}>Prompt Firewall</h1>
            <p className="panel-meta">Operator Console Authentication</p>
          </div>
        </div>

        {!adminConfigured ? (
          <div className="alert-bar error" role="alert">
            <ShieldAlert size={15} aria-hidden="true" />
            <span>
              <code className="mono">FIREWALL_API_KEY</code> is enabled without{' '}
              <code className="mono">FIREWALL_ADMIN_KEY</code>. Set{' '}
              <code className="mono">FIREWALL_ADMIN_KEY</code> on the server to unlock the operator console.
            </span>
          </div>
        ) : (
          <form onSubmit={handleSubmit} className="stack-md">
            <div className="form-group">
              <label className="form-label" htmlFor="admin-key-input">
                <span>Admin Key</span>
                <span className="mono panel-meta">HttpOnly Session</span>
              </label>
              <input
                id="admin-key-input"
                type="password"
                autoComplete="current-password"
                autoFocus
                placeholder="Enter FIREWALL_ADMIN_KEY..."
                className="input-control mono"
                value={adminKey}
                onChange={(e) => setAdminKey(e.target.value)}
                disabled={isSubmitting}
              />
            </div>

            {error && (
              <div className="alert-bar error" role="alert">
                <span>{error}</span>
              </div>
            )}

            <button
              type="submit"
              className="btn btn-primary"
              disabled={isSubmitting || !adminKey.trim()}
              style={{ width: '100%', justifyContent: 'center' }}
            >
              <KeyRound size={14} aria-hidden="true" />
              {isSubmitting ? 'Signing In...' : 'Sign In to Console'}
            </button>
          </form>
        )}
      </section>
    </div>
  );
};
