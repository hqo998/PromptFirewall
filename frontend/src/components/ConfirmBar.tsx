import React from 'react';

interface ConfirmBarProps {
  prompt: string;
  confirmLabel?: string;
  confirmVariant?: 'primary' | 'pass' | 'danger' | 'secondary';
  busy?: boolean;
  onConfirm: () => void;
  onCancel: () => void;
}

/**
 * Inline confirmation strip shown before persisting corpus additions or rule mutes.
 */
export const ConfirmBar: React.FC<ConfirmBarProps> = ({
  prompt,
  confirmLabel = 'Confirm',
  confirmVariant = 'primary',
  busy = false,
  onConfirm,
  onCancel,
}) => (
  <div className="confirm-bar" role="region" aria-label={prompt}>
    <span className="confirm-bar-text">{prompt}</span>
    <div className="confirm-bar-actions">
      <button
        type="button"
        className={`btn btn-${confirmVariant} btn-sm`}
        onClick={onConfirm}
        disabled={busy}
      >
        {busy ? 'Applying...' : confirmLabel}
      </button>
      <button
        type="button"
        className="btn btn-ghost btn-sm"
        onClick={onCancel}
        disabled={busy}
      >
        Cancel
      </button>
    </div>
  </div>
);
