import React from 'react';

interface BrandMarkProps {
  size?: number;
}

/**
 * Geometric 3-pass lamellar gate mark for Prompt Firewall, echoing normalizer,
 * regex rule matching, and dual-polarity vector threshold stages.
 */
export const BrandMark: React.FC<BrandMarkProps> = ({ size = 18 }) => (
  <svg
    viewBox="0 0 24 24"
    width={size}
    height={size}
    fill="none"
    stroke="currentColor"
    strokeWidth="1.85"
    strokeLinecap="round"
    aria-hidden="true"
  >
    <line x1="6.5" y1="5" x2="6.5" y2="14.5" />
    <line x1="12" y1="9" x2="12" y2="19" stroke="#3b82f6" strokeWidth="2.1" />
    <line x1="17.5" y1="5" x2="17.5" y2="14.5" />
  </svg>
);
