import type { CSSProperties } from 'react';

const text = 'rgb(var(--slate-200))';

const contentStyle: CSSProperties = {
  backgroundColor: 'var(--chart-surface)',
  border: '1px solid var(--chart-grid)',
  borderRadius: '0.5rem',
  boxShadow: 'var(--panel-shadow)',
  color: text,
  fontSize: '0.8125rem',
  maxWidth: 'min(18rem, calc(100vw - 2rem))',
  overflowWrap: 'anywhere',
  padding: '0.625rem 0.75rem',
  whiteSpace: 'normal',
};

export const chartTooltip = {
  contentStyle,
  itemStyle: { color: text },
  labelStyle: { color: 'rgb(var(--slate-100))', fontWeight: 600 },
};
