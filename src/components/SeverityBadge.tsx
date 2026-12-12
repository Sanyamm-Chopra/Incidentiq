interface SeverityBadgeProps {
  severity: string;
}

export function SeverityBadge({ severity }: SeverityBadgeProps) {
  const upper = severity.toUpperCase();

  let colorClasses = 'border-white/10 bg-white/[0.04] text-[#9CA3AF]';
  if (upper === 'CRITICAL' || upper === 'FATAL') {
    colorClasses = 'border-red-500/30 bg-red-500/10 text-red-400';
  } else if (upper === 'HIGH' || upper === 'ERROR') {
    colorClasses = 'border-orange-500/30 bg-orange-500/10 text-orange-300';
  } else if (upper === 'MEDIUM' || upper === 'WARN' || upper === 'WARNING') {
    colorClasses = 'border-amber-500/30 bg-amber-500/10 text-amber-300';
  } else if (upper === 'LOW' || upper === 'INFO') {
    colorClasses = 'border-[#638BFF]/30 bg-[#638BFF]/10 text-[#8FAFFF]';
  }

  return (
    <span
      className={`inline-flex items-center rounded border px-1.5 py-0.5 font-mono text-[11px] font-medium ${colorClasses}`}
    >
      {severity}
    </span>
  );
}
