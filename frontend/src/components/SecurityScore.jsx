import { getRiskColor, getScoreStrokeColor } from '../utils/formatters';

export default function SecurityScore({
  score,
  riskLevel,
  coverage,
  confidence,
  isPreliminary,
  size = 136,
}) {
  const numericScore = score === null || score === undefined ? 0 : Math.max(0, Math.min(100, Number(score)));
  const stroke = getScoreStrokeColor(score);
  const riskStyle = getRiskColor(riskLevel);

  const strokeWidth = 10;
  const radius = (size - strokeWidth) / 2;
  const circumference = 2 * Math.PI * radius;
  const offset = circumference - (numericScore / 100) * circumference;

  return (
    <div className="flex flex-col items-center text-center">
      <div className="relative inline-flex items-center justify-center" style={{ width: size, height: size }}>
        <svg width={size} height={size} className="-rotate-90">
          <circle
            cx={size / 2}
            cy={size / 2}
            r={radius}
            stroke="#1F2C43"
            strokeWidth={strokeWidth}
            fill="none"
          />
          <circle
            cx={size / 2}
            cy={size / 2}
            r={radius}
            stroke={stroke}
            strokeWidth={strokeWidth}
            strokeDasharray={circumference}
            strokeDashoffset={score === null || score === undefined ? circumference : offset}
            strokeLinecap="round"
            fill="none"
            className="transition-all duration-700 ease-out"
          />
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center">
          <span className="text-3xl font-extrabold text-white">
            {score === null || score === undefined ? 'N/A' : Math.round(numericScore)}
          </span>
          <span className="text-[11px] text-slate-400 font-medium">/ 100</span>
        </div>
      </div>

      <div className="mt-3 flex flex-wrap items-center justify-center gap-2">
        <span className={`px-3 py-1 rounded-full text-xs font-semibold border ${riskStyle.bg} ${riskStyle.text} ${riskStyle.border}`}>
          {riskLevel || 'Indeterminate'}
        </span>
        {isPreliminary && (
          <span className="px-2.5 py-1 rounded-full text-xs font-medium bg-amber-500/15 text-amber-300 border border-amber-500/30">
            Preliminary
          </span>
        )}
      </div>

      {(coverage !== undefined || confidence) && (
        <p className="mt-2 text-xs text-slate-400">
          Coverage: <span className="text-slate-200 font-medium">{coverage ?? 0}%</span>
          {confidence && (
            <>
              {' · '}Confidence: <span className="text-slate-200 font-medium">{confidence}</span>
            </>
          )}
        </p>
      )}
    </div>
  );
}
