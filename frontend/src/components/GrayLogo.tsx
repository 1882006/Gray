export function GrayLogo({ compact = false }: { compact?: boolean }) {
  return (
    <div className="flex items-center gap-3 select-none">
      <div className="relative flex h-9 w-9 items-center justify-center rounded-lg bg-[#0F1420] border border-[#7C3AED]/40 shadow-[0_0_20px_rgba(124,58,237,0.2)]">
        <svg viewBox="0 0 36 36" className="h-6 w-6" fill="none" aria-label="GRAY Logo">
          <defs>
            <linearGradient id="grayGrad" x1="4" y1="4" x2="32" y2="32" gradientUnits="userSpaceOnUse">
              <stop offset="0%" stopColor="#7C3AED" />
              <stop offset="55%" stopColor="#06B6D4" />
              <stop offset="100%" stopColor="#00E599" />
            </linearGradient>
          </defs>
          {/* Outer hexagonal shield */}
          <path
            d="M18 3L31 10.5V25.5L18 33L5 25.5V10.5L18 3Z"
            stroke="url(#grayGrad)"
            strokeWidth="2"
            strokeLinejoin="round"
          />
          {/* Inner precision radar / G-aperture */}
          <path
            d="M23.5 14.2C22.2 12.6 20.2 11.7 18 11.7C14.1 11.7 11 14.8 11 18.5C11 22.2 14.1 25.3 18 25.3C21.3 25.3 24 23 24.7 19.8H18.4"
            stroke="#F8FAFC"
            strokeWidth="2.1"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
          <circle cx="24.5" cy="19.8" r="1.4" fill="#00E599" />
        </svg>
      </div>
      {!compact && (
        <div className="leading-tight">
          <div className="flex items-center gap-1.5">
            <span className="text-base font-extrabold tracking-[0.2em] text-white">GRAY</span>
            <span className="rounded bg-[#7C3AED]/20 px-1.5 py-0.5 text-[10px] font-mono font-semibold text-[#C4B5FD] border border-[#7C3AED]/30">
              v1.0
            </span>
          </div>
          <p className="text-[11px] text-slate-400 tracking-wide">See Beyond the Surface.</p>
        </div>
      )}
    </div>
  );
}
