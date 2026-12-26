import type { ButtonHTMLAttributes, ReactNode } from 'react';

interface CrystalGlassButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: 'primary' | 'secondary' | 'tab' | 'danger';
  active?: boolean;
  children: ReactNode;
}

export function CrystalGlassButton({
  variant = 'secondary',
  active = false,
  className = '',
  children,
  type = 'button',
  ...rest
}: CrystalGlassButtonProps) {
  const base =
    'inline-flex items-center justify-center gap-2 rounded-xl font-semibold text-xs transition-all duration-150 cursor-pointer disabled:opacity-45 disabled:cursor-not-allowed whitespace-nowrap shrink-0 active:scale-[0.98]';

  let style = '';
  if (variant === 'primary') {
    style =
      'accent-gradient px-4 py-2.5 text-white shadow-[0_10px_24px_-8px_rgba(2,132,199,0.52)] hover:brightness-110 border border-white/30';
  } else if (variant === 'danger') {
    style =
      'bg-rose-50 border border-rose-200 px-4 py-2.5 text-rose-700 hover:bg-rose-100';
  } else if (variant === 'tab') {
    style = active
      ? 'bg-white border border-slate-200/85 text-[#0284C7] shadow-sm'
      : 'bg-transparent border border-transparent text-[#475569] hover:text-[#0F172A] hover:bg-white/65';
  } else {
    style =
      'bg-white/85 border border-slate-200/90 px-4 py-2.5 text-[#1E293B] shadow-2xs hover:bg-white hover:border-[#0284C7]/40 hover:text-[#0F172A]';
  }

  return (
    <button type={type} className={`${base} ${style} ${className}`} {...rest}>
      {children}
    </button>
  );
}
