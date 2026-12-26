import { sanitizeMediaUrl } from '../utils/security';

export const SPYHOSTING_LOGO_PATH = '/assets/spyhosting-logo.png';

interface BrandMarkProps {
  size?: 'sm' | 'md' | 'lg' | 'xl';
  customLogoUrl?: string;
  className?: string;
}

const SIZE_CLASSES: Record<NonNullable<BrandMarkProps['size']>, string> = {
  sm: 'h-8 w-8 rounded-[10px]',
  md: 'h-10 w-10 rounded-[12px]',
  lg: 'h-14 w-14 rounded-[16px]',
  xl: 'h-20 w-20 rounded-[22px]',
};

export function BrandMark({ size = 'md', customLogoUrl = '', className = '' }: BrandMarkProps) {
  const safeUrl = sanitizeMediaUrl(customLogoUrl);
  const src = safeUrl || SPYHOSTING_LOGO_PATH;

  return (
    <div
      className={`relative flex shrink-0 items-center justify-center overflow-hidden bg-white shadow-[0_6px_18px_-6px_rgba(2,132,199,0.28)] ring-1 ring-slate-200/85 ${SIZE_CLASSES[size]} ${className}`}
    >
      <img
        src={src}
        alt="SpyHosting logo"
        referrerPolicy="no-referrer"
        className="h-full w-full object-contain"
        draggable={false}
      />
    </div>
  );
}
