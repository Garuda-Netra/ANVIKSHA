import type { ReactNode } from 'react';

type SealTone = 'neutral' | 'verified' | 'observed' | 'notFound' | 'restricted' | 'unavailable' | 'gold';

const TONE_CLASSES: Record<SealTone, string> = {
  neutral: 'border-[#C2AC84] bg-[#EADEC4] text-[#4A382B]',
  gold: 'border-[#B6892B] bg-[#F3E5C2] text-[#5C3D12]',
  verified: 'border-[#265C4B]/45 bg-[#265C4B]/10 text-[#1B4538]',
  observed: 'border-[#9E731D]/45 bg-[#9E731D]/12 text-[#694B0F]',
  notFound: 'border-[#6E6359]/45 bg-[#6E6359]/10 text-[#49423B]',
  restricted: 'border-[#8B261D]/45 bg-[#8B261D]/10 text-[#6F1E16]',
  unavailable: 'border-[#4E4842]/45 bg-[#4E4842]/10 text-[#3B3632]',
};

interface ManuscriptSealProps {
  label: string;
  tone?: SealTone;
  title?: string;
  children?: ReactNode;
}

export function ManuscriptSeal({
  label,
  tone = 'neutral',
  title,
  children,
}: ManuscriptSealProps) {
  return (
    <span
      title={title}
      className={`inline-flex items-center gap-1.5 rounded border px-2 py-0.5 text-[11px] font-semibold tracking-wide uppercase ${TONE_CLASSES[tone]}`}
    >
      {label}
      {children}
    </span>
  );
}
