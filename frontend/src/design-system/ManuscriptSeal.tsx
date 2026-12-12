import type { ReactNode } from 'react';

interface ManuscriptSealProps {
  label: string;
  children?: ReactNode;
}

export function ManuscriptSeal({ label, children }: ManuscriptSealProps) {
  return (
    <span className="inline-flex items-center gap-1.5 rounded border border-[#C2AC84] bg-[#EADEC4] px-2.5 py-0.5 text-xs font-medium tracking-wide text-[#5C4838] uppercase">
      {label}
      {children}
    </span>
  );
}
