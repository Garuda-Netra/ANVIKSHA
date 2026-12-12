import type { ReactNode } from 'react';
import emblemUrl from '../assets/manuscript-emblem.svg';
import { ANVIKSHA_IDENTITY } from '../types/identity';

interface FoundationFrameProps {
  children: ReactNode;
}

export function FoundationFrame({ children }: FoundationFrameProps) {
  return (
    <div className="min-h-screen bg-[#F4ECD8] text-[#231914]">
      <div className="mx-auto max-w-4xl px-6 py-10">
        <header className="border-b border-[#C2AC84] pb-6">
          <div className="flex items-center gap-4">
            <img
              src={emblemUrl}
              alt="ANVIKSHA Seal"
              className="h-14 w-14 shrink-0"
            />
            <div>
              <p className="text-xs font-semibold tracking-[0.2em] text-[#8C6239] uppercase">
                {ANVIKSHA_IDENTITY.tagline}
              </p>
              <h1
                className="text-3xl font-semibold tracking-tight text-[#231914]"
                style={{ fontFamily: 'var(--font-serif-display)' }}
              >
                {ANVIKSHA_IDENTITY.name}{' '}
                <span className="font-normal text-[#5C4838]">
                  ({ANVIKSHA_IDENTITY.devanagariName})
                </span>
              </h1>
              <p className="mt-1 text-sm text-[#5C4838]">
                {ANVIKSHA_IDENTITY.motto} —{' '}
                <span className="italic">{ANVIKSHA_IDENTITY.mottoEnglish}</span>
              </p>
            </div>
          </div>
        </header>

        <main className="py-8">{children}</main>

        <footer className="border-t border-[#C2AC84] pt-4 text-xs text-[#5C4838]">
          ANVIKSHA Repository Foundation — No live connectors, search
          pipelines, or case data are active at this stage.
        </footer>
      </div>
    </div>
  );
}
