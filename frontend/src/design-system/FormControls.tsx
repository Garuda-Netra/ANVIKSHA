import type { ButtonHTMLAttributes, InputHTMLAttributes, ReactNode, SelectHTMLAttributes, TextareaHTMLAttributes } from 'react';

type ButtonVariant = 'primary' | 'secondary' | 'danger' | 'ghost';

interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: ButtonVariant;
  size?: 'sm' | 'md';
}

const VARIANT_CLASSES: Record<ButtonVariant, string> = {
  primary:
    'border-[#754E2B] bg-[#8C6239] text-[#FAF4E6] hover:bg-[#744F2C] disabled:bg-[#B8A58C] disabled:border-[#B8A58C] disabled:text-[#FAF4E6]/80',
  secondary:
    'border-[#C2AC84] bg-[#FAF4E6] text-[#231914] hover:bg-[#EADEC4] disabled:opacity-50',
  danger:
    'border-[#8B261D] bg-[#8B261D] text-[#FAF4E6] hover:bg-[#6E1D15] disabled:opacity-50',
  ghost:
    'border-transparent bg-transparent text-[#5C4838] hover:bg-[#EADEC4]/70 hover:text-[#231914] disabled:opacity-40',
};

export function ManuscriptButton({
  variant = 'primary',
  size = 'md',
  className = '',
  type = 'button',
  ...props
}: ButtonProps) {
  const sizeClass = size === 'sm' ? 'px-2.5 py-1 text-xs' : 'px-3.5 py-2 text-sm';
  return (
    <button
      type={type}
      className={`inline-flex cursor-pointer items-center justify-center gap-2 rounded border font-medium transition-colors disabled:cursor-not-allowed ${sizeClass} ${VARIANT_CLASSES[variant]} ${className}`}
      {...props}
    />
  );
}

interface FieldProps {
  id: string;
  label: string;
  hint?: string;
  error?: string | null;
  required?: boolean;
  children: ReactNode;
}

export function FormField({
  id,
  label,
  hint,
  error,
  required,
  children,
}: FieldProps) {
  return (
    <div className="space-y-1">
      <label
        htmlFor={id}
        className="block text-xs font-semibold tracking-wide text-[#5C4838] uppercase"
      >
        {label}
        {required ? <span className="ml-1 text-[#8B261D]">*</span> : null}
      </label>
      {children}
      {error ? (
        <p role="alert" className="text-xs font-medium text-[#8B261D]">
          {error}
        </p>
      ) : hint ? (
        <p className="text-xs text-[#5C4838]">{hint}</p>
      ) : null}
    </div>
  );
}

export function ManuscriptInput({
  className = '',
  ...props
}: InputHTMLAttributes<HTMLInputElement>) {
  return (
    <input
      className={`w-full rounded border border-[#C2AC84] bg-[#FFFDF8] px-3 py-2 text-sm text-[#231914] placeholder:text-[#8A7562] focus:border-[#8C6239] ${className}`}
      {...props}
    />
  );
}

export function ManuscriptSelect({
  className = '',
  children,
  ...props
}: SelectHTMLAttributes<HTMLSelectElement>) {
  return (
    <select
      className={`w-full rounded border border-[#C2AC84] bg-[#FFFDF8] px-3 py-2 text-sm text-[#231914] focus:border-[#8C6239] ${className}`}
      {...props}
    >
      {children}
    </select>
  );
}

export function ManuscriptTextarea({
  className = '',
  ...props
}: TextareaHTMLAttributes<HTMLTextAreaElement>) {
  return (
    <textarea
      className={`w-full rounded border border-[#C2AC84] bg-[#FFFDF8] px-3 py-2 text-sm text-[#231914] placeholder:text-[#8A7562] focus:border-[#8C6239] ${className}`}
      {...props}
    />
  );
}
