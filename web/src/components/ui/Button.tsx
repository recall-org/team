import type { ButtonHTMLAttributes, ReactNode } from "react";

type ButtonVariant = "primary" | "secondary" | "ghost" | "danger";
type ButtonSize = "sm" | "md";

interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: ButtonVariant;
  size?: ButtonSize;
  loading?: boolean;
  children: ReactNode;
}

export function Button({
  variant = "secondary",
  size = "md",
  loading = false,
  disabled,
  className = "",
  children,
  ...rest
}: ButtonProps) {
  const height = size === "sm" ? "h-8 px-2.5 text-[12.5px]" : "h-9 px-3.5 text-[13px]";
  const isDisabled = disabled || loading;

  const variantStyle: Record<ButtonVariant, React.CSSProperties> = {
    primary: {
      backgroundColor: "var(--accent)",
      color: "var(--accent-fg)",
      borderColor: "var(--accent)",
    },
    secondary: {
      backgroundColor: "var(--bg-surface)",
      color: "var(--fg-primary)",
      borderColor: "var(--border-strong)",
    },
    ghost: {
      backgroundColor: "transparent",
      color: "var(--fg-secondary)",
      borderColor: "transparent",
    },
    danger: {
      backgroundColor: "var(--status-danger-bg)",
      color: "var(--status-danger-fg)",
      borderColor: "var(--status-danger-border)",
    },
  };

  return (
    <button
      type="button"
      disabled={isDisabled}
      className={`inline-flex items-center justify-center gap-1.5 rounded-md border font-medium whitespace-nowrap transition-opacity duration-150 cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed hover:opacity-90 ${height} ${className}`}
      style={variantStyle[variant]}
      {...rest}
    >
      {children}
    </button>
  );
}
