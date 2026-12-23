import type { ReactNode } from "react";

export function Panel({
  title,
  count,
  action,
  description,
  noPadding = false,
  children,
}: {
  title?: string;
  count?: number;
  action?: ReactNode;
  description?: string;
  noPadding?: boolean;
  children: ReactNode;
}) {
  return (
    <section
      className="rounded-lg border overflow-hidden"
      style={{
        backgroundColor: "var(--bg-surface)",
        borderColor: "var(--border)",
      }}
    >
      {(title || action) && (
        <div
          className="flex flex-wrap items-center justify-between gap-2 border-b px-4 py-3"
          style={{ borderColor: "var(--border)" }}
        >
          <div>
            {title && (
              <div className="flex items-center gap-2">
                <h2
                  className="m-0 text-[14.5px] font-semibold tracking-[-0.01em]"
                  style={{ color: "var(--fg-primary)" }}
                >
                  {title}
                </h2>
                {count != null && (
                  <span
                    className="tabular rounded-full px-2 py-0.5 text-[11px] font-medium"
                    style={{
                      backgroundColor: "var(--bg-subtle)",
                      color: "var(--fg-secondary)",
                    }}
                  >
                    {count}
                  </span>
                )}
              </div>
            )}
            {description && (
              <p
                className="m-0 mt-0.5 text-[12.5px]"
                style={{ color: "var(--fg-muted)" }}
              >
                {description}
              </p>
            )}
          </div>
          {action && <div className="flex items-center gap-2">{action}</div>}
        </div>
      )}
      <div className={noPadding ? "" : "p-4"}>{children}</div>
    </section>
  );
}
