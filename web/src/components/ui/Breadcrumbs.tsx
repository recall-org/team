import { Fragment } from "react";
import { Link } from "react-router-dom";
import { ChevronRight } from "lucide-react";

export interface BreadcrumbItem {
  label: string;
  to?: string;
  mono?: boolean;
}

export function Breadcrumbs({ items }: { items: BreadcrumbItem[] }) {
  return (
    <nav
      aria-label="Breadcrumb"
      className="mb-2 flex flex-wrap items-center gap-1.5 text-[12.5px]"
      style={{ color: "var(--fg-muted)" }}
    >
      {items.map((item, idx) => (
        <Fragment key={`${item.label}-${idx}`}>
          {idx > 0 && <ChevronRight size={13} className="shrink-0 opacity-60" />}
          {item.to ? (
            <Link
              to={item.to}
              className={`hover:underline ${item.mono ? "font-mono-code" : ""}`}
              style={{ color: "var(--fg-secondary)" }}
            >
              {item.label}
            </Link>
          ) : (
            <span
              className={item.mono ? "font-mono-code" : ""}
              style={{ color: "var(--fg-primary)" }}
            >
              {item.label}
            </span>
          )}
        </Fragment>
      ))}
    </nav>
  );
}
