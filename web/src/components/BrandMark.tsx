export function BrandMark({ size = 20 }: { size?: number }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      aria-hidden="true"
      className="shrink-0"
    >
      <rect
        x="2.5"
        y="2.5"
        width="19"
        height="19"
        rx="4.5"
        stroke="currentColor"
        strokeWidth="1.75"
      />
      <circle cx="8.5" cy="8.5" r="1.75" fill="currentColor" />
      <circle cx="15.5" cy="8.5" r="1.75" fill="currentColor" />
      <circle cx="15.5" cy="15.5" r="1.75" fill="currentColor" />
      <path
        d="M8.5 10.25V13.5C8.5 14.6 9.4 15.5 10.5 15.5H13.75M15.5 10.25V13.75"
        stroke="currentColor"
        strokeWidth="1.65"
        strokeLinecap="round"
      />
    </svg>
  );
}
