// The product's mark: a globe's meridians, for an atlas of cryptography. Drawn once, used in the sidebar.
export function Mark() {
  return (
    <svg viewBox="0 0 24 24" aria-hidden="true">
      <rect width="24" height="24" rx="6" fill="var(--accent)" />
      <circle cx="12" cy="12" r="6.5" fill="none" stroke="#fff" strokeWidth="1.6" />
      <path
        d="M12 5.5v13M5.5 12h13M8 7.2c1.2 1.3 1.9 3 1.9 4.8S9.2 15.5 8 16.8M16 7.2c-1.2 1.3-1.9 3-1.9 4.8s.7 3.5 1.9 4.8"
        fill="none"
        stroke="#fff"
        strokeWidth="1.2"
      />
    </svg>
  );
}
