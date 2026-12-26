export function AmbientBackdrop() {
  return (
    <div aria-hidden="true" className="pointer-events-none fixed inset-0 z-0 overflow-hidden">
      <div
        className="absolute -left-24 -top-24 h-[480px] w-[480px] rounded-full opacity-75"
        style={{ background: 'radial-gradient(circle, rgba(56,189,248,0.22) 0%, transparent 68%)' }}
      />
      <div
        className="absolute -right-28 top-12 h-[500px] w-[500px] rounded-full opacity-70"
        style={{ background: 'radial-gradient(circle, rgba(99,102,241,0.16) 0%, transparent 70%)' }}
      />
      <div
        className="absolute bottom-[-160px] left-1/3 h-[420px] w-[420px] rounded-full opacity-60"
        style={{ background: 'radial-gradient(circle, rgba(186,230,253,0.45) 0%, transparent 70%)' }}
      />
    </div>
  );
}
