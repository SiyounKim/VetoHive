// Hatch patterns for the texture accessibility channel (45 and 135 degrees only), defined once per
// document and referenced from CSS (globals.css). Inked tone-on-tone over the role's own color.
const TEXTURES = [
  { id: "hb-tex-s2", bg: "tex-bg-s2", angle: 45 },
  { id: "hb-tex-s3", bg: "tex-bg-s3", angle: 135 },
  { id: "hb-tex-serious", bg: "tex-bg-serious", angle: 45 },
  { id: "hb-tex-warning", bg: "tex-bg-warning", angle: 135 },
];

export function TexturePatterns() {
  return (
    <svg aria-hidden="true" focusable="false" className="pointer-events-none absolute h-0 w-0 overflow-hidden">
      <defs>
        {TEXTURES.map((t) => (
          <pattern key={t.id} id={t.id} width="5" height="5" patternUnits="userSpaceOnUse" patternTransform={`rotate(${t.angle})`}>
            <rect width="5" height="5" className={t.bg} />
            <rect width="1.6" height="5" fill="rgba(0,0,0,0.42)" />
          </pattern>
        ))}
      </defs>
    </svg>
  );
}
