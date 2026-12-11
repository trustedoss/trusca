// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * BrandMark: the BomLens Portal symbol, the BomLens aperture on a navy tile.
 *
 * Canonical in-app rendering of the mark (the same geometry ships as
 * public/favicon.svg and the docs-site logo). Reuse this component anywhere
 * the symbol is needed instead of re-inlining the paths.
 *
 * The mark comes in two drawings, as it does in BomLens: the full six-blade
 * aperture, and a three-blade one for small sizes (the favicon), where six
 * blades at one pixel each blur into a disc. Below 24 px this component draws
 * the small one.
 *
 * Palette is fixed brand colour (not theme tokens) so the tile reads
 * identically on any surface: a white aperture on a navy tile.
 */

/** Below this size the three-blade drawing replaces the six-blade one. */
const SMALL_MARK_MAX = 23;

export function BrandMark({
  size = 24,
  onInk = false,
}: {
  size?: number;
  /**
   * Render for the ink global bar (dark theme) and the auth brand panel.
   *
   * The tile stays, because the white aperture needs it, but takes the
   * lighter blue BomLens uses on dark surfaces so the tile edge still
   * separates from the ink behind it.
   */
  onInk?: boolean;
}) {
  const tile = onInk ? "#2563eb" : "#1d4ed8";
  const small = size <= SMALL_MARK_MAX;
  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox={small ? "0 0 32 32" : "0 0 48 48"}
      width={size}
      height={size}
      role="img"
      aria-hidden
      focusable="false"
      data-variant={small ? "small" : "full"}
    >
      {small ? (
        <>
          <rect width="32" height="32" rx="7" fill={tile} />
          <g
            fill="none"
            stroke="#ffffff"
            strokeWidth="2.5"
            strokeLinecap="round"
            strokeLinejoin="round"
          >
            <circle cx="16" cy="16" r="11" />
            <line x1="18.96" y1="11.67" x2="24.43" y2="23.07" />
            <line x1="18.27" y1="20.73" x2="5.66" y2="19.76" />
            <line x1="10.77" y1="15.6" x2="17.91" y2="5.17" />
          </g>
        </>
      ) : (
        <>
          <rect width="48" height="48" rx="11" fill={tile} />
          <g
            fill="none"
            stroke="#ffffff"
            strokeWidth="2.2"
            strokeLinecap="round"
            strokeLinejoin="round"
          >
            <circle cx="24" cy="24" r="12" />
            <line x1="27.23" y1="19.28" x2="33.19" y2="31.71" />
            <line x1="29.7" y1="24.44" x2="21.92" y2="35.82" />
            <line x1="26.47" y1="29.16" x2="12.72" y2="28.1" />
            <line x1="20.77" y1="28.72" x2="14.81" y2="16.29" />
            <line x1="18.3" y1="23.56" x2="26.08" y2="12.18" />
            <line x1="21.53" y1="18.84" x2="35.28" y2="19.9" />
          </g>
        </>
      )}
    </svg>
  );
}
