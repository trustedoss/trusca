// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * BrandWordmark: the "BomLens Portal" lettering in ink (inherits the
 * surrounding text colour / foreground). Weight and size come from context
 * (the auth lockup sizes it up). The brand colour lives in the mark
 * (BrandMark); the wordmark stays neutral ink so the lockup reads clean. See
 * BrandLockup.
 *
 * "BomLens Portal" is the product name, identical in every locale, so it is
 * not translated.
 */

export function BrandWordmark() {
  return <span>BomLens Portal</span>;
}
