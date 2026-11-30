/**
 * Compatibility shim.
 *
 * The brand used to live here as `KratoSsecMark` / `KratoSsecWordmark`, rendering
 * a black-fielded raster with `mix-blend-mode: screen`. That approach cannot work
 * on a light background (screen-blending black onto white yields white, so the
 * mark vanished) and cannot be recoloured per theme.
 *
 * The real implementation is now components/BrandLogo.tsx: vector geometry for
 * everything, alpha-extracted artwork for the hero surfaces, and theme-adaptive
 * tokens. This file exists only so the pages that still import the old names keep
 * compiling while they are migrated; it re-exports the SAME component rather than
 * keeping a divergent copy, so there is exactly one drawing in the product.
 *
 * New code must import from "@/components/BrandLogo" directly.
 */

export {
  BrandLogo,
  BrandMark,
  BrandPlate,
  BrandWordmark,
  BrandLogo as default,
} from "@/components/BrandLogo";

import { BrandMark, BrandWordmark } from "@/components/BrandLogo";

/** @deprecated Use <BrandMark /> or <BrandLogo size={n} showWordmark={false} />. */
export function KratoSsecMark(props: {
  size?: number;
  className?: string;
  priority?: boolean;
  onLight?: boolean;
}) {
  return <BrandMark size={props.size ?? 32} className={props.className ?? ""} />;
}

/** @deprecated Use <BrandLogo /> directly. */
export function KratoSsecWordmark(props: {
  size?: number;
  subtitle?: string | null;
  className?: string;
  priority?: boolean;
  onLight?: boolean;
}) {
  return (
    <BrandWordmark
      size={props.size ?? 32}
      subtitle={props.subtitle ?? null}
      className={props.className ?? ""}
    />
  );
}
