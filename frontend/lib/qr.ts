/**
 * QR rendering for the MFA enrolment URI.
 *
 * WHY THIS LIBRARY, AFTER WRITING ONE
 * A hand-rolled encoder was written first and did not decode: OpenCV returned an
 * empty string for a matrix whose finder patterns and timing rows looked right. The
 * failure modes in ISO/IEC 18004 (interleaving, format BCH placement, mask penalty)
 * are silent — the code still *looks* like a QR code, which is exactly the failure that
 * reaches a user as "my phone won't read it". `qrcode-generator` is 20 KB, has no
 * transitive dependencies, and is the reference implementation used by far larger
 * projects, so a working scanner beats a smaller diff.
 *
 * The output is verified for real: `scripts/verify_qr.mjs` renders a matrix and decodes
 * it with an independent decoder (OpenCV), asserting the payload matches byte for byte.
 *
 * WHY A LOCAL DATA URI AND NOT AN IMAGE SERVICE
 * The URI carries the shared second-factor secret. Sending it to a third-party image
 * service would put a live MFA secret in someone else's query string and logs, so the
 * code is drawn to a canvas in the browser.
 */

import qrcode from "qrcode-generator";

export function qrMatrix(text: string): boolean[][] {
  // typeNumber 0 = let the library pick the smallest version that fits, EC level M.
  const qr = qrcode(0, "M");
  qr.addData(text);
  qr.make();
  const n = qr.getModuleCount();
  const rows: boolean[][] = [];
  for (let r = 0; r < n; r++) {
    const row: boolean[] = [];
    for (let c = 0; c < n; c++) row.push(qr.isDark(r, c));
    rows.push(row);
  }
  return rows;
}

/**
 * Render `text` as a PNG data URI drawn on a canvas in the browser.
 * Returns "" on the server or on failure, so a caller can fall back to showing the
 * secret as text rather than an empty box.
 */
export function totpQrDataUri(text: string, scale = 5, quiet = 4): string {
  if (typeof document === "undefined" || !text) return "";
  let matrix: boolean[][];
  try {
    matrix = qrMatrix(text);
  } catch {
    return "";
  }
  const size = matrix.length;
  const dim = (size + quiet * 2) * scale;
  const canvas = document.createElement("canvas");
  canvas.width = dim;
  canvas.height = dim;
  const ctx = canvas.getContext("2d");
  if (!ctx) return "";
  ctx.fillStyle = "#ffffff";
  ctx.fillRect(0, 0, dim, dim);
  ctx.fillStyle = "#000000";
  for (let r = 0; r < size; r++) {
    for (let c = 0; c < size; c++) {
      if (matrix[r][c]) ctx.fillRect((c + quiet) * scale, (r + quiet) * scale, scale, scale);
    }
  }
  return canvas.toDataURL("image/png");
}
