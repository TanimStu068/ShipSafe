/**
 * Helpers for a stored snippet.
 *
 * The scanners store a masked snippet as `code — detail`: the masked line
 * first, then ShipSafe's own short note about it. The Finding screen shows the
 * two parts separately.
 *
 * The wording for a rule ("why it matters", "how to fix it", the plain-language
 * title) is not here. It lives on the server in `backend/app/explanations.py`,
 * so English and Bangla exist in exactly one place.
 */

/** The part of a stored snippet before the " — " the scanners append. */
export function snippetCode(maskedSnippet: string): string {
  const marker = " — ";
  const index = maskedSnippet.indexOf(marker);
  return index === -1 ? maskedSnippet : maskedSnippet.slice(0, index);
}

/** The part of a stored snippet after the " — " the scanners append. */
export function snippetDetail(maskedSnippet: string): string {
  const marker = " — ";
  const index = maskedSnippet.indexOf(marker);
  return index === -1 ? "" : maskedSnippet.slice(index + marker.length);
}
