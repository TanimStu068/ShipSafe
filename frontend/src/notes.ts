import type { FixResult } from "./api";

/**
 * The notes worth showing under a fix result, once each.
 *
 * A refusal reaches the screen with the same sentence in ``reason`` and in
 * ``notes`` - the agent writes it once per attempt - so a reader used to see
 * the same message three times. Only notes that add something are returned,
 * and each one is shown a single time.
 */
export function extraNotes(fix: FixResult): string[] {
  const seen = new Set<string>([(fix.reason ?? "").trim()]);
  const notes: string[] = [];
  for (const note of fix.notes ?? []) {
    const text = note.trim();
    if (!text || seen.has(text)) continue;
    seen.add(text);
    notes.push(text);
  }
  return notes;
}
