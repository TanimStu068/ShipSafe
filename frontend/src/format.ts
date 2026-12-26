/** One place for the small formatting rules the screens share. */

/**
 * A short, readable time. Falls back to the raw value when it cannot be parsed,
 * so a stored timestamp is never hidden or invented.
 */
export function formatWhen(value: string): string {
  const parsed = new Date(value);
  if (Number.isNaN(parsed.getTime())) return value;
  return parsed.toLocaleString(undefined, {
    year: "numeric",
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

/** What a reader would call a stored source, rather than a raw path. */
export function sourceLabel(source: string): string {
  if (source.startsWith("demo:")) return "ShipSafe's own demo app";
  if (source === "zip") return "Uploaded ZIP";
  return source;
}
