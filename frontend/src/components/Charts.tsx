/**
 * The severity donut, drawn as SVG. No chart library.
 *
 * Every number is also written as text next to the chart, so a reader never
 * has to read a colour or measure an arc to learn a count.
 */

import { SEVERITY_LABEL, SEVERITY_ORDER } from "./ui";
import type { Counts, Severity } from "../api";

/**
 * Status colours only: red, amber and the accent.
 *
 * Critical and high are both red, so high uses the dimmer red. The two stay
 * apart in the donut and in the count key without adding a fifth hue.
 */
export const SEVERITY_COLOUR: Record<Severity, string> = {
  critical: "var(--ss-red)",
  high: "var(--ss-red-dim)",
  medium: "var(--ss-amber)",
  low: "var(--ss-accent)",
};

/**
 * A donut of the severity counts.
 *
 * An empty scan still draws the ring, in the border colour, so the shape is
 * recognisable; the centre always states how many findings there are.
 */
export function SeverityDonut({
  counts,
  total,
  size = 168,
}: {
  counts: Counts;
  /** The whole number of findings, shown in the middle. */
  total: number;
  size?: number;
}) {
  const stroke = 16;
  const radius = (size - stroke) / 2;
  const circumference = 2 * Math.PI * radius;
  const sum = SEVERITY_ORDER.reduce((carry, key) => carry + counts[key], 0);

  let offset = 0;
  const arcs = SEVERITY_ORDER.filter((key) => counts[key] > 0).map((key) => {
    const dash = (counts[key] / sum) * circumference;
    const arc = {
      key,
      dash,
      // A small gap keeps neighbouring segments from bleeding into each other.
      gap: sum > 1 ? 1.5 : 0,
      offset: -offset,
      colour: SEVERITY_COLOUR[key],
    };
    offset += dash;
    return arc;
  });

  return (
    <svg
      width={size}
      height={size}
      viewBox={`0 0 ${size} ${size}`}
      role="img"
      aria-label={`Findings by severity: ${SEVERITY_ORDER.map(
        (key) => `${counts[key]} ${SEVERITY_LABEL[key].toLowerCase()}`,
      ).join(", ")}`}
      className="shrink-0"
    >
      <circle
        cx={size / 2}
        cy={size / 2}
        r={radius}
        fill="none"
        stroke="var(--ss-line)"
        strokeWidth={stroke}
      />
      {arcs.map((arc) => (
        <circle
          key={arc.key}
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          stroke={arc.colour}
          strokeWidth={stroke}
          strokeDasharray={`${Math.max(arc.dash - arc.gap, 0)} ${circumference}`}
          strokeDashoffset={arc.offset}
          transform={`rotate(-90 ${size / 2} ${size / 2})`}
        />
      ))}
      <text
        x="50%"
        y="47%"
        textAnchor="middle"
        dominantBaseline="middle"
        fill="var(--ss-text)"
        fontSize="30"
        fontWeight="650"
      >
        {total}
      </text>
      <text
        x="50%"
        y="63%"
        textAnchor="middle"
        dominantBaseline="middle"
        fill="var(--ss-muted)"
        fontSize="12"
      >
        {total === 1 ? "finding" : "findings"}
      </text>
    </svg>
  );
}
