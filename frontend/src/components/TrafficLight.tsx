import {
  LIGHTS,
  LIGHT_COLOUR,
  LIGHT_ICON,
  LIGHT_NAME,
  LIGHT_TEXT,
  verdictLight,
  type Light,
} from "../priority";

/**
 * The traffic light for a report, restyled for the design system.
 *
 * The lit lamp carries an icon and a word as well as a colour, so the verdict
 * is readable without colour. Green is "No known issues found" and never a
 * claim that the code is safe or secure.
 */
export function TrafficLight({ verdict }: { verdict: string }) {
  const lit = verdictLight(verdict);
  return (
    <div className="ss-row" style={{ gap: "var(--ss-4)" }}>
      <div
        role="img"
        aria-label={`Traffic light: ${LIGHT_NAME[lit]}. ${LIGHT_TEXT[lit]}.`}
        className="flex flex-col gap-2 rounded-[var(--ss-radius)] border border-[var(--ss-line)] bg-[var(--ss-bg)] p-2"
      >
        {LIGHTS.map((light) => (
          <span
            key={light}
            data-light={light}
            data-lit={light === lit ? "true" : "false"}
            aria-hidden="true"
            className="block h-5 w-5 rounded-full border"
            style={{
              borderColor: LIGHT_COLOUR[light],
              backgroundColor: light === lit ? LIGHT_COLOUR[light] : "transparent",
              opacity: light === lit ? 1 : 0.35,
            }}
          />
        ))}
      </div>
      <p className="flex min-w-0 flex-col gap-1">
        <span
          className="text-2xl font-bold sm:text-3xl"
          style={{ color: LIGHT_COLOUR[lit] }}
        >
          <span aria-hidden="true" className="mr-2">
            {LIGHT_ICON[lit]}
          </span>
          {LIGHT_TEXT[lit]}
        </span>
        <span className="ss-body-2">{LIGHT_NAME[lit]} light</span>
      </p>
    </div>
  );
}

/** The same lamp, small, for a list of scans. */
export function TrafficLightDot({ verdict }: { verdict: string }) {
  const lit: Light = verdictLight(verdict);
  return (
    <span
      aria-hidden="true"
      className="inline-block h-3 w-3 rounded-full border"
      style={{
        borderColor: LIGHT_COLOUR[lit],
        backgroundColor: LIGHT_COLOUR[lit],
      }}
    />
  );
}

