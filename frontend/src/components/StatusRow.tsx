type Tone = "neutral" | "good" | "warn";

const TONE_CLASS: Record<Tone, string> = {
  neutral: "text-[#EAF0FA]",
  good: "text-[#46C08A]",
  warn: "text-[#F2B84B]",
};

const TONE_ICON: Record<Tone, string> = {
  neutral: "•",
  good: "✔",
  warn: "!",
};

type StatusRowProps = {
  label: string;
  value: string;
  tone?: Tone;
};

export function StatusRow({ label, value, tone = "neutral" }: StatusRowProps) {
  return (
    <div className="flex flex-wrap items-baseline justify-between gap-2 border-b border-[#22304D] pb-2">
      <span className="text-[#9FB0CC]">{label}</span>
      <span className={`font-semibold ${TONE_CLASS[tone]}`}>
        <span aria-hidden="true" className="mr-2">
          {TONE_ICON[tone]}
        </span>
        {value}
      </span>
    </div>
  );
}
