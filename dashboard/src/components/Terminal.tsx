import clsx from "clsx";
import { Play, RotateCcw, Square } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import type { CommandRow } from "../lib/types";
import { Segmented } from "./ui";

interface Position {
  index: number;
  chars: number;
  output: boolean;
}

/**
 * The attacker's session as they saw it. "Replay" types the commands back with the
 * original pauses between them (capped, and sped up if asked).
 */
export function Terminal({ commands, username, hostname = "srv-prod-01" }: {
  commands: CommandRow[];
  username: string;
  hostname?: string;
}) {
  const [pos, setPos] = useState<Position | null>(null);
  const [speed, setSpeed] = useState<"1" | "4" | "16">("4");
  const screen = useRef<HTMLDivElement>(null);
  const prompt = `${username}@${hostname}:~${username === "root" ? "#" : "$"} `;
  const factor = Number(speed);

  useEffect(() => {
    if (!pos) return;
    const current = commands[pos.index];
    if (!current) {
      setPos(null);
      return;
    }
    let delay: number;
    let next: Position;
    if (!pos.output && pos.chars < current.command.length) {
      const step = current.command.length > 80 ? 4 : current.command.length > 30 ? 2 : 1;
      delay = 45 / factor;
      next = { ...pos, chars: Math.min(current.command.length, pos.chars + step) };
    } else if (!pos.output) {
      delay = 250 / factor;
      next = { ...pos, output: true };
    } else {
      const following = commands[pos.index + 1];
      const gap = following ? Math.min(2.5, Math.max(0.4, following.ts - current.ts)) : 0.4;
      delay = (gap * 1000) / factor;
      next = { index: pos.index + 1, chars: 0, output: false };
    }
    const timer = window.setTimeout(() => setPos(next), delay);
    return () => window.clearTimeout(timer);
  }, [pos, commands, factor]);

  useEffect(() => {
    if (pos && screen.current) screen.current.scrollTop = screen.current.scrollHeight;
  }, [pos]);

  const visible = pos ? commands.slice(0, pos.index + 1) : commands;

  return (
    <div className="overflow-hidden rounded-xl border border-line bg-terminal">
      <div className="flex items-center justify-between gap-3 border-b border-line bg-[#13110f] px-4 py-2">
        <div className="flex items-center gap-1.5" aria-hidden>
          <span className="size-2.5 rounded-full bg-[#ff5f57]/80" />
          <span className="size-2.5 rounded-full bg-[#febc2e]/80" />
          <span className="size-2.5 rounded-full bg-[#28c840]/80" />
          <span className="ml-3 font-mono text-xs text-ink-3">{username}@{hostname}</span>
        </div>
        <div className="flex items-center gap-2">
          <Segmented
            label="Replay speed"
            value={speed}
            onChange={setSpeed}
            options={[{ value: "1", label: "1×" }, { value: "4", label: "4×" }, { value: "16", label: "16×" }]}
          />
          {pos ? (
            <button onClick={() => setPos(null)} className="inline-flex items-center gap-1.5 rounded-md border border-line px-2.5 py-1 text-xs text-ink hover:bg-surface-2">
              <Square className="size-3" /> Stop
            </button>
          ) : (
            <button onClick={() => setPos({ index: 0, chars: 0, output: false })} className="inline-flex items-center gap-1.5 rounded-md border border-honey/40 bg-honey/10 px-2.5 py-1 text-xs font-medium text-honey-ink hover:bg-honey/20">
              {commands.length ? <Play className="size-3" /> : <RotateCcw className="size-3" />} Replay
            </button>
          )}
        </div>
      </div>
      <div ref={screen} className="max-h-[520px] overflow-y-auto p-4 font-mono text-[12.5px] leading-relaxed" aria-live="off">
        {visible.map((c, i) => {
          const typing = pos && i === pos.index;
          const text = typing ? c.command.slice(0, pos.chars) : c.command;
          const showOutput = !typing || pos.output;
          return (
            <div key={c.id}>
              <div className="whitespace-pre-wrap break-all">
                <span className="text-good-ink">{prompt}</span>
                <span className="text-ink">{text}</span>
                {typing && !pos.output && <span className="caret ml-px inline-block h-[1.1em] w-[0.55em] translate-y-[2px] bg-ink" />}
                {c.mode === "exec" && !typing && <span className="ml-2 text-[11px] text-ink-3"># exec</span>}
              </div>
              {showOutput && c.output && (
                <pre className={clsx("whitespace-pre-wrap break-all text-ink-2")}>{c.output.replace(/\n$/, "")}</pre>
              )}
            </div>
          );
        })}
        {!pos && (
          <div>
            <span className="text-good-ink">{prompt}</span>
            <span className="caret ml-px inline-block h-[1.1em] w-[0.55em] translate-y-[2px] bg-ink-3" />
          </div>
        )}
      </div>
    </div>
  );
}
