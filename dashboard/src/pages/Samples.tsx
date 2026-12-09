import { FileCode2, FileWarning } from "lucide-react";
import { useState } from "react";
import { Mono, SessionLink } from "../components/bits";
import { Badge, Card, CopyButton, Drawer, Empty, ErrorNote, IpLink, KeyValue, Loading, PageHeader, table } from "../components/ui";
import { useApi } from "../lib/api";
import { formatDateTime, formatNumber, timeAgo } from "../lib/format";
import type { SampleDetail, SampleList, SampleRow } from "../lib/types";

const KIND: Record<string, { label: string; tone: "critical" | "serious" | "honey" | "info" | "neutral" }> = {
  script: { label: "script", tone: "honey" },
  elf: { label: "Linux binary", tone: "critical" },
  windows: { label: "Windows binary", tone: "critical" },
  archive: { label: "archive", tone: "serious" },
  binary: { label: "binary", tone: "serious" },
  empty: { label: "empty", tone: "neutral" },
  missing: { label: "not on disk", tone: "neutral" },
};

const METHOD: Record<string, string> = {
  scp: "scp upload",
  sftp: "SFTP upload",
  stdin: "piped into the session",
  "long-command": "very long command",
};

function formatBytes(n: number | null): string {
  if (n === null) return "–";
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}

export function SamplesPage() {
  const list = useApi<SampleList>("/api/samples", { limit: 500 }, 30_000);
  const [open, setOpen] = useState<SampleRow | null>(null);

  if (list.error) return <ErrorNote error={list.error} />;
  const d = list.data;

  return (
    <>
      <PageHeader
        title="Captured files"
        subtitle="Scripts and binaries attackers pushed to the sensor (scp, SFTP, piped into bash). Kept read-only by SHA-256; never executed."
      />
      {!d ? (
        <Loading />
      ) : (
        <Card
          title={`${formatNumber(d.items.length)} uploads · ${formatNumber(d.unique)} distinct files`}
          subtitle="Click a row to read the script, or to see the strings inside a binary."
          bodyClassName="p-0"
        >
          {d.items.length === 0 ? (
            <div className="p-5"><Empty>Nothing captured yet. Files show up here the first time a bot uploads one.</Empty></div>
          ) : (
            <div className={table.wrap}>
              <table className={table.table}>
                <thead>
                  <tr>
                    <th className={table.th}>When</th>
                    <th className={table.th}>From</th>
                    <th className={table.th}>How</th>
                    <th className={table.th}>Path</th>
                    <th className={table.th}>Type</th>
                    <th className={`${table.th} text-right`}>Size</th>
                    <th className={table.th}>SHA-256</th>
                  </tr>
                </thead>
                <tbody>
                  {d.items.map((s) => {
                    const kind = KIND[s.kind] ?? KIND.binary;
                    return (
                      <tr key={s.id} className={table.clickable} onClick={() => setOpen(s)}>
                        <td className={`${table.td} whitespace-nowrap text-ink-2`} title={formatDateTime(s.ts)}>{timeAgo(s.ts)}</td>
                        <td className={table.td} onClick={(e) => e.stopPropagation()}>
                          <IpLink ip={s.src_ip} code={s.country_code} />
                        </td>
                        <td className={`${table.td} whitespace-nowrap text-ink-2`}>{METHOD[s.method ?? ""] ?? s.method}</td>
                        <td className={`${table.td} max-w-xs`}><Mono className="break-all">{s.path}</Mono></td>
                        <td className={table.td}><Badge tone={kind.tone}>{kind.label}</Badge></td>
                        <td className={`${table.td} num text-right whitespace-nowrap`}>{formatBytes(s.size)}</td>
                        <td className={table.td}><Mono className="text-ink-3">{s.sha256?.slice(0, 16)}…</Mono></td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </Card>
      )}
      <Drawer
        open={open !== null}
        onClose={() => setOpen(null)}
        title={<span className="inline-flex items-center gap-2"><FileCode2 className="size-4" />{open?.path}</span>}
      >
        {open && <SampleView row={open} />}
      </Drawer>
    </>
  );
}

function SampleView({ row }: { row: SampleRow }) {
  const detail = useApi<SampleDetail>(row.sha256 ? `/api/samples/${row.sha256}` : null);
  const d = detail.data;
  return (
    <div className="flex flex-col gap-5">
      <KeyValue
        items={[
          ["From", <IpLink ip={row.src_ip} code={row.country_code} />],
          ["Network", row.as_org ?? "–"],
          ["When", formatDateTime(row.ts)],
          ["How", METHOD[row.method ?? ""] ?? row.method],
          ["Session", row.session_id ? <SessionLink id={row.session_id}>open replay</SessionLink> : "–"],
          ["SHA-256", (
            <span className="inline-flex items-center gap-1">
              <Mono className="break-all">{row.sha256}</Mono>
              {row.sha256 && <CopyButton text={row.sha256} label="Copy hash" />}
            </span>
          )],
          ["Look up", row.sha256 ? (
            <span className="flex gap-3 text-xs">
              <a className="text-honey-ink hover:underline" target="_blank" rel="noreferrer noopener"
                 href={`https://www.virustotal.com/gui/file/${row.sha256}`}>VirusTotal</a>
              <a className="text-honey-ink hover:underline" target="_blank" rel="noreferrer noopener"
                 href={`https://bazaar.abuse.ch/browse.php?search=sha256%3A${row.sha256}`}>MalwareBazaar</a>
            </span>
          ) : "–"],
        ]}
      />
      <p className="flex items-start gap-2 rounded-lg border border-serious/30 bg-serious/10 p-3 text-xs text-ink-2">
        <FileWarning className="mt-0.5 size-4 shrink-0 text-serious" />
        This is live malware. Read it here; do not copy it to a file or run it. Hash lookups only send the hash.
      </p>
      {detail.error && <ErrorNote error={detail.error} />}
      {!d && !detail.error && <Loading />}
      {d?.text !== undefined && (
        <section>
          <h3 className="mb-2 text-xs font-medium text-ink-3">
            Script · {formatBytes(d.size)}{d.truncated ? " · cut at 256 KB" : ""}
          </h3>
          <pre className="max-h-[60vh] overflow-auto whitespace-pre-wrap break-all rounded-lg border border-line bg-surface-2 p-3 font-mono text-xs leading-5 text-ink">{d.text}</pre>
        </section>
      )}
      {d?.hexdump !== undefined && (
        <>
          {d.interesting && d.interesting.length > 0 && (
            <section>
              <h3 className="mb-2 text-xs font-medium text-ink-3">Interesting strings (IPs, URLs, pools, paths)</h3>
              <pre className="max-h-64 overflow-auto rounded-lg border border-line bg-surface-2 p-3 font-mono text-xs leading-5 text-critical-ink">{d.interesting.join("\n")}</pre>
            </section>
          )}
          <section>
            <h3 className="mb-2 text-xs font-medium text-ink-3">First 512 bytes</h3>
            <pre className="overflow-x-auto rounded-lg border border-line bg-surface-2 p-3 font-mono text-[11px] leading-5 text-ink-2">{d.hexdump}</pre>
          </section>
          <section>
            <h3 className="mb-2 text-xs font-medium text-ink-3">
              Printable strings ({formatNumber(d.strings?.length ?? 0)} of {formatNumber(d.strings_total ?? 0)})
            </h3>
            <pre className="max-h-[40vh] overflow-auto rounded-lg border border-line bg-surface-2 p-3 font-mono text-xs leading-5 text-ink-2">{d.strings?.join("\n")}</pre>
          </section>
        </>
      )}
    </div>
  );
}
