import { FileCode2, FileWarning, Wallet } from "lucide-react";
import { useState } from "react";
import { Mono, SessionLink } from "../components/bits";
import { Badge, Card, CopyButton, Drawer, Empty, ErrorNote, IpLink, KeyValue, Loading, PageHeader, table } from "../components/ui";
import { useApi } from "../lib/api";
import { formatDateTime, formatNumber, timeAgo } from "../lib/format";
import type { ElfInfo, MinerIocs, SampleDetail, SampleList, SampleRow } from "../lib/types";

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
                        <td className={table.td}>
                          <span className="inline-flex flex-wrap gap-1">
                            <Badge tone={kind.tone}>{kind.label}</Badge>
                            {s.wallets > 0 && (
                              <Badge tone="critical" icon={<Wallet className="size-3" />}>
                                {s.wallets === 1 ? "wallet" : `${s.wallets} wallets`}
                              </Badge>
                            )}
                          </span>
                        </td>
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
      {d && <MinerView m={d.miner} />}
      {d?.elf && (
        <section>
          <h3 className="mb-2 text-xs font-medium text-ink-3">Binary</h3>
          <ElfView elf={d.elf} entropy={d.entropy} />
        </section>
      )}
      {d?.unpacked && (
        <section>
          <h3 className="mb-2 text-xs font-medium text-ink-3">Unpacked (upx -d)</h3>
          {!d.unpacked.ok ? (
            <p className="text-sm text-ink-2">
              {d.unpacked.tool
                ? "UPX could not unpack it: the packer header was probably altered on purpose."
                : "The upx tool is not installed on this server."}
            </p>
          ) : (
            <div className="flex flex-col gap-3">
              <KeyValue
                items={[
                  ["Size", formatBytes(d.unpacked.size ?? null)],
                  ["SHA-256", (
                    <span className="inline-flex items-center gap-1">
                      <Mono className="break-all">{d.unpacked.sha256}</Mono>
                      {d.unpacked.sha256 && <CopyButton text={d.unpacked.sha256} label="Copy hash" />}
                    </span>
                  )],
                ]}
              />
              {d.unpacked.elf && <ElfView elf={d.unpacked.elf} entropy={d.unpacked.entropy} />}
              {d.unpacked.interesting && d.unpacked.interesting.length > 0 && (
                <pre className="max-h-64 overflow-auto rounded-lg border border-line bg-surface-2 p-3 font-mono text-xs leading-5 text-critical-ink">{d.unpacked.interesting.join("\n")}</pre>
              )}
            </div>
          )}
        </section>
      )}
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

/** "gulf.moneroocean.stream:10128" -> "https://moneroocean.stream" (pool sites show a wallet's stats). */
function poolSite(pool: string): string | null {
  const host = pool.replace(/^stratum\+\w+:\/\//i, "").split(":")[0];
  if (/^[\d.]+$/.test(host)) return null;
  const labels = host.split(".");
  return labels.length >= 2 ? `https://${labels.slice(-2).join(".")}` : null;
}

function MinerView({ m }: { m: MinerIocs }) {
  const settings = [...m.config, ...m.cli];
  if (!m.wallets.length && !m.pools.length && !settings.length && !m.xmrig) return null;
  return (
    <section className="rounded-lg border border-critical/30 bg-critical/5 p-3">
      <h3 className="mb-3 inline-flex items-center gap-2 text-sm font-medium text-ink">
        <Wallet className="size-4 text-critical" />
        Miner config{m.xmrig ? " · XMRig" : ""}
      </h3>
      <div className="flex flex-col gap-3 text-sm">
        {m.wallets.length > 0 && (
          <div>
            <div className="mb-1 text-xs text-ink-3">Wallet{m.wallets.length > 1 ? "s" : ""} (Monero)</div>
            {m.wallets.map((w) => (
              <div key={w} className="flex items-start gap-1">
                <Mono className="break-all text-critical-ink">{w}</Mono>
                <CopyButton text={w} label="Copy wallet" />
              </div>
            ))}
          </div>
        )}
        {m.pools.length > 0 && (
          <div>
            <div className="mb-1 text-xs text-ink-3">Pools</div>
            {m.pools.map((p) => {
              const site = poolSite(p);
              return (
                <div key={p} className="flex items-center gap-3">
                  <Mono className="break-all">{p}</Mono>
                  {site && (
                    <a className="text-xs text-honey-ink hover:underline" target="_blank" rel="noreferrer noopener" href={site}>
                      pool site
                    </a>
                  )}
                </div>
              );
            })}
          </div>
        )}
        {settings.length > 0 && (
          <div>
            <div className="mb-1 text-xs text-ink-3">Settings found in the file</div>
            <KeyValue items={settings.map((s) => [<Mono>{s.key}</Mono>, <Mono className="break-all">{s.value}</Mono>])} />
          </div>
        )}
        {m.wallets.length > 0 && (
          <p className="text-xs text-ink-3">
            Paste the wallet on the pool's site to see its hashrate, workers (infected machines) and payouts.
            Pools can ban a wallet reported as a botnet's.
          </p>
        )}
      </div>
    </section>
  );
}

function ElfView({ elf, entropy }: { elf: ElfInfo; entropy?: number }) {
  return (
    <KeyValue
      items={[
        ["CPU", `${elf.machine ?? "?"} · ${elf.bits}-bit · ${elf.endian}-endian`],
        ["Type", `${elf.type ?? "?"} · ${elf.linking ?? "?"}ally linked`],
        ["Symbols", elf.stripped ? "stripped" : "not stripped"],
        ["Built with", elf.go ? "Go" : "C / other"],
        ["Packer", elf.packer ? <Badge tone="serious">{elf.packer}</Badge> : "none seen"],
        ["Entropy", entropy !== undefined ? `${entropy.toFixed(2)} bits/byte${entropy > 7.2 ? " (packed or encrypted)" : ""}` : "–"],
      ]}
    />
  );
}
