import { Check } from "lucide-react";
import { useState } from "react";
import { BarList } from "../charts/BarList";
import { Columns } from "../charts/Columns";
import { DataTable, ViewToggle } from "../charts/common";
import { Mono } from "../components/bits";
import { RangeControl, useRangeLabel } from "../components/Layout";
import { Badge, Card, ErrorNote, Loading, PageHeader, StatTile, table } from "../components/ui";
import { useApi } from "../lib/api";
import { formatNumber, formatPercent } from "../lib/format";
import { useRange } from "../lib/range";
import type { Credentials, Overview } from "../lib/types";

export function CredentialsPage() {
  const [range] = useRange();
  const rangeLabel = useRangeLabel();
  const creds = useApi<Credentials>("/api/credentials", { range, limit: 15 }, 30_000);
  const overview = useApi<Overview>("/api/overview", { range }, 30_000);
  const [lengthView, setLengthView] = useState<"chart" | "table">("chart");

  if (creds.error) return <ErrorNote error={creds.error} />;
  const d = creds.data;
  const o = overview.data?.current;
  const keyAttempts = d?.methods.find((m) => m.value === "publickey")?.count ?? 0;

  return (
    <>
      <PageHeader
        title="Credentials"
        subtitle={`The usernames and passwords bots tried on SSH in the ${rangeLabel}.`}
        actions={<RangeControl />}
      />
      {!d ? (
        <Loading />
      ) : (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-6">
          <div className="grid grid-cols-2 gap-4 md:grid-cols-4 lg:col-span-6">
            <StatTile label="Login attempts" value={o?.login_attempts} previous={overview.data?.previous?.login_attempts} />
            <StatTile
              label="Accepted by the honeypot"
              value={o?.successful_logins}
              hint={o ? <span className="text-ink-2">{formatPercent(o.successful_logins, o.login_attempts)} of attempts</span> : undefined}
            />
            <StatTile label="Distinct passwords" value={d.unique_passwords} hint={<span className="text-ink-2">{formatNumber(d.unique_usernames)} distinct usernames</span>} />
            <StatTile label="Public-key attempts" value={keyAttempts} hint={<span className="text-ink-2">keys are always rejected</span>} />
          </div>

          <Card className="lg:col-span-2" title="Top usernames">
            <BarList mono items={d.usernames.map((v) => ({ key: v.value, label: v.value || "(empty)", value: v.count }))} />
          </Card>
          <Card className="lg:col-span-2" title="Top passwords">
            <BarList mono items={d.passwords.map((v) => ({ key: v.value, label: v.value || "(empty)", value: v.count }))} />
          </Card>
          <Card className="lg:col-span-2" title="SSH clients" subtitle="Client version strings: a fingerprint of the bot's tooling">
            <BarList mono items={d.client_versions.map((v) => ({ key: v.value, label: v.value.replace("SSH-2.0-", ""), value: v.count, title: v.value }))} />
          </Card>

          <Card className="lg:col-span-6 xl:col-span-3" title="Top username / password pairs" bodyClassName="p-0">
            <div className={table.wrap}>
              <table className={table.table}>
                <thead>
                  <tr>
                    <th className={table.th}>Username</th>
                    <th className={table.th}>Password</th>
                    <th className={`${table.th} text-right`}>Tries</th>
                    <th className={table.th}>Result</th>
                  </tr>
                </thead>
                <tbody>
                  {d.pairs.map((p) => (
                    <tr key={`${p.username}\u0000${p.password}`} className={table.row}>
                      <td className={table.td}><Mono>{p.username}</Mono></td>
                      <td className={table.td}><Mono>{p.password}</Mono></td>
                      <td className={`${table.td} num text-right`}>{formatNumber(p.count)}</td>
                      <td className={table.td}>
                        {p.success ? <Badge tone="good" icon={<Check className="size-3" />}>Accepted</Badge> : <span className="text-ink-3">Rejected</span>}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Card>
          <Card
            className="lg:col-span-6 xl:col-span-3"
            title="Password length"
            subtitle="How many characters the guessed passwords have"
            actions={<ViewToggle value={lengthView} onChange={setLengthView} />}
          >
            {lengthView === "chart" ? (
              <Columns
                unit="attempts"
                height={260}
                data={d.password_lengths.filter((l) => l.length <= 32).map((l) => ({
                  key: String(l.length), label: String(l.length), title: `${l.length} characters`, value: l.count,
                }))}
              />
            ) : (
              <DataTable
                columns={[{ label: "Length" }, { label: "Attempts", numeric: true }]}
                rows={d.password_lengths.map((l) => [`${l.length} characters`, formatNumber(l.count)])}
              />
            )}
          </Card>
        </div>
      )}
    </>
  );
}
