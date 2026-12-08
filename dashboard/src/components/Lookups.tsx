import { ExternalLink } from "lucide-react";

/** Public reputation pages for an attacking IP. Opens in a new tab; nothing is sent from here. */
export function Lookups({ ip }: { ip: string }) {
  const links = [
    ["AbuseIPDB", `https://www.abuseipdb.com/check/${encodeURIComponent(ip)}`],
    ["Shodan", `https://www.shodan.io/host/${encodeURIComponent(ip)}`],
    ["VirusTotal", `https://www.virustotal.com/gui/ip-address/${encodeURIComponent(ip)}`],
    ["GreyNoise", `https://viz.greynoise.io/ip/${encodeURIComponent(ip)}`],
  ];
  return (
    <div className="flex flex-wrap gap-2">
      {links.map(([label, href]) => (
        <a
          key={label}
          href={href}
          target="_blank"
          rel="noreferrer noopener"
          className="inline-flex items-center gap-1 rounded-md border border-line px-2 py-1 text-xs text-ink-2 hover:border-line-strong hover:text-ink"
        >
          {label}
          <ExternalLink className="size-3" />
        </a>
      ))}
    </div>
  );
}
