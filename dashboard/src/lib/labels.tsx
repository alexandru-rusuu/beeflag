import {
  Bug, FileUp, Fingerprint, Globe, Hourglass, KeyRound, Plug, Route, Settings2, SquareTerminal, Unplug,
  type LucideIcon,
} from "lucide-react";
import type { EventRow } from "./types";

type Tone = "neutral" | "good" | "critical" | "serious" | "honey" | "info";

export const EVENT_TYPES: Record<string, { label: string; icon: LucideIcon; tone: Tone }> = {
  "ssh.connect": { label: "Connect", icon: Plug, tone: "neutral" },
  "ssh.client_version": { label: "Client", icon: Fingerprint, tone: "neutral" },
  "ssh.auth": { label: "Login", icon: KeyRound, tone: "neutral" },
  "ssh.command": { label: "Command", icon: SquareTerminal, tone: "honey" },
  "ssh.download": { label: "Download", icon: Bug, tone: "critical" },
  "ssh.upload": { label: "Upload", icon: FileUp, tone: "critical" },
  "ssh.tunnel": { label: "Tunnel", icon: Route, tone: "serious" },
  "ssh.env": { label: "Env var", icon: Settings2, tone: "neutral" },
  "ssh.limit": { label: "Limit", icon: Hourglass, tone: "neutral" },
  "ssh.tarpit": { label: "Tarpit", icon: Hourglass, tone: "serious" },
  "ssh.disconnect": { label: "Disconnect", icon: Unplug, tone: "neutral" },
  "http.request": { label: "HTTP", icon: Globe, tone: "info" },
};

export function eventMeta(event: Pick<EventRow, "type" | "data">) {
  const meta = EVENT_TYPES[event.type] ?? { label: event.type, icon: Globe, tone: "neutral" as Tone };
  if (event.type === "ssh.auth" && event.data?.success) {
    return { ...meta, label: "Login OK", tone: "good" as Tone };
  }
  return meta;
}

/** What each behaviour tag means, shown as a tooltip wherever a tag appears. */
export const TAG_INFO: Record<string, string> = {
  recon: "Looks around: system, CPU, memory, users",
  download: "Fetches a file or script from the internet",
  persistence: "Tries to survive reboots or keep access (SSH keys, cron)",
  miner: "Installs or runs a cryptocurrency miner",
  "credential-change": "Changes passwords or creates users",
  cleanup: "Wipes shell history or logs",
  execution: "Makes a file executable or runs a dropped payload",
  botnet: "Matches known IoT botnet patterns (Mirai, Gafgyt, ...)",
  "defense-evasion": "Disables protections or kills competing processes",
  "wallet-theft": "Goes for crypto wallets or validator keys (keypair.json, keystore, seed phrases)",
  "honeypot-check": "Tests whether this server is a honeypot (/proc, file counts, Cowrie paths, /tmp persistence)",
  "env-file": "Looks for a leaked .env file with secrets",
  "git-exposure": "Looks for an exposed .git folder",
  wordpress: "WordPress login, admin or XML-RPC probing",
  phpmyadmin: "phpMyAdmin probing",
  "router-exploit": "Known exploit for routers or IoT devices",
  "cgi-bin": "CGI script probing",
  "config-leak": "Looks for leaked configuration or backups",
  "php-rce": "PHP remote code execution attempt",
  "admin-panel": "Looks for an admin or login panel",
  log4shell: "Log4Shell (CVE-2021-44228) JNDI injection",
  shellshock: "Shellshock (CVE-2014-6271) bash injection",
  "path-traversal": "Directory traversal (../) attempt",
  "sql-injection": "SQL injection attempt",
  "command-injection": "Shell command injection attempt",
  xss: "Cross-site scripting payload",
  "proxy-probe": "Checks whether the server is an open proxy",
  scanner: "Known internet scanner or security tool",
  "no-user-agent": "Request without a User-Agent header",
};

const CRITICAL_TAGS = new Set([
  "download", "miner", "botnet", "persistence", "log4shell", "shellshock", "router-exploit",
  "php-rce", "command-injection", "sql-injection", "wallet-theft",
]);

export function tagTone(tag: string): Tone {
  if (CRITICAL_TAGS.has(tag)) return "critical";
  if (tag === "honeypot-check") return "honey";
  if (tag === "scanner" || tag === "no-user-agent" || tag === "recon") return "neutral";
  return "serious";
}
