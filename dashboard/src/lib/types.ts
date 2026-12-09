export type RangeKey = "1h" | "24h" | "7d" | "30d" | "all";

export interface Counts {
  events: number;
  ssh_sessions: number;
  login_attempts: number;
  successful_logins: number;
  commands: number;
  http_requests: number;
  malware_urls: number;
  unique_ips: number;
  countries: number;
}

export interface Overview {
  range: RangeKey;
  since: number;
  until: number;
  current: Counts;
  previous: Counts | null;
}

export interface TimelinePoint {
  t: number;
  ssh_logins: number;
  ssh_commands: number;
  http_requests: number;
}

export interface Timeline {
  bucket: number;
  points: TimelinePoint[];
}

export interface HeatCell {
  weekday: number;
  hour: number;
  count: number;
}

export interface CountryStat {
  country_code: string;
  country: string | null;
  events: number;
  ips: number;
}

export interface GeoData {
  countries: CountryStat[];
}

export interface AsnStat {
  asn: number;
  as_org: string | null;
  events: number;
  ips: number;
}

export interface ValueCount {
  value: string;
  count: number;
  ips?: number;
}

export interface CredentialPair {
  username: string;
  password: string;
  count: number;
  success: number;
}

export interface Credentials {
  usernames: ValueCount[];
  passwords: ValueCount[];
  pairs: CredentialPair[];
  methods: ValueCount[];
  password_lengths: { length: number; count: number }[];
  client_versions: ValueCount[];
  unique_passwords: number;
  unique_usernames: number;
}

export interface Download {
  url: string;
  count: number;
  ips: number;
  first_seen: number;
  last_seen: number;
}

export interface HoneypotProbe {
  ip: string;
  checks: number;
  first_probe: number;
  last_probe: number;
  last_seen: number;
  attacked_after: boolean;
  returned: number;
  verdict: "fooled" | "detected" | "watching";
  sample: string;
  country_code: string | null;
  country: string | null;
  as_org: string | null;
}

export interface CommandStats {
  top: ValueCount[];
  tags: ValueCount[];
  downloads: Download[];
  probes: HoneypotProbe[];
}

export interface HttpStats {
  paths: ValueCount[];
  user_agents: ValueCount[];
  tags: ValueCount[];
  methods: ValueCount[];
}

export interface GeoFields {
  country_code: string | null;
  country: string | null;
  city: string | null;
  asn: number | null;
  as_org: string | null;
}

export interface Session extends GeoFields {
  id: string;
  sensor: string;
  src_ip: string;
  src_port: number | null;
  started_at: number;
  ended_at: number | null;
  client_version: string | null;
  auth_attempts: number;
  login_success: number;
  username: string | null;
  password: string | null;
  commands: number;
}

export interface AuthAttempt {
  id: number;
  session_id: string;
  ts: number;
  src_ip: string;
  method: "password" | "publickey";
  username: string;
  password: string | null;
  key_type: string | null;
  key_fingerprint: string | null;
  success: number;
}

export interface CommandRow {
  id: number;
  session_id: string;
  ts: number;
  src_ip?: string;
  command: string;
  output?: string;
  mode?: "shell" | "exec";
  tags: string[];
}

export interface EventRow {
  id: number;
  ts: number;
  sensor: string;
  protocol: "ssh" | "http";
  type: string;
  session_id: string | null;
  src_ip: string;
  src_port: number | null;
  message: string;
  data: Record<string, unknown>;
  country_code: string | null;
  country: string | null;
  city: string | null;
  as_org: string | null;
}

export interface SessionDetail extends Omit<Session, "commands"> {
  auth: AuthAttempt[];
  commands: CommandRow[];
  events: EventRow[];
}

export interface HttpRequestRow extends GeoFields {
  id: number;
  ts: number;
  sensor: string;
  src_ip: string;
  method: string;
  path: string;
  query: string;
  user_agent: string | null;
  status: number | null;
  tags: string[];
}

export interface HttpRequestDetail extends HttpRequestRow {
  src_port: number | null;
  version: string | null;
  host: string | null;
  headers: Record<string, string>;
  body: string;
}

export interface IpRow {
  ip: string;
  first_seen: number;
  last_seen: number;
  events: number;
  country_code: string | null;
  country: string | null;
  city: string | null;
  lat: number | null;
  lon: number | null;
  asn: number | null;
  as_org: string | null;
  ssh_sessions: number;
  logins: number;
  successful_logins: number;
  commands: number;
  http_requests: number;
}

export interface IpDetail extends Omit<IpRow, "ssh_sessions" | "logins" | "successful_logins" | "commands" | "http_requests"> {
  ssh_sessions: number;
  logged_in_sessions: number;
  activity: { t: number; count: number }[];
  event_types: ValueCount[];
  sessions: Session[];
  credentials: CredentialPair[];
  commands: CommandRow[];
  http_requests: Omit<HttpRequestRow, keyof GeoFields | "sensor" | "src_ip">[];
  downloads: { url: string; count: number; last_seen: number }[];
}

export interface Page<T> {
  items: T[];
  total: number;
  page: number;
  page_size: number;
}

export interface EventPage {
  items: EventRow[];
  next_before_id: number | null;
}

export interface Meta {
  first_event: number | null;
  last_event: number | null;
  events: number;
  sensors: string[];
  version: string;
  geoip: boolean;
}

export interface SampleRow {
  id: number;
  ts: number;
  src_ip: string;
  session_id: string | null;
  country_code: string | null;
  as_org: string | null;
  path: string | null;
  size: number | null;
  sha256: string | null;
  method: string | null;
  kind: string;
  wallets: number;
}

export interface SampleList {
  items: SampleRow[];
  unique: number;
}

export interface SampleDetail {
  sha256: string;
  size: number;
  kind: string;
  text?: string;
  truncated?: boolean;
  hexdump?: string;
  strings?: string[];
  strings_total?: number;
  interesting?: string[];
  entropy?: number;
  elf?: ElfInfo | null;
  unpacked?: UnpackedSample;
  miner: MinerIocs;
}

export interface ElfInfo {
  bits: number;
  endian: string;
  machine?: string;
  type?: string;
  linking?: string;
  sections?: number;
  stripped?: boolean;
  go?: boolean;
  packer?: string | null;
}

export interface UnpackedSample {
  ok: boolean;
  tool?: boolean;
  size?: number;
  sha256?: string;
  elf?: ElfInfo | null;
  entropy?: number;
  interesting?: string[];
  strings?: string[];
  strings_total?: number;
}

export interface MinerIocs {
  wallets: string[];
  pools: string[];
  config: { key: string; value: string }[];
  cli: { key: string; value: string }[];
  xmrig: boolean;
}
