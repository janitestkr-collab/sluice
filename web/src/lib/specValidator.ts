import type { ServiceSpec } from '../types/sluice';

export interface SpecValidationIssue {
  field: string;
  message: string;
}

export interface SpecValidationResult {
  valid: boolean;
  issues: SpecValidationIssue[];
  parsed?: ServiceSpec;
}

const TOP_LEVEL_KEYS = new Set([
  'name',
  'match_rule',
  'protocol',
  'app_port',
  'network_id',
  'egress_mode',
  'health_probe',
  'drain',
  'scale',
  'canary_slo',
  'max_retained_points',
  'transport',
]);

const DRAIN_KEYS = new Set(['drain_timeout_ms', 'h2_goaway_grace_ms']);
const SCALE_KEYS = new Set([
  'min_replicas',
  'max_replicas',
  'target_concurrency',
  'disk_bank_size',
  'idle_hibernate_after_s',
  'max_held_requests',
  'hold_timeout_ms',
  'max_concurrent_forks',
]);
const SLO_KEYS = new Set([
  'window_s',
  'min_samples',
  'max_5xx_ratio',
  'max_p99_ms',
  'auto_rollback',
]);
const PROBE_SPEC_KEYS = new Set(['probe', 'interval_ms', 'timeout_ms']);
const EGRESS_RULE_KEYS = new Set(['cidr', 'protocol', 'port_start', 'port_end', 'allow']);
const VALID_EGRESS_PROTOCOLS = new Set(['', 'any', 'tcp', 'udp', 'icmp']);

const DECIMAL_UINT_RE = /^(0|[1-9][0-9]*)$/;
const HEX_H16_RE = /^[0-9a-fA-F]{1,4}$/;

function isValidIpv4(addr: string): boolean {
  const octets = addr.split('.');
  if (octets.length !== 4) return false;
  for (const part of octets) {
    if (!DECIMAL_UINT_RE.test(part)) return false;
    const n = Number(part);
    if (!Number.isInteger(n) || n < 0 || n > 255) return false;
  }
  return true;
}

function isValidIpv6(addr: string): boolean {
  if (!addr || addr.includes(':::')) return false;
  const halves = addr.split('::');
  if (halves.length > 2) return false;

  const parseGroups = (segment: string, allowIpv4Tail: boolean): number | null => {
    if (segment === '') return 0;
    const tokens = segment.split(':');
    let count = 0;
    for (let i = 0; i < tokens.length; i += 1) {
      const tok = tokens[i];
      if (!tok) return null;
      if (allowIpv4Tail && i === tokens.length - 1 && tok.includes('.')) {
        if (!isValidIpv4(tok)) return null;
        count += 2;
      } else {
        if (!HEX_H16_RE.test(tok)) return null;
        count += 1;
      }
    }
    return count;
  };

  if (halves.length === 1) {
    const groups = parseGroups(halves[0], true);
    return groups === 8;
  }

  const left = parseGroups(halves[0], false);
  const right = parseGroups(halves[1], true);
  if (left === null || right === null) return false;
  return left + right < 8;
}

export function isValidCidr(raw: string): boolean {
  if (typeof raw !== 'string' || raw.length === 0 || raw !== raw.trim()) {
    return false;
  }
  const slashIdx = raw.indexOf('/');
  if (slashIdx <= 0 || raw.indexOf('/', slashIdx + 1) !== -1) {
    return false;
  }
  const addr = raw.slice(0, slashIdx);
  const prefixStr = raw.slice(slashIdx + 1);
  if (!DECIMAL_UINT_RE.test(prefixStr)) {
    return false;
  }
  const prefix = Number(prefixStr);
  if (!Number.isInteger(prefix) || prefix < 0) {
    return false;
  }
  if (isValidIpv4(addr)) {
    return prefix <= 32;
  }
  if (isValidIpv6(addr)) {
    return prefix <= 128;
  }
  return false;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function checkUnknownKeys(
  obj: Record<string, unknown>,
  allowed: Set<string>,
  prefix: string,
  issues: SpecValidationIssue[],
): void {
  for (const key of Object.keys(obj)) {
    if (!allowed.has(key)) {
      issues.push({
        field: prefix ? `${prefix}.${key}` : key,
        message: `Unknown field rejected by strict ServiceSpec schema: "${key}"`,
      });
    }
  }
}

/**
 * Validates raw JSON text against the Rust ServiceSpec::validate() and
 * #[serde(deny_unknown_fields)] contract in crates/sluice-proto/src/types.rs.
 */
export function validateServiceSpecJson(rawJson: string): SpecValidationResult {
  let data: unknown;
  try {
    data = JSON.parse(rawJson);
  } catch (err) {
    return {
      valid: false,
      issues: [
        {
          field: 'json',
          message:
            err instanceof Error ? `Invalid JSON syntax: ${err.message}` : 'Invalid JSON syntax',
        },
      ],
    };
  }

  return validateServiceSpecObject(data);
}

export function validateServiceSpecObject(data: unknown): SpecValidationResult {
  const issues: SpecValidationIssue[] = [];

  if (!isRecord(data)) {
    return {
      valid: false,
      issues: [{ field: 'root', message: 'ServiceSpec must be a JSON object' }],
    };
  }

  checkUnknownKeys(data, TOP_LEVEL_KEYS, '', issues);

  if (typeof data.name !== 'string' || data.name.trim().length === 0) {
    issues.push({ field: 'name', message: 'service name must not be empty' });
  }

  if (
    typeof data.app_port !== 'number' ||
    !Number.isInteger(data.app_port) ||
    data.app_port < 1 ||
    data.app_port > 65535
  ) {
    issues.push({ field: 'app_port', message: 'app_port must be an integer between 1 and 65535' });
  }

  if (typeof data.network_id !== 'string' || data.network_id.trim().length === 0) {
    issues.push({ field: 'network_id', message: 'network_id must not be empty' });
  }

  const validProtocols = new Set(['http1', 'h2c_grpc', 'auto_http']);
  if (typeof data.protocol !== 'string' || !validProtocols.has(data.protocol)) {
    issues.push({
      field: 'protocol',
      message: 'protocol must be one of "http1", "h2c_grpc", or "auto_http"',
    });
  }

  const validTransports = new Set(['direct_overlay', 'inside_tunnel']);
  if (
    data.transport !== undefined &&
    (typeof data.transport !== 'string' || !validTransports.has(data.transport))
  ) {
    issues.push({
      field: 'transport',
      message: 'transport must be "direct_overlay" or "inside_tunnel"',
    });
  }

  // match_rule
  if (!isRecord(data.match_rule)) {
    issues.push({ field: 'match_rule', message: 'match_rule must be an object' });
  } else {
    const t = data.match_rule.type;
    if (t === 'host') {
      if (typeof data.match_rule.host !== 'string' || !data.match_rule.host.trim()) {
        issues.push({ field: 'match_rule.host', message: 'host must be a non-empty string' });
      }
    } else if (t === 'path_prefix') {
      if (typeof data.match_rule.prefix !== 'string' || !data.match_rule.prefix.startsWith('/')) {
        issues.push({
          field: 'match_rule.prefix',
          message: 'prefix must start with "/"',
        });
      }
    } else if (t === 'host_and_path') {
      if (typeof data.match_rule.host !== 'string' || !data.match_rule.host.trim()) {
        issues.push({ field: 'match_rule.host', message: 'host must be a non-empty string' });
      }
      if (typeof data.match_rule.prefix !== 'string' || !data.match_rule.prefix.startsWith('/')) {
        issues.push({ field: 'match_rule.prefix', message: 'prefix must start with "/"' });
      }
    } else if (t === 'listen_port') {
      const p = data.match_rule.port;
      if (typeof p !== 'number' || !Number.isInteger(p) || p < 1 || p > 65535) {
        issues.push({ field: 'match_rule.port', message: 'listen_port must be 1..65535' });
      }
    } else {
      issues.push({
        field: 'match_rule.type',
        message: 'match_rule.type must be host, path_prefix, host_and_path, or listen_port',
      });
    }
  }

  // egress_mode
  if (data.egress_mode !== undefined) {
    if (!isRecord(data.egress_mode)) {
      issues.push({ field: 'egress_mode', message: 'egress_mode must be an object' });
    } else if (data.egress_mode.mode === 'rules') {
      checkUnknownKeys(data.egress_mode, new Set(['mode', 'rules']), 'egress_mode', issues);
      if (!Array.isArray(data.egress_mode.rules)) {
        issues.push({
          field: 'egress_mode.rules',
          message: 'rules mode requires an egress rules array',
        });
      } else if (data.egress_mode.rules.length === 0) {
        issues.push({
          field: 'egress_mode.rules',
          message:
            'egress_mode "rules" must not be empty (Virtax eBPF treats empty Rules as allow-all; use mode "none" for deny-all)',
        });
      } else {
        data.egress_mode.rules.forEach((rawRule, idx) => {
          const rulePrefix = `egress_mode.rules[${idx}]`;
          if (!isRecord(rawRule)) {
            issues.push({
              field: rulePrefix,
              message: 'egress rule must be an object',
            });
            return;
          }
          checkUnknownKeys(rawRule, EGRESS_RULE_KEYS, rulePrefix, issues);
          if (typeof rawRule.cidr !== 'string' || !isValidCidr(rawRule.cidr)) {
            issues.push({
              field: `${rulePrefix}.cidr`,
              message: 'cidr must be a valid IPv4 or IPv6 CIDR prefix (e.g. "10.64.0.0/16")',
            });
          }
          if (
            typeof rawRule.protocol !== 'string' ||
            !VALID_EGRESS_PROTOCOLS.has(rawRule.protocol)
          ) {
            issues.push({
              field: `${rulePrefix}.protocol`,
              message: 'protocol must be one of "", "any", "tcp", "udp", or "icmp"',
            });
          }
          const ps = rawRule.port_start;
          const pe = rawRule.port_end;
          const portsAreInts =
            typeof ps === 'number' &&
            typeof pe === 'number' &&
            Number.isInteger(ps) &&
            Number.isInteger(pe) &&
            ps >= 0 &&
            ps <= 65535 &&
            pe >= 0 &&
            pe <= 65535;
          const allPorts = portsAreInts && ps === 0 && pe === 0;
          const validRange = portsAreInts && ps > 0 && pe > 0 && ps <= pe;
          if (!allPorts && !validRange) {
            issues.push({
              field: `${rulePrefix}.port_start`,
              message: 'port_start/port_end must both be 0 (any) or 1..=65535 with port_start <= port_end',
            });
          }
          if (typeof rawRule.allow !== 'boolean') {
            issues.push({
              field: `${rulePrefix}.allow`,
              message: 'allow must be a boolean',
            });
          }
        });
      }
    } else if (data.egress_mode.mode === 'none' || data.egress_mode.mode === 'all') {
      checkUnknownKeys(data.egress_mode, new Set(['mode']), 'egress_mode', issues);
    } else {
      issues.push({
        field: 'egress_mode.mode',
        message: 'egress_mode.mode must be "none", "all", or "rules"',
      });
    }
  }

  // health_probe
  if (!isRecord(data.health_probe)) {
    issues.push({ field: 'health_probe', message: 'health_probe must be an object' });
  } else {
    checkUnknownKeys(data.health_probe, PROBE_SPEC_KEYS, 'health_probe', issues);
    if (!isRecord(data.health_probe.probe)) {
      issues.push({ field: 'health_probe.probe', message: 'health_probe.probe must be an object' });
    } else {
      const k = data.health_probe.probe.kind;
      if (k !== 'http' && k !== 'grpc' && k !== 'tcp') {
        issues.push({
          field: 'health_probe.probe.kind',
          message: 'probe.kind must be "http", "grpc", or "tcp"',
        });
      }
    }
    if (typeof data.health_probe.interval_ms !== 'number' || data.health_probe.interval_ms <= 0) {
      issues.push({
        field: 'health_probe.interval_ms',
        message: 'interval_ms must be a positive integer',
      });
    }
    if (typeof data.health_probe.timeout_ms !== 'number' || data.health_probe.timeout_ms <= 0) {
      issues.push({
        field: 'health_probe.timeout_ms',
        message: 'timeout_ms must be a positive integer',
      });
    }
  }

  // drain
  if (data.drain !== undefined) {
    if (!isRecord(data.drain)) {
      issues.push({ field: 'drain', message: 'drain must be an object' });
    } else {
      checkUnknownKeys(data.drain, DRAIN_KEYS, 'drain', issues);
    }
  }

  // scale
  if (data.scale !== undefined) {
    if (!isRecord(data.scale)) {
      issues.push({ field: 'scale', message: 'scale must be an object' });
    } else {
      checkUnknownKeys(data.scale, SCALE_KEYS, 'scale', issues);
      const min = data.scale.min_replicas;
      const max = data.scale.max_replicas;
      if (
        typeof min !== 'number' ||
        typeof max !== 'number' ||
        !Number.isInteger(min) ||
        !Number.isInteger(max) ||
        min < 0 ||
        max < 1 ||
        min > max
      ) {
        issues.push({
          field: 'scale.max_replicas',
          message: `max_replicas must be >= 1 and >= min_replicas (${String(min)} > ${String(max)})`,
        });
      }
    }
  }

  // max_retained_points
  const points = data.max_retained_points ?? 3;
  if (typeof points !== 'number' || !Number.isInteger(points) || points < 1 || points > 3) {
    issues.push({
      field: 'max_retained_points',
      message: `max_retained_points must be between 1 and 3 (got ${String(points)})`,
    });
  }

  // canary_slo
  if (data.canary_slo !== undefined) {
    if (!isRecord(data.canary_slo)) {
      issues.push({ field: 'canary_slo', message: 'canary_slo must be an object' });
    } else {
      checkUnknownKeys(data.canary_slo, SLO_KEYS, 'canary_slo', issues);
      const ratio = data.canary_slo.max_5xx_ratio;
      if (typeof ratio !== 'number' || !Number.isFinite(ratio) || ratio < 0 || ratio > 1) {
        issues.push({
          field: 'canary_slo.max_5xx_ratio',
          message: 'max_5xx_ratio must be in [0.0, 1.0]',
        });
      }
    }
  }

  if (issues.length > 0) {
    return { valid: false, issues };
  }

  return {
    valid: true,
    issues: [],
    parsed: data as unknown as ServiceSpec,
  };
}
