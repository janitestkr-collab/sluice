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
        message: `Unknown field rejected by deny_unknown_fields contract: "${key}"`,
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
      if (!Array.isArray(data.egress_mode.rules)) {
        issues.push({
          field: 'egress_mode.rules',
          message: 'rules mode requires an egress rules array',
        });
      }
    } else if (data.egress_mode.mode !== 'none' && data.egress_mode.mode !== 'all') {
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
