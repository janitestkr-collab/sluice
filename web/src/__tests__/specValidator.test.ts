import { describe, expect, it } from 'vitest';
import { SERVICE_PRESETS } from '../data/presets';
import { validateServiceSpecJson, validateServiceSpecObject } from '../lib/specValidator';

describe('validateServiceSpecJson', () => {
  it('accepts all bundled ServiceSpec presets', () => {
    for (const preset of Object.values(SERVICE_PRESETS)) {
      const res = validateServiceSpecJson(JSON.stringify(preset));
      expect(res.valid).toBe(true);
      expect(res.issues).toHaveLength(0);
      expect(res.parsed?.name).toBe(preset.name);
    }
  });

  it('rejects unknown top-level fields per serde deny_unknown_fields', () => {
    const mutated = {
      ...SERVICE_PRESETS['payments-grpc'],
      traffic_mirror: true,
    };
    const res = validateServiceSpecObject(mutated);
    expect(res.valid).toBe(false);
    expect(res.issues.some((i) => i.field === 'traffic_mirror')).toBe(true);
  });

  it('enforces ServiceSpec::validate() bounds for app_port, replicas, points, and SLO ratio', () => {
    const invalid = structuredClone(SERVICE_PRESETS['payments-grpc']);
    invalid.name = '   ';
    invalid.app_port = 0;
    invalid.network_id = '';
    invalid.scale.min_replicas = 5;
    invalid.scale.max_replicas = 2;
    invalid.max_retained_points = 4;
    invalid.canary_slo.max_5xx_ratio = 1.5;

    const res = validateServiceSpecObject(invalid);
    expect(res.valid).toBe(false);
    const fields = res.issues.map((i) => i.field);
    expect(fields).toContain('name');
    expect(fields).toContain('app_port');
    expect(fields).toContain('network_id');
    expect(fields).toContain('scale.max_replicas');
    expect(fields).toContain('max_retained_points');
    expect(fields).toContain('canary_slo.max_5xx_ratio');
  });

  it('reports syntax errors cleanly on malformed JSON', () => {
    const res = validateServiceSpecJson('{ invalid json');
    expect(res.valid).toBe(false);
    expect(res.issues[0].field).toBe('json');
  });

  it('rejects empty egress_mode rules array (Virtax eBPF fail-open hazard)', () => {
    const invalid = structuredClone(SERVICE_PRESETS['payments-grpc']);
    invalid.egress_mode = { mode: 'rules', rules: [] };

    const res = validateServiceSpecObject(invalid);
    expect(res.valid).toBe(false);
    expect(res.issues.some((i) => i.field === 'egress_mode.rules')).toBe(true);
  });

  it('validates egress rule protocol allowlist and IPv4/IPv6 CIDR notation strictly', () => {
    // Valid rules covering "", "any", "tcp", "udp", "icmp" and IPv4/IPv6 CIDRs
    const validSpec = structuredClone(SERVICE_PRESETS['payments-grpc']);
    validSpec.egress_mode = {
      mode: 'rules',
      rules: [
        { cidr: '10.64.0.0/16', protocol: 'tcp', port_start: 443, port_end: 443, allow: true },
        { cidr: '0.0.0.0/0', protocol: 'udp', port_start: 53, port_end: 53, allow: true },
        { cidr: '2001:db8::/32', protocol: 'icmp', port_start: 0, port_end: 0, allow: false },
        { cidr: '::/0', protocol: 'any', port_start: 0, port_end: 0, allow: false },
        { cidr: '192.168.1.1/32', protocol: '', port_start: 8000, port_end: 8080, allow: true },
      ],
    };
    const okRes = validateServiceSpecObject(validSpec);
    expect(okRes.valid).toBe(true);

    // Invalid protocol typos ("tcp ", "http", "TCP") and malformed CIDRs must be rejected
    const badSpec = structuredClone(SERVICE_PRESETS['payments-grpc']);
    badSpec.egress_mode = {
      mode: 'rules',
      rules: [
        { cidr: '10.64.0.0/33', protocol: 'tcp ', port_start: 443, port_end: 443, allow: true },
        { cidr: 'not-a-cidr', protocol: 'http', port_start: 80, port_end: 80, allow: true },
        { cidr: '2001:db8::/129', protocol: 'TCP', port_start: 443, port_end: 80, allow: true },
        { cidr: '10.0.0.1', protocol: 'sctp', port_start: 0, port_end: 443, allow: true },
      ],
    };
    const badRes = validateServiceSpecObject(badSpec);
    expect(badRes.valid).toBe(false);
    const fields = badRes.issues.map((i) => i.field);
    expect(fields).toContain('egress_mode.rules[0].cidr');
    expect(fields).toContain('egress_mode.rules[0].protocol');
    expect(fields).toContain('egress_mode.rules[1].cidr');
    expect(fields).toContain('egress_mode.rules[1].protocol');
    expect(fields).toContain('egress_mode.rules[2].cidr');
    expect(fields).toContain('egress_mode.rules[2].protocol');
    expect(fields).toContain('egress_mode.rules[2].port_start');
    expect(fields).toContain('egress_mode.rules[3].cidr');
    expect(fields).toContain('egress_mode.rules[3].protocol');
    expect(fields).toContain('egress_mode.rules[3].port_start');
  });
});
