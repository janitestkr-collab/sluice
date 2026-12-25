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
});
