import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { DEFAULTS } from '../config/index.js';
import { canonicalTargetKey, trackedTargetKey } from '../proxy/rotator.js';

describe('canonicalTargetKey', () => {
  it('lowercases hostnames and strips a trailing dot', () => {
    assert.equal(canonicalTargetKey('Example.COM', 443), 'example.com:443');
    assert.equal(canonicalTargetKey('example.com.', 80), 'example.com:80');
  });

  it('canonicalizes IPv6 literals from CONNECT (bare) and URL (bracketed) to the same key', () => {
    assert.equal(canonicalTargetKey('2606:4700:4700::1111', 443), '[2606:4700:4700::1111]:443');
    assert.equal(canonicalTargetKey('[2606:4700:4700::1111]', 443), '[2606:4700:4700::1111]:443');
    assert.equal(canonicalTargetKey('[2606:4700:4700::1111]', 443), canonicalTargetKey('2606:4700:4700::1111', 443));
  });

  it('keeps IPv4 literals unchanged', () => {
    assert.equal(canonicalTargetKey('198.51.100.42', 8080), '198.51.100.42:8080');
  });
});

describe('trackedTargetKey', () => {
  const config = { ...DEFAULTS, targets: ['example.com:443', '[2606:4700:4700::1111]:443'] };

  it('returns the canonical key for tracked targets regardless of request casing/brackets', () => {
    assert.equal(trackedTargetKey(config, 'EXAMPLE.com', 443), 'example.com:443');
    assert.equal(trackedTargetKey(config, '2606:4700:4700::1111', 443), '[2606:4700:4700::1111]:443');
    assert.equal(trackedTargetKey(config, '[2606:4700:4700::1111]', 443), '[2606:4700:4700::1111]:443');
  });

  it('returns undefined for untracked targets so only the aggregate is recorded', () => {
    assert.equal(trackedTargetKey(config, 'other.example.com', 443), undefined);
    assert.equal(trackedTargetKey(config, 'example.com', 8443), undefined);
  });
});
