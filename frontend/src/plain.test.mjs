// node --test (no dependencies): the page may add separators to a number, never change its value
import assert from 'node:assert/strict'
import test from 'node:test'
import { plain } from './plain.js'

test('large numbers get separators', () => {
  assert.equal(plain('total observed 111728.75, expected [7993.76, 11990.64]'),
    'total observed 111,728.75, expected 7,993.76 to 11,990.64')
})

test('small numbers are not rounded away', () => {
  assert.equal(plain('null rate observed 0.0012, expected [0.0, 0.0005]'),
    'null rate observed 0.0012, expected 0.0 to 0.0005')
  assert.equal(plain('delta was -1234.5678.'), 'delta was -1,234.5678.')
})

test('dates and identifiers are left alone', () => {
  for (const text of ['it was 2026-12-23T23:05:00', 'observed 1e-05', 'the run was 2000x larger']) {
    assert.equal(plain(text), text)
  }
})

test('the verdict line and the label are reworded', () => {
  assert.equal(plain("Verdict: root_cause_found. Confidence: medium. x: author's description: \"y\""),
    'x: change described by its author as "y"')
})
