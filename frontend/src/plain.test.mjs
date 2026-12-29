// node --test (no dependencies): the page may add separators to a number, never change its value
import assert from 'node:assert/strict'
import test from 'node:test'
import { matching, nothingBelow, plain, severity, strongest, work } from './plain.js'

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

test('the incident list is narrowed by words and by verdict', () => {
  const rows = [
    { name: 'sql_bug', verdict: 'root_cause_found', text: 'total on daily_revenue was 0' },
    { name: 'false_alarm', verdict: 'false_alarm', text: 'rows on orders_load' },
  ]
  const names = (query, verdict) => matching(rows, query, verdict).map((r) => r.name)
  assert.deepEqual(names('', null), ['sql_bug', 'false_alarm'])
  assert.deepEqual(names('  Daily_REVENUE ', null), ['sql_bug'])
  assert.deepEqual(names('revenue total', null), ['sql_bug']) // every word, in any order
  assert.deepEqual(names('', 'false_alarm'), ['false_alarm'])
  assert.deepEqual(names('revenue', 'false_alarm'), [])
})

test('the page claims nothing depends on a component only when the lineage says it is complete', () => {
  const said = (blind, complete) => nothingBelow(blind, complete).join('X')
  assert.equal(said(false, true), 'nothing depends on X downstream.')
  assert.match(said(false, false), /in the supplied lineage .* not declared complete/)
  assert.match(said(true, false), /not available.*unknown/)
})

test('what a step did is said in words', () => {
  assert.equal(work({ read: 5, replay: 1, query: 2 }), '5 files read, 1 replay, 2 queries')
  assert.equal(work({}), 'no files read')
})

test('the replay that undoes the change is cited first, then one record of each other kind', () => {
  const kinds = { 'chg-1': 'changes', 'chg-2': 'changes', 'replay:good': 'replay', 'run-2': 'runs', 'replay:revert:e': 'replay' }
  assert.deepEqual(strongest(Object.keys(kinds), kinds), ['replay:revert:e', 'chg-1', 'run-2'])
  assert.deepEqual(strongest(['chg-1'], kinds), ['chg-1'])
})

test('unassessed severity stays unassessed, with the worst case on its own line', () => {
  assert.deepEqual(severity({ lowest: 'unassessed', highest: 'SEV1' }), ['Not assessed', 'could be SEV1'])
  assert.deepEqual(severity({ lowest: 'unassessed', highest: 'unassessed' }), ['Not assessed', ''])
  assert.deepEqual(severity({ lowest: 'SEV3', highest: 'SEV2' }), ['SEV3 to SEV2', ''])
})
