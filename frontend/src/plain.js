// The report words its sentences for audit; on screen only a few are made easier to read.
// A number gets thousands separators and is never rounded: a null rate of 0.0012 must not read as 0.
export const grouped = (x) => x.replace(/\d+/, (whole) => whole.replace(/\B(?=(\d{3})+$)/g, ','))
const NUMBER = String.raw`-?\d+(?:\.\d+)?`
const RANGE = new RegExp(String.raw`expected \[(${NUMBER}), (${NUMBER})\]`, 'g')
const VALUE = new RegExp(String.raw`\b(observed|was) (${NUMBER})(?![\w:/-]|\.\d)`, 'g') // not a date or 1e-05

export const plain = (text) => text
  .replace(/^Verdict: \w+\. Confidence: \w+\. /, '') // both are already at the top of the page
  .replace(RANGE, (_, low, high) => `expected ${grouped(low)} to ${grouped(high)}`)
  .replace(VALUE, (_, word, x) => `${word} ${grouped(x)}`)
  .replace(/author's description: /g, 'change described by its author as ')

// The incident list: every word typed must be in the name or the findings, and the verdict picked, if any, must match
export const matching = (rows, query, verdict) => {
  const words = query.toLowerCase().split(/\s+/).filter(Boolean)
  return rows.filter((row) => (!verdict || row.verdict === verdict)
    && words.every((word) => `${row.name} ${row.text}`.toLowerCase().includes(word)))
}

// What to say when no box sits below the start: silence in the lineage is not proof that nothing depends on it
export const nothingBelow = (blind, complete) => {
  if (blind) return ['lineage was not available, so what depends on ', ' is unknown.']
  return complete ? ['nothing depends on ', ' downstream.']
    : ['nothing in the supplied lineage depends on ', ', but the lineage there is not declared complete.']
}

const TOOL = { read: ['file read', 'files read'], replay: ['replay', 'replays'], query: ['query', 'queries'] }
export const work = (tools) => Object.entries(tools)
  .map(([tool, n]) => `${n} ${(TOOL[tool] ?? [tool, tool])[n === 1 ? 0 : 1]}`).join(', ') || 'no files read'

// The few citations shown under the cause: the replay that undoes the change, then one record of each other kind
export const strongest = (ids, kinds) => {
  const order = [...ids].sort((a, b) => b.startsWith('replay:revert') - a.startsWith('replay:revert'))
  return order.filter((id) => order.find((other) => kinds[other] === kinds[id]) === id).slice(0, 3)
}

// The value and the line under it. Unassessed is never shown as the level it might turn out to be.
export const severity = ({ lowest, highest }) => {
  const word = (s) => (s === 'unassessed' ? 'Not assessed' : s)
  if (lowest === highest) return [word(lowest), '']
  return lowest === 'unassessed' ? ['Not assessed', `could be ${highest}`] : [`${lowest} to ${highest}`, '']
}
