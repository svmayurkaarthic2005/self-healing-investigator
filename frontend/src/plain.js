// The report words its sentences for audit; on screen only a few are made easier to read.
// A number gets thousands separators and is never rounded: a null rate of 0.0012 must not read as 0.
const grouped = (x) => x.replace(/\d+/, (whole) => whole.replace(/\B(?=(\d{3})+$)/g, ','))
const NUMBER = String.raw`-?\d+(?:\.\d+)?`
const RANGE = new RegExp(String.raw`expected \[(${NUMBER}), (${NUMBER})\]`, 'g')
const VALUE = new RegExp(String.raw`\b(observed|was) (${NUMBER})(?![\w:/-]|\.\d)`, 'g') // not a date or 1e-05

export const plain = (text) => text
  .replace(/^Verdict: \w+\. Confidence: \w+\. /, '') // both are already at the top of the page
  .replace(RANGE, (_, low, high) => `expected ${grouped(low)} to ${grouped(high)}`)
  .replace(VALUE, (_, word, x) => `${word} ${grouped(x)}`)
  .replace(/author's description: /g, 'change described by its author as ')
