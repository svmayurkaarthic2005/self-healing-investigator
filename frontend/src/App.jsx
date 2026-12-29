import { useEffect, useRef, useState } from 'react'
import { grouped, matching, nothingBelow, plain, severity, strongest, work } from './plain.js'

const SOURCES = ['logs', 'runs', 'changes', 'lineage']
const VERDICT = { root_cause_found: 'Root cause found', insufficient_evidence: 'Insufficient evidence',
                  false_alarm: 'False alarm', none: 'Not investigated' }
// a shape beside each verdict, so it does not rest on colour alone
const ICON = { root_cause_found: '●', insufficient_evidence: '?', false_alarm: '✓', none: '○' }
const folderOf = (report) => report.input_folder.split(/[\\/]/).pop()
const KIND = { alert: 'Alert', runs: 'Run', changes: 'Change', logs: 'Log', replay: 'Replay', lineage: 'Lineage',
               downstream_logs: 'Log', downstream_runs: 'Run' }

// a phone has no room for columns, so the same boxes stack as an indented tree
function useNarrow() {
  const query = matchMedia('(max-width: 700px)')
  const [narrow, setNarrow] = useState(query.matches)
  useEffect(() => {
    const change = () => setNarrow(query.matches)
    query.addEventListener('change', change)
    return () => query.removeEventListener('change', change)
  }, [])
  return narrow
}

// one column per step downstream, with a line from each box to the one that feeds it
function Graph({ nodes, found, blind, complete }) {
  const word = { origin: found ? 'fault starts here' : 'start, cause not confirmed',
                 observed: 'failure seen', possible: 'may be affected' }
  const narrow = useNarrow()
  const rows = {}
  const at = {}
  nodes.forEach((n, i) => {
    rows[n.depth] = (rows[n.depth] ?? 0) + 1
    // nodes arrive sorted by path, so in the stacked tree each child sits below its parent
    at[n.name] = narrow ? { x: 2 + n.depth * 22, y: 2 + i * 62 }
      : { x: 2 + n.depth * 220, y: 2 + (rows[n.depth] - 1) * 62 }
  })
  const width = Math.max(...Object.values(at).map((p) => p.x)) + 182
  const height = Math.max(...Object.values(at).map((p) => p.y)) + 52
  const line = (from, to) => narrow ? `M ${from.x + 10} ${from.y + 50} V ${to.y + 25} H ${to.x}`
    : `M ${from.x + 180} ${from.y + 25} L ${to.x} ${to.y + 25}`
  // one box with no arrows says less than the sentence does
  if (nodes.length === 1) {
    const [before, after] = nothingBelow(blind, complete)
    return <p className="card graph"><strong>What it affects:</strong> {before}<code>{nodes[0].name}</code>{after}</p>
  }
  return (
    <section className="card graph">
      <h2>What it affects</h2>
      {!complete && <p className="small">Lineage is not declared complete here, so more may be affected.</p>}
      <div>
        {/* shrinks to fit, but only to three quarters; a longer chain scrolls so the names stay readable */}
        <svg viewBox={`0 0 ${width} ${height}`} style={{ width: '100%', maxWidth: width, minWidth: width * 0.75 }}>
          <marker id="arrow" viewBox="0 0 8 8" refX="8" refY="4" markerWidth="6" markerHeight="6" orient="auto">
            <path d="M0 0L8 4L0 8z" />
          </marker>
          {nodes.slice(1).map((n) => (
            <path key={n.name} markerEnd="url(#arrow)" d={line(at[n.parent], at[n.name])} />
          ))}
          {nodes.map((n) => (
            <g key={n.name} className={n.state} transform={`translate(${at[n.name].x} ${at[n.name].y})`}>
              <title>{n.name}: {word[n.state]}</title>
              <rect width="180" height="50" rx="6" />
              <text x="10" y="21">{n.name.length > 22 ? `${n.name.slice(0, 21)}…` : n.name}</text>
              <text x="10" y="39" className="state">{word[n.state]}</text>
            </g>
          ))}
        </svg>
      </div>
      {/* without lineage an empty list means "not known", not "nothing" */}
      {blind && <p className="small">Lineage was not available, so what depends on it is unknown.</p>}
    </section>
  )
}

// the category the rules gave it, such as "connectivity permission"
const typeOf = (report) => (report.domain && report.domain !== 'unknown' ? report.domain.replaceAll('_', ' ') : 'not classified')

const say = (x) => (x == null ? 'job failed' : grouped(String(x))) // a number is never rounded

export default function App() {
  const [state, setState] = useState(null)
  const [incident, setIncident] = useState(null)
  const [picked, setPicked] = useState(null)
  const [model, setModel] = useState(false)
  const [hide, setHide] = useState('')
  const [busy, setBusy] = useState('')
  const [notice, setNotice] = useState(null)
  const [by, setBy] = useState('')
  const [query, setQuery] = useState('')
  const [only, setOnly] = useState(null) // the one verdict the list is narrowed to
  const frame = useRef(null)
  const full = useRef(null)

  async function refresh() {
    // a static copy marks itself: it has stored results and no server to ask
    const answer = await fetch(document.querySelector('meta[name="static-copy"]') ? 'state.json' : 'api/state')
    setState(await answer.json())
  }

  useEffect(() => {
    const load = () => refresh().catch(() => setNotice({ bad: true, text: 'The server did not answer. Is web.py running?' }))
    load()
    // runs made in a terminal, and newly added incidents, appear when you come back to the tab
    window.addEventListener('focus', load)
    return () => window.removeEventListener('focus', load)
  }, [])

  // every action is one command on the server; what it printed, refusals included, is shown as it is
  async function act(label, path, body) {
    setBusy(label)
    setNotice(null)
    try {
      const answer = await fetch(path, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Token': state.token },
        body: JSON.stringify(body),
      })
      const data = await answer.json()
      setNotice({ bad: !answer.ok, text: data.message })
      await refresh() // also picks up a new token if the server was restarted
      if (answer.ok && data.reports.length) setPicked(data.reports[0])
    } catch {
      setNotice({ bad: true, text: 'The server did not answer. Is web.py running?' })
    } finally {
      setBusy('')
    }
  }

  if (!state) return <main className="loading">{notice ? notice.text : 'Loading…'}</main>

  const current = incident ?? state.start ?? state.incidents[0]
  const reportsOf = (name) => state.reports.filter((r) => r.input_folder.startsWith('incidents') && folderOf(r) === name)
  const latest = (list) => list.reduce((best, r) => (!best || r.round > best.round ? r : best), null)
  const mine = reportsOf(current)
  const report = mine.find((r) => r.name === picked) ?? latest(mine)
  const verdictOf = (name) => latest(reportsOf(name))?.verdict ?? 'none'
  const rows = state.incidents.map((name) => {
    const found = latest(reportsOf(name))
    const text = found ? `${found.alert.component} ${typeOf(found)} ${found.what_broke.claim} ${found.why?.claim ?? ''} ${found.change}` : ''
    return { name, verdict: verdictOf(name), text }
  })
  const shown = matching(rows, query, only)

  function choose(name) {
    setIncident(name)
    setPicked(null)
    setNotice(null)
  }

  function showEvidence(id) {
    const target = report.anchors[id]
    if (!target || !frame.current) return
    full.current.open = true
    requestAnimationFrame(() => { // the frame has no size until its section is open
      frame.current.contentWindow.location.hash = ''
      frame.current.contentWindow.location.hash = target
      frame.current.scrollIntoView({ behavior: 'smooth' })
    })
  }

  const chips = (ids) => ids.map((id) => (
    <button key={id} className="chip" onClick={() => showEvidence(id)} disabled={!report.anchors[id]}
            title={`Show ${id} in the full report`}>
      <span>{KIND[report.kinds[id]]}</span> <code>{id.replace(/^(replay|log):/, '')}</code>
    </button>
  ))

  return (
    <div className="page">
      <header>
        <h1>Incident investigator</h1>
        <p>Read-only. Nothing is written to the platform and no fix is applied.</p>
        {state.demo && (
          <p className="demo">
            Demo copy: results computed from the sample incidents{state.commit && ` at commit ${state.commit}`}. To investigate and decide,{' '}
            <a href="https://github.com/svmayurkaarthic2005/self-healing-investigator#run-everything">run it yourself</a>.
          </p>
        )}
      </header>

      <nav aria-label="Incidents">
        <h2>Incidents <span className="count">{state.incidents.length}</span></h2>
        <input className="search" type="search" value={query} onChange={(e) => setQuery(e.target.value)}
               placeholder="Search name or cause" aria-label="Search incidents" />
        {/* the key and the count of each verdict; pressing one narrows the list to it */}
        <ul className="legend">
          {Object.keys(ICON).map((verdict) => {
            const count = state.incidents.filter((name) => verdictOf(name) === verdict).length
            return count > 0 && (
              <li key={verdict}>
                <button aria-pressed={only === verdict} onClick={() => setOnly(only === verdict ? null : verdict)}>
                  <span className={`mark ${verdict}`} aria-hidden="true">{ICON[verdict]}</span>
                  {VERDICT[verdict]} <span className="count">{count}</span>
                </button>
              </li>
            )
          })}
        </ul>
        {shown.length === 0 && <p className="small">No incident matches.</p>}
        {shown.map(({ name, verdict }) => {
          return (
            <button key={name} className={name === current ? 'item active' : 'item'} onClick={() => choose(name)}
                    title={VERDICT[verdict]} aria-current={name === current || undefined}>
              <span className={`mark ${verdict}`} aria-hidden="true">{ICON[verdict]}</span>
              <span className="name">{name}</span>
              <span className="sr-only">{VERDICT[verdict]}</span>
            </button>
          )
        })}
      </nav>

      <main>
        <section className="bar">
          <h2>{current}</h2>
          {!state.demo && <div className="options">
            <span>Next run:</span>
            <label>
              <input type="checkbox" checked={model} onChange={(e) => setModel(e.target.checked)} />
              {state.groq ? 'Summary by Groq (records leave this machine)' : 'Summary by the local model'}
            </label>
            <label>
              Leave out evidence
              <select value={hide} onChange={(e) => setHide(e.target.value)}>
                <option value="">none</option>
                {SOURCES.map((s) => <option key={s} value={s}>{s}</option>)}
              </select>
            </label>
          </div>}
          <div className="actions">
            {report && (
              <a className="button" href={`reports/${report.name}.html`} download={`${report.name}.html`}>
                Download report
              </a>
            )}
            {report && [['json', 'Package (JSON)'], ['trace.jsonl', 'Trace']].map(([ending, label]) => (
              <a key={ending} className="button quiet" href={`reports/${report.name}.${ending}`}
                 download={`${report.name}.${ending}`}>{label}</a>
            ))}
            {!state.demo && (
              <button className="primary" disabled={!!busy}
                      onClick={() => act('Investigating', '/api/run', { incident: current, model, hide })}>
                Investigate
              </button>
            )}
          </div>
        </section>

        {busy && <p className="notice">{busy}… {model && 'with the model this can take a minute.'}</p>}
        {notice && <pre className={notice.bad ? 'notice bad' : 'notice'} role="status">{notice.text}</pre>}

        {mine.length > 1 && (
          <div className="tabs">
            {mine.map((r) => (
              <button key={r.name} className={r.name === report.name ? 'active' : ''} onClick={() => setPicked(r.name)}>
                {r.name}
              </button>
            ))}
          </div>
        )}

        {!report && <p className="empty">Not investigated yet. Press Investigate.</p>}

        {report && (
          <>
            <section className={`summary ${report.verdict}`}>
              <p className="verdict">
                <span aria-hidden="true">{ICON[report.verdict]} </span>{VERDICT[report.verdict]}
              </p>
              {report.why && <p className="cause">{plain(report.why.claim)}</p>}
              <p className="what">
                Alert on <code>{report.alert.component}</code>: {plain(report.alert.text)}
              </p>
              {report.why && (
                <p className="ids proof"><span>Evidence</span> {chips(strongest(report.why.evidence, report.kinds))}</p>
              )}
              {report.unavailable.length > 0 && (
                <p className="gap">Investigated without complete evidence. Missing: {report.unavailable.join(', ')}.</p>
              )}
              <dl>
                <div><dt>Confidence</dt><dd>{report.confidence}</dd><small>set by code rules, not the model</small></div>
                <div><dt>Severity</dt><dd>{severity(report.severity)[0]}</dd><small>{severity(report.severity)[1]}</small></div>
                <div><dt>Failure type</dt><dd>{typeOf(report)}</dd></div>
                <div>
                  <dt>Decision</dt>
                  <dd className={report.decision ? '' : 'waiting'}>{report.status}</dd>
                  <small>{report.decision ? 'recorded, nothing applied' : 'waiting for a person'}</small>
                </div>
                <div><dt>Round</dt><dd>{report.round} of 3</dd></div>
              </dl>
            </section>

            {report.graph.length > 0 && (
              <Graph nodes={report.graph} found={report.verdict === 'root_cause_found'}
                     blind={report.unavailable.includes('lineage')}
                     complete={report.lineage_complete} />
            )}

            <div className="columns">
              <section className="card">
                <h2>{report.why ? 'Why this cause' : 'What the evidence shows'}</h2>
                {report.basis && <p><strong>{report.basis}</strong></p>}
                {!report.why && <p>{plain(report.summary)}</p>}
                {report.explanation && <p>{plain(report.explanation)}</p>}
                {report.why && report.summary_source === 'model' && (
                  <div className="model">
                    <h3>In the model's words</h3>
                    <p>{plain(report.summary)}</p>
                  </div>
                )}
                <h3>{report.why ? 'Supporting evidence' : 'Evidence'}</h3>
                <p className="ids">{chips((report.why ?? report.what_broke).evidence)}</p>
                {report.missing.length > 0 && (
                  // the gaps are the answer when no cause is, so they start open then
                  <details key={report.name} open={report.verdict === 'insufficient_evidence'}>
                    <summary>Still unknown ({report.missing.length})</summary>
                    <ul>{report.missing.map((m) => <li key={m}>{plain(m)}</li>)}</ul>
                  </details>
                )}
                <p className="small">
                  Summary written by the {report.summary_source}.
                  {report.model_note && ` The model's text was not used: ${report.model_note}.`}
                </p>
              </section>

              <section className="card fix">
                <h2>{report.why ? 'Proposed fix' : 'Proposed next step'} <span className="badge">NOT APPLIED</span></h2>
                <p>{plain(report.change)}</p>
                {report.risk && report.risk !== 'not rated' && <p className="small">Risk: {report.risk}</p>}
                {report.numbers && (
                  <dl className="numbers">
                    <div><dt>{report.numbers.metric} now</dt><dd className="bad">{say(report.numbers.now)}</dd></div>
                    <div><dt>with the change undone</dt><dd className="ok">{say(report.numbers.reverted)}</dd></div>
                    <div><dt>expected</dt><dd>{report.numbers.range.map(say).join(' to ')}</dd></div>
                  </dl>
                )}
                {report.numbers && <p className="small">From a replay on sample data. It does not show the fix is safe.</p>}
              </section>
            </div>

              {state.demo ? (
                <section className="card decision">
                  <h2>Human decision</h2>
                  <p>A person approves, rejects or sends this back for another round. Nothing is ever applied.</p>
                  <p className="small">This demo copy cannot record a decision.</p>
                </section>
              ) : (
                <Decision key={report.name + report.sha} report={report} by={by} setBy={setBy} busy={busy} act={act}
                          model={model} answered={mine.some((r) => r.round > report.round)} />
              )}

            {report.steps.length > 0 && (
              <details className="card" key={`steps-${report.name}`}>
                <summary>How it reached this: {report.steps.length} steps</summary>
                <ol className="steps">
                  {report.steps.map((s, i) => (
                    <li key={i}>
                      <strong>{s.step}</strong> <span className="small">{work(s.tools)}, {s.seconds} s</span>
                      {s.opened.map((h) => <p key={`o${h.id}`}>Opened: {plain(h.about)}</p>)}
                      {s.closed.map((h) => <p key={`c${h.id}`}><code>{h.id}</code> {h.outcome}: {plain(h.reason)}</p>)}
                    </li>
                  ))}
                </ol>
              </details>
            )}

            <details className="card" ref={full} key={`full-${report.name}`}>
              <summary>Full report: timeline, every evidence record and the replay</summary>
              <iframe ref={frame} title="Full report" key={report.name + report.sha + report.status}
                      src={`reports/${report.name}.html`} />
            </details>
          </>
        )}
      </main>
    </div>
  )
}

function Decision({ report, by, setBy, busy, act, model, answered }) {
  const [reason, setReason] = useState('')
  const [question, setQuestion] = useState('')
  const send = (word) =>
    act('Recording', '/api/decide', { report: report.name, word, by, reason, question, sha: report.sha })
  const ready = !busy && by.trim() && reason.trim()

  return (
    <section className="card decision">
      <h2>Human decision</h2>
      <p className="small">Recorded only. Nothing is executed or applied.</p>

      {report.decision ? (
        <>
          <p className="recorded">{report.status}: recorded, nothing applied.</p>
          {report.decision === 'investigate' && report.round < 3 && !answered && (
            <button className="primary" disabled={!!busy}
                    onClick={() => act('Running the next round', '/api/again', { report: report.name, model })}>
              Run round {report.round + 1}
            </button>
          )}
        </>
      ) : (
        <>
          <label>Your name<input value={by} onChange={(e) => setBy(e.target.value)} /></label>
          <label>Reason<textarea rows="2" value={reason} onChange={(e) => setReason(e.target.value)} /></label>
          {report.verdict !== 'root_cause_found' && (
            <p className="small">Approve will be refused: there is no root cause to approve.</p>
          )}
          <div className="row">
            <button className="approve" disabled={!ready} onClick={() => send('approve')}>Approve (record only)</button>
            <button className="reject" disabled={!ready} onClick={() => send('reject')}>Reject</button>
          </div>
          {report.round < 3 && (
            <>
              <label>Question for another round
                <input value={question} onChange={(e) => setQuestion(e.target.value)} />
              </label>
              <button disabled={!ready || !question.trim()} onClick={() => send('investigate')}>Send back</button>
            </>
          )}
        </>
      )}
      {report.escalation && <p className="recorded">{report.escalation}</p>}
      <p className="small">Your decision applies to this exact version of the report ({report.sha.slice(0, 8)}).</p>
    </section>
  )
}
