import { useEffect, useRef, useState } from 'react'

const SOURCES = ['logs', 'runs', 'changes', 'lineage']
const VERDICT = { root_cause_found: 'Root cause found', insufficient_evidence: 'Insufficient evidence',
                  false_alarm: 'False alarm' }
// a shape beside each verdict, so it does not rest on colour alone
const ICON = { root_cause_found: '●', insufficient_evidence: '?', false_alarm: '✓', none: '○' }
const folderOf = (report) => report.input_folder.split(/[\\/]/).pop()
const severity = ({ lowest, highest }) =>
  lowest === highest ? lowest : lowest === 'unassessed' ? `unassessed, could be ${highest}` : `${lowest} to ${highest}`

// one column per step downstream, with a line from each box to the one that feeds it
function Graph({ nodes, found, blind }) {
  const word = { origin: found ? 'fault starts here' : 'start, cause not confirmed',
                 observed: 'failure seen', possible: 'may be affected' }
  const rows = {}
  const at = {}
  for (const n of nodes) {
    rows[n.depth] = (rows[n.depth] ?? 0) + 1
    at[n.name] = { x: 2 + (n.depth * 220), y: 2 + (rows[n.depth] - 1) * 62 }
  }
  const width = Object.keys(rows).length * 220 - 36
  const height = Math.max(...Object.values(rows)) * 62 - 8
  return (
    <section className="card graph">
      <h2>What it affects</h2>
      <div>
        {/* shrinks to fit, but only to three quarters; a longer chain scrolls so the names stay readable */}
        <svg viewBox={`0 0 ${width} ${height}`} style={{ width: '100%', maxWidth: width, minWidth: width * 0.75 }}>
          <marker id="arrow" viewBox="0 0 8 8" refX="8" refY="4" markerWidth="6" markerHeight="6" orient="auto">
            <path d="M0 0L8 4L0 8z" />
          </marker>
          {nodes.slice(1).map((n) => (
            <path key={n.name} markerEnd="url(#arrow)" d={`M ${at[n.parent].x + 180} ${at[n.parent].y + 25} L ${at[n.name].x} ${at[n.name].y + 25}`} />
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
      {blind ? <p className="small">Lineage was not available, so what depends on it is unknown.</p>
        : nodes.length === 1 && <p className="small">Nothing depends on it downstream.</p>}
    </section>
  )
}

export default function App() {
  const [state, setState] = useState(null)
  const [incident, setIncident] = useState(null)
  const [picked, setPicked] = useState(null)
  const [model, setModel] = useState(false)
  const [hide, setHide] = useState('')
  const [busy, setBusy] = useState('')
  const [notice, setNotice] = useState(null)
  const [by, setBy] = useState('')
  const frame = useRef(null)

  async function refresh() {
    const answer = await fetch('/api/state')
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

  const current = incident ?? state.incidents[0]
  const reportsOf = (name) => state.reports.filter((r) => r.input_folder.startsWith('incidents') && folderOf(r) === name)
  const latest = (list) => list.reduce((best, r) => (!best || r.round > best.round ? r : best), null)
  const mine = reportsOf(current)
  const report = mine.find((r) => r.name === picked) ?? latest(mine)

  function choose(name) {
    setIncident(name)
    setPicked(null)
    setNotice(null)
  }

  function showEvidence(id) {
    const target = report.anchors[id]
    if (!target || !frame.current) return
    frame.current.contentWindow.location.hash = ''
    frame.current.contentWindow.location.hash = target
    frame.current.scrollIntoView({ behavior: 'smooth' })
  }

  const chips = (ids) => ids.map((id) => (
    <button key={id} className="chip" onClick={() => showEvidence(id)} disabled={!report.anchors[id]}>{id}</button>
  ))

  return (
    <div className="page">
      <header>
        <h1>Incident investigator</h1>
        <p>Read-only. Nothing is written to the platform and no fix is applied.</p>
      </header>

      <nav aria-label="Incidents">
        <h2>Incidents <span className="count">{state.incidents.length}</span></h2>
        {state.incidents.map((name) => {
          const last = latest(reportsOf(name))
          return (
            <button key={name} className={name === current ? 'item active' : 'item'} onClick={() => choose(name)}>
              <span>{name}</span>
              <small className={`dot ${last?.verdict ?? 'none'}`}>
                <span aria-hidden="true">{ICON[last?.verdict ?? 'none']} </span>
                {last ? VERDICT[last.verdict] : 'not investigated'}
              </small>
            </button>
          )
        })}
      </nav>

      <main>
        <section className="bar">
          <strong>{current}</strong>
          {report && (
            <a className="button" href={`/reports/${report.name}.html`} download={`${report.name}.html`}>
              Download report
            </a>
          )}
          <button className="primary" disabled={!!busy}
                  onClick={() => act('Investigating', '/api/run', { incident: current, model, hide })}>
            Investigate
          </button>
          <div className="options">
            <label>
              <input type="checkbox" checked={model} onChange={(e) => setModel(e.target.checked)} />
              {state.groq ? 'Groq words the summary (records leave this machine)' : 'Local model words the summary'}
            </label>
            <label>
              Hide evidence
              <select value={hide} onChange={(e) => setHide(e.target.value)}>
                <option value="">nothing</option>
                {SOURCES.map((s) => <option key={s} value={s}>{s}</option>)}
              </select>
            </label>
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
              <p className="what">
                <code>{report.alert.component}</code>: {report.alert.text}
              </p>
              {report.unavailable.length > 0 && (
                <p className="gap">Investigated without complete evidence. Missing: {report.unavailable.join(', ')}.</p>
              )}
              <dl>
                <div><dt>Confidence</dt><dd>{report.confidence}</dd><small>set by code rules, not the model</small></div>
                <div><dt>Severity</dt><dd>{severity(report.severity)}</dd></div>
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
                     blind={report.unavailable.includes('lineage')} />
            )}

            <div className="columns">
              <section className="card">
                <h2>{report.why ? 'Likely cause' : 'What the evidence shows'}</h2>
                <p>{report.why ? report.why.claim : report.summary}</p>
                {report.explanation && <p>{report.explanation}</p>}
                <h3>{report.why ? 'Supporting evidence' : 'Evidence'}</h3>
                <p className="ids">{chips((report.why ?? report.what_broke).evidence)}</p>
                <div className="change">
                  <h3>Proposed change <span className="badge">NOT APPLIED</span></h3>
                  <p>{report.change}</p>
                </div>
                {report.missing.length > 0 && (
                  <details>
                    <summary>Still unknown ({report.missing.length})</summary>
                    <ul>{report.missing.map((m) => <li key={m}>{m}</li>)}</ul>
                  </details>
                )}
                <p className="small">
                  Summary written by the {report.summary_source}.
                  {report.model_note && ` The model's text was not used: ${report.model_note}.`}
                  {' '}Replay runs on sample data and does not show that a fix is safe.
                </p>
              </section>

              <Decision key={report.name + report.sha} report={report} by={by} setBy={setBy} busy={busy} act={act}
                        model={model} answered={mine.some((r) => r.round > report.round)} />
            </div>

            <h2>Full report: timeline, evidence, change and impact</h2>
            <iframe ref={frame} title="Full report" key={report.name + report.sha + report.status}
                    src={`/reports/${report.name}.html`} />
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
      <p className="small">Bound to report SHA-256 {report.sha.slice(0, 12)}…</p>
    </section>
  )
}
