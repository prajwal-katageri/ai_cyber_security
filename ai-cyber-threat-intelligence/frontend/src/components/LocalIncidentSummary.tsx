import {useState} from 'react';
import {BrainCircuit} from 'lucide-react';
import {api,errorMessage} from '../api/client';

type Summary = {
  summary:string;
  why_flagged:string;
  evidence:{event_id:number;reason:string}[];
  recommended_steps:string[];
  limitations:string;
  model:string;
  events_included:number;
};

export function LocalIncidentSummary({incidentId,role}:{incidentId:number;role:string}) {
  const [summary,setSummary]=useState<Summary|null>(null);
  const [busy,setBusy]=useState(false);
  const [error,setError]=useState('');

  async function generate() {
    setBusy(true);
    setError('');
    setSummary(null);
    try {
      const response=await api.post(`/incidents/${incidentId}/ai-summary`);
      setSummary(response.data);
    } catch (requestError) {
      setError(errorMessage(requestError));
    } finally {
      setBusy(false);
    }
  }

  return <>
    <p className="muted small-note">Incident evidence is analyzed by the configured Ollama model on this machine. Review its output before acting.</p>
    {role!=='viewer'&&<button className="btn secondary full" onClick={generate} disabled={busy}>
      <BrainCircuit size={14}/>{busy?'Analyzing with Ollama…':'Generate with local Ollama'}
    </button>}
    {error&&<div className="error-box" role="alert">{error}</div>}
    {summary&&<div className="evidence-card" aria-live="polite">
      <b>Incident summary</b>
      <p>{summary.summary}</p>
      <b>Why it was flagged</b>
      <p>{summary.why_flagged}</p>
      {summary.evidence.length>0&&<>
        <b>Evidence references</b>
        {summary.evidence.map(item=><p key={`${item.event_id}-${item.reason}`}>Event {item.event_id}: {item.reason}</p>)}
      </>}
      <b>Suggested analyst review</b>
      <ul>{summary.recommended_steps.map((step,index)=><li key={index}>{step}</li>)}</ul>
      <p className="muted">{summary.limitations}</p>
      <small>Model: {summary.model} · Events included: {summary.events_included}</small>
    </div>}
  </>;
}
