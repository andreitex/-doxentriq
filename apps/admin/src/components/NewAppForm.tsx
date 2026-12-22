import { useState } from 'react';
import { ArrowRight, MessageSquare } from 'lucide-react';
import type { AppRecord } from '../types';
import { ErrorBanner, money } from './ui';

type AppDetails = Pick<AppRecord, 'name' | 'description' | 'kind'>;
type FirstRequest = { request: string; budgetUsd?: number };
export type NewAppSubmission = { application: AppDetails; firstRequest?: FirstRequest };

// Keep the app's potentially public directory fields separate from the job body.
export function newAppSubmission(details: AppDetails, first?: FirstRequest): NewAppSubmission {
  const application = { name: details.name.trim(), kind: details.kind, description: details.description.trim() };
  if (!application.name || application.name.length > 120) throw new Error('Use an application name between 1 and 120 characters.');
  if (application.description.length > 5000) throw new Error('Shorten the directory description to 5,000 characters or fewer.');
  if (!first) return { application };
  const request = first.request.trim();
  if (request.length < 5) throw new Error('Describe the first task in at least 5 characters.');
  if (request.length > 50000) throw new Error('Shorten your first request to 50,000 characters or fewer.');
  const { budgetUsd } = first;
  if (budgetUsd !== undefined && (!Number.isFinite(budgetUsd) || budgetUsd <= 0)) throw new Error('Enter a positive request budget in Conversation.');
  return { application, firstRequest: budgetUsd === undefined ? { request } : { request, budgetUsd } };
}

export default function NewAppForm({ request, budgetUsd, defaultLimitUsd, busy, error, onCreate, onClose }: {
  request?: string; budgetUsd?: number; defaultLimitUsd?: number; busy: boolean; error?: string;
  onCreate: (submission: NewAppSubmission) => Promise<void>; onClose: () => void;
}) {
  const [name, setName] = useState('');
  const [kind, setKind] = useState<AppRecord['kind']>('web');
  const [description, setDescription] = useState('');
  const [instructions, setInstructions] = useState(request ?? '');
  const [problem, setProblem] = useState<string>();
  const starting = request !== undefined;
  const limit = budgetUsd ?? defaultLimitUsd;
  const limitLabel = limit === undefined ? undefined : Number(limit.toFixed(2)) === limit ? money(limit) : `$${limit}`;
  const message = problem ?? error;
  return <form className="form-stack" onChange={() => setProblem(undefined)} onSubmit={event => {
    event.preventDefault();
    if (busy) return;
    try {
      const submission = newAppSubmission({ name, description, kind }, starting ? { request: instructions, budgetUsd: limit } : undefined);
      setProblem(undefined);
      void onCreate(submission);
    } catch (failure) {
      setProblem(failure instanceof Error ? failure.message : 'Check the application details and try again.');
    }
  }}>
    <div className="form-columns">
      <label>Application name<input data-autofocus placeholder="e.g. Team documents" value={name} onChange={event => setName(event.target.value)} required maxLength={120} disabled={busy} /></label>
      <label>Application type
        <select value={kind} onChange={event => setKind(event.target.value as AppRecord['kind'])} disabled={busy}>
          <option value="web">Website or browser app</option>
          <option value="api">API for other software to connect to</option>
          <option value="worker">Background tasks without a page</option>
          <option value="mcp">MCP server for AI tools</option>
        </select>
      </label>
    </div>
    {starting && <label><span id="first-request-label">First request</span>
      <textarea value={instructions} onChange={event => setInstructions(event.target.value)} rows={4} required aria-labelledby="first-request-label" aria-describedby="first-request-help" disabled={busy} />
      <span className="field-hint" id="first-request-help">Your configured AI service receives these instructions. Enter passwords and API keys only in Connections.</span>
    </label>}
    <label><span id="app-directory-label">{kind === 'worker' ? 'Workspace description' : 'Directory description'} (optional)</span>
      <textarea placeholder="e.g. Find and organize team documents" value={description} onChange={event => setDescription(event.target.value)} rows={2} maxLength={5000} aria-labelledby="app-directory-label" aria-describedby="app-directory-help" disabled={busy} />
      <span className="field-hint" id="app-directory-help">{kind === 'worker' ? 'Background tasks have no apps page listing.' : 'Public apps appear in the directory by default. Visitors see the name immediately and this description only after the owner approves it in Access.'}</span>
    </label>
    <div className="info-strip"><MessageSquare size={18} /><p>{starting
      ? <>The first request starts after creation. {limitLabel === undefined ? 'Your workspace spending limit applies.' : <>Its spending limit is <strong>{limitLabel}</strong>.</>} You decide when to publish.</>
      : 'This creates an empty workspace. Describe your first task in Conversation when you are ready to start.'}</p></div>
    {message && <ErrorBanner message={message} />}
    <div className="modal-actions">
      <button className="button button-secondary" type="button" onClick={onClose} disabled={busy}>Cancel</button>
      <button className="button button-primary" type="submit" disabled={busy || !name.trim()}>{busy ? 'Creating…' : starting ? 'Create & start request' : 'Create application'}<ArrowRight size={16} /></button>
    </div>
  </form>;
}
