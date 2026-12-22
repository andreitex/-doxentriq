import { useState } from 'react';
import type { AppRecord, Principal } from '../types';
import { api, errorMessage } from '../api';
import { useResource } from '../hooks';
import { visibleDirectoryDescription } from '../portal/catalog';
import { ErrorBanner, Modal } from './ui';

type Visibility = 'default' | 'listed' | 'unlisted';
export type DirectorySettings = {
  revision: number; visibility: Visibility; name: string; description: string; directoryDescription: string;
  slug: string; url: string | null; releaseId: string | null; artifactHash: string | null; canList: boolean;
};
type Review = { settings: DirectorySettings; visibility: Visibility; text: string };

export function directoryRequest({ settings, visibility, text }: Review) {
  // description binds the unchanged app record. Only directoryDescription goes on the card.
  return {
    revision: settings.revision, visibility, name: settings.name, description: settings.description,
    directoryDescription: text, slug: settings.slug, url: settings.url,
    releaseId: settings.releaseId, artifactHash: settings.artifactHash, acknowledgePublicListing: visibility !== 'unlisted'
  };
}

export function DirectoryPreview({ settings, visibility, text }: Review) {
  return <div className="directory-preview">
    <p>{visibility === 'unlisted'
      ? 'This app will stay off the directory. People with the direct link can still open it. Review the saved details below.'
      : visibility === 'default'
        ? 'Visibility stays at the default. Anyone visiting the apps page can see these details while the app is public. Apps that require sign-in stay hidden.'
        : 'Anyone visiting the apps page can see these details, even if the app requires sign-in.'}</p>
    <div className="settings-card">
      <strong>{settings.name}</strong>
      <p>{visibleDirectoryDescription(text)}</p>
      <span>{settings.url}</span>
    </div>
    {!text && <p>The standard message above replaces a blank description.</p>}
    <p>App permissions, the original workspace description and earlier audit records stay unchanged.</p>
  </div>;
}

export function DirectoryEditor({ settings, disabled, onReview }: {
  settings: DirectorySettings; disabled: boolean; onReview: (review: Review) => void;
}) {
  const [draft, setDraft] = useState(settings.directoryDescription);
  const edited = draft !== settings.directoryDescription;
  const proposed = draft.trim();
  return <div className="form-stack">
    {settings.revision === 0 && !!settings.description.trim() && !edited && <div>
      <p>The directory uses a standard message until you approve a description. Older drafts may contain private build instructions.</p>
      <button type="button" className="text-button" disabled={disabled} onClick={() => setDraft(settings.description)}>Load saved draft for editing</button>
    </div>}
    <label>Directory description
      <textarea rows={3} maxLength={5000} value={draft} aria-describedby="directory-edit-help" onChange={event => setDraft(event.target.value)} disabled={disabled} />
    </label>
    <div className="button-row">
      <button type="button" className="text-button" disabled={disabled || !draft} onClick={() => setDraft('')}>Clear description</button>
      <span className="field-hint" id="directory-edit-help">Keep internal details out of this field. A blank description uses a standard message.</span>
    </div>
    {edited ? <div className="button-row">
      <button type="button" className="button button-secondary" disabled={disabled} onClick={() => setDraft(settings.directoryDescription)}>Discard edits</button>
      <button type="button" className="button button-primary" disabled={disabled || proposed === settings.directoryDescription} onClick={() => onReview({ settings, visibility: settings.visibility, text: proposed })}>Review description</button>
    </div> : <div className="button-row">
      {(['listed', 'unlisted'] as const).map(visibility => <button key={visibility} type="button" className="button button-secondary" disabled={disabled} onClick={() => onReview({ settings, visibility, text: settings.directoryDescription })}>{visibility === 'listed' ? 'Review listing' : 'Review hiding'}</button>)}
    </div>}
  </div>;
}

export default function PortalListing({ app, principal }: { app: AppRecord; principal?: Principal }) {
  const resource = useResource<DirectorySettings>(`/apps/${app.id}/portal-listing`);
  const [review, setReview] = useState<Review>();
  const [confirmed, setConfirmed] = useState(false), [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>(), [notice, setNotice] = useState<string>();
  const settings = resource.data;
  const allowed = principal?.localOwner && principal.mfa;
  const ready = allowed && settings?.canList && typeof settings.directoryDescription === 'string' && !resource.loading && !resource.error && !busy;
  const editing = review && review.text !== review.settings.directoryDescription;
  async function save() {
    if (!review || !confirmed || !ready || review.settings !== settings) return;
    setBusy(true); setError(undefined);
    try {
      const body = directoryRequest(review);
      const { listing } = await api<{ listing: { appId: string; revision: number; visibility: Visibility; description: string } }>(`/apps/${app.id}/portal-listing`, { method: 'PUT', body });
      if (listing?.appId !== app.id || listing.revision !== body.revision + 1 || listing.visibility !== body.visibility || listing.description !== body.directoryDescription) {
        throw new Error('Refresh and check the directory. The server did not confirm the change you reviewed.');
      }
      setNotice(editing
        ? 'Directory description saved. The visibility setting stayed the same.'
        : review.visibility === 'listed' ? 'The app will appear in the directory while its published release is verified. Users still sign in when required.' : 'The app is hidden from the directory. Its direct link still works.');
    } catch (value) { setError(errorMessage(value)); }
    finally { setReview(undefined); setBusy(false); resource.refresh(); }
  }
  return <section className="settings-card"><h2>Show in the app directory</h2>
    <p>Listing shows the app’s name, description and link to visitors. Each app still controls sign-in and permissions.</p>
    {(error || resource.error) && <ErrorBanner message={error ?? resource.error!} onRetry={resource.refresh} />}
    {notice && <p role="status">{notice}</p>}
    {settings && <p>Current setting: {settings.visibility === 'listed' ? 'Listed' : settings.visibility === 'unlisted' ? 'Hidden' : 'Default — only public apps are listed'}</p>}
    {!allowed && <p>The platform owner must review directory visibility and description changes.</p>}
    {settings && !settings.canList && <p>Publish an application before listing it here. Background workers have no directory page.</p>}
    {allowed && settings?.canList && (typeof settings.directoryDescription !== 'string'
      ? <p>Ask IT to update the directory service before changing this listing.</p>
      : <DirectoryEditor key={settings.revision} settings={settings} disabled={!ready} onReview={next => {
        setReview(next); setConfirmed(false); setError(undefined); setNotice(undefined);
      }} />)}
    {review && <Modal title={editing ? 'Save this directory description?' : review.visibility === 'listed' ? 'List this application?' : 'Hide this application?'} onClose={() => setReview(undefined)} busy={busy}>
      <div className="form-stack">
        <DirectoryPreview {...review} />
        <label className="checkbox-label"><input type="checkbox" checked={confirmed} onChange={event => setConfirmed(event.target.checked)} disabled={busy} />I reviewed this directory change.</label>
        <div className="modal-actions">
          <button className="button button-secondary" type="button" disabled={busy} onClick={() => setReview(undefined)}>Cancel</button>
          <button className="button button-primary" type="button" disabled={!ready || !confirmed || review.settings !== settings} onClick={() => { void save(); }}>{busy ? 'Saving…' : 'Confirm directory change'}</button>
        </div>
      </div>
    </Modal>}
  </section>;
}
