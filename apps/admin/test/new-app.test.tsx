import assert from 'node:assert/strict';
import test from 'node:test';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import NewAppForm, { newAppSubmission } from '../src/components/NewAppForm';

const details = { name: 'Team documents', description: '', kind: 'web' as const };
const instructions = 'Limit invoice approvals to our internal finance team.';
function form(request?: string, budgetUsd?: number, defaultLimitUsd?: number) {
  return renderToStaticMarkup(createElement(NewAppForm, { request, budgetUsd, defaultLimitUsd, busy: false, onClose() {}, onCreate: async () => {} }));
}

test('chat instructions appear only in the first request field and the directory starts blank', () => {
  const html = form(instructions);
  const fields = [...html.matchAll(/<textarea([^>]*)>(.*?)<\/textarea>/gs)];
  assert.equal(fields.length, 2);
  assert.match(fields[0]![1]!, /first-request-label/);
  assert.equal(fields[0]![2], instructions);
  assert.match(fields[1]![1]!, /app-directory-label/);
  assert.equal(fields[1]![2], '');
  assert.match(html, /Public apps appear in the directory by default/);
  assert.match(html, /description only after the owner approves it in Access/);
  assert.match(html, /configured AI service receives these instructions/);
  assert.match(html, /passwords and API keys only in Connections/);
  assert.match(html, /Create &amp; start request/);
});

test('app metadata and edited instructions are separate even for long requests', () => {
  const edited = instructions.repeat(110);
  const submission = newAppSubmission({ ...details, description: '  Shared documents  ' }, { request: '  ' + edited + '  ', budgetUsd: 1.25 });
  assert.deepEqual(submission.application, { ...details, description: 'Shared documents' });
  assert.deepEqual(submission.firstRequest, { request: edited, budgetUsd: 1.25 });
  assert.deepEqual(newAppSubmission(details, { request: instructions }).application, details);
});

test('a sidebar workspace has no implicit AI request or spending', () => {
  const html = form(undefined, undefined, 7);
  assert.match(html, /creates an empty workspace/);
  assert.match(html, /Conversation/);
  assert.doesNotMatch(html, /first-request-label|start request|\$7\.00/);
  assert.deepEqual(newAppSubmission(details), { application: details });
});

test('the first request shows its own cap before the default and avoids guessing an unknown amount', () => {
  assert.match(form(instructions, 1.25, 7), /\$1\.25/);
  assert.doesNotMatch(form(instructions, 1.25, 7), /\$7\.00/);
  assert.match(form(instructions, undefined, 7), /\$7\.00/);
  assert.match(form(instructions, undefined, 0.001), /\$0\.001/);
  assert.match(form(instructions), /workspace spending limit applies/);
  for (const budgetUsd of [0, -1, NaN, Infinity]) assert.throws(() => newAppSubmission(details, { request: instructions, budgetUsd }), /positive request budget/);
});

test('the server field limits are checked before creating anything', () => {
  for (const name of ['  ', 'a'.repeat(121)]) assert.throws(() => newAppSubmission({ ...details, name }), /application name/);
  assert.throws(() => newAppSubmission({ ...details, description: 'a'.repeat(5001) }), /directory description/);
  for (const request of ['    ', ' 1234 ', 'a'.repeat(50001)]) assert.throws(() => newAppSubmission(details, { request }), /characters/);
  const full = { name: 'a'.repeat(120), description: 'a'.repeat(5000), kind: 'api' as const };
  for (const request of ['12345', 'a'.repeat(50000)]) {
    assert.deepEqual(newAppSubmission(full, { request }), { application: full, firstRequest: { request } });
  }
});
