import { useState } from 'react';
import { FileJson, Upload, Download } from 'lucide-react';
import { Form, Field, Btn } from './ui';
import * as S from './store';
import { MAX_BYTES, parseTrace, type Report } from './trace';
import example from './trace-example.json';

// Trace snapshots are separate from the editable library and its all-project export.
type Batch = { key: string; name: string; reports: Report[]; selected: number };
const cache = new Map<string, Batch | null>();
function slot() {
  const stack = S.stack();
  return (
    'witness.trace.v1.' +
    JSON.stringify([
      S.loc.project,
      stack.id,
      ...(S.loc.as ? [S.loc.as] : []),
      stack.mounts.map((m) => [S.key(m), m.access]),
    ])
  );
}
export function traceBatch() {
  const k = slot();
  if (!cache.has(k)) {
    try {
      const data = sessionStorage.getItem(k);
      if (data) {
        const b = JSON.parse(data);
        if (Array.isArray(b.reports) && b.reports.length) cache.set(k, b);
      }
    } catch {
      /* Session storage is optional. */
    }
  }
  return cache.get(k);
}
export function setBatch(b: Batch | null) {
  const k = slot();
  cache.set(k, b);
  try {
    sessionStorage.removeItem(k);
    if (b) sessionStorage.setItem(k, JSON.stringify(b));
  } catch {
    S.notify('Trace available until you reload this page.');
  }
  S.go('receipt', innerWidth < 760 && b ? { item: String(b.selected) } : {});
}
export const openTrace = () => S.show(<TraceImport />);
function TraceImport() {
  const [file, choose] = useState<File | null>(null),
    [text, paste] = useState(''),
    [hover, setHover] = useState(false);
  const sample = JSON.stringify(example, null, 2);
  function load(f: File | undefined) {
    if (!f) return;
    choose(f);
    paste('');
  }
  return (
    <Form
      title="Import trace"
      submit="Open trace"
      disabled={!file && !text.trim()}
      onSave={async () => {
        const before = S.modal;
        if (file && file.size > MAX_BYTES) return 'Use a trace smaller than 8 MB.';
        const reports = parseTrace(file ? await file.text() : text);
        if (S.modal === before)
          setBatch({
            key: crypto.randomUUID(),
            name: file?.name || (text === sample ? 'Example trace' : 'Pasted trace'),
            reports,
            selected: 0,
          });
      }}
      extra={
        <Btn
          onClick={() => {
            choose(null);
            paste(sample);
          }}
        >
          Use example
        </Btn>
      }
    >
      <label
        className={'trace-drop' + (hover ? ' hovering' : '')}
        onDragOver={(e) => {
          e.preventDefault();
          setHover(true);
        }}
        onDragLeave={() => setHover(false)}
        onDrop={(e) => {
          e.preventDefault();
          setHover(false);
          load(e.dataTransfer.files[0]);
        }}
      >
        {file ? <FileJson size={20} /> : <Upload size={20} />}
        <strong>{file ? file.name : 'Choose a file or drop it here'}</strong>
        <small>{file ? 'Choose another file' : 'JSON or JSONL · Up to 8 MB'}</small>
        <input
          type="file"
          aria-label="Trace file"
          accept=".json,.jsonl,.ndjson,.log,application/json"
          onChange={(e) => {
            load(e.target.files?.[0]);
            e.target.value = '';
          }}
        />
      </label>
      <Field title="Or paste a trace">
        <textarea
          aria-label="Paste trace"
          className="mono"
          spellCheck={false}
          autoComplete="off"
          rows={4}
          placeholder='{"entries":[…]}'
          value={text}
          onChange={(e) => {
            paste(e.target.value);
            choose(null);
          }}
        />
      </Field>
      <details className="import-format">
        <summary>What should the trace include?</summary>
        <p>
          Each memory needs an ID and a decision. Include token counts and reasons when recorded. Request
          totals alone can’t explain individual choices.
        </p>
        <Btn icon={Download} onClick={() => S.download('witness-recall.json', sample, 'application/json')}>
          Download example
        </Btn>
      </details>
      <small>
        Stays in this tab. Importing won’t change your memories.
        {traceBatch() ? ' This replaces the open trace.' : ''}
      </small>
    </Form>
  );
}
