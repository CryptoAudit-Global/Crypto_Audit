import { useMemo } from 'react';
import { GitCompareArrows } from 'lucide-react';
import { parseDiff } from '../../utils/diff';
import { highlight } from '../../utils/highlight';
import { CodeTokens } from './CodeViewer';

/** Unified diff with old/new line numbers and syntax-highlighted lines. */
function DiffViewer({ diff, path, hasCandidate, title = 'Unified diff' }) {
  const rows = useMemo(() => parseDiff(diff || ''), [diff]);

  return (
    <figure className="code-viewer">
      <figcaption className="code-header">
        <div className="code-file">
          <GitCompareArrows size={14} aria-hidden="true" />
          <span className="code-title">{title}</span>
          {path ? <span className="code-path mono">{path}</span> : null}
        </div>
      </figcaption>
      {rows.length ? (
        <div className="code-body is-diff" role="region" tabIndex={0} aria-label="Unified diff">
          {rows.map((row, index) =>
            row.type === 'hunk' ? (
              <div key={index} className="code-row diff-hunk">
                <span className="code-ln" aria-hidden="true" />
                <span className="code-ln" aria-hidden="true" />
                <code className="code-text">{row.text}</code>
              </div>
            ) : (
              <div key={index} className={`code-row ${row.type === 'context' ? '' : `mark-${row.type}`}`}>
                <span className="code-ln" aria-hidden="true">
                  {row.old ?? ''}
                </span>
                <span className="code-ln" aria-hidden="true">
                  {row.new ?? ''}
                </span>
                <span className="code-sign" aria-hidden="true">
                  {row.type === 'added' ? '+' : row.type === 'removed' ? '−' : ''}
                </span>
                <code className="code-text">
                  {row.type !== 'context' ? <span className="visually-hidden">{row.type === 'added' ? 'added: ' : 'removed: '}</span> : null}
                  <CodeTokens tokens={highlight(row.text)[0]} />
                  {row.text ? null : ' '}
                </code>
              </div>
            ),
          )}
        </div>
      ) : (
        <p className="code-empty">{hasCandidate ? 'No textual change.' : 'No candidate was produced. There is no diff to display.'}</p>
      )}
    </figure>
  );
}

export default DiffViewer;
