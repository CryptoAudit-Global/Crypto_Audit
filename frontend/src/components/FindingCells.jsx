import { RULE_NAMES, humanize } from '../utils/format';

export function FindingIssue({ finding }) {
  return (
    <>
      <strong className="issue-name">{RULE_NAMES[finding.rule_id] || humanize(finding.category)}</strong>
      <span className="clamp-2" title={finding.explanation}>{finding.explanation}</span>
    </>
  );
}

export function FindingLocation({ finding }) {
  const split = finding.file.lastIndexOf('/') + 1;
  return (
    <span className="finding-path mono" title={finding.file}>
      <span className="finding-directory clamp-2">{finding.file.slice(0, split)}</span>
      <span>{finding.file.slice(split)}:{finding.line}</span>
    </span>
  );
}
