// Use the same hunk boundaries and line numbers in both review modes.
export function parseDiff(diff) {
  const rows = [];
  let oldLine = 0;
  let newLine = 0;
  let inHunk = false;
  for (const line of (diff || '').split(/\r?\n/)) {
    const hunk = /^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@(.*)$/.exec(line);
    if (hunk) {
      inHunk = true;
      oldLine = Number(hunk[1]);
      newLine = Number(hunk[2]);
      rows.push({ type: 'hunk', text: line });
    } else if (!inHunk) {
      continue;
    } else if (line.startsWith('-')) {
      rows.push({ type: 'removed', old: oldLine++, text: line.slice(1) });
    } else if (line.startsWith('+')) {
      rows.push({ type: 'added', new: newLine++, text: line.slice(1) });
    } else if (line.startsWith(' ')) {
      rows.push({ type: 'context', old: oldLine++, new: newLine++, text: line.slice(1) });
    }
  }
  return rows;
}

export function changedLines(diff) {
  const removed = new Set();
  const added = new Set();
  for (const row of parseDiff(diff)) {
    if (row.type === 'removed') removed.add(row.old);
    if (row.type === 'added') added.add(row.new);
  }
  return { removed, added };
}
