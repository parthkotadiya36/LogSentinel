// The build prepends five sample snapshots and the model's event types.
// All filtering happens in this tab. No Flask API or database is exposed.
async function api(path, p={}) {
  if (path === 'runs') {
    return {runs: Object.entries(cases).map(([run_id, item]) => ({
      run_id, source_name: item.label
    }))};
  }
  const item = cases[p.run_id];
  if (path === 'stats') {
    const ml = item.comparisons[p.baseline_run_id] || item.stats.ml;
    return {data: {...item.stats, ml}};
  }
  const matches = row => {
    if (path === 'alerts') {
      return (!p.severity || p.severity === row.severity) &&
        (!p.rule_id || p.rule_id === row.rule_id) &&
        (!p.src_ip || p.src_ip.trim() === row.source_ip);
    }
    if (p.event_type && row.event_type !== p.event_type) return false;
    if (p.window_start) {
      const elapsed = Date.parse(row.timestamp+'Z') - Date.parse(p.window_start+'Z');
      if (!types.includes(row.event_type) || elapsed < 0 || elapsed >= 300000 ||
          (row.hostname || 'unknown') !== p.window_host ||
          (row.src_ip || 'local') !== p.window_source) return false;
    }
    const query = (p.search || '').trim().toLowerCase();
    return [row.raw_line, row.username, row.src_ip].some(v => (v || '').toLowerCase().includes(query));
  };
  const start = p.offset || 0;
  return {[path]: item[path].filter(matches).slice(start, start + p.limit)};
}
