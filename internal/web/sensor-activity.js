// Both dashboards render the same timestamped observation; the server owns
// the comparison and no client-side code maps counts to incident severity.
function renderSensorActivity(activity) {
  if (!activity) return;
  const panel = document.getElementById('sensor-activity');
  if (!panel || panel.dataset.sample === activity.window_end) return;
  panel.dataset.sample = activity.window_end;
  const numbers = new Intl.NumberFormat();
  const ratio = new Intl.NumberFormat(undefined, { maximumFractionDigits: 2 });
  const cowrie = activity.cowrie;
  document.getElementById('sensor-connected').textContent = numbers.format(cowrie.connected);
  const baseline = activity.baseline;
  document.getElementById('sensor-baseline').textContent = !baseline
    ? 'Local baseline unavailable'
    : baseline.connected_ratio == null
      ? 'Not enough history (' + baseline.observed_days + ' of ' + baseline.expected_days + ' days observed; need ' + baseline.minimum_days + ')'
      : ratio.format(baseline.connected_ratio) + '× local median (' + numbers.format(baseline.median_connected) +
        ' sessions; ' + baseline.observed_days + ' of ' + baseline.expected_days + ' past UTC days observed)';
  if (baseline) {
    document.getElementById('sensor-baseline').title = baseline.start + ' to ' + baseline.end + ' (exclusive)';
  } else {
    document.getElementById('sensor-baseline').removeAttribute('title');
  }
  for (const field of ['accepted', 'commands', 'upload', 'download', 'tunnel']) {
    document.getElementById('sensor-' + field).textContent = numbers.format(cowrie[field]);
  }
  document.getElementById('sensor-journal').textContent = numbers.format(activity.journal_accepted);
  const sample = document.getElementById('sensor-as-of');
  sample.dateTime = activity.window_end;
  sample.textContent = new Date(activity.window_end).toLocaleTimeString();
}
