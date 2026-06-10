/* CodeAlpha IDS Dashboard - frontend */
const COLORS = ['#f59e0b','#10b981','#3b82f6','#ef4444','#8b5cf6','#ec4899','#14b8a6','#f97316','#84cc16','#06b6d4'];
let sigChart, ipChart, protoChart, hourChart;

function makeBar(id, label) {
  const ctx = document.getElementById(id).getContext('2d');
  return new Chart(ctx, {
    type: 'bar',
    data: { labels: [], datasets: [{ label, data: [], backgroundColor: COLORS }] },
    options: { responsive: true, plugins: { legend: { display: false } } }
  });
}
function makeDoughnut(id, label) {
  const ctx = document.getElementById(id).getContext('2d');
  return new Chart(ctx, {
    type: 'doughnut',
    data: { labels: [], datasets: [{ label, data: [], backgroundColor: COLORS }] }
  });
}
function makeLine(id, label) {
  const ctx = document.getElementById(id).getContext('2d');
  return new Chart(ctx, {
    type: 'line',
    data: { labels: [], datasets: [{ label, data: [], borderColor: '#f59e0b', backgroundColor: 'rgba(245,158,11,0.15)', fill: true, tension: 0.3 }] },
    options: { responsive: true }
  });
}

function refreshCharts(stats) {
  const sig = stats.by_signature || [];
  sigChart.data.labels   = sig.map(x => x[0].slice(0, 40));
  sigChart.data.datasets[0].data = sig.map(x => x[1]);
  sigChart.update();

  const ips = stats.by_src || [];
  ipChart.data.labels   = ips.map(x => x[0]);
  ipChart.data.datasets[0].data = ips.map(x => x[1]);
  ipChart.update();

  const proto = Object.entries(stats.by_proto || {});
  protoChart.data.labels   = proto.map(x => x[0]);
  protoChart.data.datasets[0].data = proto.map(x => x[1]);
  protoChart.update();

  const hours = Object.entries(stats.by_hour || {});
  hourChart.data.labels   = hours.map(x => x[0]);
  hourChart.data.datasets[0].data = hours.map(x => x[1]);
  hourChart.update();

  document.getElementById('kpiTotal').textContent = stats.total || 0;
  document.getElementById('kpiSrc').textContent   = (stats.by_src || []).length;
  document.getElementById('kpiTopIp').textContent  = (ips[0] && ips[0][0]) || '-';
  document.getElementById('kpiTopSig').textContent = (sig[0] && sig[0][0]) || '-';
}

function refreshTable(alerts) {
  const tbody = document.querySelector('#alertTable tbody');
  tbody.innerHTML = alerts.slice().reverse().map(a => `
    <tr>
      <td>${a.ts}</td>
      <td>${a.sid}</td>
      <td>${a.msg}</td>
      <td>${a.proto}</td>
      <td>${a.src}</td>
      <td>${a.dst}</td>
    </tr>
  `).join('');
}

async function poll() {
  try {
    const [stats, alerts] = await Promise.all([
      fetch('/api/stats').then(r => r.json()),
      fetch('/api/alerts').then(r => r.json())
    ]);
    refreshCharts(stats);
    refreshTable(alerts);
  } catch (e) {
    console.error('poll failed', e);
  }
}

document.addEventListener('DOMContentLoaded', () => {
  sigChart    = makeBar('sigChart',    'Alerts');
  ipChart     = makeBar('ipChart',     'Alerts');
  protoChart  = makeDoughnut('protoChart', 'Protocols');
  hourChart   = makeLine('hourChart',  'Alerts / hour');
  poll();
  setInterval(poll, 5000);
});
