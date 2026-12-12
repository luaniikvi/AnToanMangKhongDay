import {COLORS, CLASS_NAMES} from './ui.js';
export class Charts {
  constructor() {
    this.items = new Map();
    this.onTheme = () => { for (const chart of this.items.values()) { this.theme(chart); chart.update('none'); } };
    document.addEventListener('sentinel:theme', this.onTheme);
  }
  theme(chart) {
    const css = getComputedStyle(document.documentElement), muted = css.getPropertyValue('--muted').trim(), border = css.getPropertyValue('--border').trim();
    const tooltip = chart.options.plugins.tooltip;
    Object.assign(tooltip, {backgroundColor: css.getPropertyValue('--panel-2').trim(), titleColor: css.getPropertyValue('--text').trim(), bodyColor: muted, borderColor: border});
    for (const axis of Object.values(chart.options.scales || {})) { if (axis.ticks) axis.ticks.color = muted; if (axis.grid && axis.grid.display !== false) axis.grid.color = border; }
    for (const dataset of chart.data.datasets) {
      if (chart.config.type === 'line') { dataset.borderColor = css.getPropertyValue('--cyan').trim(); dataset.backgroundColor = css.getPropertyValue('--cyan-soft').trim(); }
      if (chart.config.type === 'doughnut') dataset.backgroundColor = ['--green','--orange','--purple','--red'].map(token => css.getPropertyValue(token).trim());
    }
  }
  create(canvas, type, data, options = {}) {
    const existing = this.items.get(canvas);
    if (existing && existing.config.type === type) {
      existing.data = data; this.theme(existing); existing.update('none'); return true;
    }
    existing?.destroy();
    if (!window.Chart) return false;
    const css = getComputedStyle(document.documentElement);
    const color = css.getPropertyValue('--faint').trim();
    const border = css.getPropertyValue('--border').trim();
    const chart = new window.Chart(canvas, {type, data, options: {
      responsive: true, maintainAspectRatio: false, animation: false, normalized: true,
      interaction: {intersect: false, mode: 'index'},
      plugins: {legend: {display: false}, tooltip: {backgroundColor: css.getPropertyValue('--panel-2').trim(), titleColor: css.getPropertyValue('--text').trim(), bodyColor: css.getPropertyValue('--muted').trim(), borderColor: border, borderWidth: 1, padding: 12}},
      ...(type === 'doughnut' ? {cutout: '78%', borderWidth: 0, spacing: 4} : {scales: {
        x: {grid: {display: false}, border: {display: false}, ticks: {color, maxTicksLimit: 7, font: {size: 11}}},
        y: {beginAtZero: true, border: {display: false}, grid: {color: border, drawTicks: false}, ticks: {color, precision: 0, maxTicksLimit: 5, padding: 12, font: {size: 11}}},
      }}), ...options}});
    this.theme(chart); chart.update('none'); this.items.set(canvas, chart); return true;
  }
  clear() { for (const chart of this.items.values()) chart.destroy(); this.items.clear(); }
  destroy() { this.clear(); document.removeEventListener('sentinel:theme', this.onTheme); }
}
export function distributionData(counts) {
  const keys = Object.keys(CLASS_NAMES);
  if (keys.some(key => !Number.isSafeInteger(counts[key]) || counts[key] < 0)) throw new Error('Thống kê phân loại không hợp lệ.');
  return {labels: keys.map(key => CLASS_NAMES[key]), datasets: [{data: keys.map(key => counts[key]), backgroundColor: keys.map(key => COLORS[key]), hoverOffset: 3}]};
}

// Signed horizontal bars: one bar per explained feature, coloured by direction.
// Long labels are shortened because Chart.js cannot wrap them in an axis tick.
export function contributionChart(canvas, features, {height = 260} = {}) {
  if (!window.Chart) return false;
  const wrap = canvas.parentElement;
  if (wrap) wrap.style.height = `${Math.max(height, features.length * 30)}px`;
  const css = getComputedStyle(document.documentElement);
  const positive = css.getPropertyValue('--red').trim();
  const negative = css.getPropertyValue('--cyan').trim();
  const short = label => label.length > 34 ? label.slice(0, 33) + '…' : label;
  const existing = window.Chart.getChart(canvas);
  existing?.destroy();
  new window.Chart(canvas, {
    type: 'bar',
    data: {
      labels: features.map(feature => short(feature.label)),
      datasets: [{
        data: features.map(feature => Number(feature.contribution.toFixed(4))),
        backgroundColor: features.map(feature => feature.contribution > 0 ? positive : negative),
        borderRadius: 2, barThickness: 14,
      }],
    },
    options: {
      indexAxis: 'y', responsive: true, maintainAspectRatio: false, animation: false,
      plugins: {
        legend: {display: false},
        tooltip: {
          backgroundColor: css.getPropertyValue('--panel-2').trim(), titleColor: css.getPropertyValue('--text').trim(),
          bodyColor: css.getPropertyValue('--muted').trim(), borderColor: css.getPropertyValue('--border').trim(), borderWidth: 1,
          callbacks: {
            label: context => `${context.parsed.x > 0 ? '+' : ''}${context.parsed.x.toFixed(3)} log-odds`,
            afterLabel: context => features[context.dataIndex].awid_field || '',
          },
        },
      },
      scales: {
        x: {grid: {color: css.getPropertyValue('--border').trim()}, border: {display: false},
            ticks: {color: css.getPropertyValue('--muted').trim(), font: {size: 10}}},
        y: {grid: {display: false}, border: {display: false},
            ticks: {color: css.getPropertyValue('--muted').trim(), font: {size: 11}}},
      },
    },
  });
  return true;
}
