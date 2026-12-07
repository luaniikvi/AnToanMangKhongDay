import {COLORS, CLASS_NAMES} from './ui.js';
export class Charts {
  constructor() { this.items = new Map(); }
  create(canvas, type, data, options = {}) {
    this.items.get(canvas)?.destroy();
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
    this.items.set(canvas, chart); return true;
  }
  destroy() { for (const chart of this.items.values()) chart.destroy(); this.items.clear(); }
}
export function distributionData(counts) {
  const keys = Object.keys(CLASS_NAMES);
  if (keys.some(key => !Number.isSafeInteger(counts[key]) || counts[key] < 0)) throw new Error('Thống kê phân loại không hợp lệ.');
  return {labels: keys.map(key => CLASS_NAMES[key]), datasets: [{data: keys.map(key => counts[key]), backgroundColor: keys.map(key => COLORS[key]), hoverOffset: 3}]};
}
