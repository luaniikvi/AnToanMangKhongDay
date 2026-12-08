// Runs before styles to apply a saved local preference without a theme flash.
try { const theme = localStorage.getItem('wifi-sentinel-theme'); if (theme === 'light' || theme === 'dark') document.documentElement.dataset.theme = theme; if (localStorage.getItem('wifi-sentinel-nav') === 'collapsed') document.documentElement.classList.add('nav-compact'); } catch { /* Storage is optional. */ }
