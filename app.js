// app.js (updated with analytics charts)

(() => {
  const appData = {
    dashboardStats: { urlsScannedToday: 0, threatsDetected: 0, protectionRate: 0 },
    recentScans: []
  };

  const navLinks = document.querySelectorAll('.nav-link');
  const sections = document.querySelectorAll('.section');
  const urlInput = document.getElementById('urlInput');
  const scanBtn = document.getElementById('scanBtn');
  const scanResult = document.getElementById('scanResult');
  const resultStatusEl = document.getElementById('resultStatus');
  const resultUrlEl = document.getElementById('resultUrl');
  const resultDetailsEl = document.getElementById('resultDetails');
  const enhancedUrlInput = document.getElementById('enhancedUrlInput');
  const enhancedScanBtn = document.getElementById('enhancedScanBtn');
  const scanProgress = document.getElementById('scanProgress');
  const progressFill = document.getElementById('progressFill');
  const progressText = document.getElementById('progressText');
  const enhancedResults = document.getElementById('enhancedResults');
  const urlsScannedEl = document.getElementById('urlsScanned');
  const threatsDetectedEl = document.getElementById('threatsDetected');
  const protectionRateEl = document.getElementById('protectionRate');
  const activityFeedEl = document.getElementById('activityFeed');

  document.addEventListener('DOMContentLoaded', () => {
    setupNavigation();
    setupScanner();
    setupEnhancedScanner();
    loadDashboardData();
    loadActivityFeed();
    initCharts();
    updateCharts();
  });

  function setupNavigation() {
    navLinks.forEach(link => {
      link.addEventListener('click', e => {
        e.preventDefault();
        const target = link.getAttribute('data-section');
        switchSection(target);
        navLinks.forEach(n => n.classList.remove('active'));
        link.classList.add('active');
      });
    });
  }

  function switchSection(sectionId) {
    sections.forEach(s => s.classList.remove('active'));
    const target = document.getElementById(sectionId);
    if (target) target.classList.add('active');
  }

  function setupScanner() {
    if (scanBtn) scanBtn.addEventListener('click', performScan);
    if (urlInput) urlInput.addEventListener('keypress', e => {
      if (e.key === 'Enter') performScan();
    });
  }

  async function performScan() {
    const url = (urlInput && urlInput.value || '').trim();
    if (!url) return alert('Please enter a URL to scan.');
    if (!isValidUrl(url)) return alert('Please enter a valid URL.');

    startScanAnimation();

    try {
      const resp = await fetch('/predict', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url })
      });

      const json = await resp.json();
      const label = json.prediction || json.result || '';
      const isPhish = (label || '').toLowerCase().includes('phish');
      const result = {
        status: isPhish ? 'dangerous' : 'safe',
        url: json.url || url,
        threatType: isPhish ? 'Potential Phishing Site' : null,
        riskScore: json.probability ? Math.round(json.probability * 100) : (isPhish ? 90 : 10),
        details: json.details || `Model prediction: ${label}`
      };
      displayScanResult(result);
      updateStats(result);
    } catch {
      const sim = simulateScanResult(url);
      displayScanResult(sim);
      updateStats(sim);
    } finally {
      stopScanAnimation();
    }
  }

  function startScanAnimation() {
    if (!scanBtn) return;
    const btnText = scanBtn.querySelector('.btn-text');
    const btnLoader = scanBtn.querySelector('.btn-loader');
    if (btnText) btnText.classList.add('hidden');
    if (btnLoader) btnLoader.classList.remove('hidden');
    scanBtn.disabled = true;
  }

  function stopScanAnimation() {
    if (!scanBtn) return;
    const btnText = scanBtn.querySelector('.btn-text');
    const btnLoader = scanBtn.querySelector('.btn-loader');
    if (btnText) btnText.classList.remove('hidden');
    if (btnLoader) btnLoader.classList.add('hidden');
    scanBtn.disabled = false;
  }

  function displayScanResult(result) {
    if (!scanResult) return;
    resultStatusEl.className = `result-status ${result.status}`;
    resultStatusEl.textContent = result.status === 'safe' ? '✓ Safe' : '⛔ Dangerous';
    resultUrlEl.textContent = result.url;
    resultDetailsEl.innerHTML = `<div><strong>Risk Score:</strong> ${result.riskScore}%<br>${result.details}</div>`;
    scanResult.classList.remove('hidden');

    appData.recentScans.unshift({
      id: Date.now(),
      url: result.url,
      status: result.status,
      timestamp: new Date().toISOString(),
      threatType: result.threatType || null
    });
    appData.recentScans = appData.recentScans.slice(0, 10);
    loadActivityFeed();
  }

  function setupEnhancedScanner() {
    if (!enhancedScanBtn) return;
    enhancedScanBtn.addEventListener('click', performEnhancedScan);
    if (enhancedUrlInput) enhancedUrlInput.addEventListener('keypress', e => {
      if (e.key === 'Enter') performEnhancedScan();
    });
  }

  function performEnhancedScan() {
    const url = (enhancedUrlInput && enhancedUrlInput.value || '').trim();
    if (!url || !isValidUrl(url)) return alert('Please enter a valid URL.');

    scanProgress.classList.remove('hidden');
    setProgress(10, 'Starting enhanced scan...');

    setTimeout(() => {
      setProgress(100, 'Scan complete');
      const sim = simulateScanResult(url);
      showEnhancedResult(sim);
      updateStats(sim);
      scanProgress.classList.add('hidden');
    }, 1500);
  }

  function setProgress(pct, text) {
    if (progressFill) progressFill.style.width = `${pct}%`;
    if (progressText) progressText.textContent = text;
  }

  function showEnhancedResult(result) {
    enhancedResults.innerHTML = `<div><strong>${result.url}</strong><br>${result.details}</div>`;
    enhancedResults.classList.remove('hidden');

    appData.recentScans.unshift({
      id: Date.now(),
      url: result.url,
      status: result.status,
      timestamp: new Date().toISOString(),
      threatType: result.threatType || null
    });
    appData.recentScans = appData.recentScans.slice(0, 10);
    loadActivityFeed();
  }

  function loadDashboardData() {
    urlsScannedEl.textContent = appData.dashboardStats.urlsScannedToday;
    threatsDetectedEl.textContent = appData.dashboardStats.threatsDetected;
    protectionRateEl.textContent = `${appData.dashboardStats.protectionRate}%`;
  }

  function updateStats(result) {
    appData.dashboardStats.urlsScannedToday++;
    if (result.status === 'dangerous') appData.dashboardStats.threatsDetected++;
    const total = appData.dashboardStats.urlsScannedToday;
    const safeCount = total - appData.dashboardStats.threatsDetected;
    appData.dashboardStats.protectionRate = total > 0 ? ((safeCount / total) * 100).toFixed(1) : 0;
    loadDashboardData();
  }

  function loadActivityFeed() {
    if (!activityFeedEl) return;
    activityFeedEl.innerHTML = appData.recentScans.map(scan => `
      <div class="activity-item">
        <div class="activity-left">
          <div class="activity-status ${scan.status}"></div>
          <div class="activity-info">
            <div class="activity-url">${scan.url}</div>
            ${scan.threatType ? `<div class="activity-threat">${scan.threatType}</div>` : ''}
          </div>
        </div>
        <div class="activity-time">${formatTime(scan.timestamp)}</div>
      </div>
    `).join('');
    updateCharts();
  }

  function formatTime(ts) {
    const d = new Date(ts);
    return d.toLocaleTimeString();
  }

  function isValidUrl(u) {
    try { new URL(u); return true; } catch { return false; }
  }

  function simulateScanResult(url) {
    const isPhish = Math.random() < 0.3;
    return {
      status: isPhish ? 'dangerous' : 'safe',
      url,
      threatType: isPhish ? 'Simulated Phishing' : null,
      riskScore: isPhish ? 90 : 10,
      details: isPhish ? 'Simulated threat detected' : 'URL appears safe.'
    };
  }

  // === Analytics Charts ===
  let activityBarChart, threatPieChart;

  function initCharts() {
    const ctxBar = document.getElementById('activityBarChart');
    const ctxPie = document.getElementById('threatPieChart');
    if (!ctxBar || !ctxPie) return;

    const days = getLast7Days();
    activityBarChart = new Chart(ctxBar, {
      type: 'bar',
      data: {
        labels: days,
        datasets: [
          { label: 'Safe URLs', data: Array(7).fill(0), backgroundColor: 'rgba(34,197,94,0.6)' },
          { label: 'Dangerous URLs', data: Array(7).fill(0), backgroundColor: 'rgba(239,68,68,0.6)' }
        ]
      },
      options: { responsive: true, plugins: { legend: { position: 'bottom' } }, scales: { y: { beginAtZero: true } } }
    });

    threatPieChart = new Chart(ctxPie, {
      type: 'pie',
      data: {
        labels: ['Safe', 'Dangerous'],
        datasets: [{ data: [0, 0], backgroundColor: ['#22c55e', '#ef4444'] }]
      },
      options: { responsive: true, plugins: { legend: { position: 'bottom' } } }
    });
  }

  function updateCharts() {
    if (!activityBarChart || !threatPieChart) return;
    const days = getLast7Days();
    const dayStats = {}; days.forEach(d => dayStats[d] = { safe: 0, danger: 0 });

    appData.recentScans.forEach(scan => {
      const day = new Date(scan.timestamp).toLocaleDateString('en-US', { month: 'short', day: 'numeric' });
      if (dayStats[day]) {
        if (scan.status === 'safe') dayStats[day].safe++;
        else if (scan.status === 'dangerous') dayStats[day].danger++;
      }
    });

    const safeCounts = days.map(d => dayStats[d].safe);
    const dangerCounts = days.map(d => dayStats[d].danger);

    activityBarChart.data.labels = days;
    activityBarChart.data.datasets[0].data = safeCounts;
    activityBarChart.data.datasets[1].data = dangerCounts;
    activityBarChart.update();

    const totalSafe = safeCounts.reduce((a, b) => a + b, 0);
    const totalDanger = dangerCounts.reduce((a, b) => a + b, 0);
    threatPieChart.data.datasets[0].data = [totalSafe, totalDanger];
    threatPieChart.update();
  }

  function getLast7Days() {
    const days = [];
    for (let i = 6; i >= 0; i--) {
      const d = new Date();
      d.setDate(d.getDate() - i);
      days.push(d.toLocaleDateString('en-US', { month: 'short', day: 'numeric' }));
    }
    return days;
  }
})();
