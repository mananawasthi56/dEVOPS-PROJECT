const escapeHTML = value => String(value ?? "").replace(/[&<>"']/g, char => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;"
}[char]));

﻿const canvas = document.getElementById('cpuChart');
const ctx = canvas.getContext('2d');

function drawChart() {
  const rect = canvas.getBoundingClientRect();
  const dpr = window.devicePixelRatio || 1;
  canvas.width = rect.width * dpr;
  canvas.height = rect.height * dpr;
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  const w = rect.width, h = rect.height;
  const values = [24, 31, 27, 38, 34, 46, 41, 52, 43, 49, 58, 54, 62, 51, 45, 57, 48, 42, 50, 38, 44, 36, 40, 32];
  const pad = {left: 25, right: 8, top: 10, bottom: 8};
  const cw = w - pad.left - pad.right, ch = h - pad.top - pad.bottom;
  ctx.clearRect(0, 0, w, h);
  ctx.font = '9px DM Sans';
  ctx.fillStyle = '#a2aaba';
  ctx.textAlign = 'right';
  [0, 25, 50, 75, 100].forEach(v => {
    const y = pad.top + ch - (v / 100) * ch;
    ctx.strokeStyle = '#edf0f5';
    ctx.setLineDash([]);
    ctx.beginPath(); ctx.moveTo(pad.left, y); ctx.lineTo(w - pad.right, y); ctx.stroke();
    ctx.fillText(v + '%', pad.left - 7, y + 3);
  });
  const thresholdY = pad.top + ch - .7 * ch;
  ctx.strokeStyle = '#e8b56e'; ctx.setLineDash([4, 4]);
  ctx.beginPath(); ctx.moveTo(pad.left, thresholdY); ctx.lineTo(w - pad.right, thresholdY); ctx.stroke();
  ctx.setLineDash([]);
  const points = values.map((v, i) => ({
    x: pad.left + (i / (values.length - 1)) * cw,
    y: pad.top + ch - (v / 100) * ch
  }));
  const gradient = ctx.createLinearGradient(0, pad.top, 0, h);
  gradient.addColorStop(0, 'rgba(100,112,232,.22)');
  gradient.addColorStop(1, 'rgba(100,112,232,0)');
  ctx.beginPath(); ctx.moveTo(points[0].x, pad.top + ch);
  points.forEach(p => ctx.lineTo(p.x, p.y));
  ctx.lineTo(points[points.length - 1].x, pad.top + ch); ctx.closePath();
  ctx.fillStyle = gradient; ctx.fill();
  ctx.beginPath(); points.forEach((p, i) => i ? ctx.lineTo(p.x, p.y) : ctx.moveTo(p.x, p.y));
  ctx.strokeStyle = '#6874e9'; ctx.lineWidth = 2.2; ctx.lineJoin = 'round'; ctx.stroke();
  const last = points[points.length - 1];
  ctx.beginPath(); ctx.arc(last.x, last.y, 3.5, 0, Math.PI * 2);
  ctx.fillStyle = '#6874e9'; ctx.fill();
}
drawChart();
window.addEventListener('resize', drawChart);

document.getElementById('menuBtn').addEventListener('click', () => {
  document.getElementById('sidebar').classList.toggle('open');
});
document.querySelectorAll('.nav-link').forEach(link => link.addEventListener('click', () => {
  document.querySelectorAll('.nav-link').forEach(item => item.classList.remove('active'));
  link.classList.add('active');
  document.getElementById('sidebar').classList.remove('open');
}));
document.getElementById('dismissNotice').addEventListener('click', () => {
  document.querySelector('.notice').remove();
});
document.getElementById('refreshBtn').addEventListener('click', event => {
  const btn = event.currentTarget;
  btn.disabled = true;
  btn.innerHTML = '<span>â†»</span> Refreshing...';
  setTimeout(() => {
    document.getElementById('lastUpdated').textContent = 'Updated just now';
    btn.disabled = false;
    btn.innerHTML = '<span>â†»</span> Refresh data';
  }, 650);
});
function filterResources() {
  const query = document.getElementById('resourceSearch').value.toLowerCase();
  const status = document.getElementById('statusFilter').value;
  let visible = 0;
  document.querySelectorAll('#resourceRows tr').forEach(row => {
    const matchesText = row.textContent.toLowerCase().includes(query);
    const matchesStatus = status === 'all' || row.dataset.status === status;
    row.hidden = !(matchesText && matchesStatus);
    if (!row.hidden) visible++;
  });
  document.getElementById('rowCount').textContent = visible;
}
document.getElementById('resourceSearch').addEventListener('input', filterResources);
document.getElementById('statusFilter').addEventListener('change', filterResources);
document.getElementById('exportBtn').addEventListener('click', () => {
  const rows = [['Resource name','Type','Region','CPU usage','Status']];
  document.querySelectorAll('#resourceRows tr:not([hidden])').forEach(row => {
    const cells = row.querySelectorAll('td');
    rows.push([
      cells[0].querySelector('.resource-name').childNodes[0].textContent.trim(),
      cells[1].textContent.trim(), cells[2].textContent.trim(),
      cells[3].querySelector('.cpu-number').textContent.trim(),
      row.dataset.status
    ]);
  });
  const csv = rows.map(row => row.map(value => `"${String(value).replaceAll('"','""')}"`).join(',')).join('\n');
  const blob = new Blob([csv], {type:'text/csv'});
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a'); a.href = url; a.download = 'infraguard-resources.csv'; a.click();
  URL.revokeObjectURL(url);
});

// ==========================================
// AWS LIVE DATA INTEGRATION
// ==========================================

async function loadAwsData() {
    const status = document.getElementById('awsConnectionStatus');
    const message = document.getElementById('awsDataMessage');

    try {
        const response = await fetch('/api/aws/leaks');

        if (!response.ok) {
            throw new Error('AWS API returned HTTP ' + response.status);
        }

        const data = await response.json();
        const summary = data.summary;

        document.getElementById('awsLeakTotal').textContent =
            summary.total_findings;

        document.getElementById('awsRegionsScanned').textContent =
            summary.regions_scanned;

        status.textContent = 'Connected';

        message.textContent =
            `Live AWS scan completed for ${data.region}. ` +
            `${summary.high} HIGH, ${summary.medium} MEDIUM, ` +
            `${summary.low} LOW findings.`;

    } catch (error) {
        status.textContent = 'Unavailable';
        message.textContent = 'AWS data unavailable: ' + error.message;
        console.error('AWS integration error:', error);
    }
}

loadAwsData();


// ============================================
// INFRAGUARD - LIVE AWS + NAGIOS INTEGRATION
// ============================================

async function loadAwsData() {
    const status = document.getElementById('awsConnectionStatus');
    const message = document.getElementById('awsDataMessage');

    try {
        const response = await fetch('/api/aws/leaks');
        if (!response.ok) throw new Error('AWS API HTTP ' + response.status);

        const data = await response.json();
        const s = data.summary;

        document.getElementById('awsLeakTotal').textContent = s.total_findings;
        document.getElementById('awsRegionsScanned').textContent = s.regions_scanned;

        status.textContent = 'Connected';
        message.textContent =
            `Live scan: ${s.total_findings} findings in ${data.region}. ` +
            `HIGH: ${s.high}, MEDIUM: ${s.medium}, LOW: ${s.low}.`;

    } catch (error) {
        status.textContent = 'Unavailable';
        message.textContent = 'AWS API error: ' + error.message;
    }
}

async function loadNagiosData() {
    const message = document.getElementById('nagiosDataMessage');

    try {
        const response = await fetch('/api/nagios/status');
        if (!response.ok) throw new Error('Nagios API HTTP ' + response.status);

        const data = await response.json();

        document.getElementById('nagiosHostsUp').textContent = data.hosts.up;
        document.getElementById('nagiosServicesOk').textContent = data.services.ok;
        document.getElementById('nagiosWarnings').textContent = data.services.warning;
        document.getElementById('nagiosCritical').textContent = data.services.critical;

        message.textContent =
            `Live Nagios status: ${data.hosts.up} hosts UP, ` +
            `${data.services.ok} services OK, ` +
            `${data.services.warning} warnings, ` +
            `${data.services.critical} critical.`;

        const servicesResponse = await fetch('/api/nagios/services');
        if (!servicesResponse.ok) throw new Error('Nagios services HTTP ' + servicesResponse.status);
        const servicesData = await servicesResponse.json();
        const tbody = document.getElementById('nagiosServiceRows');
        tbody.replaceChildren();

        if (servicesData.status === 'success' && servicesData.services.length) {
            servicesData.services.forEach(service => {
                const tr = document.createElement('tr');
                [service.name, service.status, service.information || 'No details'].forEach(value => {
                    const td = document.createElement('td');
                    td.textContent = value ?? '';
                    tr.appendChild(td);
                });
                tbody.appendChild(tr);
            });
        } else {
            const tr = document.createElement('tr');
            const td = document.createElement('td');
            td.colSpan = 3;
            td.textContent = 'No Nagios services found.';
            tr.appendChild(td);
            tbody.appendChild(tr);
        }

    } catch (error) {
        message.textContent = 'Nagios API error: ' + error.message;
        document.getElementById('nagiosHostsUp').textContent = 'â€”';
        document.getElementById('nagiosServicesOk').textContent = 'â€”';
        document.getElementById('nagiosWarnings').textContent = 'â€”';
        document.getElementById('nagiosCritical').textContent = 'â€”';
    }
}

async function refreshLiveDashboard() {
    const button = document.getElementById('refreshBtn');

    button.disabled = true;
    button.textContent = 'Refreshing...';

    await Promise.allSettled([
        loadAwsData(),
        loadNagiosData()
    ]);

    document.getElementById('lastUpdated').textContent = 'Updated just now';

    button.disabled = false;
    button.textContent = 'â†» Refresh data';
}

// Replace old demo refresh listener without changing other features.
const oldRefreshButton = document.getElementById('refreshBtn');

if (oldRefreshButton) {
    const newRefreshButton = oldRefreshButton.cloneNode(true);
    oldRefreshButton.replaceWith(newRefreshButton);
    newRefreshButton.addEventListener('click', refreshLiveDashboard);
}

// Initial live data load.
refreshLiveDashboard();


// ==========================================
// REAL AWS EC2 + EBS INVENTORY
// ==========================================

async function loadInventoryData() {
    try {
        const response = await fetch('/api/aws/inventory');
        if (!response.ok) throw new Error('Inventory API HTTP ' + response.status);

        const data = await response.json();
        const s = data.summary;

        

        const leakResponse = await fetch('/api/aws/leaks');
        if (!leakResponse.ok) throw new Error('AWS leak API unavailable');
        const leakData = await leakResponse.json();

        const ec2Card = document.getElementById('awsEc2Total');
        const ebsCard = document.getElementById('awsEbsTotal');
        const leakCard = document.getElementById('awsLeakTotal');
        const regionCard = document.getElementById('awsRegionsScanned');

        ec2Card.innerHTML =
            `${s.total_instances} <span class="metric-unit">instances</span>`;
        ec2Card.parentElement.querySelector('.metric-foot').textContent =
            `${s.running_instances} running`;

        ebsCard.innerHTML =
            `${s.total_volumes} <span class="metric-unit">volumes</span>`;
        ebsCard.parentElement.querySelector('.metric-foot').textContent =
            `${s.total_storage_gb} GB total · ${s.attached_volumes} attached`;

        leakCard.innerHTML =
            `${leakData.summary.total_findings} <span class="metric-unit">findings</span>`;
        leakCard.parentElement.querySelector('.metric-foot').textContent =
            `${leakData.summary.high} HIGH · ${leakData.summary.medium} MEDIUM · ${leakData.summary.low} LOW`;

        regionCard.textContent = leakData.summary.regions_scanned;
        regionCard.parentElement.querySelector('.metric-foot').textContent =
            'Live scanner run';

        document.getElementById('awsConnectionStatus').textContent = 'Connected';
        document.getElementById('awsDataMessage').textContent =
            `Live AWS inventory: ${s.total_instances} EC2 instances, ${s.total_volumes} EBS volumes in ${data.region}.`;

       const rows = [];

        data.instances.forEach(instance => {
            const healthy = instance.state === 'running';
            rows.push(`
                <tr data-status="${healthy ? 'healthy' : 'warning'}">
                    <td><span class="resource-symbol ec2">â–£</span>
                    <span class="resource-name">${escapeHTML(instance.name)}
                    <small>${escapeHTML(instance.id)}</small></span></td>
                    <td>EC2 ${escapeHTML(instance.type)}</td>
                    <td>${escapeHTML(data.region)}</td>
                    <td><span class="cpu-number">â€”</span></td>
                    <td><span class="status ${healthy ? 'healthy' : 'warning'}">â— ${escapeHTML(instance.state)}</span></td>
                    <td>Live</td>
                </tr>`);
        });

        data.volumes.forEach(volume => {
            const healthy = volume.state === 'in-use';
            rows.push(`
                <tr data-status="${healthy ? 'healthy' : 'warning'}">
                    <td><span class="resource-symbol ec2">â–£</span>
                    <span class="resource-name">EBS Volume
                    <small>${escapeHTML(volume.id)}</small></span></td>
                    <td>${escapeHTML(volume.type)} Â· ${volume.size_gb} GB</td>
                    <td>${escapeHTML(data.region)}</td>
                    <td><span class="cpu-number">â€”</span></td>
                    <td><span class="status ${healthy ? 'healthy' : 'warning'}">â— ${escapeHTML(volume.state)}</span></td>
                    <td>Live</td>
                </tr>`);
        });

        document.getElementById('resourceRows').innerHTML = rows.join('');
        document.getElementById('rowCount').textContent = rows.length;

        const footer = document.getElementById('rowCount').parentElement;
        footer.innerHTML = `Showing <strong id="rowCount">${rows.length}</strong> live AWS resources`;


        // Update live resource health
        const healthyCount =
            data.instances.filter(i => i.state === 'running').length +
            data.volumes.filter(v => v.state === 'in-use').length;

        const warningCount =
            data.instances.filter(i => i.state !== 'running').length +
            data.volumes.filter(v => v.state !== 'in-use').length;

        const totalResources = data.instances.length + data.volumes.length;
        const healthPercent = totalResources
            ? Math.round((healthyCount / totalResources) * 100) : 0;

        // Update overview cards using live AWS inventory
        document.getElementById('overviewInstances').innerHTML =
            `${data.instances.length} <span class="metric-unit">instances</span>`;

        document.getElementById('overviewHealthy').innerHTML =
            `${healthyCount} <span class="metric-unit">of ${totalResources}</span>`;

        const activeAlerts = warningCount + leakData.findings.length;
        document.getElementById('overviewAlerts').innerHTML =
            `${activeAlerts} <span class="metric-unit">need attention</span>`;

        document.getElementById('overviewWaste').textContent =
            'Not connected';

        document.getElementById('overviewInstances')
            .parentElement.querySelector('.metric-foot').textContent =
            `${s.running_instances} running · ${s.stopped_instances} stopped`;

        const healthyFoot = document.getElementById('overviewHealthy')
            .parentElement.querySelector('.metric-foot');
        healthyFoot.textContent = `${healthPercent}% overall health`;

        const progress = healthyFoot.querySelector('.progress i');
        if (progress) progress.style.width = `${healthPercent}%`;

        document.getElementById('overviewAlerts')
            .parentElement.querySelector('.metric-foot').textContent =
            `${warningCount} resource warnings · ${leakData.findings.length} AWS findings`;

        document.getElementById('overviewWaste')
            .parentElement.querySelector('.metric-foot').textContent =
            'AWS billing data not connected';

        document.getElementById('healthTotal').textContent = totalResources;
        document.getElementById('healthHealthy').textContent = healthyCount;
        document.getElementById('healthWarning').textContent = warningCount;
        document.getElementById('healthCritical').textContent = 0;
        document.getElementById('healthScore').textContent = healthPercent + '%';

        const donut = document.getElementById('healthDonut');
        donut.style.background =
            `conic-gradient(#20b486 0% ${healthPercent}%, #f0a33b ${healthPercent}% 100%)`;

        const healthTrack = document.querySelector('.health-track i');
        if (healthTrack) healthTrack.style.width = healthPercent + '%';

        // Build alerts from actual AWS leak findings
        const alertList = document.getElementById('alertList');

        if (!leakData.findings || leakData.findings.length === 0) {
            alertList.innerHTML =
                '<p class="subheading">No active AWS leak findings. Your scanned resources have no detected waste.</p>';
        } else {
            alertList.innerHTML = leakData.findings.map(f => {
                const severity = String(f.severity || 'LOW').toUpperCase();
                const cssClass = severity === 'HIGH' ? 'critical' : 'warning';
                const resource = escapeHTML(
                    f.resource_id || f.resource || f.type || 'AWS resource'
                );
                const description = escapeHTML(
                    f.description || f.message || f.finding || 'Review this AWS finding'
                );

                return `
                    <div class="alert-item">
                        <span class="alert-symbol ${cssClass}-bg">!</span>
                        <div class="alert-copy">
                            <strong>${severity} - ${resource}</strong>
                            <p>${description}</p>
                        </div>
                        <span class="status ${cssClass}">${severity}</span>
                    </div>`;
            }).join('');
        }

        if (typeof filterResources === 'function') filterResources();


    } catch (error) {
        console.error('Inventory error:', error);
        document.getElementById('awsDataMessage').textContent =
            'Inventory error: ' + error.message;
    }
}

// Override refresh to include all three live APIs.
async function refreshLiveDashboard() {
    const button = document.getElementById('refreshBtn');
    button.disabled = true;
    button.textContent = 'Refreshing...';

    await Promise.allSettled([
        loadAwsData(),
        loadNagiosData(),
        loadInventoryData()
    ]);

    document.getElementById('lastUpdated').textContent = 'Updated just now';
    button.disabled = false;
    button.textContent = 'Refresh data';
}

const refreshButton = document.getElementById('refreshBtn');
const replacementButton = refreshButton.cloneNode(true);
refreshButton.replaceWith(replacementButton);
replacementButton.addEventListener('click', refreshLiveDashboard);

refreshLiveDashboard();


