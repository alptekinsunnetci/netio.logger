/* Copyright 2026 Alptekin Sünnetci · SPDX-License-Identifier: Apache-2.0 */
document.addEventListener('DOMContentLoaded', () => {
    const datePicker = document.getElementById('date-picker');
    const hourPicker = document.getElementById('hour-picker');
    const fetchBtn = document.getElementById('fetch-btn');
    const logBody = document.getElementById('log-body');
    const loading = document.getElementById('loading');
    const resultInfo = document.getElementById('result-info');
    const downloadBtn = document.getElementById('download-btn');

    // Filtre elementleri
    const filterSrcIP = document.getElementById('filter-src-ip');
    const filterSrcPort = document.getElementById('filter-src-port');
    const filterDstIP = document.getElementById('filter-dst-ip');
    const filterDstPort = document.getElementById('filter-dst-port');
    const filterNatIP = document.getElementById('filter-nat-ip');
    const filterNatPort = document.getElementById('filter-nat-port');
    const filterSearchBtn = document.getElementById('filter-search-btn');

    // Sayfalama elementleri
    const pagination = document.getElementById('pagination');
    const pageInfoText = document.getElementById('page-info-text');
    const pageNumbers = document.getElementById('page-numbers');
    const pageSizeSelect = document.getElementById('page-size');
    const pageFirst = document.getElementById('page-first');
    const pagePrev = document.getElementById('page-prev');
    const pageNext = document.getElementById('page-next');
    const pageLast = document.getElementById('page-last');

    // Sayfalama state
    let currentPage = 1;
    let totalPages = 1;
    let totalRecords = 0;

    // Saat secici 00-23
    for (let i = 0; i < 24; i++) {
        const val = i.toString().padStart(2, '0');
        const opt = document.createElement('option');
        opt.value = val;
        opt.textContent = val + ':00 - ' + val + ':59';
        hourPicker.appendChild(opt);
    }

    // Varsayilan tarih: bugun (yerel saat; toISOString UTC verir ve gece
    // yarisindan sonraki ilk saatlerde bir onceki gunu gosterir)
    const now = new Date();
    const pad = (n) => String(n).padStart(2, '0');
    datePicker.value = `${now.getFullYear()}-${pad(now.getMonth() + 1)}-${pad(now.getDate())}`;
    hourPicker.value = pad(now.getHours());

    // Filtre arama butonu
    filterSearchBtn.addEventListener('click', () => {
        currentPage = 1;
        fetchPage();
    });

    // Enter tusu ile arama
    document.querySelectorAll('.search-panel input, .search-panel select, .filters input').forEach(el => {
        el.addEventListener('keydown', (e) => {
            if (e.key === 'Enter') fetchBtn.click();
        });
    });

    // Arsiv indirme: once arsivin varligini kontrol et, yoksa sayfada acikla
    downloadBtn.addEventListener('click', async () => {
        const date = datePicker.value.replace(/-/g, '/');
        const hour = hourPicker.value;
        if (!date || !hour) {
            alert('Lütfen bir tarih ve saat seçin');
            return;
        }
        const url = `/api/download?${new URLSearchParams({ date, hour })}`;
        try {
            const resp = await fetch(url, { method: 'HEAD' });
            if (!resp.ok) {
                resultInfo.className = 'result-info warn';
                resultInfo.textContent = resp.status === 404
                    ? `${date} ${hour}:00 için imzalı arşiv henüz yok. Arşiv, saat kapandıktan ve zaman damgası alındıktan sonra oluşur.`
                    : `Arşiv indirilemedi (HTTP ${resp.status}).`;
                return;
            }
        } catch (e) {
            resultInfo.className = 'result-info error';
            resultInfo.textContent = 'Bağlantı hatası: ' + e.message;
            return;
        }
        window.location.href = url;
    });

    // Sorgula
    fetchBtn.addEventListener('click', () => {
        currentPage = 1;
        fetchPage();
    });

    // Sayfa boyutu degisince
    pageSizeSelect.addEventListener('change', () => {
        currentPage = 1;
        fetchPage();
    });

    // Sayfalama butonlari
    pageFirst.addEventListener('click', () => { currentPage = 1; fetchPage(); });
    pagePrev.addEventListener('click', () => { if (currentPage > 1) { currentPage--; fetchPage(); } });
    pageNext.addEventListener('click', () => { if (currentPage < totalPages) { currentPage++; fetchPage(); } });
    pageLast.addEventListener('click', () => { currentPage = totalPages; fetchPage(); });

    async function fetchPage() {
        const date = datePicker.value.replace(/-/g, '/');
        const hour = hourPicker.value;

        if (!date) {
            alert('Lütfen bir tarih seçin');
            return;
        }

        showLoading(true);
        resultInfo.classList.add('hidden');
        pagination.classList.add('hidden');

        try {
            const params = new URLSearchParams({
                date,
                hour,
                page: currentPage,
                page_size: pageSizeSelect.value
            });
            if (filterSrcIP.value.trim()) params.set('src_ip', filterSrcIP.value.trim());
            if (filterSrcPort.value.trim()) params.set('src_port', filterSrcPort.value.trim());
            if (filterDstIP.value.trim()) params.set('dst_ip', filterDstIP.value.trim());
            if (filterDstPort.value.trim()) params.set('dst_port', filterDstPort.value.trim());
            if (filterNatIP.value.trim()) params.set('nat_ip', filterNatIP.value.trim());
            if (filterNatPort.value.trim()) params.set('nat_port', filterNatPort.value.trim());

            const response = await fetch(`/api/logs?${params.toString()}`);

            if (response.status === 401) {
                showLoading(false);
                return;
            }

            if (!response.ok) {
                throw new Error(await response.text());
            }

            const data = await response.json();
            currentPage = data.page;
            totalPages = data.total_pages;
            totalRecords = data.total;

            renderLogs(data.records, date, hour, data);
            renderPagination();
        } catch (err) {
            resultInfo.classList.remove('hidden');
            resultInfo.className = 'result-info error';
            resultInfo.textContent = 'Hata: ' + err.message;
            logBody.innerHTML = '';
            pagination.classList.add('hidden');
        } finally {
            showLoading(false);
        }
    }

    function renderLogs(logs, date, hour, data) {
        if (!logs || logs.length === 0) {
            resultInfo.classList.remove('hidden');
            resultInfo.className = 'result-info warn';
            resultInfo.textContent = `${date} - ${hour}:00 için kayıt bulunamadı.`;
            logBody.innerHTML = '';
            pagination.classList.add('hidden');
            return;
        }

        // Aktif filtreleri goster
        const activeFilters = [];
        if (filterSrcIP.value.trim()) activeFilters.push('Kaynak IP: ' + filterSrcIP.value.trim());
        if (filterSrcPort.value.trim()) activeFilters.push('Kaynak Port: ' + filterSrcPort.value.trim());
        if (filterDstIP.value.trim()) activeFilters.push('Hedef IP: ' + filterDstIP.value.trim());
        if (filterDstPort.value.trim()) activeFilters.push('Hedef Port: ' + filterDstPort.value.trim());
        if (filterNatIP.value.trim()) activeFilters.push('NAT IP: ' + filterNatIP.value.trim());
        if (filterNatPort.value.trim()) activeFilters.push('NAT Port: ' + filterNatPort.value.trim());

        let infoText = `${date} - ${hour}:00 | Toplam ${data.total.toLocaleString('tr-TR')} kayıt`;
        if (activeFilters.length > 0) {
            infoText += ' | Filtre: ' + activeFilters.join(', ');
        }

        resultInfo.classList.remove('hidden');
        resultInfo.className = 'result-info success';
        resultInfo.textContent = infoText;

        logBody.innerHTML = logs.map(log => `
            <tr>
                <td class="cell-time">${esc(log.time)}</td>
                <td><span class="ip-badge source">${esc(log.src_ip)}</span></td>
                <td><span class="port-badge">${esc(log.src_port)}</span></td>
                <td><span class="ip-badge dest">${esc(log.dst_ip)}</span></td>
                <td><span class="port-badge">${esc(log.dst_port)}</span></td>
                <td><span class="proto-badge ${esc(String(log.proto).toLowerCase())}">${esc(log.proto)}</span></td>
                <td class="cell-right">${formatBytes(log.bytes)}</td>
                <td class="cell-right">${Number(log.packets).toLocaleString('tr-TR')}</td>
                <td>${natCell(log.nat_src_ip, log.nat_src_port)}</td>
                <td>${natCell(log.nat_dst_ip, log.nat_dst_port)}</td>
            </tr>
        `).join('');
    }

    // NAT sonrasi uc nokta: "ip:port", IPv6 icin "[ip]:port"; yoksa bos.
    function natCell(ip, port) {
        if (!ip) return '<span class="cell-muted">&ndash;</span>';
        let text = ip.includes(':') ? `[${ip}]` : ip;
        if (port !== undefined && port !== null) text += ':' + port;
        else if (ip.includes(':')) text = ip;
        return `<span class="ip-badge nat">${esc(text)}</span>`;
    }

    function renderPagination() {
        if (totalRecords === 0) {
            pagination.classList.add('hidden');
            return;
        }

        pagination.classList.remove('hidden');

        const pageSize = parseInt(pageSizeSelect.value);
        const startRec = (currentPage - 1) * pageSize + 1;
        const endRec = Math.min(currentPage * pageSize, totalRecords);
        pageInfoText.textContent = `${startRec.toLocaleString('tr-TR')} - ${endRec.toLocaleString('tr-TR')} / ${totalRecords.toLocaleString('tr-TR')} kayıt | Sayfa ${currentPage} / ${totalPages}`;

        // Buton durumlari
        pageFirst.disabled = currentPage <= 1;
        pagePrev.disabled = currentPage <= 1;
        pageNext.disabled = currentPage >= totalPages;
        pageLast.disabled = currentPage >= totalPages;

        // Sayfa numaralari
        pageNumbers.innerHTML = '';
        const maxVisible = 7;
        let startPage, endPage;

        if (totalPages <= maxVisible) {
            startPage = 1;
            endPage = totalPages;
        } else {
            const half = Math.floor(maxVisible / 2);
            startPage = Math.max(1, currentPage - half);
            endPage = Math.min(totalPages, startPage + maxVisible - 1);
            if (endPage - startPage < maxVisible - 1) {
                startPage = Math.max(1, endPage - maxVisible + 1);
            }
        }

        if (startPage > 1) {
            pageNumbers.appendChild(createPageBtn(1));
            if (startPage > 2) {
                const dots = document.createElement('span');
                dots.className = 'page-dots';
                dots.textContent = '...';
                pageNumbers.appendChild(dots);
            }
        }

        for (let i = startPage; i <= endPage; i++) {
            pageNumbers.appendChild(createPageBtn(i));
        }

        if (endPage < totalPages) {
            if (endPage < totalPages - 1) {
                const dots = document.createElement('span');
                dots.className = 'page-dots';
                dots.textContent = '...';
                pageNumbers.appendChild(dots);
            }
            pageNumbers.appendChild(createPageBtn(totalPages));
        }
    }

    function createPageBtn(num) {
        const btn = document.createElement('button');
        btn.className = 'page-num' + (num === currentPage ? ' active' : '');
        btn.textContent = num;
        btn.addEventListener('click', () => {
            currentPage = num;
            fetchPage();
        });
        return btn;
    }

    // Tabloya yazilan her deger HTML olarak kacislanir.
    function esc(value) {
        return String(value).replace(/[&<>"']/g, (c) => ({
            '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
        })[c]);
    }

    function formatBytes(bytes) {
        if (!bytes) return '0 B';
        const k = 1024;
        const sizes = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
        const i = Math.min(Math.floor(Math.log(bytes) / Math.log(k)), sizes.length - 1);
        return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
    }

    function showLoading(show) {
        if (show) loading.classList.remove('hidden');
        else loading.classList.add('hidden');
    }

    // ===== TSA Ayarlari =====
    const settingsBtn = document.getElementById('settings-btn');
    const settingsModal = document.getElementById('settings-modal');
    const settingsClose = document.getElementById('settings-close');
    const modalOverlay = settingsModal.querySelector('.modal-overlay');
    const tsaProvider = document.getElementById('tsa-provider');
    const zamaneFields = document.getElementById('zamane-fields');
    const tsaSaveBtn = document.getElementById('tsa-save-btn');
    const tsaSaveResult = document.getElementById('tsa-save-result');

    settingsBtn.addEventListener('click', () => {
        settingsModal.classList.remove('hidden');
        loadTSASettings();
    });

    settingsClose.addEventListener('click', () => settingsModal.classList.add('hidden'));
    modalOverlay.addEventListener('click', () => settingsModal.classList.add('hidden'));

    tsaProvider.addEventListener('change', () => {
        zamaneFields.classList.toggle('hidden', tsaProvider.value !== 'zamane');
    });

    async function loadTSASettings() {
        try {
            const resp = await fetch('/api/tsa-settings');
            if (!resp.ok) return;
            const data = await resp.json();
            tsaProvider.value = data.provider || 'freetsa';
            document.getElementById('zamane-jar').value = data.zamane_jar_path || '';
            document.getElementById('zamane-user').value = data.zamane_user || '';
            document.getElementById('zamane-pass').value = '';
            document.getElementById('zamane-server').value = data.zamane_server || '';
            document.getElementById('zamane-port').value = data.zamane_port || '80';
            if (data.zamane_pass === '********') {
                document.getElementById('zamane-pass').placeholder = '(mevcut şifre korunacak)';
            }
            tsaProvider.dispatchEvent(new Event('change'));
        } catch (e) {
            console.error('TSA ayarlari yuklenemedi:', e);
        }
    }

    tsaSaveBtn.addEventListener('click', async () => {
        const payload = {
            provider: tsaProvider.value,
            zamane_jar_path: document.getElementById('zamane-jar').value.trim(),
            zamane_user: document.getElementById('zamane-user').value.trim(),
            zamane_pass: document.getElementById('zamane-pass').value || '********',
            zamane_server: document.getElementById('zamane-server').value.trim(),
            zamane_port: document.getElementById('zamane-port').value.trim() || '80'
        };

        tsaSaveResult.classList.remove('hidden');
        try {
            const resp = await fetch('/api/tsa-settings', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload)
            });
            if (resp.ok) {
                tsaSaveResult.className = 'result-info success';
                tsaSaveResult.textContent = 'TSA ayarları kaydedildi.';
            } else {
                const errText = await resp.text();
                tsaSaveResult.className = 'result-info error';
                tsaSaveResult.textContent = 'Hata: ' + errText;
            }
        } catch (e) {
            tsaSaveResult.className = 'result-info error';
            tsaSaveResult.textContent = 'Bağlantı hatası: ' + e.message;
        }
    });
});
