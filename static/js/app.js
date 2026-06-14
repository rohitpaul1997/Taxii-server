// App State
const state = {
    collections: [],
    recentObjects: [],
    stats: {},
    selectedCollectionId: null,
    selectedStixObject: null,
    activeTab: 'overview'
};

// Global Headers for TAXII 2.1 compliance
const taxiiHeaders = {
    'Accept': 'application/taxii+json;version=2.1',
    'Content-Type': 'application/taxii+json;version=2.1',
    'Authorization': 'Basic ' + btoa('admin:admin') // Standard base64 for admin:admin
};

// Initialize App
document.addEventListener('DOMContentLoaded', () => {
    initTabs();
    initRefresh();
    initCollectionsTabActions();
    initObjectsFilters();
    initPublisher();
    loadDashboardData();
});

// 1. Tab Navigation
function initTabs() {
    const navItems = document.querySelectorAll('.nav-item');
    const tabPanes = document.querySelectorAll('.tab-pane');
    
    navItems.forEach(item => {
        item.addEventListener('click', () => {
            const tabId = item.getAttribute('data-tab');
            state.activeTab = tabId;
            
            navItems.forEach(nav => nav.classList.remove('active'));
            item.classList.add('active');
            
            tabPanes.forEach(pane => pane.classList.remove('active'));
            document.getElementById(`tab-${tabId}`).classList.add('active');
            
            updateHeaderTitles(tabId);
        });
    });
}

function updateHeaderTitles(tabId) {
    const titleEl = document.getElementById('current-tab-title');
    const subtitleEl = document.getElementById('current-tab-subtitle');
    
    switch(tabId) {
        case 'overview':
            titleEl.textContent = 'System Overview';
            subtitleEl.textContent = 'Real-time stats and status of threat intelligence feeds';
            break;
        case 'collections':
            titleEl.textContent = 'TAXII Feed Collections';
            subtitleEl.textContent = 'Explore feed channels, endpoints, and credentials';
            break;
        case 'objects':
            titleEl.textContent = 'STIX Object Inspector';
            subtitleEl.textContent = 'Query and analyze raw STIX 2.1 JSON schemas';
            break;
        case 'terminal':
            titleEl.textContent = 'API Integration';
            subtitleEl.textContent = 'Documentation and examples to connect external tools';
            break;
    }
}

// 2. Data Fetching & Sync
function initRefresh() {
    const btn = document.getElementById('refresh-data-btn');
    btn.addEventListener('click', () => {
        btn.classList.add('spinning');
        loadDashboardData(() => {
            btn.classList.remove('spinning');
            showToast('Synchronized data with SQLite DB');
        });
    });
}

function loadDashboardData(callback = null) {
    fetch('/api/dashboard/stats')
        .then(res => res.json())
        .then(data => {
            state.stats = data;
            state.collections = data.collections || [];
            state.recentObjects = data.recent_objects || [];
            
            renderOverviewStats();
            renderDistributionChart();
            renderRecentObjectsTable();
            populateCollectionDropdowns();
            renderCollectionsList();
            renderInspectorObjects();
            
            if (callback) callback();
        })
        .catch(err => {
            console.error('Error fetching dashboard stats:', err);
            showToast('Failed to connect to TAXII backend');
            if (callback) callback();
        });
}

// 3. Render Overview Tab
function renderOverviewStats() {
    document.getElementById('stat-collections-count').textContent = state.stats.collections_count || 0;
    document.getElementById('stat-objects-count').textContent = state.stats.objects_count || 0;
    
    const distribution = state.stats.types_distribution || {};
    document.getElementById('stat-indicators-count').textContent = distribution['indicator'] || 0;
    document.getElementById('stat-malware-count').textContent = distribution['malware'] || 0;
}

function renderDistributionChart() {
    const listEl = document.getElementById('distribution-chart-list');
    const distribution = state.stats.types_distribution || {};
    
    if (Object.keys(distribution).length === 0) {
        listEl.innerHTML = '<div class="empty-state">No objects stored yet.</div>';
        return;
    }
    
    const counts = Object.values(distribution);
    const maxVal = Math.max(...counts, 1);
    
    let html = '';
    const colorClasses = {
        'indicator': 'var(--accent-green)',
        'threat-actor': 'var(--primary)',
        'malware': 'var(--accent-red)',
        'campaign': 'var(--accent-cyan)',
        'relationship': 'var(--text-secondary)'
    };
    
    Object.entries(distribution).forEach(([type, count]) => {
        const percentage = (count / maxVal) * 100;
        const color = colorClasses[type] || 'var(--text-secondary)';
        
        html += `
            <div class="dist-item">
                <div class="dist-info">
                    <span class="dist-label">${type.replace('-', ' ')}</span>
                    <span class="dist-count">${count}</span>
                </div>
                <div class="dist-track">
                    <div class="dist-bar" style="width: ${percentage}%; background-color: ${color};"></div>
                </div>
            </div>
        `;
    });
    listEl.innerHTML = html;
}

function renderRecentObjectsTable() {
    const tbody = document.getElementById('recent-objects-table-body');
    if (state.recentObjects.length === 0) {
        tbody.innerHTML = '<tr><td colspan="5" class="table-loading">No cyber threat objects found.</td></tr>';
        return;
    }
    
    let html = '';
    state.recentObjects.forEach(obj => {
        const typeClass = obj.type;
        const name = obj.name || obj.relationship_type || obj.id;
        const colTitle = obj.collection_title || 'Default Feed';
        
        const date = new Date(obj.modified || obj.created);
        const dateStr = date.toLocaleDateString() + ' ' + date.toLocaleTimeString([], {hour: '2-digit', minute:'2-digit'});
        
        html += `
            <tr>
                <td><span class="tag ${typeClass}">${obj.type}</span></td>
                <td style="font-weight: 500;">${name}</td>
                <td style="color: var(--text-secondary);">${colTitle}</td>
                <td class="cred-val">${dateStr}</td>
                <td>
                    <button class="btn btn-xs btn-secondary" onclick="viewObjectDetails('${obj.id}')">
                        <i class="fa-solid fa-eye"></i> View
                    </button>
                </td>
            </tr>
        `;
    });
    tbody.innerHTML = html;
}

window.viewObjectDetails = function(stixId) {
    const obj = state.recentObjects.find(o => o.id === stixId);
    if (obj) {
        document.getElementById('filter-object-collection').value = obj.collection_id;
        document.getElementById('filter-object-type').value = '';
        
        const stixTabBtn = document.querySelector('[data-tab="objects"]');
        if (stixTabBtn) stixTabBtn.click();
        
        renderInspectorObjects(obj.collection_id);
        
        setTimeout(() => {
            const row = document.querySelector(`.inspector-row[data-id="${stixId}"]`);
            if (row) row.click();
        }, 150);
    }
};

// 4. Dropdowns Setup
function populateCollectionDropdowns() {
    const pubSelect = document.getElementById('publish-collection');
    const filterSelect = document.getElementById('filter-object-collection');
    
    let html = '';
    state.collections.forEach(col => {
        html += `<option value="${col.id}">${col.title}</option>`;
    });
    
    pubSelect.innerHTML = html;
    filterSelect.innerHTML = `<option value="">All Collections</option>` + html;
}

// 5. Collections Tab Logic
function initCollectionsTabActions() {
    const showAddBtn = document.getElementById('show-add-collection-btn');
    const drawer = document.getElementById('add-collection-section');
    const cancelBtn = document.getElementById('cancel-collection-btn');
    const saveBtn = document.getElementById('save-collection-btn');
    
    showAddBtn.addEventListener('click', () => drawer.classList.remove('hidden'));
    cancelBtn.addEventListener('click', () => {
        drawer.classList.add('hidden');
        document.getElementById('new-col-title').value = '';
        document.getElementById('new-col-desc').value = '';
    });
    
    saveBtn.addEventListener('click', () => {
        const title = document.getElementById('new-col-title').value.trim();
        const desc = document.getElementById('new-col-desc').value.trim();
        
        if (!title) {
            showToast('Title is required');
            return;
        }
        
        fetch('/api/dashboard/collections', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ title, description: desc })
        })
        .then(res => res.json())
        .then(res => {
            if (res.status === 'success') {
                showToast('Collection created successfully');
                drawer.classList.add('hidden');
                document.getElementById('new-col-title').value = '';
                document.getElementById('new-col-desc').value = '';
                loadDashboardData();
            } else {
                showToast('Failed: ' + res.error);
            }
        })
        .catch(err => {
            console.error(err);
            showToast('Server error creating collection');
        });
    });
}

function renderCollectionsList() {
    const listEl = document.getElementById('collections-list');
    if (state.collections.length === 0) {
        listEl.innerHTML = '<div class="empty-state">No collections found.</div>';
        return;
    }
    
    let html = '';
    state.collections.forEach(col => {
        const isActive = state.selectedCollectionId === col.id ? 'active' : '';
        html += `
            <div class="col-card ${isActive}" data-id="${col.id}">
                <div class="col-card-title">${col.title}</div>
                <div class="col-card-desc">${col.description || 'No description provided.'}</div>
            </div>
        `;
    });
    listEl.innerHTML = html;
    
    document.querySelectorAll('.col-card').forEach(card => {
        card.addEventListener('click', () => {
            const colId = card.getAttribute('data-id');
            selectCollection(colId);
        });
    });
    
    if (state.selectedCollectionId) {
        const currentSelected = state.collections.find(c => c.id === state.selectedCollectionId);
        if (currentSelected) {
            selectCollection(state.selectedCollectionId);
        } else {
            selectCollection(state.collections[0].id);
        }
    } else if (state.collections.length > 0) {
        selectCollection(state.collections[0].id);
    }
}

function selectCollection(colId) {
    state.selectedCollectionId = colId;
    
    document.querySelectorAll('.col-card').forEach(card => {
        if (card.getAttribute('data-id') === colId) {
            card.classList.add('active');
        } else {
            card.classList.remove('active');
        }
    });
    
    const col = state.collections.find(c => c.id === colId);
    if (!col) return;
    
    const base = window.location.origin;
    const detailCard = document.getElementById('collection-detail-card');
    
    detailCard.innerHTML = `
        <div class="col-details">
            <div class="col-details-header">
                <h3 class="col-details-title">${col.title}</h3>
                <p class="col-details-desc">${col.description || 'No description provided.'}</p>
            </div>
            
            <div class="col-meta-grid">
                <div class="col-meta-item">
                    <span class="col-meta-label">Collection UUID</span>
                    <div class="col-meta-val cred-val" style="font-size: 0.75rem;">${col.id}</div>
                </div>
                <div class="col-meta-item">
                    <span class="col-meta-label">Access Controls</span>
                    <div class="col-meta-val">
                        <span class="tag indicator" style="font-size:0.65rem;">Read</span>
                        <span class="tag campaign" style="font-size:0.65rem;">Write</span>
                    </div>
                </div>
            </div>
            
            <div class="col-paths-box">
                <p class="col-path-title">TAXII 2.1 Compliant Service Mappings</p>
                
                <div class="col-path-row">
                    <span class="col-path-method">GET</span>
                    <span class="col-path-uri" id="uri-col-details">${base}/taxii2/api1/collections/${col.id}/</span>
                    <button class="btn-copy-path" onclick="copyText('uri-col-details')"><i class="fa-solid fa-copy"></i></button>
                </div>
                
                <div class="col-path-row">
                    <span class="col-path-method">GET</span>
                    <span class="col-path-uri" id="uri-col-objects">${base}/taxii2/api1/collections/${col.id}/objects/</span>
                    <button class="btn-copy-path" onclick="copyText('uri-col-objects')"><i class="fa-solid fa-copy"></i></button>
                </div>
                
                <div class="col-path-row">
                    <span class="col-path-method post">POST</span>
                    <span class="col-path-uri" id="uri-col-post">${base}/taxii2/api1/collections/${col.id}/objects/</span>
                    <button class="btn-copy-path" onclick="copyText('uri-col-post')"><i class="fa-solid fa-copy"></i></button>
                </div>
                
                <div class="col-path-row">
                    <span class="col-path-method">GET</span>
                    <span class="col-path-uri" id="uri-col-manifest">${base}/taxii2/api1/collections/${col.id}/manifest/</span>
                    <button class="btn-copy-path" onclick="copyText('uri-col-manifest')"><i class="fa-solid fa-copy"></i></button>
                </div>
            </div>
        </div>
    `;
}

// 6. STIX Objects Inspector Tab
function initObjectsFilters() {
    const colFilter = document.getElementById('filter-object-collection');
    const typeFilter = document.getElementById('filter-object-type');
    
    colFilter.addEventListener('change', () => renderInspectorObjects(colFilter.value, typeFilter.value));
    typeFilter.addEventListener('change', () => renderInspectorObjects(colFilter.value, typeFilter.value));
}

function renderInspectorObjects(collectionId = '', typeFilter = '') {
    const tbody = document.getElementById('inspector-table-body');
    const viewer = document.getElementById('inspector-json-viewer');
    
    state.selectedStixObject = null;
    viewer.textContent = 'Select a STIX object from the list to view its complete JSON details.';
    
    let filtered = [];
    const collectionsToQuery = collectionId ? [collectionId] : state.collections.map(c => c.id);
    
    const fetchPromises = collectionsToQuery.map(cId => {
        let url = `/taxii2/api1/collections/${cId}/objects/`;
        if (typeFilter) {
            url += `?match[type]=${typeFilter}`;
        }
        return fetch(url, { headers: taxiiHeaders })
            .then(res => res.ok ? res.json() : { objects: [] })
            .then(data => {
                const col = state.collections.find(c => c.id === cId);
                return (data.objects || []).map(o => ({
                    ...o,
                    collection_id: cId,
                    collection_title: col ? col.title : 'External Feed'
                }));
            })
            .catch(() => []);
    });
    
    Promise.all(fetchPromises).then(results => {
        filtered = results.flat();
        
        if (filtered.length === 0) {
            tbody.innerHTML = '<tr><td colspan="3" class="table-loading">No matching objects found.</td></tr>';
            return;
        }
        
        let html = '';
        filtered.forEach(obj => {
            const name = obj.name || obj.relationship_type || obj.id;
            
            html += `
                <tr class="inspector-row" data-id="${obj.id}" id="row-${obj.id}">
                    <td><span class="tag ${obj.type}">${obj.type}</span></td>
                    <td class="cred-val" title="${obj.id}">${name}</td>
                    <td style="font-size:0.75rem; color: var(--text-muted);">${obj.modified.substring(0, 10)}</td>
                </tr>
            `;
        });
        tbody.innerHTML = html;
        
        document.querySelectorAll('.inspector-row').forEach(row => {
            row.addEventListener('click', () => {
                const objId = row.getAttribute('data-id');
                const targetObj = filtered.find(o => o.id === objId);
                
                document.querySelectorAll('.inspector-row').forEach(r => r.classList.remove('selected'));
                row.classList.add('selected');
                
                if (targetObj) {
                    state.selectedStixObject = targetObj;
                    const cleanObj = { ...targetObj };
                    delete cleanObj.collection_id;
                    delete cleanObj.collection_title;
                    
                    viewer.textContent = JSON.stringify(cleanObj, null, 2);
                }
            });
        });
    });
}

document.getElementById('copy-stix-json-btn').addEventListener('click', () => {
    if (state.selectedStixObject) {
        const cleanObj = { ...state.selectedStixObject };
        delete cleanObj.collection_id;
        delete cleanObj.collection_title;
        
        navigator.clipboard.writeText(JSON.stringify(cleanObj, null, 2))
            .then(() => showToast('STIX Object JSON copied to clipboard'))
            .catch(() => showToast('Failed to copy JSON'));
    } else {
        showToast('No object selected to copy');
    }
});

// 7. Quick Publisher Logic
function initPublisher() {
    const btn = document.getElementById('publish-btn');
    const errEl = document.getElementById('publish-error');
    const succEl = document.getElementById('publish-success');
    
    btn.addEventListener('click', () => {
        errEl.classList.add('hidden');
        succEl.classList.add('hidden');
        
        const colId = document.getElementById('publish-collection').value;
        const payloadText = document.getElementById('publish-payload').value.trim();
        
        if (!colId) {
            errEl.textContent = 'Please select a destination collection';
            errEl.classList.remove('hidden');
            return;
        }
        
        if (!payloadText) {
            errEl.textContent = 'STIX payload cannot be empty';
            errEl.classList.remove('hidden');
            return;
        }
        
        let stixJson = null;
        try {
            stixJson = JSON.parse(payloadText);
        } catch (e) {
            errEl.textContent = 'Invalid JSON: ' + e.message;
            errEl.classList.remove('hidden');
            return;
        }
        
        let envelope = {};
        if (stixJson.objects && Array.isArray(stixJson.objects)) {
            envelope = stixJson;
        } else {
            if (!stixJson.type || !stixJson.id) {
                errEl.textContent = 'STIX objects must contain "type" and "id" fields.';
                errEl.classList.remove('hidden');
                return;
            }
            envelope = {
                "objects": [stixJson]
            };
        }
        
        fetch(`/taxii2/api1/collections/${colId}/objects/`, {
            method: 'POST',
            headers: taxiiHeaders,
            body: JSON.stringify(envelope)
        })
        .then(res => {
            if (res.status === 202) {
                return res.json().then(data => {
                    succEl.textContent = `Successfully published ${data.success_count} STIX object(s) to feed! Status: ${data.status}`;
                    succEl.classList.remove('hidden');
                    document.getElementById('publish-payload').value = '';
                    loadDashboardData();
                });
            } else {
                return res.json().then(data => {
                    throw new Error(data.description || 'Server error publishing object');
                });
            }
        })
        .catch(err => {
            errEl.textContent = 'Error publishing: ' + err.message;
            errEl.classList.remove('hidden');
        });
    });
}

// 8. Utility Functions
window.copyText = function(elementId) {
    const text = document.getElementById(elementId).textContent;
    navigator.clipboard.writeText(text)
        .then(() => showToast('Copied to clipboard'))
        .catch(() => showToast('Failed to copy'));
};

function showToast(message) {
    const toast = document.getElementById('toast');
    const toastMsg = document.getElementById('toast-message');
    
    toastMsg.textContent = message;
    toast.classList.remove('hidden');
    
    setTimeout(() => {
        toast.classList.add('hidden');
    }, 3000);
}
