/**
 * SafeScrub UI Controller — 100% client-side, memory-only state, zero innerHTML, zero network.
 */
(function () {
  'use strict';

  var SafeScrub = window.SafeScrub;
  if (!SafeScrub) return;

  var MAX_FILE_WARN_BYTES = 5 * 1024 * 1024;
  var ASYNC_CHUNK_THRESHOLD = 250 * 1024;
  var CHUNK_CHAR_SIZE = 512 * 1024;
  var DOM_PREVIEW_LIMIT = 120 * 1024;
  var DEBOUNCE_MS = 150;

  var state = {
    rawText: '',
    fileName: '',
    mode: 'full',
    viewMode: 'edit', // 'edit' | 'diff'
    enabledTypes: createInitialEnabled(),
    result: null,
    debounceTimer: null,
    activeJobId: 0,
    isSyncingScroll: false,
    copyTimer: null
  };

  function createInitialEnabled() {
    var map = Object.create(null);
    for (var i = 0; i < SafeScrub.ENTITY_TYPES.length; i++) {
      map[SafeScrub.ENTITY_TYPES[i]] = true;
    }
    return map;
  }

  // DOM References
  var el = {
    btnSample: document.getElementById('btn-sample'),
    fileInput: document.getElementById('file-input'),
    fileBtnLabel: document.querySelector('label[for="file-input"]'),
    btnClear: document.getElementById('btn-clear'),
    modeButtons: document.querySelectorAll('.seg-btn[data-mode]'),
    typeChips: document.getElementById('type-chips'),
    legendBar: document.getElementById('legend-bar'),
    alertBanner: document.getElementById('alert-banner'),
    statTotal: document.getElementById('stat-total'),
    statLuhn: document.getElementById('stat-luhn'),
    statTime: document.getElementById('stat-time'),
    statChars: document.getElementById('stat-chars'),
    residualBadge: document.getElementById('residual-badge'),
    dropZone: document.getElementById('drop-zone'),
    sourcePill: document.getElementById('source-pill'),
    modePill: document.getElementById('mode-pill'),
    btnViewDiff: document.getElementById('btn-view-diff'),
    btnViewEdit: document.getElementById('btn-view-edit'),
    rawInput: document.getElementById('raw-input'),
    originalDiff: document.getElementById('original-diff'),
    sanitizedDiff: document.getElementById('sanitized-diff'),
    previewNote: document.getElementById('preview-note'),
    btnCopy: document.getElementById('btn-copy'),
    btnDownloadFile: document.getElementById('btn-download-file'),
    btnDownloadAudit: document.getElementById('btn-download-audit'),
    pseudoSection: document.getElementById('pseudo-section'),
    pseudoTbody: document.getElementById('pseudo-tbody'),
    tooltip: document.getElementById('entity-tooltip'),
    tooltipType: document.getElementById('tooltip-type'),
    tooltipBadge: document.getElementById('tooltip-badge'),
    tooltipRep: document.getElementById('tooltip-rep')
  };

  function getEnabledTypeList() {
    var list = [];
    for (var i = 0; i < SafeScrub.ENTITY_TYPES.length; i++) {
      var t = SafeScrub.ENTITY_TYPES[i];
      if (state.enabledTypes[t]) list.push(t);
    }
    return list;
  }

  function showBanner(kind, message) {
    el.alertBanner.className = 'alert-banner is-' + kind;
    el.alertBanner.textContent = message;
    el.alertBanner.hidden = false;
  }

  function hideBanner() {
    el.alertBanner.hidden = true;
    el.alertBanner.textContent = '';
  }

  function buildTypeChipsAndLegend() {
    var chipFrag = document.createDocumentFragment();
    var legFrag = document.createDocumentFragment();

    for (var i = 0; i < SafeScrub.ENTITY_TYPES.length; i++) {
      var type = SafeScrub.ENTITY_TYPES[i];
      var meta = SafeScrub.TYPE_META[type];

      // Filter Chip
      var btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'type-chip';
      btn.setAttribute('data-type', type);
      btn.setAttribute('aria-pressed', 'true');

      var tag = document.createElement('span');
      tag.className = 'chip-tag chip-tag-' + type;
      tag.textContent = meta.shortTag;

      var nameSpan = document.createElement('span');
      nameSpan.textContent = meta.label;

      var countSpan = document.createElement('span');
      countSpan.className = 'chip-count';
      countSpan.setAttribute('data-count-for', type);
      countSpan.textContent = '0';

      btn.appendChild(tag);
      btn.appendChild(nameSpan);
      btn.appendChild(countSpan);
      chipFrag.appendChild(btn);

      // Legend Pill
      var leg = document.createElement('span');
      leg.className = 'legend-item';

      var legTag = document.createElement('span');
      legTag.className = 'legend-tag chip-tag-' + type;
      legTag.textContent = meta.shortTag;

      var legText = document.createElement('span');
      legText.textContent = meta.label;

      leg.appendChild(legTag);
      leg.appendChild(legText);
      legFrag.appendChild(leg);
    }

    el.typeChips.textContent = '';
    el.typeChips.appendChild(chipFrag);
    el.legendBar.textContent = '';
    el.legendBar.appendChild(legFrag);
  }

  function formatBytes(charsOrBytes) {
    if (charsOrBytes >= 1024 * 1024) {
      return (charsOrBytes / (1024 * 1024)).toFixed(2) + ' MB';
    }
    if (charsOrBytes >= 1024) {
      return (charsOrBytes / 1024).toFixed(1) + ' KB';
    }
    return charsOrBytes + ' chars';
  }

  function updateSourcePill() {
    if (!state.rawText) {
      el.sourcePill.textContent = 'Empty';
      return;
    }
    var prefix = state.fileName ? state.fileName : 'Pasted text';
    el.sourcePill.textContent = prefix + ' (' + formatBytes(state.rawText.length) + ')';
  }

  function setViewMode(mode) {
    state.viewMode = mode === 'diff' ? 'diff' : 'edit';
    var isDiff = state.viewMode === 'diff';

    el.btnViewDiff.classList.toggle('is-active', isDiff);
    el.btnViewDiff.setAttribute('aria-pressed', String(isDiff));
    el.btnViewEdit.classList.toggle('is-active', !isDiff);
    el.btnViewEdit.setAttribute('aria-pressed', String(!isDiff));

    el.rawInput.hidden = isDiff;
    el.originalDiff.hidden = !isDiff;

    if (!isDiff && state.rawText && el.rawInput.value !== state.rawText) {
      // Populate textarea on demand if skipped for huge (>1 MB) uploads
      el.rawInput.value = state.rawText;
    }

    if (isDiff && state.result) {
      renderOriginalDiff(state.rawText, state.result.findings);
    }
    hideTooltip();
  }

  function updateModeButtons() {
    var modeLabels = {
      full: 'Mode: Full Mask',
      partial: 'Mode: Partial Mask',
      pseudonym: 'Mode: Pseudonymize'
    };
    el.modePill.textContent = modeLabels[state.mode] || 'Mode: Full Mask';

    for (var i = 0; i < el.modeButtons.length; i++) {
      var btn = el.modeButtons[i];
      var active = btn.getAttribute('data-mode') === state.mode;
      btn.classList.toggle('is-active', active);
      btn.setAttribute('aria-checked', String(active));
    }
  }

  function computePreviewLimitEnd(text, limit) {
    if (text.length <= limit) return text.length;
    var nl = text.indexOf('\n', limit);
    if (nl !== -1 && nl - limit < 8192) return nl + 1;
    return limit;
  }

  function createHighlightNode(finding, displaySlice, isSanitizedPane, index) {
    var meta = SafeScrub.TYPE_META[finding.type];
    var mark = document.createElement('mark');
    mark.className = 'pii-mark pii-' + finding.type +
      (finding.status === 'format-only' ? ' pii-mark-format-only' : '');
    mark.setAttribute('tabindex', '0');
    mark.setAttribute('data-tag', meta.shortTag);
    mark.setAttribute('data-idx', String(index));
    mark.setAttribute('data-pane', isSanitizedPane ? 'sanitized' : 'original');
    mark.setAttribute(
      'aria-label',
      meta.label + ', ' + finding.badge + ', replacement ' + finding.replacement
    );
    mark.textContent = displaySlice;
    return mark;
  }

  function renderOriginalDiff(text, findings) {
    el.originalDiff.textContent = '';
    if (!text) {
      var empty = document.createElement('span');
      empty.className = 'empty-placeholder';
      empty.textContent = 'Original entities will be highlighted here.';
      el.originalDiff.appendChild(empty);
      return;
    }

    var previewLimit = computePreviewLimitEnd(text, DOM_PREVIEW_LIMIT);
    var frag = document.createDocumentFragment();
    var cursor = 0;

    for (var i = 0; i < findings.length; i++) {
      var f = findings[i];
      if (f.start >= previewLimit) break;
      var clampedEnd = Math.min(f.end, previewLimit);

      if (f.start > cursor) {
        frag.appendChild(document.createTextNode(text.slice(cursor, f.start)));
      }
      frag.appendChild(
        createHighlightNode(f, text.slice(f.start, clampedEnd), false, i)
      );
      cursor = clampedEnd;
    }

    if (cursor < previewLimit) {
      frag.appendChild(document.createTextNode(text.slice(cursor, previewLimit)));
    }

    el.originalDiff.appendChild(frag);
  }

  function renderSanitizedDiff(sanitizedText, findings) {
    el.sanitizedDiff.textContent = '';
    if (!sanitizedText) {
      var empty = document.createElement('span');
      empty.className = 'empty-placeholder';
      empty.textContent = 'Sanitized output will appear here in real time.';
      el.sanitizedDiff.appendChild(empty);
      el.previewNote.hidden = true;
      return;
    }

    var isTruncated = sanitizedText.length > DOM_PREVIEW_LIMIT;
    var previewLimit = computePreviewLimitEnd(sanitizedText, DOM_PREVIEW_LIMIT);

    if (isTruncated) {
      el.previewNote.textContent =
        'Large input mode: displaying first ' + formatBytes(previewLimit) +
        ' of ' + formatBytes(sanitizedText.length) +
        ' in visual diff for smooth 60fps UI. 100% of the text is scanned, counted, and exported.';
      el.previewNote.hidden = false;
    } else {
      el.previewNote.hidden = true;
    }

    var frag = document.createDocumentFragment();
    var cursor = 0;

    for (var i = 0; i < findings.length; i++) {
      var f = findings[i];
      if (f.outStart >= previewLimit) break;
      var clampedEnd = Math.min(f.outEnd, previewLimit);

      if (f.outStart > cursor) {
        frag.appendChild(document.createTextNode(sanitizedText.slice(cursor, f.outStart)));
      }
      frag.appendChild(
        createHighlightNode(f, sanitizedText.slice(f.outStart, clampedEnd), true, i)
      );
      cursor = clampedEnd;
    }

    if (cursor < previewLimit) {
      frag.appendChild(document.createTextNode(sanitizedText.slice(cursor, previewLimit)));
    }

    el.sanitizedDiff.appendChild(frag);
  }

  function renderPseudonymTable(result) {
    if (!result || state.mode !== 'pseudonym' || result.pseudonyms.length === 0) {
      el.pseudoSection.hidden = true;
      el.pseudoTbody.textContent = '';
      return;
    }

    var frag = document.createDocumentFragment();
    for (var i = 0; i < result.pseudonyms.length; i++) {
      var rowData = result.pseudonyms[i];
      var tr = document.createElement('tr');

      var tdPlaceholder = document.createElement('td');
      tdPlaceholder.textContent = rowData.placeholder;

      var tdType = document.createElement('td');
      var meta = SafeScrub.TYPE_META[rowData.type];
      tdType.textContent = meta.shortTag + ' \u2022 ' + meta.label;

      var tdCount = document.createElement('td');
      tdCount.textContent = String(rowData.occurrences);

      tr.appendChild(tdPlaceholder);
      tr.appendChild(tdType);
      tr.appendChild(tdCount);
      frag.appendChild(tr);
    }

    el.pseudoTbody.textContent = '';
    el.pseudoTbody.appendChild(frag);
    el.pseudoSection.hidden = false;
  }

  function renderAuditStats(result) {
    if (!result) {
      el.statTotal.textContent = '0';
      el.statLuhn.textContent = '0';
      el.statTime.textContent = '0 ms';
      el.statChars.textContent = '0 \u2192 0';
      for (var i = 0; i < SafeScrub.ENTITY_TYPES.length; i++) {
        var t = SafeScrub.ENTITY_TYPES[i];
        var span = el.typeChips.querySelector('[data-count-for="' + t + '"]');
        if (span) span.textContent = '0';
      }
      el.residualBadge.className = 'residual-badge residual-clean';
      el.residualBadge.textContent = '\u2705 0 sensitive items remain';
      return;
    }

    el.statTotal.textContent = result.totalFound.toLocaleString();
    el.statLuhn.textContent = result.luhnRejected.toLocaleString();
    el.statTime.textContent = result.processingMs.toFixed(1) + ' ms';
    el.statChars.textContent =
      result.originalLength.toLocaleString() + ' \u2192 ' + result.sanitizedLength.toLocaleString();

    for (var j = 0; j < SafeScrub.ENTITY_TYPES.length; j++) {
      var type = SafeScrub.ENTITY_TYPES[j];
      var countEl = el.typeChips.querySelector('[data-count-for="' + type + '"]');
      if (countEl) {
        countEl.textContent = String(result.counts[type] || 0);
      }
    }

    var rem = result.residual ? result.residual.totalRemaining : 0;
    if (rem === 0) {
      el.residualBadge.className = 'residual-badge residual-clean';
      el.residualBadge.textContent = '\u2705 0 sensitive items remain';
    } else {
      var parts = [];
      for (var k = 0; k < SafeScrub.ENTITY_TYPES.length; k++) {
        var rt = SafeScrub.ENTITY_TYPES[k];
        var rc = result.residual.counts[rt] || 0;
        if (rc > 0) {
          parts.push(rc + ' ' + SafeScrub.TYPE_META[rt].label);
        }
      }
      el.residualBadge.className = 'residual-badge residual-warn';
      el.residualBadge.textContent =
        '\u26A0 ' + rem + ' sensitive item' + (rem === 1 ? '' : 's') +
        ' remain (' + parts.join(', ') + ')';
    }
  }

  function updateExportButtons() {
    var hasText = Boolean(state.result && state.rawText.length > 0);
    el.btnCopy.disabled = !hasText;
    el.btnDownloadFile.disabled = !hasText;
    el.btnDownloadAudit.disabled = !hasText;
  }

  function applyFinishedResult(result, jobId) {
    if (jobId !== state.activeJobId) return;
    state.result = result;
    renderAuditStats(result);
    renderSanitizedDiff(result.sanitizedText, result.findings);
    if (state.viewMode === 'diff') {
      renderOriginalDiff(state.rawText, result.findings);
    }
    renderPseudonymTable(result);
    updateExportButtons();
  }

  function runSanitization() {
    var jobId = ++state.activeJobId;
    updateSourcePill();
    updateModeButtons();
    hideTooltip();

    var text = state.rawText;
    if (!text) {
      state.result = null;
      renderAuditStats(null);
      renderOriginalDiff('', []);
      renderSanitizedDiff('', []);
      renderPseudonymTable(null);
      updateExportButtons();
      return;
    }

    // Fast synchronous path for <= 250 KB
    if (text.length <= ASYNC_CHUNK_THRESHOLD) {
      var syncResult = SafeScrub.sanitize(text, {
        mode: state.mode,
        enabledTypes: state.enabledTypes
      });
      applyFinishedResult(syncResult, jobId);
      return;
    }

    // Asynchronous line-aligned chunked pipeline for large inputs (up to / above 5 MB)
    var startMs = performance.now();
    var chunks = SafeScrub.splitLineAlignedChunks(text, CHUNK_CHAR_SIZE);
    var pseudoState = SafeScrub.createPseudonymState();
    var allFindings = [];
    var sanitizedParts = [];
    var counts = Object.create(null);
    for (var t = 0; t < SafeScrub.ENTITY_TYPES.length; t++) {
      counts[SafeScrub.ENTITY_TYPES[t]] = 0;
    }
    var luhnRejected = 0;
    var sanitizedOffset = 0;
    var idx = 0;

    showBanner('info', 'Scanning large input locally (' + formatBytes(text.length) + ')...');

    function stepChunk() {
      if (jobId !== state.activeJobId) return;

      if (idx < chunks.length) {
        var ch = chunks[idx];
        var det = SafeScrub.detect(ch.text, {
          enabledTypes: state.enabledTypes,
          offsetBase: ch.offset
        });
        luhnRejected += det.luhnRejected;

        var red = SafeScrub.applyRedaction(ch.text, det.findings, state.mode, pseudoState, ch.offset);
        sanitizedParts.push(red.sanitizedText);

        for (var i = 0; i < red.items.length; i++) {
          var item = red.items[i];
          item.outStart += sanitizedOffset;
          item.outEnd += sanitizedOffset;
          allFindings.push(item);
          counts[item.type] = (counts[item.type] || 0) + 1;
        }
        sanitizedOffset += red.sanitizedText.length;
        idx++;

        if (idx < chunks.length) {
          var doneBytes = chunks[idx].offset;
          el.alertBanner.textContent =
            'Scanning locally: ' + formatBytes(doneBytes) + ' / ' + formatBytes(text.length) + '...';
          setTimeout(stepChunk, 0);
          return;
        }
      }

      // Finalize & run residual scan
      var sanitizedText = sanitizedParts.join('');
      var residual = SafeScrub.residualScan(sanitizedText);
      var endMs = performance.now();

      if (text.length > MAX_FILE_WARN_BYTES) {
        showBanner(
          'warning',
          'Large file notice (' + formatBytes(text.length) + ' > 5 MB): full text scanned and ready for export; visual diff shows a 120 KB preview window.'
        );
      } else {
        hideBanner();
      }

      applyFinishedResult({
        mode: state.mode,
        originalLength: text.length,
        sanitizedLength: sanitizedText.length,
        sanitizedText: sanitizedText,
        findings: allFindings,
        counts: counts,
        totalFound: allFindings.length,
        luhnRejected: luhnRejected,
        pseudonyms: SafeScrub.getPseudonymSummary(pseudoState),
        residual: residual,
        processingMs: Math.max(0, Number((endMs - startMs).toFixed(2)))
      }, jobId);
    }

    setTimeout(stepChunk, 0);
  }

  function scheduleSanitization() {
    clearTimeout(state.debounceTimer);
    state.debounceTimer = setTimeout(runSanitization, DEBOUNCE_MS);
  }

  // Tooltip handling
  function showTooltipForTarget(mark) {
    if (!state.result || !mark) return;
    var idx = Number(mark.getAttribute('data-idx'));
    var finding = state.result.findings[idx];
    if (!finding) return;

    var meta = SafeScrub.TYPE_META[finding.type];
    el.tooltipType.textContent = meta.shortTag + ' \u2022 ' + meta.label;
    el.tooltipBadge.textContent = finding.badge;
    el.tooltipRep.textContent = '\u2192 ' + finding.replacement;

    el.tooltip.hidden = false;
    var rect = mark.getBoundingClientRect();
    var tipRect = el.tooltip.getBoundingClientRect();
    var top = rect.top - tipRect.height - 8;
    if (top < 8) {
      top = rect.bottom + 8;
    }
    var left = Math.min(
      Math.max(8, rect.left),
      window.innerWidth - tipRect.width - 12
    );

    el.tooltip.style.top = top + 'px';
    el.tooltip.style.left = left + 'px';
  }

  function hideTooltip() {
    el.tooltip.hidden = true;
  }

  function handleMarkEvents(container) {
    container.addEventListener('mouseover', function (e) {
      var mark = e.target.closest ? e.target.closest('.pii-mark') : null;
      if (mark) showTooltipForTarget(mark);
    });
    container.addEventListener('mouseout', function (e) {
      var mark = e.target.closest ? e.target.closest('.pii-mark') : null;
      if (mark) hideTooltip();
    });
    container.addEventListener('focusin', function (e) {
      var mark = e.target.closest ? e.target.closest('.pii-mark') : null;
      if (mark) showTooltipForTarget(mark);
    });
    container.addEventListener('focusout', function (e) {
      var mark = e.target.closest ? e.target.closest('.pii-mark') : null;
      if (mark) hideTooltip();
    });
    container.addEventListener('click', function (e) {
      var mark = e.target.closest ? e.target.closest('.pii-mark') : null;
      if (mark) showTooltipForTarget(mark);
    });
  }

  // Synced scrolling between Original diff and Sanitized diff
  function bindSyncedScroll(source, target) {
    source.addEventListener('scroll', function () {
      if (state.isSyncingScroll) return;
      state.isSyncingScroll = true;
      target.scrollTop = source.scrollTop;
      target.scrollLeft = source.scrollLeft;
      requestAnimationFrame(function () {
        state.isSyncingScroll = false;
      });
    });
  }

  function handleFile(file) {
    if (!file) return;
    if (!/\.(txt|csv)$/i.test(file.name)) {
      showBanner(
        'error',
        'Unsupported file "' + file.name + '". Only .txt and .csv files are accepted.'
      );
      el.fileInput.value = '';
      return;
    }

    if (file.size > MAX_FILE_WARN_BYTES) {
      showBanner(
        'warning',
        'Large file warning: "' + file.name + '" is ' + formatBytes(file.size) +
        ' (> 5 MB). Processing in chunked local mode.'
      );
    } else {
      hideBanner();
    }

    var reader = new FileReader();
    reader.onload = function () {
      var content = typeof reader.result === 'string' ? reader.result : '';
      state.rawText = content;
      state.fileName = file.name;
      if (content.length <= 1024 * 1024) {
        el.rawInput.value = content;
      } else {
        el.rawInput.value = '';
      }
      setViewMode('diff');
      runSanitization();
    };
    reader.onerror = function () {
      showBanner('error', 'Failed to read file locally. Please check file permissions.');
    };
    reader.readAsText(file, 'UTF-8');
  }

  function triggerDownload(filename, content, mimeType) {
    var blob = new Blob([content], { type: mimeType });
    var url = URL.createObjectURL(blob);
    var link = document.createElement('a');
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    setTimeout(function () {
      URL.revokeObjectURL(url);
    }, 1000);
  }

  function clearAll() {
    clearTimeout(state.debounceTimer);
    clearTimeout(state.copyTimer);
    state.activeJobId++;
    state.rawText = '';
    state.fileName = '';
    state.result = null;
    el.rawInput.value = '';
    el.fileInput.value = '';
    el.btnCopy.textContent = 'Copy sanitized text';
    hideBanner();
    hideTooltip();
    updateSourcePill();
    setViewMode('edit');
    runSanitization();
    el.rawInput.focus();
  }

  function bindEvents() {
    el.btnSample.addEventListener('click', function () {
      hideBanner();
      state.fileName = '';
      state.rawText = SafeScrub.SAMPLE_TEXT;
      el.rawInput.value = SafeScrub.SAMPLE_TEXT;
      el.fileInput.value = '';
      setViewMode('diff');
      runSanitization();
    });

    el.btnClear.addEventListener('click', clearAll);

    el.fileBtnLabel.addEventListener('keydown', function (e) {
      if (e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        el.fileInput.click();
      }
    });

    el.fileInput.addEventListener('change', function () {
      if (el.fileInput.files && el.fileInput.files[0]) {
        handleFile(el.fileInput.files[0]);
      }
    });

    // Drag and drop on diff workspace
    el.dropZone.addEventListener('dragover', function (e) {
      e.preventDefault();
      el.dropZone.classList.add('is-dragover');
    });

    el.dropZone.addEventListener('dragleave', function (e) {
      if (e.target === el.dropZone || !el.dropZone.contains(e.relatedTarget)) {
        el.dropZone.classList.remove('is-dragover');
      }
    });

    el.dropZone.addEventListener('drop', function (e) {
      e.preventDefault();
      el.dropZone.classList.remove('is-dragover');
      if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0]) {
        handleFile(e.dataTransfer.files[0]);
      }
    });

    // Live textarea editing & immediate paste highlighting
    el.rawInput.addEventListener('input', function () {
      state.fileName = '';
      state.rawText = el.rawInput.value;
      if (state.rawText.length <= MAX_FILE_WARN_BYTES) {
        hideBanner();
      } else {
        showBanner('warning', 'Large input warning (> 5 MB). Processing asynchronously.');
      }
      scheduleSanitization();
    });

    el.rawInput.addEventListener('paste', function () {
      setTimeout(function () {
        clearTimeout(state.debounceTimer);
        state.fileName = '';
        state.rawText = el.rawInput.value;
        setViewMode('diff');
        runSanitization();
      }, 0);
    });

    // View mode toggle
    el.btnViewDiff.addEventListener('click', function () {
      setViewMode('diff');
    });
    el.btnViewEdit.addEventListener('click', function () {
      setViewMode('edit');
      el.rawInput.focus();
    });

    // Segmented Mode Control
    for (var i = 0; i < el.modeButtons.length; i++) {
      el.modeButtons[i].addEventListener('click', function () {
        var newMode = this.getAttribute('data-mode');
        if (!newMode || newMode === state.mode) return;
        state.mode = newMode;
        runSanitization();
      });
    }

    // Per-type filter chips
    el.typeChips.addEventListener('click', function (e) {
      var chip = e.target.closest ? e.target.closest('.type-chip') : null;
      if (!chip) return;
      var type = chip.getAttribute('data-type');
      if (!type) return;
      state.enabledTypes[type] = !state.enabledTypes[type];
      chip.setAttribute('aria-pressed', String(state.enabledTypes[type]));
      runSanitization();
    });

    // Copy sanitized text
    el.btnCopy.addEventListener('click', function () {
      if (!state.result) return;
      var text = state.result.sanitizedText;
      var done = function () {
        el.btnCopy.textContent = 'Copied \u2713';
        clearTimeout(state.copyTimer);
        state.copyTimer = setTimeout(function () {
          el.btnCopy.textContent = 'Copy sanitized text';
        }, 1800);
      };

      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(done, function () {
          fallbackCopy(text, done);
        });
      } else {
        fallbackCopy(text, done);
      }
    });

    // Download sanitized file
    el.btnDownloadFile.addEventListener('click', function () {
      if (!state.result) return;
      var outName = state.fileName ? 'sanitized_' + state.fileName : 'sanitized.txt';
      var isCsv = /\.csv$/i.test(outName);
      var mime = isCsv ? 'text/csv;charset=utf-8' : 'text/plain;charset=utf-8';
      triggerDownload(outName, state.result.sanitizedText, mime);
    });

    // Download audit JSON report (never raw PII)
    el.btnDownloadAudit.addEventListener('click', function () {
      if (!state.result) return;
      var report = SafeScrub.buildAuditReport(state.result, {
        fileName: state.fileName || 'pasted_text',
        enabledTypes: getEnabledTypeList()
      });
      var baseName = state.fileName
        ? state.fileName.replace(/\.[^.]+$/, '')
        : 'safescrub';
      triggerDownload(
        'audit_' + baseName + '.json',
        JSON.stringify(report, null, 2),
        'application/json;charset=utf-8'
      );
    });

    handleMarkEvents(el.originalDiff);
    handleMarkEvents(el.sanitizedDiff);
    bindSyncedScroll(el.originalDiff, el.sanitizedDiff);
    bindSyncedScroll(el.sanitizedDiff, el.originalDiff);

    document.addEventListener('keydown', function (e) {
      if (e.key === 'Escape') hideTooltip();
    });
  }

  function fallbackCopy(text, onDone) {
    var ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    try {
      document.execCommand('copy');
      onDone();
    } finally {
      document.body.removeChild(ta);
    }
  }

  // Initialize
  buildTypeChipsAndLegend();
  bindEvents();
  updateModeButtons();
  updateSourcePill();
  renderOriginalDiff('', []);
  renderAuditStats(null);
  updateExportButtons();
}());
