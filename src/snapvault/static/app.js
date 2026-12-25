"use strict";

(() => {
  const THEME_KEY = "snapvault_theme";
  const state = {
    snapshots: [],
    selectedId: null,
    selectedManifest: null,
    lastPrunePreview: null,
    lastPrunePolicy: null,
  };

  const el = (id) => document.getElementById(id);

  function formatBytes(bytes) {
    if (bytes === null || bytes === undefined || Number.isNaN(Number(bytes))) return "—";
    const num = Number(bytes);
    if (num < 1024) return `${num} B`;
    const units = ["KiB", "MiB", "GiB", "TiB"];
    let val = num;
    let idx = -1;
    while (val >= 1024 && idx < units.length - 1) {
      val /= 1024;
      idx += 1;
    }
    return `${val.toFixed(val >= 100 ? 0 : 1)} ${units[idx]}`;
  }

  function shortSha(hex) {
    return hex ? `${hex.slice(0, 12)}...` : "—";
  }

  function applyTheme(theme) {
    const resolved = theme === "light" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", resolved);
    el("theme-toggle").textContent = resolved === "dark" ? "Theme: Dark" : "Theme: Light";
    try {
      localStorage.setItem(THEME_KEY, resolved);
    } catch (_) {
      /* ignore storage failure */
    }
  }

  function initTheme() {
    let saved = "dark";
    try {
      saved = localStorage.getItem(THEME_KEY) || "dark";
    } catch (_) {
      saved = "dark";
    }
    applyTheme(saved);
  }

  function showBanner(message, kind) {
    const banner = el("global-banner");
    banner.textContent = message;
    banner.className = `alert ${kind === "danger" ? "alert-danger" : "alert-success"}`;
  }

  function clearBanner() {
    const banner = el("global-banner");
    banner.textContent = "";
    banner.className = "alert hidden";
  }

  async function apiFetch(url, options = {}) {
    const resp = await fetch(url, {
      credentials: "same-origin",
      headers: { "Content-Type": "application/json", ...(options.headers || {}) },
      ...options,
    });
    const data = await resp.json().catch(() => ({}));
    if (resp.status === 401) {
      setAuthenticated(false);
      throw new Error(data.error || "Authentication required");
    }
    if (!resp.ok) {
      throw new Error(data.error || `HTTP ${resp.status}`);
    }
    return data;
  }

  function setAuthenticated(authed) {
    el("auth-view").classList.toggle("hidden", authed);
    el("dashboard-view").classList.toggle("hidden", !authed);
    el("refresh-btn").classList.toggle("hidden", !authed);
    el("scrub-header-btn").classList.toggle("hidden", !authed);
    el("logout-btn").classList.toggle("hidden", !authed);
  }

  function switchTab(tabId) {
    const mapping = [
      ["tab-explorer", "panel-explorer"],
      ["tab-diff", "panel-diff"],
      ["tab-prune", "panel-prune"],
    ];
    for (const [btnId, panelId] of mapping) {
      const active = btnId === tabId;
      const btn = el(btnId);
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-selected", active ? "true" : "false");
      el(panelId).classList.toggle("hidden", !active);
    }
  }

  function renderStats(stats) {
    el("kpi-logical").textContent = formatBytes(stats.logical_bytes);
    el("kpi-stored").textContent = formatBytes(stats.stored_bytes);
    el("kpi-savings-meta").textContent = `Space saved: ${stats.space_savings_pct}%`;
    el("kpi-ratio").textContent = `${Number(stats.dedup_ratio).toFixed(2)}x`;
    el("kpi-counts").textContent = `${stats.snapshot_count} / ${stats.chunk_count}`;
    el("kpi-unique-raw").textContent = `Unique raw: ${formatBytes(stats.unique_raw_bytes)}`;
    if (stats.repo_path) {
      el("repo-path-label").textContent = stats.repo_path;
    }
    if (stats.default_source && !el("backup-source").value) {
      el("backup-source").placeholder = stats.default_source;
    }
  }

  function renderSnapshotList() {
    const list = el("snapshot-list");
    const stateBox = el("timeline-state");
    el("timeline-count").textContent = String(state.snapshots.length);

    if (state.snapshots.length === 0) {
      list.replaceChildren();
      stateBox.textContent = "No snapshots yet. Run a backup to create your first snapshot.";
      stateBox.classList.remove("hidden");
      return;
    }

    stateBox.classList.add("hidden");
    const items = state.snapshots.map((snap) => {
      const li = document.createElement("li");
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = `snapshot-item${snap.id === state.selectedId ? " active" : ""}`;
      btn.addEventListener("click", () => selectSnapshot(snap.id));

      const topRow = document.createElement("div");
      topRow.className = "snapshot-row";

      const idSpan = document.createElement("span");
      idSpan.className = "mono";
      idSpan.textContent = snap.id;
      topRow.appendChild(idSpan);

      if (snap.label) {
        const badge = document.createElement("span");
        badge.className = "badge badge-neutral";
        badge.textContent = snap.label;
        topRow.appendChild(badge);
      }

      const metaRow = document.createElement("div");
      metaRow.className = "snapshot-row muted-text tabular";
      const leftMeta = document.createElement("span");
      leftMeta.textContent = `${snap.file_count} files · ${formatBytes(snap.total_bytes)}`;
      const rightMeta = document.createElement("span");
      rightMeta.textContent = snap.created_at.slice(0, 19).replace("T", " ");
      metaRow.append(leftMeta, rightMeta);

      btn.append(topRow, metaRow);
      li.appendChild(btn);
      return li;
    });
    list.replaceChildren(...items);
  }

  function renderDiffSelectors() {
    const selA = el("diff-a");
    const selB = el("diff-b");
    const prevA = selA.value;
    const prevB = selB.value;

    const buildOpts = () =>
      state.snapshots.map((s) => {
        const opt = document.createElement("option");
        opt.value = s.id;
        opt.textContent = s.label ? `${s.id} (${s.label})` : s.id;
        return opt;
      });

    selA.replaceChildren(...buildOpts());
    selB.replaceChildren(...buildOpts());

    if (state.snapshots.length >= 2) {
      selA.value = prevA && state.snapshots.some((s) => s.id === prevA) ? prevA : state.snapshots[1].id;
      selB.value = prevB && state.snapshots.some((s) => s.id === prevB) ? prevB : state.snapshots[0].id;
    } else if (state.snapshots.length === 1) {
      selA.value = state.snapshots[0].id;
      selB.value = state.snapshots[0].id;
    }
  }

  async function downloadSnapshotFile(snapshotId, relPath) {
    clearBanner();
    const url = `/api/snapshots/${encodeURIComponent(snapshotId)}/file?path=${encodeURIComponent(relPath)}`;
    try {
      const resp = await fetch(url, { credentials: "same-origin" });
      if (resp.status === 401) {
        const errBox = el("auth-error");
        if (errBox) {
          errBox.textContent = "Authentication required";
          errBox.classList.remove("hidden");
        }
        setAuthenticated(false);
        return;
      }
      if (!resp.ok) {
        const errData = await resp.json().catch(() => ({}));
        throw new Error(errData.error || `HTTP ${resp.status}`);
      }
      const blob = await resp.blob();
      const blobUrl = URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = blobUrl;
      const baseName = relPath.split("/").pop() || "download.bin";
      anchor.download = baseName;
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
      setTimeout(() => URL.revokeObjectURL(blobUrl), 1000);
    } catch (err) {
      showBanner(`Download failed: ${err.message}`, "danger");
    }
  }

  function renderExplorerFiles() {
    const manifest = state.selectedManifest;
    const tbody = el("explorer-tbody");
    const countBadge = el("explorer-count-badge");
    if (!manifest) {
      countBadge.textContent = "0 / 0 files";
      return;
    }

    const query = el("file-filter").value.trim().toLowerCase();
    const filtered = manifest.files.filter((f) => f.path.toLowerCase().includes(query));
    countBadge.textContent = `${filtered.length} / ${manifest.files.length} files`;

    if (filtered.length === 0) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 5;
      td.className = "muted-text";
      td.textContent = query ? "No files match your filter." : "Snapshot contains 0 files.";
      tr.appendChild(td);
      tbody.replaceChildren(tr);
      return;
    }

    const rows = filtered.map((file) => {
      const tr = document.createElement("tr");

      const tdPath = document.createElement("td");
      tdPath.className = "mono";
      tdPath.textContent = file.path;

      const tdSize = document.createElement("td");
      tdSize.className = "num";
      tdSize.textContent = formatBytes(file.size);

      const tdChunks = document.createElement("td");
      tdChunks.className = "num";
      tdChunks.textContent = String(file.chunks.length);

      const tdSha = document.createElement("td");
      tdSha.className = "mono";
      tdSha.title = file.sha256;
      tdSha.textContent = shortSha(file.sha256);

      const tdAction = document.createElement("td");
      tdAction.className = "num";
      const dlBtn = document.createElement("button");
      dlBtn.type = "button";
      dlBtn.className = "btn btn-secondary btn-sm";
      dlBtn.textContent = "Download";
      dlBtn.setAttribute("aria-label", `Download ${file.path}`);
      dlBtn.addEventListener("click", () => downloadSnapshotFile(manifest.id, file.path));
      tdAction.appendChild(dlBtn);

      tr.append(tdPath, tdSize, tdChunks, tdSha, tdAction);
      return tr;
    });
    tbody.replaceChildren(...rows);
  }

  async function selectSnapshot(snapshotId) {
    state.selectedId = snapshotId;
    renderSnapshotList();
    el("explorer-empty").textContent = "Loading snapshot manifest...";
    el("explorer-empty").classList.remove("hidden");
    el("explorer-content").classList.add("hidden");

    try {
      const manifest = await apiFetch(`/api/snapshots/${encodeURIComponent(snapshotId)}`);
      state.selectedManifest = manifest;
      el("exp-id").textContent = manifest.id;
      el("exp-details").textContent =
        `${manifest.file_count} files · ${formatBytes(manifest.total_bytes)} · ` +
        `root ${shortSha(manifest.root_checksum)}`;
      el("explorer-empty").classList.add("hidden");
      el("explorer-content").classList.remove("hidden");
      renderExplorerFiles();
    } catch (err) {
      el("explorer-empty").textContent = `Error loading snapshot: ${err.message}`;
    }
  }

  async function refreshAll() {
    const [stats, snapResp] = await Promise.all([
      apiFetch("/api/stats"),
      apiFetch("/api/snapshots"),
    ]);
    state.snapshots = snapResp.snapshots || [];
    renderStats(stats);
    renderSnapshotList();
    renderDiffSelectors();

    if (state.snapshots.length > 0) {
      const targetId =
        state.selectedId && state.snapshots.some((s) => s.id === state.selectedId)
          ? state.selectedId
          : state.snapshots[0].id;
      await selectSnapshot(targetId);
    } else {
      state.selectedId = null;
      state.selectedManifest = null;
      el("explorer-content").classList.add("hidden");
      el("explorer-empty").textContent = "No snapshots available yet.";
      el("explorer-empty").classList.remove("hidden");
    }
  }

  async function handleScrub() {
    const badge = el("scrub-badge");
    const summary = el("scrub-summary");
    badge.className = "badge badge-neutral";
    badge.textContent = "Scrubbing...";
    summary.textContent = "Verifying all chunks and snapshot root checksums...";
    try {
      const report = await apiFetch("/api/verify", { method: "POST", body: "{}" });
      if (report.ok) {
        badge.className = "badge badge-success";
        badge.textContent = "Healthy";
        summary.textContent =
          `Verified ${report.chunks_checked} chunks and ${report.snapshots_checked} snapshots ` +
          `in ${report.duration_ms} ms with 0 errors.`;
      } else {
        badge.className = "badge badge-danger";
        badge.textContent = "Corruption Detected";
        summary.textContent =
          `Corrupt chunks: ${report.chunks_corrupt}, missing: ${report.chunks_missing}. ` +
          `${(report.errors || []).slice(0, 2).join(" | ")}`;
      }
    } catch (err) {
      badge.className = "badge badge-danger";
      badge.textContent = "Scrub Failed";
      summary.textContent = err.message;
    }
  }

  function formatSignedBytes(delta) {
    const num = Number(delta || 0);
    if (Number.isNaN(num) || num === 0) return "0 B";
    return `${num > 0 ? "+" : "-"}${formatBytes(Math.abs(num))}`;
  }

  function renderDiffChunkStats(chunkStats) {
    const box = el("diff-chunk-stats");
    if (!chunkStats) {
      box.classList.add("hidden");
      return;
    }
    const pct = Number(chunkStats.reuse_pct || 0);
    el("diff-chunk-label").textContent =
      `Chunks reused: ${chunkStats.reused_chunks} / ${chunkStats.chunks_b} ` +
      `(${formatBytes(chunkStats.reused_bytes)} shared)`;
    el("diff-chunk-pct").textContent = `${pct.toFixed(1)}% reused`;
    const bar = el("diff-reuse-bar");
    bar.value = Math.max(0, Math.min(100, pct));
    el("diff-chunk-meta").textContent =
      `+${chunkStats.unique_b_chunks} new (${formatBytes(chunkStats.unique_b_bytes)}) · ` +
      `-${chunkStats.unique_a_chunks} removed (${formatBytes(chunkStats.unique_a_bytes)}) · ` +
      `${chunkStats.total_unique_chunks} total unique chunks`;
    box.classList.remove("hidden");
  }

  async function handleDiff(event) {
    event.preventDefault();
    const idA = el("diff-a").value;
    const idB = el("diff-b").value;
    const diffState = el("diff-state");
    if (!idA || !idB) return;

    diffState.textContent = "Computing diff...";
    diffState.classList.remove("hidden");
    el("diff-results").classList.add("hidden");

    try {
      const diff = await apiFetch(
        `/api/diff?from=${encodeURIComponent(idA)}&to=${encodeURIComponent(idB)}`
      );
      const summary = el("diff-summary");
      const totalDelta = Number(diff.size_delta || 0);
      const deltaBadgeClass =
        totalDelta > 0 ? "badge-success" : totalDelta < 0 ? "badge-danger" : "badge-neutral";
      const chips = [
        ["badge-success", `+${diff.added.length} Added`],
        ["badge-warning", `~${diff.modified.length} Modified`],
        ["badge-danger", `-${diff.removed.length} Removed`],
        ["badge-neutral", `${diff.unchanged_count} Unchanged`],
        [deltaBadgeClass, `Delta ${formatSignedBytes(totalDelta)}`],
      ].map(([cls, txt]) => {
        const span = document.createElement("span");
        span.className = `badge ${cls} tabular`;
        span.textContent = txt;
        return span;
      });
      summary.replaceChildren(...chips);
      renderDiffChunkStats(diff.chunk_stats || null);

      const allChanges = [...diff.added, ...diff.modified, ...diff.removed];
      const tbody = el("diff-tbody");
      if (allChanges.length === 0) {
        const tr = document.createElement("tr");
        const td = document.createElement("td");
        td.colSpan = 5;
        td.className = "muted-text";
        td.textContent = "No differences between selected snapshots.";
        tr.appendChild(td);
        tbody.replaceChildren(tr);
      } else {
        const rows = allChanges.map((item) => {
          const tr = document.createElement("tr");
          const tdStatus = document.createElement("td");
          const badge = document.createElement("span");
          const kind =
            item.status === "added"
              ? "badge-success"
              : item.status === "removed"
                ? "badge-danger"
                : "badge-warning";
          badge.className = `badge ${kind}`;
          badge.textContent = item.status;
          tdStatus.appendChild(badge);

          const tdPath = document.createElement("td");
          tdPath.className = "mono";
          tdPath.textContent = item.path;

          const tdOld = document.createElement("td");
          tdOld.className = "num";
          tdOld.textContent = item.old_size === null ? "—" : formatBytes(item.old_size);

          const tdNew = document.createElement("td");
          tdNew.className = "num";
          tdNew.textContent = item.new_size === null ? "—" : formatBytes(item.new_size);

          const deltaVal =
            item.size_delta !== undefined
              ? Number(item.size_delta)
              : Number(item.new_size || 0) - Number(item.old_size || 0);
          const tdDelta = document.createElement("td");
          tdDelta.className =
            deltaVal > 0
              ? "num delta-pos"
              : deltaVal < 0
                ? "num delta-neg"
                : "num delta-zero";
          tdDelta.textContent = formatSignedBytes(deltaVal);

          tr.append(tdStatus, tdPath, tdOld, tdNew, tdDelta);
          return tr;
        });
        tbody.replaceChildren(...rows);
      }
      diffState.classList.add("hidden");
      el("diff-results").classList.remove("hidden");
    } catch (err) {
      diffState.textContent = `Diff failed: ${err.message}`;
    }
  }

  function readPrunePolicy() {
    return {
      keep_last: Number.parseInt(el("keep-last").value, 10) || 0,
      keep_daily: Number.parseInt(el("keep-daily").value, 10) || 0,
      keep_weekly: Number.parseInt(el("keep-weekly").value, 10) || 0,
      keep_monthly: Number.parseInt(el("keep-monthly").value, 10) || 0,
    };
  }

  async function handlePrunePreview(event) {
    event.preventDefault();
    const policy = readPrunePolicy();
    const box = el("prune-preview-box");
    box.textContent = "Computing retention plan...";
    el("prune-open-dialog-btn").disabled = true;

    try {
      const report = await apiFetch("/api/prune", {
        method: "POST",
        body: JSON.stringify({ ...policy, dry_run: true }),
      });
      state.lastPrunePreview = report;
      state.lastPrunePolicy = policy;

      const summary = document.createElement("div");
      const p1 = document.createElement("p");
      p1.textContent =
        `Keep ${report.kept_ids.length} snapshot(s) · Delete ${report.deleted_ids.length} snapshot(s) · ` +
        `Reclaim ${formatBytes(report.bytes_reclaimed)} (${report.chunks_removed} chunks).`;
      summary.appendChild(p1);

      if (report.deleted_ids.length > 0) {
        const p2 = document.createElement("p");
        p2.className = "mono";
        p2.textContent = `To delete: ${report.deleted_ids.join(", ")}`;
        summary.appendChild(p2);
        el("prune-open-dialog-btn").disabled = false;
      }
      box.replaceChildren(summary);
    } catch (err) {
      box.textContent = `Preview error: ${err.message}`;
    }
  }

  function openPruneDialog() {
    const preview = state.lastPrunePreview;
    if (!preview || preview.deleted_ids.length === 0) return;

    el("prune-dialog-desc").textContent =
      `This will permanently delete ${preview.deleted_ids.length} snapshot(s) and ` +
      `garbage-collect ${preview.chunks_removed} unreferenced chunk(s).`;
    el("prune-dialog-details").textContent =
      `Reclaimable space: ${formatBytes(preview.bytes_reclaimed)} · Snapshots: ${preview.deleted_ids.join(", ")}`;
    el("prune-dialog").showModal();
  }

  async function confirmPruneExecute() {
    const policy = state.lastPrunePolicy || readPrunePolicy();
    const dialog = el("prune-dialog");
    el("prune-confirm-btn").disabled = true;
    try {
      const report = await apiFetch("/api/prune", {
        method: "POST",
        body: JSON.stringify({ ...policy, dry_run: false }),
      });
      dialog.close();
      state.lastPrunePreview = null;
      const openDialogBtn = el("prune-open-dialog-btn");
      const shouldMoveFocus =
        document.activeElement === openDialogBtn || document.activeElement === document.body;
      openDialogBtn.disabled = true;
      if (shouldMoveFocus) {
        el("prune-preview-btn")?.focus();
      }
      el("prune-preview-box").textContent =
        `Pruned ${report.deleted_ids.length} snapshot(s) and reclaimed ${formatBytes(report.bytes_reclaimed)}.`;
      showBanner(
        `Prune complete: deleted ${report.deleted_ids.length} snapshot(s), freed ${formatBytes(report.bytes_reclaimed)}.`,
        "success"
      );
      await refreshAll();
    } catch (err) {
      dialog.close();
      showBanner(`Prune failed: ${err.message}`, "danger");
    } finally {
      el("prune-confirm-btn").disabled = false;
    }
  }

  async function handleBackup(event) {
    event.preventDefault();
    const btn = el("backup-submit");
    btn.disabled = true;
    clearBanner();
    const source = el("backup-source").value.trim();
    const label = el("backup-label").value.trim();
    const rawExclude = el("backup-exclude").value;
    const excludePatterns = rawExclude
      .split(/[\n,]+/)
      .map((item) => item.trim())
      .filter(Boolean);
    const payload = {};
    if (source) payload.source = source;
    if (label) payload.label = label;
    if (excludePatterns.length > 0) payload.exclude_patterns = excludePatterns;

    try {
      const created = await apiFetch("/api/backup", {
        method: "POST",
        body: JSON.stringify(payload),
      });
      el("backup-label").value = "";
      showBanner(`Created snapshot ${created.id} (${created.file_count} files).`, "success");
      state.selectedId = created.id;
      await refreshAll();
    } catch (err) {
      showBanner(`Backup failed: ${err.message}`, "danger");
    } finally {
      btn.disabled = false;
    }
  }

  async function handleLogin(event) {
    event.preventDefault();
    const errBox = el("auth-error");
    errBox.classList.add("hidden");
    const token = el("token-input").value;
    try {
      await apiFetch("/api/session", {
        method: "POST",
        body: JSON.stringify({ token }),
      });
      el("token-input").value = "";
      setAuthenticated(true);
      await refreshAll();
    } catch (err) {
      errBox.textContent = err.message;
      errBox.classList.remove("hidden");
    }
  }

  async function handleLogout() {
    await apiFetch("/api/logout", { method: "POST", body: "{}" }).catch(() => {});
    setAuthenticated(false);
  }

  function isTypingTarget(target) {
    if (!target) return false;
    const tag = target.tagName;
    return (
      tag === "INPUT" ||
      tag === "TEXTAREA" ||
      tag === "SELECT" ||
      Boolean(target.isContentEditable)
    );
  }

  function handleGlobalKeydown(event) {
    if (event.key === "Escape") {
      const dialog = el("prune-dialog");
      if (dialog && dialog.open) {
        dialog.close();
      }
      return;
    }
    if (el("prune-dialog")?.open) return;

    if (event.ctrlKey || event.metaKey || event.altKey) return;
    if (el("dashboard-view").classList.contains("hidden")) return;
    if (isTypingTarget(event.target)) return;

    if (event.key === "/") {
      event.preventDefault();
      switchTab("tab-explorer");
      const filterInput = el("file-filter");
      if (filterInput) {
        filterInput.focus();
        filterInput.select();
      }
    } else if (event.key === "r") {
      event.preventDefault();
      refreshAll().catch((e) => showBanner(e.message, "danger"));
    }
  }

  function bindEvents() {
    el("theme-toggle").addEventListener("click", () => {
      const cur = document.documentElement.getAttribute("data-theme");
      applyTheme(cur === "dark" ? "light" : "dark");
    });
    el("auth-form").addEventListener("submit", handleLogin);
    el("logout-btn").addEventListener("click", handleLogout);
    el("refresh-btn").addEventListener("click", () => refreshAll().catch((e) => showBanner(e.message, "danger")));
    el("scrub-header-btn").addEventListener("click", handleScrub);
    el("run-scrub-btn").addEventListener("click", handleScrub);
    el("backup-form").addEventListener("submit", handleBackup);
    el("file-filter").addEventListener("input", renderExplorerFiles);
    el("diff-form").addEventListener("submit", handleDiff);
    el("prune-form").addEventListener("submit", handlePrunePreview);
    el("prune-open-dialog-btn").addEventListener("click", openPruneDialog);
    el("prune-cancel-btn").addEventListener("click", () => el("prune-dialog").close());
    el("prune-confirm-btn").addEventListener("click", confirmPruneExecute);
    document.addEventListener("keydown", handleGlobalKeydown);

    for (const tabId of ["tab-explorer", "tab-diff", "tab-prune"]) {
      el(tabId).addEventListener("click", () => switchTab(tabId));
    }
  }

  async function boot() {
    initTheme();
    bindEvents();
    try {
      await refreshAll();
      setAuthenticated(true);
    } catch (_) {
      setAuthenticated(false);
    }
  }

  document.addEventListener("DOMContentLoaded", boot);
})();
