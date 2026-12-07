(() => {
  "use strict";
  let apiKey = "";
  let csrfToken = "";
  let currentAuditId = "";
  let wordpressWriteEnabled = false;
  const $ = (selector) => document.querySelector(selector);
  const connectPanel = $("#connect-panel");
  const workspace = $("#workspace");
  const projectsRoot = $("#projects");
  const results = $("#results");
  const resultsContent = $("#results-content");

  async function request(path, options = {}) {
    const response = await fetch(path, {
      ...options,
      credentials: "same-origin",
      headers: {
        ...(options.body ? {"Content-Type": "application/json"} : {}),
        ...(apiKey ? {"Authorization": "Bearer " + apiKey} : {}),
        ...(csrfToken ? {"X-CSRF-Token": csrfToken} : {}),
        ...(options.headers || {})
      }
    });
    const payload = await response.json().catch(() => ({}));
    if (!response.ok) {
      const detail = payload.detail;
      const message = Array.isArray(detail)
        ? detail.map((item) => {
            const location = Array.isArray(item.loc) ? item.loc.slice(1).join(".") : "";
            return (location ? location + ": " : "") + (item.msg || "Invalid value");
          }).join("; ")
        : (typeof detail === "string" ? detail : "Request failed (" + response.status + ")");
      throw new Error(message);
    }
    return payload;
  }

  async function streamAuditProgress(id, onProgress, signal) {
    const response = await fetch(
      "/v1/audits/" + encodeURIComponent(id) + "/progress/stream",
      {
        credentials: "same-origin",
        signal,
        headers: {
          ...(apiKey ? {"Authorization": "Bearer " + apiKey} : {}),
          ...(csrfToken ? {"X-CSRF-Token": csrfToken} : {})
        }
      }
    );
    if (!response.ok) {
      const payload = await response.json().catch(() => ({}));
      throw new Error(payload.detail || "Progress stream unavailable.");
    }
    if (!response.body || !response.body.getReader) return;
    const reader = response.body.getReader();
    const decoder = new TextDecoder();
    let buffer = "";
    const consumeBlocks = () => {
      const blocks = buffer.split(/\r?\n\r?\n/);
      buffer = blocks.pop() || "";
      blocks.forEach((block) => {
        const data = block.split(/\r?\n/)
          .filter((line) => line.startsWith("data:"))
          .map((line) => line.slice(5).trim())
          .join("\n");
        if (data && data !== "{}") {
          try { onProgress(JSON.parse(data)); } catch (_) { /* Ignore malformed frames. */ }
        }
      });
    };
    while (true) {
      const chunk = await reader.read();
      buffer += decoder.decode(chunk.value || new Uint8Array(), {stream: !chunk.done});
      consumeBlocks();
      if (chunk.done) break;
    }
  }

  function node(tag, className, value) {
    const element = document.createElement(tag);
    if (className) element.className = className;
    if (value !== undefined) element.textContent = value;
    return element;
  }

  function scoreFor(report) {
    const weights = {critical: 15, high: 8, medium: 4, low: 1};
    return Math.max(0, 100 - (report.findings || []).reduce(
      (sum, finding) => sum + (weights[finding.severity] || 0), 0
    ));
  }

  function showMessage(selector, message, error = false) {
    const target = $(selector);
    target.textContent = message;
    target.classList.toggle("error", error);
  }

  async function loadVisibilityImports() {
    const root = $("#visibility-imports");
    if (!root) return;
    try {
      const imports = await request("/v1/visibility?limit=20");
      root.replaceChildren();
      if (!imports.length) {
        root.append(node("p", "empty-state", "No Search Console imports yet."));
        return;
      }
      imports.forEach((item) => {
        const card = node("article", "visibility-card");
        const heading = node("div", "visibility-card-heading");
        heading.append(
          node("strong", "", item.source_name),
          node("span", "muted", new Date(item.created_at).toLocaleString())
        );
        const report = item.report || {};
        const metrics = node("div", "visibility-metrics");
        metrics.append(
          node("div", "", String(report.clicks ?? 0) + " clicks"),
          node("div", "", Number(report.impressions || 0).toLocaleString() + " impressions"),
          node("div", "", (Number(report.ctr || 0) * 100).toFixed(2) + "% CTR"),
          node("div", "", Number(report.average_position || 0).toFixed(2) + " avg. position")
        );
        const summary = node("p", "muted", String(report.rows_imported || 0) + " rows imported · " +
          String(report.rows_rejected || 0) + " rejected · " + (report.dimension || "unknown") + " dimension");
        card.append(heading, metrics, summary);
        (report.warnings || []).slice(0, 3).forEach((warning) => {
          card.append(node("p", "visibility-warning", warning));
        });
        root.append(card);
      });
    } catch (error) {
      showMessage("#visibility-list-message", error.message, true);
    }
  }

  async function loadWordPressStatus() {
    if (!csrfToken) return;
    try {
      const status = await request("/v1/integrations/wordpress");
      wordpressWriteEnabled = Boolean(status.write_enabled);
      $("#wordpress-connect-form").hidden = true;
      $("#wordpress-connected").hidden = false;
      $("#wordpress-account-status").textContent =
        status.wp_user_name + " · " + status.site_url + " · " +
        (wordpressWriteEnabled
          ? "Restricted write mode enabled: approved post title/excerpt updates only."
          : "Read-only mode: no WordPress content writes are enabled.");
      await loadWordPressContent();
      await loadWordPressDrafts();
    } catch (error) {
      $("#wordpress-connected").hidden = true;
      $("#wordpress-connect-form").hidden = false;
      if (!error.message.includes("not connected")) {
        showMessage("#wordpress-message", error.message, true);
      }
    }
  }

  async function loadWordPressContent() {
    const root = $("#wordpress-content-list");
    try {
      const type = $("#wordpress-content-type").value;
      const result = await request(
        "/v1/integrations/wordpress/content?content_type=" + encodeURIComponent(type) +
        "&page=1&per_page=20"
      );
      root.replaceChildren();
      if (!result.items.length) {
        root.append(node("p", "empty-state", "No published " + type + " were returned."));
        return;
      }
      result.items.forEach((item) => {
        const card = node("article", "wordpress-content-card");
        card.append(
          node("strong", "", item.title || "(Untitled)"),
          node("p", "muted", item.slug || ""),
          node("p", "", item.excerpt || "No excerpt.")
        );
        if (currentAuditId) {
          const draftButton = node("button", "button-secondary", "Draft SEO metadata with AI");
          draftButton.type = "button";
          draftButton.addEventListener("click", () => createWordPressDraft(item.id, draftButton));
          card.append(draftButton);
        }
        root.append(card);
      });
      showMessage("#wordpress-message",
        "Loaded " + result.items.length + " published " + type + " · " +
        result.total + " total on the WordPress site.");
    } catch (error) {
      showMessage("#wordpress-message", error.message, true);
    }
  }

  function renderWordPressDrafts(drafts) {
    const root = $("#wordpress-drafts");
    root.replaceChildren();
    if (!drafts.length) {
      root.append(node("p", "empty-state", "No WordPress content drafts yet."));
      return;
    }
    drafts.forEach((draft) => {
      const card = node("article", "wordpress-draft-card");
      const heading = node("div", "wordpress-draft-heading");
      heading.append(
        node("strong", "", "Post #" + draft.post_id + " · " + draft.decision.toUpperCase()),
        node("span", "muted", new Date(draft.created_at).toLocaleString())
      );
      const comparison = node("div", "wordpress-diff-grid");
      const current = node("section", "wordpress-diff-column wordpress-diff-current");
      current.setAttribute("aria-label", "Current WordPress content");
      current.append(node("h4", "", "Current on WordPress"));
      const proposed = node("section", "wordpress-diff-column wordpress-diff-proposed");
      proposed.setAttribute("aria-label", "Proposed RankBridge draft");
      proposed.append(node("h4", "", "Proposed change"));
      [
        ["Title", draft.current_title || "(empty)", draft.proposed_title],
        ["Excerpt", draft.current_excerpt || "(empty)", draft.proposed_excerpt]
      ].forEach(([label, before, after]) => {
        const beforeField = node("div", "wordpress-diff-field");
        beforeField.append(node("span", "wordpress-diff-label", label),
          node("p", "wordpress-diff-value", before));
        const afterField = node("div", "wordpress-diff-field");
        afterField.append(node("span", "wordpress-diff-label", label),
          node("p", "wordpress-diff-value", after));
        current.append(beforeField);
        proposed.append(afterField);
      });
      comparison.append(current, proposed);
      card.append(heading, comparison,
        node("p", "", draft.rationale),
        node("p", "muted", "Evidence: " + (draft.based_on_finding_codes || []).join(", ")),
        node("p", "muted", "Status: " + draft.execution_status + " · Provider: " + draft.provider_model));
      (draft.limitations || []).forEach((limitation) => {
        card.append(node("p", "muted", limitation));
      });
      const actions = node("div", "fix-decision-actions");
      if (wordpressWriteEnabled && draft.decision === "approved" &&
          draft.execution_status === "not_implemented") {
        const applyButton = node("button", "button-primary", "Apply approved title/excerpt");
        applyButton.type = "button";
        applyButton.addEventListener("click", async () => {
          if (!window.confirm("Update this published WordPress post's title and excerpt? The action is recorded and a guarded rollback will be available.")) return;
          applyButton.disabled = true;
          try {
            await request("/v1/integrations/wordpress/drafts/" +
              encodeURIComponent(draft.id) + "/apply", {
                method: "POST", body: JSON.stringify({confirm: true})
              });
            await loadWordPressDrafts();
            showMessage("#wordpress-message", "Approved title and excerpt applied to WordPress.");
          } catch (error) {
            showMessage("#wordpress-message", error.message, true);
            applyButton.disabled = false;
          }
        });
        actions.append(applyButton);
      }
      if (wordpressWriteEnabled && draft.execution_status === "applied") {
        const rollbackButton = node("button", "button-secondary", "Rollback title/excerpt");
        rollbackButton.type = "button";
        rollbackButton.addEventListener("click", async () => {
          if (!window.confirm("Restore the previous title and excerpt? Rollback is blocked if the post has changed since RankBridge applied it.")) return;
          rollbackButton.disabled = true;
          try {
            await request("/v1/integrations/wordpress/drafts/" +
              encodeURIComponent(draft.id) + "/rollback", {
                method: "POST", body: JSON.stringify({confirm: true})
              });
            await loadWordPressDrafts();
            showMessage("#wordpress-message", "Previous title and excerpt restored.");
          } catch (error) {
            showMessage("#wordpress-message", error.message, true);
            rollbackButton.disabled = false;
          }
        });
        actions.append(rollbackButton);
      }
      if (["applying", "rolling_back"].includes(draft.execution_status) ||
          (draft.execution_status === "needs_reconciliation" &&
           draft.post_lock_status === "needs_reconciliation")) {
        card.append(node("p", "visibility-warning",
          draft.post_lock_reason ||
          "The WordPress operation could not be verified. Inspect the live post manually."));
      }
      if (wordpressWriteEnabled && draft.execution_status === "needs_reconciliation" &&
          draft.post_lock_status === "needs_reconciliation") {
        const resolution = node("div", "wordpress-lock-resolution");
        resolution.append(node("p", "muted",
          "After checking the live WordPress post and confirming its actual title and excerpt, add a short note to clear the safety lock."));
        const comment = node("textarea", "wordpress-lock-comment");
        comment.rows = 2;
        comment.maxLength = 500;
        comment.placeholder = "Describe the manual inspection (at least 5 characters)…";
        const resolveButton = node("button", "button-secondary", "I inspected the post — resolve lock");
        resolveButton.type = "button";
        resolveButton.addEventListener("click", async () => {
          if (comment.value.trim().length < 5) {
            showMessage("#wordpress-message", "Add a short manual inspection note first.", true);
            return;
          }
          if (!window.confirm("Have you manually inspected the live WordPress post and confirmed its current state?")) return;
          resolveButton.disabled = true;
          try {
            await request(
              "/v1/integrations/wordpress/posts/" + encodeURIComponent(draft.post_id) + "/resolve-lock",
              {
                method: "POST",
                body: JSON.stringify({
                  confirm_manual_review: true,
                  comment: comment.value.trim()
                })
              }
            );
            await loadWordPressDrafts();
            showMessage("#wordpress-message",
              "Safety lock cleared. Create a fresh draft before making another update.");
          } catch (error) {
            showMessage("#wordpress-message", error.message, true);
            resolveButton.disabled = false;
          }
        });
        resolution.append(comment, resolveButton);
        card.append(resolution);
      } else if (draft.execution_status === "needs_reconciliation" &&
                 !draft.post_lock_status) {
        card.append(node("p", "muted",
          "This operation was manually reconciled. Create a fresh draft for any further update."));
      }
      ["approved", "rejected"].forEach((decision) => {
        const button = node("button", "button-secondary",
          decision === "approved" ? "Approve draft for future publishing" : "Reject draft");
        button.type = "button";
        button.disabled = draft.decision === decision;
        button.addEventListener("click", async () => {
          button.disabled = true;
          try {
            await request("/v1/integrations/wordpress/drafts/" +
              encodeURIComponent(draft.id) + "/decision", {
                method: "POST",
                body: JSON.stringify({decision, comment: ""})
              });
            await loadWordPressDrafts();
            showMessage("#wordpress-message",
              "Draft decision saved. No WordPress content was changed.");
          } catch (error) {
            showMessage("#wordpress-message", error.message, true);
            button.disabled = false;
          }
        });
        actions.append(button);
      });
      card.append(actions);
      root.append(card);
    });
  }

  async function loadWordPressDrafts() {
    try {
      const drafts = await request("/v1/integrations/wordpress/drafts?limit=20");
      renderWordPressDrafts(drafts);
    } catch (error) {
      showMessage("#wordpress-message", error.message, true);
    }
  }

  async function createWordPressDraft(postId, button) {
    if (!currentAuditId) {
      showMessage("#wordpress-message", "Open a completed audit report first.", true);
      return;
    }
    button.disabled = true;
    try {
      await request("/v1/integrations/wordpress/drafts", {
        method: "POST",
        body: JSON.stringify({post_id: postId, audit_id: currentAuditId})
      });
      await loadWordPressDrafts();
      showMessage("#wordpress-message",
        "AI draft created for review. It has not been published to WordPress.");
    } catch (error) {
      showMessage("#wordpress-message", error.message, true);
    } finally {
      button.disabled = false;
    }
  }

  function defaultGscDates() {
    const end = new Date();
    end.setUTCDate(end.getUTCDate() - 3);
    const start = new Date(end);
    start.setUTCDate(start.getUTCDate() - 27);
    const iso = (value) => value.toISOString().slice(0, 10);
    $("#gsc-start-date").value = iso(start);
    $("#gsc-end-date").value = iso(end);
  }

  async function loadGscIntegration() {
    if (!csrfToken) return;
    try {
      const result = await request("/v1/integrations/google-search-console/properties");
      const select = $("#gsc-property");
      select.replaceChildren();
      const ownerProperties = (result.properties || []).filter((item) => item.is_owner);
      (result.properties || []).forEach((property) => {
        const option = node("option", "", property.site_url + " · " + property.permission_level);
        option.value = property.site_url;
        option.disabled = !property.is_owner;
        select.append(option);
      });
      if (ownerProperties.length) {
        select.value = ownerProperties[0].site_url;
      }
      $("#gsc-connect-button").textContent = "Reconnect Google account";
      $("#gsc-connected").hidden = false;
      $("#gsc-connect-message").textContent = ownerProperties.length
        ? ownerProperties.length + " owner-level property/properties available."
        : "Google is connected, but no owner-level properties are available for syncing.";
      $("#gsc-sync-button").disabled = ownerProperties.length === 0;
      $("#gsc-compare-button").disabled = ownerProperties.length === 0;
      $("#gsc-schedule-submit").disabled = ownerProperties.length === 0;
      await loadGscSyncHistory();
      await loadGscSchedules();
    } catch (error) {
      $("#gsc-connected").hidden = true;
      $("#gsc-connect-button").textContent = "Connect Google Search Console";
      if (error.message.includes("not connected")) {
        showMessage("#gsc-connect-message", "Google Search Console is not connected yet.");
      } else {
        showMessage("#gsc-connect-message", error.message, true);
      }
    }
  }

  function renderGscComparison(comparison) {
    const root = $("#gsc-comparison");
    root.replaceChildren();
    root.hidden = false;
    root.append(node("h3", "", "Period comparison · " + comparison.site_url));
    const periods = node("div", "gsc-period-grid");
    [
      ["Current period", comparison.current_period],
      ["Previous period", comparison.previous_period]
    ].forEach(([label, period]) => {
      const card = node("article", "gsc-period-card");
      card.append(
        node("strong", "", label),
        node("p", "muted", period.start_date + " to " + period.end_date)
      );
      const metrics = node("div", "visibility-metrics");
      metrics.append(
        node("div", "", Number(period.clicks || 0).toLocaleString() + " clicks"),
        node("div", "", Number(period.impressions || 0).toLocaleString() + " impressions"),
        node("div", "", (Number(period.ctr || 0) * 100).toFixed(2) + "% CTR"),
        node("div", "", Number(period.average_position || 0).toFixed(2) + " avg. position")
      );
      card.append(metrics);
      periods.append(card);
    });
    root.append(periods);
    const changes = comparison.changes || [];
    root.append(node("h4", "", "Largest query/page changes"));
    if (!changes.length) {
      root.append(node("p", "empty-state", "No query/page rows were returned for either period."));
    } else {
      const table = document.createElement("table");
      table.className = "gsc-change-table";
      const header = document.createElement("tr");
      ["Query / page", "Clicks Δ", "Impressions Δ", "CTR Δ (pp)", "Position Δ"].forEach((label) => {
        header.append(node("th", "", label));
      });
      const thead = document.createElement("thead");
      thead.append(header);
      table.append(thead);
      const tbody = document.createElement("tbody");
      changes.slice(0, 20).forEach((change) => {
        const row = document.createElement("tr");
        const key = change[comparison.dimension] || "";
        const signed = (value) => (Number(value) > 0 ? "+" : "") + Number(value || 0).toFixed(2);
        row.append(
          node("td", "gsc-change-key", key),
          node("td", "", signed(change.clicks_delta)),
          node("td", "", signed(change.impressions_delta)),
          node("td", "", signed(change.ctr_delta_percentage_points)),
          node("td", "", signed(change.average_position_delta))
        );
        tbody.append(row);
      });
      table.append(tbody);
      root.append(table);
    }
    root.append(node("p", "muted", comparison.position_note || "Lower average position is better."));
    const signals = comparison.review_signals || [];
    root.append(node("h4", "", "Review signals"));
    if (!signals.length) {
      root.append(node("p", "empty-state", "No large changes crossed the review thresholds in this comparison."));
    } else {
      const signalList = node("div", "gsc-signal-list");
      signals.forEach((signal) => {
        const card = node("article", "gsc-signal " + (signal.severity || "info"));
        const heading = node("div", "gsc-signal-heading");
        heading.append(
          node("span", "gsc-signal-severity", String(signal.severity || "info").toUpperCase()),
          node("strong", "", signal[comparison.dimension] || "Search dimension")
        );
        card.append(heading, node("p", "", signal.message || signal.type));
        signalList.append(card);
      });
      root.append(signalList);
    }
    root.append(node("p", "muted", comparison.review_signal_note ||
      "Review signals are threshold-based prompts, not proof of a cause."));
  }

  async function loadGscSyncHistory() {
    const root = $("#gsc-sync-history");
    try {
      const syncs = await request("/v1/integrations/google-search-console/syncs?limit=10");
      root.replaceChildren();
      if (!syncs.length) {
        root.append(node("p", "empty-state", "No live Search Console syncs yet."));
        return;
      }
      syncs.forEach((sync) => {
        const card = node("article", "visibility-card");
        const report = sync.report || {};
        const heading = node("div", "visibility-card-heading");
        heading.append(
          node("strong", "", sync.site_url),
          node("span", "muted", new Date(sync.created_at).toLocaleString())
        );
        const metrics = node("div", "visibility-metrics");
        metrics.append(
          node("div", "", Number(report.clicks || 0).toLocaleString() + " clicks"),
          node("div", "", Number(report.impressions || 0).toLocaleString() + " impressions"),
          node("div", "", (Number(report.ctr || 0) * 100).toFixed(2) + "% CTR"),
          node("div", "", Number(report.average_position || 0).toFixed(2) + " avg. position")
        );
        card.append(heading, metrics,
          node("p", "muted", sync.dimension + " · " + sync.start_date + " to " + sync.end_date +
            " · " + String(report.rows_returned || 0) + " rows"));
        if (report.possibly_truncated) {
          card.append(node("p", "visibility-warning", "Result reached the requested row limit; consider a narrower date range."));
        }
        root.append(card);
      });
    } catch (error) {
      showMessage("#gsc-message", error.message, true);
    }
  }

  async function loadGscSchedules() {
    const root = $("#gsc-schedules-list");
    try {
      const schedules = await request("/v1/integrations/google-search-console/schedules");
      root.replaceChildren();
      if (!schedules.length) {
        root.append(node("p", "empty-state", "No automatic refresh schedules yet."));
        return;
      }
      schedules.forEach((schedule) => {
        const card = node("article", "visibility-card");
        const heading = node("div", "visibility-card-heading");
        heading.append(
          node("strong", "", schedule.site_url),
          node("span", schedule.enabled ? "badge badge-success" : "badge",
            schedule.enabled ? "Active" : "Paused")
        );
        card.append(heading);
        card.append(node("p", "muted",
          schedule.dimension + " · every " + schedule.frequency_hours +
          " hours · last " + schedule.lookback_days + " days"));
        card.append(node("p", "muted",
          "Next run: " + new Date(schedule.next_run_at).toLocaleString()));
        if (schedule.last_run_at) {
          card.append(node("p", "muted",
            "Last successful sync: " + new Date(schedule.last_run_at).toLocaleString()));
        }
        if (schedule.last_error) {
          card.append(node("p", "error", schedule.last_error));
        }
        const actions = node("div", "card-actions");
        const toggle = node("button", "button-secondary",
          schedule.enabled ? "Pause" : "Resume");
        toggle.type = "button";
        toggle.addEventListener("click", async () => {
          toggle.disabled = true;
          try {
            await request(
              "/v1/integrations/google-search-console/schedules/" +
                encodeURIComponent(schedule.id) + (schedule.enabled ? "/pause" : "/resume"),
              {method: "POST"}
            );
            await loadGscSchedules();
          } catch (error) {
            showMessage("#gsc-message", error.message, true);
            toggle.disabled = false;
          }
        });
        const remove = node("button", "button-secondary", "Delete");
        remove.type = "button";
        remove.addEventListener("click", async () => {
          remove.disabled = true;
          try {
            await request(
              "/v1/integrations/google-search-console/schedules/" +
                encodeURIComponent(schedule.id),
              {method: "DELETE"}
            );
            await loadGscSchedules();
          } catch (error) {
            showMessage("#gsc-message", error.message, true);
            remove.disabled = false;
          }
        });
        actions.append(toggle, remove);
        card.append(actions);
        root.append(card);
      });
    } catch (error) {
      showMessage("#gsc-message", error.message, true);
    }
  }

  async function loadBingSites() {
    const select = $("#bing-site");
    const sites = await request("/v1/integrations/bing-webmaster/sites");
    select.replaceChildren();
    sites.forEach((site) => {
      const option = document.createElement("option");
      option.value = site.site_url;
      option.textContent = site.name || site.site_url;
      select.append(option);
    });
    $("#bing-sync-button").disabled = sites.length === 0;
    if (!sites.length) {
      showMessage("#bing-message", "No Bing Webmaster sites are available for this account.", true);
    }
  }

  async function loadBingHistory() {
    const root = $("#bing-sync-history");
    const history = await request("/v1/integrations/bing-webmaster/history");
    root.replaceChildren();
    if (!history.length) {
      root.append(node("p", "empty-state", "No Bing traffic snapshots yet."));
      return;
    }
    history.forEach((entry) => {
      const card = node("article", "visibility-card");
      card.append(node("strong", "", entry.site_url));
      card.append(node("p", "muted",
        entry.start_date + " to " + entry.end_date));
      const report = entry.report || {};
      card.append(node("p", "muted",
        Number(report.clicks || 0).toLocaleString() + " clicks · " +
        Number(report.impressions || 0).toLocaleString() + " impressions"));
      root.append(card);
    });
  }

  async function loadBingSchedules() {
    const root = $("#bing-schedules-list");
    const schedules = await request("/v1/integrations/bing-webmaster/schedules");
    root.replaceChildren();
    if (!schedules.length) {
      root.append(node("p", "empty-state", "No automatic Bing refresh schedules yet."));
      return;
    }
    schedules.forEach((schedule) => {
      const card = node("article", "visibility-card");
      const heading = node("div", "visibility-card-heading");
      heading.append(
        node("strong", "", schedule.site_url),
        node("span", schedule.enabled ? "badge badge-success" : "badge",
          schedule.enabled ? "Active" : "Paused")
      );
      card.append(heading);
      card.append(node("p", "muted",
        "Every " + schedule.frequency_hours + " hours · last " +
        schedule.lookback_days + " days"));
      card.append(node("p", "muted",
        "Next run: " + new Date(schedule.next_run_at).toLocaleString()));
      if (schedule.last_run_at) {
        card.append(node("p", "muted",
          "Last successful sync: " + new Date(schedule.last_run_at).toLocaleString()));
      }
      if (schedule.last_error) card.append(node("p", "error", schedule.last_error));
      const actions = node("div", "card-actions");
      const toggle = node("button", "button-secondary",
        schedule.enabled ? "Pause" : "Resume");
      toggle.type = "button";
      toggle.addEventListener("click", async () => {
        toggle.disabled = true;
        try {
          await request(
            "/v1/integrations/bing-webmaster/schedules/" +
              encodeURIComponent(schedule.id) + (schedule.enabled ? "/pause" : "/resume"),
            {method: "POST"}
          );
          await loadBingSchedules();
        } catch (error) {
          showMessage("#bing-message", error.message, true);
          toggle.disabled = false;
        }
      });
      const remove = node("button", "button-secondary", "Delete");
      remove.type = "button";
      remove.addEventListener("click", async () => {
        remove.disabled = true;
        try {
          await request(
            "/v1/integrations/bing-webmaster/schedules/" + encodeURIComponent(schedule.id),
            {method: "DELETE"}
          );
          await loadBingSchedules();
        } catch (error) {
          showMessage("#bing-message", error.message, true);
          remove.disabled = false;
        }
      });
      actions.append(toggle, remove);
      card.append(actions);
      root.append(card);
    });
  }

  async function loadBingIntegration() {
    const connect = $("#bing-connect-button");
    const connected = $("#bing-connected");
    try {
      const status = await request("/v1/integrations/bing-webmaster/status");
      if (!status.configured) {
        connect.disabled = true;
        connected.hidden = true;
        showMessage("#bing-connect-message",
          "Bing OAuth is not configured. Set RANKBRIDGE_BING_CLIENT_ID, RANKBRIDGE_BING_CLIENT_SECRET and RANKBRIDGE_BING_REDIRECT_URI.");
        return;
      }
      connect.disabled = false;
      if (!status.connected) {
        connect.hidden = false;
        connected.hidden = true;
        return;
      }
      connect.hidden = true;
      connected.hidden = false;
      await loadBingSites();
      await loadBingHistory();
      await loadBingSchedules();
    } catch (error) {
      showMessage("#bing-connect-message", error.message, true);
    }
  }

  async function startDomainVerification(project, button, card, method) {
    button.disabled = true;
    const methodLabel = method === "dns_txt" ? "DNS TXT" : "HTTPS file";
    button.textContent = "Creating challenge…";
    try {
      const challenge = await request(
        "/v1/projects/" + encodeURIComponent(project.id) + "/domain-verifications",
        {method: "POST", body: JSON.stringify({method})}
      );
      const panel = node("section", "domain-verification-panel");
      panel.append(node("h4", "", "Verify " + challenge.hostname + " via " + methodLabel));
      panel.append(node("p", "muted", challenge.instructions));
      if (method === "https_file") {
        panel.append(node("p", "muted", "Publish this plain-text file on the HTTPS website:"));
        panel.append(node("code", "domain-verification-path", challenge.file_path));
      } else {
        panel.append(node("p", "muted", "Create this DNS record:"));
        panel.append(node("code", "domain-verification-path",
          challenge.dns_record_name + "  " + challenge.dns_record_type));
      }
      panel.append(node("p", "muted",
        method === "dns_txt"
          ? "Set the TXT record value to this exact one-time token:"
          : "The file contents must be exactly this one-time token (a trailing newline is okay):"));
      const token = node("code", "domain-verification-token", challenge.verification_token);
      panel.append(token);
      const controls = node("div", "card-actions");
      const copy = node("button", "button-secondary", "Copy token/value");
      copy.type = "button";
      copy.addEventListener("click", async () => {
        try {
          await navigator.clipboard.writeText(challenge.verification_token);
          copy.textContent = "Copied";
        } catch (_) {
          copy.textContent = "Copy unavailable — select the token";
        }
      });
      const verify = node("button", "primary-small",
        method === "dns_txt" ? "I've added the TXT record — verify" : "I've uploaded the file — verify");
      verify.type = "button";
      const status = node("p", "message", "Challenge expires " +
        new Date(challenge.expires_at).toLocaleString() + ".");
      verify.addEventListener("click", async () => {
        verify.disabled = true;
        status.textContent = method === "dns_txt"
          ? "Checking DNS TXT propagation…"
          : "Checking the HTTPS file…";
        try {
          const result = await request(
            "/v1/projects/" + encodeURIComponent(project.id) +
              "/domain-verifications/" + encodeURIComponent(challenge.id) + "/verify",
            {method: "POST"}
          );
          status.textContent = "Verified: " + result.hostname;
          status.classList.remove("error");
          token.textContent = "Verification complete";
          copy.disabled = true;
          verify.textContent = "Verified";
        } catch (error) {
          status.textContent = error.message;
          status.classList.add("error");
          verify.disabled = false;
        }
      });
      controls.append(copy, verify);
      panel.append(controls, status);
      const existing = card.querySelector(".domain-verification-panel");
      if (existing) existing.remove();
      card.append(panel);
    } catch (error) {
      showMessage("#project-message", error.message, true);
    } finally {
      button.disabled = false;
      button.textContent = method === "dns_txt" ? "Verify via DNS TXT" : "Verify via HTTPS file";
    }
  }

  async function loadProjects() {
    const projects = await request("/v1/projects");
    projectsRoot.replaceChildren();
    if (!projects.length) {
      projectsRoot.append(node("div", "empty-state", "No projects yet. Add your first website above."));
      return;
    }
    projects.forEach((project) => {
      const card = node("article", "project-card");
      const heading = node("div", "project-card-heading");
      heading.append(node("h3", "", project.name), node("span", "status-pill", "PROJECT"));
      card.append(heading, node("p", "project-url", project.base_url));
      const actions = node("div", "card-actions");
      const run = node("button", "primary-small", "Run audit");
      run.type = "button";
      run.addEventListener("click", () => startAudit(project, run));
      const history = node("button", "button-secondary", "View history");
      history.type = "button";
      history.addEventListener("click", () => loadHistory(project));
      const verifyFile = node("button", "button-secondary", "Verify via HTTPS file");
      verifyFile.type = "button";
      verifyFile.addEventListener("click", () =>
        startDomainVerification(project, verifyFile, card, "https_file"));
      const verifyDns = node("button", "button-secondary", "Verify via DNS TXT");
      verifyDns.type = "button";
      verifyDns.addEventListener("click", () =>
        startDomainVerification(project, verifyDns, card, "dns_txt"));
      actions.append(run, history, verifyFile, verifyDns);
      card.append(actions);
      projectsRoot.append(card);
    });
  }

  async function startAudit(project, button) {
    button.disabled = true;
    button.textContent = "Starting…";
    try {
      const job = await request("/v1/projects/" + encodeURIComponent(project.id) + "/audits", {
        method: "POST",
        body: JSON.stringify({max_pages: 30, max_depth: 2, timeout: 10})
      });
      showMessage("#project-message", "Audit queued for " + project.name + ".");
      await pollAudit(job.id, project);
    } catch (error) {
      showMessage("#project-message", error.message, true);
    } finally {
      button.disabled = false;
      button.textContent = "Run audit";
    }
  }

  async function pollAudit(id, project) {
    const stageLabels = {
      queued: "Queued",
      starting: "Starting worker",
      resuming: "Resuming from saved progress",
      discovering_sitemap: "Discovering sitemap",
      crawling: "Crawling pages",
      analyzing: "Analyzing audit findings",
      retrying: "Retry scheduled",
      completed: "Audit complete",
      cancelled: "Audit cancelled",
      failed: "Audit failed"
    };
    const controller = new AbortController();
    let streamActive = true;
    const streamTask = streamAuditProgress(id, (progress) => {
      const stage = stageLabels[progress.stage] || progress.stage || "Processing";
      const discovered = progress.pages_discovered == null
        ? "discovered count not yet known"
        : progress.pages_discovered + " known";
      showMessage("#project-message",
        stage + " · " + progress.pages_crawled + " crawled · " +
        progress.pages_skipped + " skipped · " + discovered);
    }, controller.signal).then(() => {
      streamActive = false;
    }).catch(() => {
      streamActive = false;
    });
    try {
      for (let attempt = 0; attempt < 180; attempt += 1) {
        const job = await request("/v1/audits/" + encodeURIComponent(id));
        if (job.status === "completed") {
          controller.abort();
          await streamTask;
          displayReport(job.report, project.name, job.id);
          showMessage("#project-message", "Audit completed for " + project.name + ".");
          return;
        }
        if (job.status === "failed" || job.status === "cancelled") {
          throw new Error(job.error || (job.status === "cancelled" ? "Audit cancelled." : "Audit failed."));
        }
        if (!streamActive) {
          const progress = await request("/v1/audits/" + encodeURIComponent(id) + "/progress");
          const stage = stageLabels[progress.stage] || progress.stage || "Processing";
          const discovered = progress.pages_discovered == null
            ? "discovered count not yet known"
            : progress.pages_discovered + " known";
          showMessage("#project-message",
            stage + " · " + progress.pages_crawled + " crawled · " +
            progress.pages_skipped + " skipped · " + discovered);
        }
        await new Promise((resolve) => setTimeout(resolve, 1500));
      }
      showMessage("#project-message", "Audit is still running. Open history to check its status.");
    } finally {
      controller.abort();
      await streamTask;
    }
  }

  function displayReport(report, title, auditId) {
    currentAuditId = auditId || "";
    if (currentAuditId && csrfToken && !$("#wordpress-connected").hidden) {
      loadWordPressContent();
    }
    results.hidden = false;
    $("#results-title").textContent = title + " — audit report";
    resultsContent.replaceChildren();
    const summary = node("div", "report-summary");
    summary.append(
      node("div", "score-number", scoreFor(report) + "/100"),
      node("div", "summary-copy", (report.pages_crawled || 0) + " pages crawled · " +
        (report.pages_skipped || 0) + " skipped · " + (report.findings || []).length + " findings")
    );
    resultsContent.append(summary);
    const note = node("p", "disclaimer", "This is a heuristic diagnostic score, not a search ranking or AI citation prediction.");
    resultsContent.append(note);
    if (auditId) {
      const aiPanel = node("section", "ai-analysis-panel");
      aiPanel.append(node("h3", "", "AI-assisted analysis"));
      aiPanel.append(node("p", "muted",
        "Optional: clicking Analyze sends up to 80 audit findings to the AI provider configured by the server operator. Do not submit confidential site data unless you are authorized to share it."));
      const aiButton = node("button", "button-secondary", "Analyze this audit with AI");
      aiButton.type = "button";
      const aiMessage = node("p", "message", "");
      aiMessage.id = "ai-analysis-message";
      const aiResult = node("div", "ai-analysis-result");
      aiResult.id = "ai-analysis-result";
      aiButton.addEventListener("click", async () => {
        aiButton.disabled = true;
        aiButton.textContent = "Analyzing…";
        aiMessage.textContent = "";
        aiMessage.classList.remove("error");
        try {
          const created = await request("/v1/audits/" + encodeURIComponent(auditId) + "/analyze-ai", {
            method: "POST"
          });
          aiResult.replaceChildren(renderAIAnalysis(created.analysis));
          aiMessage.textContent = "AI analysis completed.";
        } catch (error) {
          aiMessage.textContent = error.message;
          aiMessage.classList.add("error");
        } finally {
          aiButton.disabled = false;
          aiButton.textContent = "Analyze this audit with AI";
        }
      });
      aiPanel.append(aiButton, aiMessage, aiResult);
      resultsContent.append(aiPanel);
      loadLatestAIAnalysis(auditId, aiResult);
      const fixPanel = node("section", "fix-plan-panel");
      fixPanel.append(node("h3", "", "Human-reviewed remediation plan"));
      fixPanel.append(node("p", "muted",
        "Review each vetted proposal. Approving records permission for future implementation only; no website or CMS changes are made."));
      const loadFixes = node("button", "button-secondary", "Load remediation plan");
      loadFixes.type = "button";
      const fixMessage = node("p", "message", "");
      const fixList = node("div", "fix-plan-list");
      loadFixes.addEventListener("click", () => loadFixPlan(auditId, fixList, fixMessage));
      fixPanel.append(loadFixes, fixMessage, fixList);
      resultsContent.append(fixPanel);
    }
    const list = node("div", "finding-list");
    (report.findings || []).forEach((finding) => {
      const item = node("article", "finding");
      const top = node("div", "finding-top");
      top.append(node("span", "severity " + finding.severity, finding.severity),
        node("h4", "", finding.title));
      item.append(top, node("p", "", finding.detail),
        node("p", "recommendation", "Recommendation: " + finding.recommendation),
        node("a", "finding-url", finding.url));
      list.append(item);
    });
    if (!(report.findings || []).length) list.append(node("p", "empty-state", "No findings were recorded."));
    resultsContent.append(list);
    results.scrollIntoView({behavior: "smooth", block: "start"});
  }

  function renderAIAnalysis(analysis) {
    const panel = node("section", "ai-analysis-content");
    panel.append(
      node("p", "ai-summary", analysis.summary || "No summary returned."),
      node("p", "muted", "Provider model: " + (analysis.provider_model || "configured provider"))
    );
    (analysis.insights || []).forEach((insight) => {
      const card = node("article", "ai-insight");
      const heading = node("div", "ai-insight-heading");
      heading.append(
        node("span", "severity " + insight.priority, insight.priority),
        node("h4", "", insight.title)
      );
      card.append(
        heading,
        node("p", "", insight.explanation),
        node("p", "recommendation", "Recommended action: " + insight.recommended_action),
        node("p", "muted", "Evidence: " + (insight.finding_codes || []).join(", "))
      );
      panel.append(card);
    });
    if ((analysis.limitations || []).length) {
      const limitations = node("ul", "ai-limitations");
      analysis.limitations.forEach((limitation) => limitations.append(node("li", "", limitation)));
      panel.append(node("h4", "", "Limitations"), limitations);
    }
    return panel;
  }

  async function loadLatestAIAnalysis(auditId, target) {
    try {
      const saved = await request("/v1/audits/" + encodeURIComponent(auditId) + "/ai-analysis");
      target.replaceChildren(renderAIAnalysis(saved.analysis));
    } catch (error) {
      if (!error.message.includes("not found")) {
        const message = node("p", "muted", error.message);
        target.replaceChildren(message);
      }
    }
  }

  async function loadFixPlan(auditId, root, message) {
    try {
      const plan = await request("/v1/audits/" + encodeURIComponent(auditId) + "/fix-plan");
      root.replaceChildren();
      if (!plan.proposals.length) {
        root.append(node("p", "empty-state", "No vetted automatic proposals. Review the unsupported findings manually."));
      }
      plan.proposals.forEach((proposal) => {
        const card = node("article", "fix-proposal-card");
        const heading = node("div", "fix-proposal-heading");
        heading.append(
          node("span", "fix-risk " + proposal.risk, proposal.risk.toUpperCase() + " RISK"),
          node("span", "fix-decision", "Decision: " + proposal.decision)
        );
        card.append(heading, node("h4", "", proposal.title),
          node("p", "muted", proposal.finding_code + " · " + proposal.url),
          node("p", "", proposal.proposed_change),
          node("p", "muted", "Current evidence: " + proposal.before),
          node("p", "muted", "Execution: " + proposal.execution_status));
        if (proposal.notes && proposal.notes.length) {
          proposal.notes.forEach((note) => card.append(node("p", "muted", note)));
        }
        const actions = node("div", "fix-decision-actions");
        ["approved", "rejected"].forEach((decision) => {
          const button = node("button", "button-secondary",
            decision === "approved" ? "Approve for future implementation" : "Reject");
          button.type = "button";
          button.disabled = proposal.decision === decision;
          button.addEventListener("click", async () => {
            button.disabled = true;
            try {
              await request("/v1/audits/" + encodeURIComponent(auditId) + "/fix-decisions", {
                method: "POST",
                body: JSON.stringify({
                  proposal_id: proposal.proposal_id,
                  decision,
                  comment: ""
                })
              });
              message.textContent = "Decision saved. No website changes were made.";
              await loadFixPlan(auditId, root, message);
            } catch (error) {
              message.textContent = error.message;
              message.classList.add("error");
              button.disabled = false;
            }
          });
          actions.append(button);
        });
        card.append(actions);
        root.append(card);
      });
      if (plan.unsupported_findings.length) {
        const unsupported = node("section", "unsupported-fix-list");
        unsupported.append(node("h4", "", "Manual review required"));
        plan.unsupported_findings.forEach((finding) => {
          unsupported.append(node("p", "muted",
            finding.finding_code + " · " + finding.url + " · " + finding.reason));
        });
        root.append(unsupported);
      }
      message.textContent = plan.execution_note;
      message.classList.remove("error");
    } catch (error) {
      message.textContent = error.message;
      message.classList.add("error");
    }
  }

  async function loadHistory(project) {
    try {
      const history = await request("/v1/projects/" + encodeURIComponent(project.id) + "/audits?limit=25");
      results.hidden = false;
      $("#results-title").textContent = project.name + " — audit history";
      resultsContent.replaceChildren();
      if (!history.length) {
        resultsContent.append(node("p", "empty-state", "No audits have been run for this project."));
      }
      history.forEach((job) => {
        const row = node("article", "history-row");
        const details = node("div", "");
        details.append(node("strong", "", job.status.toUpperCase()),
          node("p", "muted", new Date(job.created_at).toLocaleString()));
        row.append(details);
        if (job.status === "queued" || job.status === "running") {
          const cancel = node("button", "button-secondary", "Cancel audit");
          cancel.type = "button";
          cancel.addEventListener("click", async () => {
            cancel.disabled = true;
            try {
              const result = await request("/v1/audits/" +
                encodeURIComponent(job.id) + "/cancel", {method: "POST"});
              showMessage("#project-message",
                result.status === "cancelling"
                  ? "Cancellation requested. The active crawl will stop at its next safe completion point."
                  : "Queued audit cancelled.");
              await loadHistory(project);
            } catch (error) {
              showMessage("#project-message", error.message, true);
              cancel.disabled = false;
            }
          });
          row.append(cancel);
        } else if (job.status === "cancelling") {
          row.append(node("span", "muted", "Cancellation requested"));
        }
        if (job.report) {
          const view = node("button", "button-secondary", "Open report");
          view.type = "button";
          view.addEventListener("click", () => displayReport(job.report, project.name, job.id));
          row.append(view);
        } else if (job.error) row.append(node("span", "error", job.error));
        resultsContent.append(row);
      });
      results.scrollIntoView({behavior: "smooth", block: "start"});
    } catch (error) {
      showMessage("#project-message", error.message, true);
    }
  }

  $("#login-button").addEventListener("click", () => {
    window.location.assign("/auth/login");
  });

  $("#logout-button").addEventListener("click", async () => {
    try {
      await request("/auth/logout", {method: "POST"});
      csrfToken = "";
      apiKey = "";
      workspace.hidden = true;
      connectPanel.hidden = false;
      showMessage("#connect-message", "You have been signed out.");
    } catch (error) {
      showMessage("#project-message", error.message, true);
    }
  });

  async function bootstrapSession() {
    try {
      const session = await request("/auth/me");
      csrfToken = session.csrf_token;
      connectPanel.hidden = true;
      workspace.hidden = false;
      $("#gsc-panel").hidden = false;
      await loadProjects();
      await loadVisibilityImports();
      defaultGscDates();
      await loadGscIntegration();
      await loadBingIntegration();
      await loadWordPressStatus();
      const params = new URLSearchParams(window.location.search);
      if (params.get("gsc") === "connected") {
        showMessage("#gsc-connect-message", "Google Search Console connected successfully.");
        window.history.replaceState({}, "", "/dashboard");
      }
      if (params.get("bing") === "connected") {
        showMessage("#bing-connect-message", "Bing Webmaster connected successfully.");
        window.history.replaceState({}, "", "/dashboard");
      }
    } catch (_) {
      // No browser session: retain the API-key connection option.
    }
  }

  $("#connect-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const input = $("#api-key");
    apiKey = input.value.trim();
    try {
      await loadProjects();
      await loadVisibilityImports();
      $("#gsc-panel").hidden = true;
      $("#bing-panel").hidden = true;
      $("#wordpress-panel").hidden = true;
      connectPanel.hidden = true;
      workspace.hidden = false;
      input.value = "";
    } catch (error) {
      apiKey = "";
      showMessage("#connect-message", error.message, true);
    }
  });

  $("#wordpress-connect-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const button = event.currentTarget.querySelector("button[type=submit]");
    button.disabled = true;
    try {
      await request("/v1/integrations/wordpress/connect", {
        method: "POST",
        body: JSON.stringify({
          site_url: $("#wordpress-site-url").value.trim(),
          username: $("#wordpress-username").value.trim(),
          application_password: $("#wordpress-app-password").value,
          allow_writes: $("#wordpress-allow-writes").checked
        })
      });
      event.currentTarget.reset();
      showMessage("#wordpress-message", "WordPress connected. Loading published content…");
      await loadWordPressStatus();
    } catch (error) {
      showMessage("#wordpress-message", error.message, true);
    } finally {
      button.disabled = false;
    }
  });

  $("#wordpress-load-content").addEventListener("click", loadWordPressContent);
  $("#wordpress-content-type").addEventListener("change", loadWordPressContent);
  $("#wordpress-disconnect-button").addEventListener("click", async () => {
    try {
      const result = await request("/v1/integrations/wordpress", {method: "DELETE"});
      $("#wordpress-connected").hidden = true;
      $("#wordpress-connect-form").hidden = false;
      showMessage("#wordpress-message", result.provider_revocation === "manual_required"
        ? "Disconnected locally. Delete the Application Password from the WordPress user's Profile to revoke it at WordPress."
        : "WordPress disconnected.");
    } catch (error) {
      showMessage("#wordpress-message", error.message, true);
    }
  });

  $("#gsc-connect-button").addEventListener("click", () => {
    window.location.assign("/integrations/google-search-console/connect");
  });

  $("#gsc-disconnect-button").addEventListener("click", async () => {
    try {
      await request("/v1/integrations/google-search-console", {method: "DELETE"});
      $("#gsc-connected").hidden = true;
      $("#gsc-connect-button").textContent = "Connect Google Search Console";
      showMessage("#gsc-connect-message", "Google Search Console disconnected.");
    } catch (error) {
      showMessage("#gsc-message", error.message, true);
    }
  });

  $("#gsc-compare-button").addEventListener("click", async () => {
    const button = $("#gsc-compare-button");
    button.disabled = true;
    try {
      const comparison = await request("/v1/integrations/google-search-console/compare", {
        method: "POST",
        body: JSON.stringify({
          site_url: $("#gsc-property").value,
          start_date: $("#gsc-start-date").value,
          end_date: $("#gsc-end-date").value,
          dimension: $("#gsc-dimension").value,
          row_limit: 1000
        })
      });
      renderGscComparison(comparison);
      showMessage("#gsc-message", "Compared the selected period with the previous " +
        "equal-length period.");
    } catch (error) {
      showMessage("#gsc-message", error.message, true);
    } finally {
      button.disabled = $("#gsc-property").selectedOptions.length === 0 ||
        $("#gsc-property").selectedOptions[0].disabled;
    }
  });

  $("#gsc-schedule-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const button = $("#gsc-schedule-submit");
    button.disabled = true;
    try {
      await request("/v1/integrations/google-search-console/schedules", {
        method: "POST",
        body: JSON.stringify({
          site_url: $("#gsc-property").value,
          dimension: $("#gsc-dimension").value,
          row_limit: 1000,
          lookback_days: Number($("#gsc-schedule-lookback").value),
          frequency_hours: Number($("#gsc-schedule-frequency").value)
        })
      });
      showMessage("#gsc-message", "Automatic Search Console refresh is enabled.");
      await loadGscSchedules();
    } catch (error) {
      showMessage("#gsc-message", error.message, true);
    } finally {
      button.disabled = $("#gsc-property").selectedOptions.length === 0 ||
        $("#gsc-property").selectedOptions[0].disabled;
    }
  });

  $("#gsc-sync-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const button = $("#gsc-sync-button");
    button.disabled = true;
    try {
      const result = await request("/v1/integrations/google-search-console/sync", {
        method: "POST",
        body: JSON.stringify({
          site_url: $("#gsc-property").value,
          start_date: $("#gsc-start-date").value,
          end_date: $("#gsc-end-date").value,
          dimension: $("#gsc-dimension").value,
          row_limit: 1000
        })
      });
      const report = result.report || {};
      showMessage("#gsc-message", "Synced " + report.rows_returned +
        " rows: " + report.clicks + " clicks and " + report.impressions + " impressions.");
      await loadGscSyncHistory();
    } catch (error) {
      showMessage("#gsc-message", error.message, true);
    } finally {
      button.disabled = $("#gsc-property").selectedOptions.length === 0 ||
        $("#gsc-property").selectedOptions[0].disabled;
    }
  });

  $("#bing-connect-button").addEventListener("click", () => {
    window.location.href = "/integrations/bing-webmaster/connect";
  });

  $("#bing-sync-button").addEventListener("click", async () => {
    const button = $("#bing-sync-button");
    button.disabled = true;
    try {
      const report = await request("/v1/integrations/bing-webmaster/sync", {
        method: "POST",
        body: JSON.stringify({site_url: $("#bing-site").value})
      });
      showMessage("#bing-message",
        "Bing snapshot saved: " + Number(report.clicks || 0).toLocaleString() +
        " clicks and " + Number(report.impressions || 0).toLocaleString() + " impressions.");
      await loadBingHistory();
    } catch (error) {
      showMessage("#bing-message", error.message, true);
    } finally {
      button.disabled = !$("#bing-site").value;
    }
  });

  $("#bing-schedule-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const button = $("#bing-schedule-submit");
    button.disabled = true;
    try {
      await request("/v1/integrations/bing-webmaster/schedules", {
        method: "POST",
        body: JSON.stringify({
          site_url: $("#bing-site").value,
          lookback_days: Number($("#bing-schedule-lookback").value),
          frequency_hours: Number($("#bing-schedule-frequency").value)
        })
      });
      showMessage("#bing-message", "Automatic Bing refresh is enabled.");
      await loadBingSchedules();
    } catch (error) {
      showMessage("#bing-message", error.message, true);
    } finally {
      button.disabled = !$("#bing-site").value;
    }
  });

  $("#bing-disconnect-button").addEventListener("click", async () => {
    const button = $("#bing-disconnect-button");
    button.disabled = true;
    try {
      await request("/v1/integrations/bing-webmaster", {method: "DELETE"});
      $("#bing-connected").hidden = true;
      $("#bing-connect-button").hidden = false;
      showMessage("#bing-connect-message", "Bing connection removed from this workspace. Revoke the app from Bing account settings if needed.");
    } catch (error) {
      showMessage("#bing-message", error.message, true);
      button.disabled = false;
    }
  });

  $("#visibility-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const file = $("#visibility-file").files[0];
    if (!file) return;
    if (file.size === 0) {
      showMessage("#visibility-message", "The selected CSV file is empty.", true);
      return;
    }
    if (file.size > 1_000_000) {
      showMessage("#visibility-message", "CSV must be no larger than 1 MB.", true);
      return;
    }
    const submit = event.currentTarget.querySelector("button[type=submit]");
    submit.disabled = true;
    try {
      const csvText = await file.text();
      const sourceName = file.name.length <= 120
        ? file.name
        : file.name.slice(0, 116) + ".csv";
      const created = await request("/v1/visibility/import", {
        method: "POST",
        body: JSON.stringify({csv_text: csvText, source_name: sourceName})
      });
      event.currentTarget.reset();
      const report = created.report || {};
      const rejected = Number(report.rows_rejected || 0);
      showMessage("#visibility-message", rejected
        ? "Import saved with " + rejected + " rejected row(s). Review the warnings below."
        : "Search Console data imported successfully.");
      await loadVisibilityImports();
    } catch (error) {
      showMessage("#visibility-message", error.message, true);
    } finally {
      submit.disabled = false;
    }
  });

  $("#project-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    try {
      await request("/v1/projects", {
        method: "POST",
        body: JSON.stringify({
          name: String(form.get("name")).trim(),
          base_url: String(form.get("base_url")).trim()
        })
      });
      event.currentTarget.reset();
      showMessage("#project-message", "Project added.");
      await loadProjects();
    } catch (error) {
      showMessage("#project-message", error.message, true);
    }
  });

  $("#refresh-projects").addEventListener("click", () => loadProjects().catch(
    (error) => showMessage("#project-message", error.message, true)
  ));
  $("#close-results").addEventListener("click", () => { results.hidden = true; });
  bootstrapSession();
})();