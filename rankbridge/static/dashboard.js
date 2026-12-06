(() => {
  "use strict";
  let apiKey = "";
  let csrfToken = "";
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
      actions.append(run, history);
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
    for (let attempt = 0; attempt < 180; attempt += 1) {
      const job = await request("/v1/audits/" + encodeURIComponent(id));
      if (job.status === "completed") {
        displayReport(job.report, project.name);
        showMessage("#project-message", "Audit completed for " + project.name + ".");
        return;
      }
      if (job.status === "failed") throw new Error(job.error || "Audit failed.");
      await new Promise((resolve) => setTimeout(resolve, 1500));
    }
    showMessage("#project-message", "Audit is still running. Open history to check its status.");
  }

  function displayReport(report, title) {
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
        if (job.report) {
          const view = node("button", "button-secondary", "Open report");
          view.type = "button";
          view.addEventListener("click", () => displayReport(job.report, project.name));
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
      await loadProjects();
      await loadVisibilityImports();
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
      connectPanel.hidden = true;
      workspace.hidden = false;
      input.value = "";
    } catch (error) {
      apiKey = "";
      showMessage("#connect-message", error.message, true);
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