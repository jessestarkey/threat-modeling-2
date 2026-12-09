// Interactive behavior for report.html: a severity filter at the top of the sidebar, and a
// highlight on the sidebar entry for the section being read. Without this script the report still
// reads in full, just without either feature.

// The severity filter hides findings below a chosen severity in the accepted, closed, and
// per-category sections. A category or focus area with nothing left to show is hidden with it, and
// so is its sidebar entry. The open-risk summary tables are counts, so they stay as they are.
(function () {
  var RANK = { low: 1, medium: 2, elevated: 3, high: 4, critical: 5 };
  var LEVELS = [["All", 1], ["Medium+", 2], ["Elevated+", 3], ["High+", 4], ["Critical", 5]];
  var SECTIONS = ["accepted-risks", "closed-risks", "risks-by-category"];
  var toc = document.querySelector("section.toc");
  if (!toc) return;

  function hide(el, hidden) {
    el.classList.toggle("sev-hidden", hidden);
    el.style.display = hidden ? "none" : "";
  }
  function severityOf(row) {
    if (row.dataset && row.dataset.sev) return RANK[row.dataset.sev] || 0;
    var cell = row.cells[0];
    var match = cell && /\bseverity-(\w+)/.exec(cell.className);
    return match ? RANK[match[1]] || 0 : 0;
  }
  function findingRows(scope) {
    return Array.prototype.filter.call(scope.querySelectorAll("table.compact-risk-table tr"),
      function (tr) { return severityOf(tr) > 0; });
  }
  function anyShown(rows) {
    return rows.some(function (tr) { return !tr.classList.contains("sev-hidden"); });
  }

  // A decision in the accepted and closed tables spans cells across its rows: a severity cell over
  // the assets at that severity, and the decision cells over the whole group. A spanned cell lives
  // in the first row of its range, so after rows are hidden each one moves to the first row still
  // shown, and its span shrinks to the rows still shown.
  function respan(tbody) {
    var rows = Array.prototype.slice.call(tbody.rows);
    if (!tbody._spans) {
      tbody._spans = { group: Array.prototype.slice.call(tbody.querySelectorAll("td.span-group")),
                       sev: [] };
      rows.forEach(function (tr) {
        var cell = tr.querySelector("td.span-sev");
        if (cell) tbody._spans.sev.push({ cell: cell, rows: [] });
        var block = tbody._spans.sev[tbody._spans.sev.length - 1];
        if (block) block.rows.push(tr);
      });
    }
    var shown = rows.filter(function (tr) { return !tr.classList.contains("sev-hidden"); });
    hide(tbody, shown.length === 0);
    if (!shown.length) return;
    tbody._spans.sev.forEach(function (block) {
      var visible = block.rows.filter(function (tr) { return !tr.classList.contains("sev-hidden"); });
      if (!visible.length) return;
      visible[0].insertBefore(block.cell, visible[0].firstChild);
      block.cell.rowSpan = visible.length;
    });
    tbody._spans.group.forEach(function (cell) {
      shown[0].appendChild(cell);
      cell.rowSpan = shown.length;
    });
  }

  var total = 0;
  var detail = document.getElementById("risks-by-category");
  if (detail) total = findingRows(detail).length;

  function apply(min) {
    SECTIONS.forEach(function (id) {
      var section = document.getElementById(id);
      if (!section) return;
      findingRows(section).forEach(function (tr) { hide(tr, severityOf(tr) < min); });
      section.querySelectorAll("tbody.decision").forEach(respan);

      // Accepted and closed risks: a category is a heading and its table.
      if (id !== "risks-by-category") {
        section.querySelectorAll("table.compact-risk-table").forEach(function (table) {
          var shown = anyShown(findingRows(table));
          hide(table, !shown);
          var heading = table.previousElementSibling;
          if (heading && heading.classList.contains("category-heading")) hide(heading, !shown);
        });
      }

      // Per-category detail: a category block holds one finding, or one block per finding when the
      // findings differ. The first block carries the category's heading and description, so it
      // stays while any later finding in the category is still shown.
      section.querySelectorAll(".category-block").forEach(function (block) {
        var findings = Array.prototype.slice.call(block.querySelectorAll(":scope > .finding"));
        var shown = anyShown(findingRows(block));
        hide(block, !shown);
        if (findings.length > 1) {
          findings.forEach(function (finding, i) {
            hide(finding, i > 0 && !anyShown(findingRows(finding)));
          });
        }
      });

      // A focus-area heading goes when everything under it, up to the next one, is hidden.
      section.querySelectorAll("h2.domain-heading").forEach(function (heading) {
        var shown = false;
        for (var el = heading.nextElementSibling; el && !el.matches("h2.domain-heading");
             el = el.nextElementSibling) {
          if (!el.classList.contains("sev-hidden")) { shown = true; break; }
        }
        hide(heading, !shown);
      });
    });

    document.querySelectorAll(".toc-list li > a:first-child").forEach(function (a) {
      var target = document.getElementById(decodeURIComponent(a.getAttribute("href").slice(1)));
      if (target) hide(a.parentElement, target.classList.contains("sev-hidden"));
    });

    var shown = detail ? findingRows(detail).filter(function (tr) {
      return !tr.classList.contains("sev-hidden");
    }).length : 0;
    count.textContent = "Showing " + shown + " of " + total + " findings";
    buttons.forEach(function (b) { b.classList.toggle("sev-on", Number(b.value) === min); });
    window.dispatchEvent(new Event("scroll"));
  }

  var bar = document.createElement("div");
  bar.className = "sev-filter";
  var label = document.createElement("div");
  label.className = "sev-filter-label";
  label.textContent = "Show findings";
  bar.appendChild(label);
  var buttons = LEVELS.map(function (level) {
    var b = document.createElement("button");
    b.type = "button";
    b.textContent = level[0];
    b.value = level[1];
    b.addEventListener("click", function () { apply(level[1]); });
    bar.appendChild(b);
    return b;
  });
  var count = document.createElement("div");
  count.className = "sev-filter-count";
  bar.appendChild(count);
  toc.insertBefore(bar, toc.firstChild);
  apply(1);
})();

// Highlights the sidebar entry for the section being read. The current section is the last shown
// one whose heading has scrolled past the top of the window. Where a part and its first section
// share a target, the deeper entry is the one highlighted.
(function () {
  var links = Array.prototype.slice.call(document.querySelectorAll(".toc-list li > a:first-child"));
  var entries = [];
  links.forEach(function (a) {
    var target = document.getElementById(decodeURIComponent(a.getAttribute("href").slice(1)));
    if (target) entries.push({ item: a.parentElement, target: target });
  });
  if (!entries.length) return;

  var current = null;
  function update() {
    var chosen = null;
    entries.forEach(function (e) {
      if (e.target.classList.contains("sev-hidden")) return;
      if (!chosen || e.target.getBoundingClientRect().top <= 120) chosen = e;
    });
    if (!chosen || chosen === current) return;
    if (current) current.item.classList.remove("toc-active");
    chosen.item.classList.add("toc-active");
    current = chosen;
    var sidebar = document.querySelector("section.toc");
    if (sidebar && getComputedStyle(sidebar).position === "fixed") {
      // Scrolls only the sidebar, never the page, to keep the highlighted entry in view.
      var box = chosen.item.getBoundingClientRect();
      if (box.top < 40) sidebar.scrollTop += box.top - 40;
      else if (box.bottom > window.innerHeight - 40) sidebar.scrollTop += box.bottom - window.innerHeight + 40;
    }
  }

  var pending = false;
  window.addEventListener("scroll", function () {
    if (pending) return;
    pending = true;
    window.requestAnimationFrame(function () { pending = false; update(); });
  }, { passive: true });
  window.addEventListener("resize", update);
  update();
})();
