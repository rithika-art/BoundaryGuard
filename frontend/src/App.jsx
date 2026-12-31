import { useMemo, useState } from "react";
import jsPDF from "jspdf";
import "./App.css";

const HISTORY_KEY = "scanHistory";
const MAX_FILE_SIZE = 1024 * 1024;
const SEVERITIES = ["Critical", "High", "Medium", "Low"];
const API_URL = import.meta.env.VITE_API_URL || "http://127.0.0.1:8000";

function getSeverityCounts(scan) {
  const counts = { Critical: 0, High: 0, Medium: 0, Low: 0 };
  (scan?.findings || []).forEach((finding) => {
    if (Object.hasOwn(counts, finding.severity)) {
      counts[finding.severity] += 1;
    }
  });
  return counts;
}

function formatDate(value) {
  if (!value) return "Date unavailable";
  const parsedDate = new Date(value);
  return Number.isNaN(parsedDate.getTime())
    ? "Date unavailable"
    : parsedDate.toLocaleString();
}

function readHistory() {
  const savedHistory = localStorage.getItem(HISTORY_KEY);
  if (!savedHistory) return [];

  const parsedHistory = JSON.parse(savedHistory);
  if (!Array.isArray(parsedHistory)) {
    throw new Error("Saved scan history has an invalid format.");
  }
  return parsedHistory.map((scan, index) => ({
    ...scan,
    id: scan.id || `saved-${scan.scan_date || index}-${index}`,
    scan_date: scan.scan_date || scan.scanned_at || null,
  }));
}

function loadStoredHistory() {
  try {
    return { history: readHistory(), error: "" };
  } catch (storageError) {
    console.error("Could not load scan history:", storageError);
    return {
      history: [],
      error: "Saved scan history could not be read. You can still scan files.",
    };
  }
}

function App() {
  const [initialStorage] = useState(loadStoredHistory);
  const [file, setFile] = useState(null);
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(initialStorage.error);
  const [scanHistory, setScanHistory] = useState(initialStorage.history);
  const [confirmClear, setConfirmClear] = useState(false);

  const saveHistory = (history) => {
    try {
      localStorage.setItem(HISTORY_KEY, JSON.stringify(history));
    } catch (storageError) {
      console.error("Could not save scan history:", storageError);
      setError("Scan completed, but browser storage could not save the history.");
    }
  };

  const severityCounts = useMemo(() => getSeverityCounts(result), [result]);
  const historySummary = useMemo(() => {
    return scanHistory.reduce(
      (totals, scan) => {
        const counts = getSeverityCounts(scan);
        totals.total += scan.total_issues ?? scan.findings?.length ?? 0;
        SEVERITIES.forEach((severity) => {
          totals[severity] += counts[severity];
        });
        return totals;
      },
      { total: 0, Critical: 0, High: 0, Medium: 0, Low: 0 },
    );
  }, [scanHistory]);

  const scanFile = async () => {
    if (!file) {
      setError("Choose a Python file before starting a scan.");
      return;
    }
    if (!file.name.toLowerCase().endsWith(".py")) {
      setError("Only Python source files with a .py extension are supported.");
      return;
    }
    if (file.size === 0) {
      setError("This file is empty. Choose a Python file that contains source code.");
      return;
    }
    if (file.size > MAX_FILE_SIZE) {
      setError("This file exceeds the 1 MB upload limit.");
      return;
    }

    setLoading(true);
    setError("");

    const formData = new FormData();
    formData.append("file", file);

    try {
      const response = await fetch(`${API_URL}/scan-file`, {
        method: "POST",
        body: formData,
      });
      const payload = await response.json().catch(() => ({}));
      if (!response.ok) {
        throw new Error(payload.detail || `The scan failed (HTTP ${response.status}).`);
      }

      const scan = {
        ...payload,
        id: `${Date.now()}-${Math.random().toString(36).slice(2, 9)}`,
        scan_date: payload.scan_date || new Date().toISOString(),
      };
      setResult(scan);
      const updatedHistory = [scan, ...scanHistory];
      setScanHistory(updatedHistory);
      saveHistory(updatedHistory);
    } catch (scanError) {
      console.error("Scan request failed:", scanError);
      setError(
        scanError instanceof TypeError
          ? `Could not connect to BoundaryGuard at ${API_URL}. Confirm the backend is running and try again.`
          : scanError.message || "The scan could not be completed.",
      );
    } finally {
      setLoading(false);
    }
  };

  const deleteScan = (id) => {
    const updatedHistory = scanHistory.filter((scan) => scan.id !== id);
    setScanHistory(updatedHistory);
    saveHistory(updatedHistory);
  };

  const clearHistory = () => {
    setScanHistory([]);
    saveHistory([]);
    setConfirmClear(false);
  };

  const downloadReport = () => {
    if (!result) return;

    const doc = new jsPDF();
    const pageWidth = doc.internal.pageSize.getWidth();
    const pageHeight = doc.internal.pageSize.getHeight();
    const left = 18;
    const contentWidth = pageWidth - left * 2;
    const footerY = pageHeight - 12;
    let y = 20;

    doc.setProperties({
      title: `BoundaryGuard Security Report - ${result.filename}`,
      subject: "Static analysis findings",
      author: "BoundaryGuard",
    });

    doc.setTextColor(16, 33, 54);
    doc.setFont("helvetica", "bold");
    doc.setFontSize(21);
    doc.text("BOUNDARYGUARD", left, y);
    y += 9;
    doc.setFontSize(13);
    doc.text("SECURITY SCAN REPORT", left, y);
    y += 9;

    doc.setFont("helvetica", "normal");
    doc.setFontSize(10);
    doc.setTextColor(78, 93, 110);
    doc.text(`Filename: ${result.filename || "Unknown"}`, left, y);
    y += 6;
    doc.text(`Scan date: ${formatDate(result.scan_date)}`, left, y);
    y += 8;

    doc.setFont("helvetica", "bold");
    doc.setTextColor(16, 33, 54);
    doc.text(`Total findings: ${result.total_issues ?? result.findings.length}`, left, y);
    y += 7;
    doc.setFont("helvetica", "normal");
    doc.text(
      SEVERITIES.map((severity) => `${severity}: ${severityCounts[severity]}`).join("   "),
      left,
      y,
    );
    y += 11;

    const ensureSpace = (height) => {
      if (y + height > footerY - 8) {
        doc.addPage();
        y = 20;
      }
    };

    const addWrapped = (text, indent = 0, options = {}) => {
      const lines = doc.splitTextToSize(String(text || ""), contentWidth - indent);
      const lineHeight = options.lineHeight || 5;
      ensureSpace(lines.length * lineHeight + (options.gap || 0));
      doc.text(lines, left + indent, y);
      y += lines.length * lineHeight + (options.gap || 0);
    };

    doc.setDrawColor(220, 228, 236);
    doc.line(left, y, pageWidth - left, y);
    y += 9;
    doc.setFont("helvetica", "bold");
    doc.setFontSize(12);
    doc.setTextColor(16, 33, 54);
    addWrapped("Findings", 0, { lineHeight: 6, gap: 2 });

    if (!result.findings.length) {
      doc.setFont("helvetica", "normal");
      doc.setFontSize(10);
      addWrapped("No findings were detected by the configured static checks.", 0);
    }

    result.findings.forEach((finding, index) => {
      const descriptionLines = doc.splitTextToSize(
        finding.description || "No description provided.",
        contentWidth - 5,
      ).length;
      const fixLines = doc.splitTextToSize(
        `Recommended fix: ${finding.suggested_fix || "Review this code manually."}`,
        contentWidth - 5,
      ).length;
      ensureSpace(25 + (descriptionLines + fixLines) * 5);

      doc.setFont("helvetica", "bold");
      doc.setFontSize(11);
      doc.setTextColor(16, 33, 54);
      addWrapped(`${index + 1}. ${finding.issue || "Security finding"}`);

      doc.setFont("helvetica", "normal");
      doc.setFontSize(9);
      const severityColor = {
        Critical: [185, 28, 28],
        High: [194, 65, 12],
        Medium: [161, 98, 7],
        Low: [29, 78, 216],
      }[finding.severity] || [78, 93, 110];
      doc.setTextColor(...severityColor);
      addWrapped(`Severity: ${finding.severity || "Unspecified"}  |  Line: ${finding.line ?? "N/A"}`, 2);
      doc.setTextColor(55, 65, 81);
      addWrapped(`Description: ${finding.description || "No description provided."}`, 2, { gap: 1 });
      addWrapped(`Recommended fix: ${finding.suggested_fix || "Review this code manually."}`, 2, { gap: 5 });
    });

    const pageCount = doc.internal.getNumberOfPages();
    for (let page = 1; page <= pageCount; page += 1) {
      doc.setPage(page);
      doc.setDrawColor(220, 228, 236);
      doc.line(left, footerY - 5, pageWidth - left, footerY - 5);
      doc.setFont("helvetica", "normal");
      doc.setFontSize(8);
      doc.setTextColor(110, 122, 136);
      doc.text("BoundaryGuard | Static analysis identifies potential issues, not guaranteed vulnerabilities.", left, footerY);
      doc.text(`Page ${page} of ${pageCount}`, pageWidth - left, footerY, { align: "right" });
    }

    doc.save(`BoundaryGuard_${(result.filename || "scan").replace(/\.py$/i, "")}_Report.pdf`);
  };

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <a className="brand" href="#dashboard" aria-label="BoundaryGuard dashboard">
          <span className="brand-mark" aria-hidden="true">B</span>
          <span>
            <strong>BoundaryGuard</strong>
            <small>AI SECURITY SCANNER</small>
          </span>
        </a>
        <div className="nav-label">WORKSPACE</div>
        <a className="nav-link active" href="#dashboard"><span aria-hidden="true">▦</span> Dashboard</a>
        <a className="nav-link" href="#scanner"><span aria-hidden="true">⌕</span> File scanner</a>
        <a className="nav-link" href="#history"><span aria-hidden="true">◷</span> Scan history</a>
        <div className="sidebar-note">
          <span className="status-dot" />
          <span><strong>Local analysis</strong><small>Source stays in your browser session</small></span>
        </div>
        <div className="sidebar-footer">BOUNDARYGUARD · STATIC ANALYSIS</div>
      </aside>

      <main className="main-content" id="dashboard">
        <header className="topbar">
          <div className="mobile-brand"><span className="brand-mark">B</span> BoundaryGuard</div>
          <div className="topbar-meta"><span className="status-dot" /> Security workspace</div>
        </header>

        <div className="dashboard-content">
          <section className="page-heading">
            <div>
              <p className="eyebrow">OVERVIEW</p>
              <h1>Security dashboard</h1>
              <p className="page-description">Identify potential risks in Python source code before they reach production.</p>
            </div>
            <div className="analysis-badge"><span aria-hidden="true">◇</span> Static analysis</div>
          </section>

          <section className="summary-grid" aria-label="Scan history summary">
            <article className="summary-card total-card">
              <span className="summary-label">Total issues found</span>
              <strong>{historySummary.total}</strong>
              <span className="summary-caption">Across saved scans</span>
            </article>
            {SEVERITIES.map((severity) => (
              <article className={`summary-card severity-card ${severity.toLowerCase()}`} key={severity}>
                <span className="severity-indicator" />
                <span className="summary-label">{severity}</span>
                <strong>{historySummary[severity]}</strong>
                <span className="summary-caption">Across saved scans</span>
              </article>
            ))}
          </section>

          <section className="panel scanner-panel" id="scanner">
            <div className="panel-heading">
              <div>
                <p className="eyebrow">NEW ANALYSIS</p>
                <h2>Scan a Python file</h2>
                <p className="muted">Choose a .py file up to 1 MB. File contents are analyzed by your local backend.</p>
              </div>
              <span className="panel-icon" aria-hidden="true">⌘</span>
            </div>
            <div className="upload-row">
              <label className="file-picker">
                <span className="upload-icon" aria-hidden="true">↑</span>
                <span className="file-picker-copy">
                  <strong>{file ? file.name : "Choose a Python source file"}</strong>
                  <small>{file ? `${(file.size / 1024).toFixed(1)} KB` : "Python files only · Maximum 1 MB"}</small>
                </span>
                <input
                  type="file"
                  accept=".py,text/x-python,text/plain"
                  onChange={(event) => {
                    const selected = event.target.files?.[0] || null;
                    setFile(selected);
                    setError("");
                    setResult(null);
                  }}
                  aria-label="Choose Python file"
                />
                <span className="browse-button">Browse files</span>
              </label>
              <button className="primary-button" type="button" onClick={scanFile} disabled={loading}>
                {loading ? <><span className="spinner" /> Scanning</> : result ? "Rescan file" : "Start scan"}
              </button>
            </div>
            {error && <div className="error-message" role="alert"><span aria-hidden="true">!</span>{error}</div>}
            {loading && <div className="loading-message" role="status"><span className="spinner" /> Analyzing source code securely…</div>}
          </section>

          {result && (
            <section className="panel results-panel" aria-live="polite">
              <div className="panel-heading result-heading">
                <div>
                  <p className="eyebrow">LATEST SCAN</p>
                  <h2>{result.filename}</h2>
                  <p className="muted">Scanned {formatDate(result.scan_date)}</p>
                </div>
                <button className="secondary-button" type="button" onClick={downloadReport}>↓ Download PDF report</button>
              </div>
              <div className="result-stats">
                <div className="result-total"><strong>{result.total_issues}</strong><span>Total findings</span></div>
                {SEVERITIES.map((severity) => (
                  <div className={`result-severity ${severity.toLowerCase()}`} key={severity}>
                    <span className="severity-indicator" /><span>{severity}</span><strong>{severityCounts[severity]}</strong>
                  </div>
                ))}
              </div>
              {result.analysis_note && <p className="analysis-note">{result.analysis_note}</p>}
              <div className="findings-list">
                <h3>Findings <span>{result.findings.length}</span></h3>
                {result.findings.length === 0 ? (
                  <div className="empty-findings"><span aria-hidden="true">✓</span><strong>No findings detected</strong><p>No configured checks matched this file. This is not a guarantee that the code is secure.</p></div>
                ) : result.findings.map((finding, index) => (
                  <article className="finding-card" key={`${finding.issue}-${finding.line}-${index}`}>
                    <div className="finding-topline">
                      <h4>{finding.issue}</h4>
                      <span className={`severity-pill ${finding.severity?.toLowerCase()}`}>{finding.severity}</span>
                    </div>
                    <p className="finding-location">Line {finding.line}</p>
                    <p className="finding-description">{finding.description}</p>
                    <p className="finding-fix"><strong>Recommended fix</strong>{finding.suggested_fix}</p>
                  </article>
                ))}
              </div>
            </section>
          )}

          <section className="panel history-panel" id="history">
            <div className="panel-heading history-heading">
              <div>
                <p className="eyebrow">ACTIVITY</p>
                <h2>Scan history <span className="count-badge">{scanHistory.length}</span></h2>
                <p className="muted">History is stored in this browser on this device.</p>
              </div>
              <button
                className="text-button danger-text"
                type="button"
                onClick={() => setConfirmClear(true)}
                disabled={scanHistory.length === 0}
              >
                Clear history
              </button>
            </div>
            {scanHistory.length === 0 ? (
              <div className="empty-history"><span aria-hidden="true">◷</span><strong>No scans saved yet</strong><p>Your completed scans will appear here.</p></div>
            ) : (
              <div className="history-list">
                {scanHistory.map((scan) => {
                  const counts = getSeverityCounts(scan);
                  return (
                    <article className="history-item" key={scan.id}>
                      <span className="history-file-icon" aria-hidden="true">PY</span>
                      <div className="history-details">
                        <strong>{scan.filename}</strong>
                        <span>{formatDate(scan.scan_date)} <span className="history-separator">·</span> {scan.total_issues} finding{scan.total_issues === 1 ? "" : "s"}</span>
                      </div>
                      <div className="history-severities">
                        {SEVERITIES.filter((severity) => counts[severity] > 0).map((severity) => (
                          <span className={`severity-pill ${severity.toLowerCase()}`} key={severity}>{counts[severity]} {severity}</span>
                        ))}
                        {scan.total_issues === 0 && <span className="clean-pill">Clean scan</span>}
                      </div>
                      <button className="icon-button" type="button" onClick={() => deleteScan(scan.id)} aria-label={`Delete ${scan.filename} scan`} title="Delete scan">×</button>
                    </article>
                  );
                })}
              </div>
            )}
          </section>

          <p className="disclaimer"><strong>Important:</strong> Static analysis highlights potential vulnerabilities based on configured patterns. Findings are not proof of exploitability, and a clean scan does not guarantee secure code.</p>
        </div>
      </main>

      {confirmClear && (
        <div className="dialog-backdrop" onMouseDown={(event) => {
          if (event.target === event.currentTarget) setConfirmClear(false);
        }}>
          <section className="confirm-dialog" role="dialog" aria-modal="true" aria-labelledby="clear-title">
            <span className="dialog-icon" aria-hidden="true">!</span>
            <h2 id="clear-title">Clear all scan history?</h2>
            <p>This will permanently remove {scanHistory.length} saved scan{scanHistory.length === 1 ? "" : "s"} from this browser.</p>
            <div className="dialog-actions">
              <button className="secondary-button" type="button" onClick={() => setConfirmClear(false)}>Cancel</button>
              <button className="danger-button" type="button" onClick={clearHistory}>Clear history</button>
            </div>
          </section>
        </div>
      )}
    </div>
  );
}

export default App;
