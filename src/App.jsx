import { useEffect, useMemo, useState } from "react";
import Header from "./components/Header.jsx";
import Dashboard from "./components/Dashboard.jsx";
import AlertsView from "./components/AlertsView.jsx";
import ModulesView from "./components/ModulesView.jsx";
import ReportsView from "./components/ReportsView.jsx";
import AnalyzeView from "./components/AnalyzeView.jsx";
import ConnectorsView from "./components/ConnectorsView.jsx";
import SafetyView from "./components/SafetyView.jsx";
import AssistantView from "./components/AssistantView.jsx";
import LockScreen from "./components/LockScreen.jsx";
import AuthScreen from "./components/AuthScreen.jsx";
import { getSession } from "./lib/account.js";
import { getSecurityEmail, isAllowed } from "./lib/permissions.js";
import { mailerConfigured, sendEmail } from "./lib/mailer.js";
import { buildSmsText } from "./lib/notify.js";
import { getLock } from "./lib/lock.js";
import { buildDashboard, getReports, resetData, runDemoScan } from "./lib/store.js";
import { useI18n } from "./lib/i18n.jsx";

export default function App() {
  const { t } = useI18n();
  const [view, setView] = useState("dashboard");
  const [version, setVersion] = useState(0);
  const [scanning, setScanning] = useState(false);
  const [toast, setToast] = useState(null);
  const [alertFocus, setAlertFocus] = useState(null);
  const [moduleFilter, setModuleFilter] = useState("all");
  const [locked, setLocked] = useState(() => getLock().enabled);
  const [authed, setAuthed] = useState(() => Boolean(getSession()));

  const dashboard = useMemo(() => buildDashboard(), [version]);
  const reports = useMemo(() => getReports(), [version]);

  useEffect(() => {
    if (!toast) return undefined;
    const timer = window.setTimeout(() => setToast(null), 4500);
    return () => window.clearTimeout(timer);
  }, [toast]);

  function notify(kind, text) {
    setToast({ kind, text, id: Date.now() });
  }

  function handleDemoScan() {
    if (scanning) return;
    setScanning(true);
    window.setTimeout(() => {
      try {
        const result = runDemoScan();
        setVersion((value) => value + 1);
        setModuleFilter("all");
        setAlertFocus(null);
        setView("dashboard");
        notify(
          "success",
          t("app.demoDone", {
            n: result.alerts.length,
            score: result.risk.score,
            level: t(`level.${result.risk.level}`),
          }),
        );

        // critical alerts -> email the saved address, if allowed and set up
        const criticals = result.alerts.filter((alert) => alert.severity === "critical");
        const recipients = [getSession(), getSecurityEmail()].filter(Boolean);

        // one email per alert, ever - remember the ones already sent
        const SENT_KEY = "cybersentinel.emailed.v1";
        let sentIds = [];
        try {
          sentIds = JSON.parse(window.localStorage.getItem(SENT_KEY) || "[]");
        } catch {
          sentIds = [];
        }
        const fresh = criticals.filter((alert) => !sentIds.includes(alert.id));

        if (fresh.length > 0 && recipients.length > 0 && isAllowed("email") && mailerConfigured()) {
          const subject = `CyberSentinel: ${fresh.length} critical alert(s)`;
          const body = [
            `CyberSentinel found ${fresh.length} critical alert(s). Risk ${result.risk.score}/100 (${result.risk.level.toUpperCase()}).`,
            "",
            ...fresh.map(
              (alert) =>
                `- ${alert.title} | where: ${alert.entity} | score ${alert.score}/100 | do: ${alert.recommendation}`,
            ),
          ].join("\n");
          recipients.forEach((to) => {
            sendEmail(to, subject, body).then((sent) => {
              if (sent.ok) notify("info", t("app.alertEmailed", { email: to }));
            });
          });
          try {
            window.localStorage.setItem(
              SENT_KEY,
              JSON.stringify([...sentIds, ...fresh.map((alert) => alert.id)].slice(-500)),
            );
          } catch {
            // storage blocked - nothing to remember
          }
        }
      } catch (error) {
        notify("error", t("app.demoFailed", { message: error.message }));
      } finally {
        setScanning(false);
      }
    }, 450);
  }

  function handleReset() {
    resetData();
    setVersion((value) => value + 1);
    setAlertFocus(null);
    setModuleFilter("all");
    notify("info", t("app.cleared"));
  }

  function openModule(moduleId) {
    setModuleFilter(moduleId || "all");
    setAlertFocus(null);
    setView("alerts");
  }

  if (!authed) {
    return <AuthScreen onDone={() => setAuthed(true)} />;
  }

  if (locked) {
    return <LockScreen onUnlock={() => setLocked(false)} />;
  }

  return (
    <div className="app">
      <Header view={view} onNavigate={setView} alertCount={dashboard.totals.alerts} />

      <main className="main">
        {view === "dashboard" ? (
          <Dashboard
            dashboard={dashboard}
            scanning={scanning}
            onDemoScan={handleDemoScan}
            onReset={handleReset}
            onOpenModule={openModule}
            onOpenModules={() => setView("modules")}
            onOpenConnectors={() => setView("connectors")}
          />
        ) : null}

        {view === "alerts" ? (
          <AlertsView version={version} initialModule={moduleFilter} focusId={alertFocus} />
        ) : null}

        {view === "modules" ? (
          <ModulesView
            onAnalyzed={() => setVersion((value) => value + 1)}
            notify={notify}
            onOpenModule={openModule}
          />
        ) : null}

        {view === "reports" ? <ReportsView reports={reports} /> : null}

        {view === "analyze" ? (
          <AnalyzeView
            onAnalyzed={() => setVersion((value) => value + 1)}
            notify={notify}
            onGoToAlerts={() => setView("alerts")}
          />
        ) : null}

        {view === "connectors" ? (
          <ConnectorsView onGoToAnalyze={() => setView("analyze")} />
        ) : null}

        {view === "safety" ? <SafetyView onLock={() => setLocked(true)} /> : null}

        {view === "assistant" ? <AssistantView /> : null}
      </main>

      <footer className="footer">
        <div className="footer-inner">
          <span>
            <b>CyberSentinel</b> · {t("app.footerTitle")}
          </span>
          <span className="muted">{t("app.footerTag")}</span>
        </div>
      </footer>

      {toast ? (
        <div className={`toast toast-${toast.kind}`} role="status">
          <span>{toast.text}</span>
          <button type="button" onClick={() => setToast(null)} aria-label="Close notification">
            ×
          </button>
        </div>
      ) : null}
    </div>
  );
}
