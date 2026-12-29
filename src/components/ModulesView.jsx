import { useState } from "react";
import Icon, { MODULE_ICONS } from "./icons.jsx";
import { ENGINES, MODULE_IDS } from "../engines/index.js";
import { analyze } from "../lib/store.js";

/** Plain-language list of the rules each engine uses (kept in sync with the code). */
const RULES = {
  network: [
    "Outbound connection to a risky port (21, 23, 445, 3389, 4444, 1337 and others)",
    "A single outbound upload of 50 MB or more",
    "One machine contacting 15 or more destinations within 10 minutes (fan-out)",
    "10 or more different ports touched on one destination (port sweep)",
    "An upload of 10 MB or more between 22:00 and 06:00",
  ],
  malware: [
    "Executable extension (.exe, .scr, .bat, .ps1, .js, .lnk and others)",
    "Double extension such as invoice.pdf.exe",
    "Macro-enabled document (.docm, .xlsm) or a macro using risky functions",
    "Entropy of 7.2 or more out of 8 (packed or encrypted content)",
    "Unsigned program, hidden file, or a SHA-256 hash on the local block list",
    "Lure words like 'invoice' or 'salary' in the file name",
  ],
  data_theft: [
    "A transfer of 100 MB or more to an untrusted external destination",
    "More than 500 MB moved by one user in one day",
    "200 or more files copied in a single transfer",
    "50 MB or more copied to a USB / removable drive",
    "20 MB or more sent to an untrusted destination outside working hours",
  ],
  password: [
    "5 failed logins for one account from one IP within 10 minutes (brute force)",
    "5 or more different accounts failed from one IP within 15 minutes (spraying)",
    "10 or more different IPs failing on the same account (distributed attack)",
    "A successful login right after 3 or more failures from the same IP",
  ],
  ransomware: [
    "50 or more file changes on one host inside a minute (encryption burst)",
    "20 or more files renamed to the same new extension within 5 minutes",
    "10 or more writes with entropy of 7.2 or more (encrypted-looking data)",
    "Activity on backup or shadow-copy paths (vssadmin, shadow, backup)",
    "30 or more files deleted within 5 minutes",
  ],
};

export default function ModulesView({ onAnalyzed, notify, onOpenModule }) {
  const [running, setRunning] = useState(null);

  function runSample(moduleId) {
    const engine = ENGINES[moduleId];
    setRunning(moduleId);
    try {
      const payload = { [engine.recordsKey]: [engine.sampleRecord] };
      const result = analyze(moduleId, payload, "manual");
      onAnalyzed();
      notify(
        result.alerts.length > 0 ? "success" : "info",
        result.alerts.length > 0
          ? `${engine.name}: ${result.alerts.length} alert raised from the sample record.`
          : `${engine.name}: the sample record did not trip any rule.`,
      );
    } catch (error) {
      notify("error", `Could not analyse the sample record: ${error.message}`);
    } finally {
      setRunning(null);
    }
  }

  return (
    <div className="view">
      <div className="view-head">
        <div>
          <h1>Detection modules</h1>
          <p className="muted">
            Five rule-based engines. Each one reads one kind of log and explains every alert it
            raises.
          </p>
        </div>
      </div>

      <div className="module-panels">
        {MODULE_IDS.map((moduleId) => {
          const engine = ENGINES[moduleId];
          return (
            <section key={moduleId} className="panel module-panel">
              <div className="module-panel-head">
                <span className="module-icon big">
                  <Icon name={MODULE_ICONS[moduleId]} size={22} />
                </span>
                <div>
                  <h2>{engine.name}</h2>
                  <p className="muted">{engine.description}</p>
                </div>
                <button className="link" type="button" onClick={() => onOpenModule(moduleId)}>
                  View alerts
                </button>
              </div>

              <div className="module-panel-body">
                <div>
                  <h3>Rules it checks</h3>
                  <ul className="rules">
                    {RULES[moduleId].map((rule, index) => (
                      <li key={index}>{rule}</li>
                    ))}
                  </ul>
                </div>

                <div>
                  <h3>Sample record it accepts</h3>
                  <pre className="code-block">{JSON.stringify(engine.sampleRecord, null, 2)}</pre>
                  <button
                    className="btn btn-ghost"
                    type="button"
                    onClick={() => runSample(moduleId)}
                    disabled={running === moduleId}
                  >
                    {running === moduleId ? <span className="spinner" /> : <Icon name="play" size={16} />}
                    {running === moduleId ? "Analysing..." : "Analyse this sample record"}
                  </button>
                </div>
              </div>
            </section>
          );
        })}
      </div>
    </div>
  );
}
