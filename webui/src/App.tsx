import { useCallback, useEffect, useState } from "react";
import { api, type HistoryItem, type SessionSummary } from "./api";
import { Icon } from "./Icon";
import { RunStart } from "./RunStart";
import { RunLive } from "./RunLive";
import { HistoryList, HistoryView } from "./History";
import { SettingsView } from "./SettingsView";
import { ProjectsView } from "./ProjectsView";

type View = { name: "new" } | { name: "new-free" } | { name: "live" } | { name: "history"; id?: string } | { name: "free-history"; id?: string } | { name: "projects" } | { name: "settings" };

export default function App() {
  const [view, setView] = useState<View>({ name: "new" });
  const [session, setSession] = useState<SessionSummary | null>(null);
  const [live, setLive] = useState(false);
  const [history, setHistory] = useState<HistoryItem[]>([]);
  const [freeHistory, setFreeHistory] = useState<HistoryItem[]>([]);
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [rules, setRules] = useState(false);

  const refreshHistory = useCallback(() => {
    api.history().then(setHistory).catch(() => {});
    api.freeHistory().then(setFreeHistory).catch(() => {});
  }, []);
  useEffect(refreshHistory, [refreshHistory]);

  // After a page reload, pick up a run that is still going.
  useEffect(() => {
    api.sessions().then((all) => {
      const active = all.find((s) => s.status === "starting" || s.status === "running");
      if (active) { setSession(active); setLive(true); setView({ name: "live" }); }
    }).catch(() => {});
  }, []);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") { setRules(false); setSidebarOpen(false); }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  const go = (v: View) => { setView(v); setSidebarOpen(false); };
  const crumb = { new: "New run", "new-free": "New session", live: session?.mode === "free" ? "Live session" : "Live run", "free-history": view.name === "free-history" && view.id ? "Session log" : "Free sessions", history: view.name === "history" && view.id ? "Run review" : "Run history", projects: "Projects", settings: "Settings" }[view.name];

  return (
    <div className="app-shell">
      {sidebarOpen && <div className="sidebar-scrim" onClick={() => setSidebarOpen(false)} />}
      <aside className={`sidebar ${sidebarOpen ? "is-open" : ""}`}>
        <a className="brand" href="#" onClick={(e) => { e.preventDefault(); go({ name: live ? "live" : "new" }); }} aria-label="Securance home">
          <span className="brand-mark"><Icon name="shield" size={24} /></span>
          securance<span className="brand-period">_</span>
        </a>
        <button className="new-chat" onClick={() => go({ name: "new" })} disabled={live} title={live ? "A run is in progress" : undefined}>
          <Icon name="plus" size={18} />New run
        </button>
        <button className="new-chat" style={{ marginTop: 8 }} onClick={() => go({ name: "new-free" })} disabled={live} title={live ? "A run is in progress" : undefined}>
          <Icon name="chat" size={18} />New session
        </button>
        <nav className="main-nav">
          {live && <button className={view.name === "live" ? "selected" : ""} onClick={() => go({ name: "live" })}>
            <Icon name="terminal" size={19} /><span>{session?.mode === "free" ? "Live session" : "Live run"}</span><span className="new-tag live">LIVE</span></button>}
          <button className={view.name === "history" ? "selected" : ""} onClick={() => { refreshHistory(); go({ name: "history" }); }}>
            <Icon name="history" size={19} /><span>Run history</span><span className="new-tag">{history.length}</span></button>
          <button className={view.name === "free-history" ? "selected" : ""} onClick={() => { refreshHistory(); go({ name: "free-history" }); }}>
            <Icon name="chat" size={19} /><span>Free sessions</span><span className="new-tag">{freeHistory.length}</span></button>
          <button className={view.name === "projects" ? "selected" : ""} onClick={() => go({ name: "projects" })}>
            <Icon name="target" size={19} /><span>Projects</span></button>
          <button className={view.name === "settings" ? "selected" : ""} onClick={() => go({ name: "settings" })}>
            <Icon name="sliders" size={19} /><span>Settings</span></button>
        </nav>
        <div className="history">
          <div className="section-label">RECENT RUNS</div>
          {history.length ? (
            <div className="history-list">
              {history.slice(0, 12).map((r) => (
                <button key={r.id} className={view.name === "history" && view.id === r.id ? "selected" : ""} onClick={() => go({ name: "history", id: r.id })}>
                  <span className={`dot ${r.verdict ?? ""}`} /><span className="label">{r.task_id} · {r.model}</span>
                </button>
              ))}
            </div>
          ) : (
            <div className="empty-history">
              <span className="history-icon"><Icon name="chat" size={20} /></span>
              <p>No runs yet.</p><span>Finished runs appear here.</span>
            </div>
          )}
        </div>
        <div className="sidebar-bottom">
          <div className="upgrade-card">
            <div className="upgrade-title"><Icon name="shield" size={17} />Built for the good side.</div>
            <p>Keep your testing within authorized scope.</p>
            <button onClick={() => setRules(true)}>Rules of engagement <span>↗</span></button>
          </div>
          <button className="profile" onClick={() => go({ name: "settings" })}>
            <span className="avatar">LO</span>
            <span className="profile-info"><strong>Local operator</strong><span>No login</span></span>
            <Icon name="sliders" size={18} />
          </button>
        </div>
      </aside>

      <main className="main-panel">
        <header className="topbar">
          <div className="workspace">
            <button className="mobile-menu icon-button" aria-label="Open navigation" onClick={() => setSidebarOpen(true)}><Icon name="menu" /></button>
            <Icon name="terminal" size={16} />
            <span>Security workspace</span><span className="breadcrumb">/</span><strong>{crumb}</strong>
          </div>
          <span className="private-badge">
            <span className="lock-icon">
              <svg width="12" height="13" viewBox="0 0 12 13" fill="none"><rect x="2" y="6" width="8" height="6" rx="1.5" stroke="currentColor" /><path d="M3.5 6V3.5a2.5 2.5 0 0 1 5 0V6" stroke="currentColor" /></svg>
            </span>
            HTTP · no login
          </span>
        </header>

        <div className="chat-space">
          {view.name === "new" && <RunStart onStarted={(s) => { setSession(s); setLive(true); go({ name: "live" }); }} />}
          {view.name === "new-free" && <RunStart mode="free" onStarted={(s) => { setSession(s); setLive(true); go({ name: "live" }); }} />}
          {view.name === "free-history" && (view.id
            ? <HistoryView free id={view.id} onBack={() => go({ name: "free-history" })} onChanged={refreshHistory} />
            : <HistoryList free items={freeHistory} onOpen={(id) => go({ name: "free-history", id })} />)}
          {view.name === "live" && session && (
            <RunLive session={session} onDone={() => { setLive(false); refreshHistory(); }}
              onOpenLog={(id) => { refreshHistory(); go({ name: session.mode === "free" ? "free-history" : "history", id }); }} />
          )}
          {view.name === "history" && (view.id
            ? <HistoryView id={view.id} onBack={() => go({ name: "history" })} onChanged={refreshHistory} />
            : <HistoryList items={history} onOpen={(id) => go({ name: "history", id })} />)}
          {view.name === "projects" && <ProjectsView />}
          {view.name === "settings" && <SettingsView />}
        </div>
        <footer className="footer">
          <span>SECURANCE / Security intelligence, human judgment.</span>
          <span>PoC · not for production</span>
        </footer>
      </main>

      {rules && (
        <div className="modal-backdrop" onClick={() => setRules(false)}>
          <section role="dialog" aria-modal="true" aria-label="Rules of engagement" className="modal" onClick={(e) => e.stopPropagation()}>
            <button className="modal-close icon-button" aria-label="Close dialog" onClick={() => setRules(false)}><Icon name="close" /></button>
            <span className="modal-symbol"><Icon name="shield" size={28} /></span>
            <div className="eyebrow">RULES OF ENGAGEMENT</div>
            <h2>Stay within scope.</h2>
            <p>Use Securance only against systems you are authorized to test. Every traffic-sending action needs your approval.</p>
            <ul>
              <li><Icon name="check" size={17} />Burp scope, egress allowlist and limits always apply</li>
              <li><Icon name="check" size={17} />Add only in-scope targets to a project</li>
              <li><Icon name="check" size={17} />Session cookie values are never shown</li>
            </ul>
            <div className="coming-soon">You stay in control.<span>Nothing is sent until you press Approve.</span></div>
          </section>
        </div>
      )}
    </div>
  );
}
