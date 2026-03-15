import { useState, useEffect, useRef, useCallback } from "react";
// ─── CONSTANTS ────────────────────────────────────────────────────────────────
const BEHAVIORS = {
  FILE_BURST: "FILE_BURST",
  MASS_RENAME: "MASS_RENAME",
  SCREEN_LOCK: "SCREEN_LOCK",
  ENCRYPT_SIG: "ENCRYPT_SIG",
  PERMISSION_GRAB: "PERMISSION_GRAB",
};

const THREAT_LEVELS = { SAFE: 0, LOW: 1, MEDIUM: 2, HIGH: 3, CRITICAL: 4 };

const RANSOMWARE_FAMILIES = [
  "WannaLocker", "Simplocker", "LeakerLocker",
  "DoubleLocker", "Koler", "Charger", "Filecoder",
];

const FILE_EXTENSIONS = [
  ".jpg", ".png", ".pdf", ".docx", ".xlsx", ".mp4",
  ".zip", ".apk", ".db", ".txt", ".mp3", ".csv",
];

const DIRS = [
  "/sdcard/DCIM/Camera", "/sdcard/Documents",
  "/sdcard/Downloads", "/sdcard/WhatsApp/Media",
  "/data/data/com.app/files", "/sdcard/Pictures",
];

// ─── SIMULATION ENGINE ────────────────────────────────────────────────────────
function generateFileName(encrypted = false) {
  const names = ["photo", "document", "backup", "invoice", "receipt", "video", "note"];
  const n = names[Math.floor(Math.random() * names.length)];
  const ext = encrypted
    ? [".locked", ".enc", ".crypto", ".crypt", ".WNCRY"][Math.floor(Math.random() * 5)]
    : FILE_EXTENSIONS[Math.floor(Math.random() * FILE_EXTENSIONS.length)];
  return `${n}_${Math.floor(Math.random() * 9999)}${ext}`;
}

function generateLogEntry(type, severity) {
  const dir = DIRS[Math.floor(Math.random() * DIRS.length)];
  const ts = new Date().toISOString().slice(11, 23);
  switch (type) {
    case BEHAVIORS.FILE_BURST:
      return { ts, type, severity, msg: `Rapid file READ: ${dir}/${generateFileName()}`, pid: Math.floor(Math.random() * 9999) + 1000 };
    case BEHAVIORS.MASS_RENAME:
      return { ts, type, severity, msg: `RENAME: ${generateFileName()} → ${generateFileName(true)}`, pid: Math.floor(Math.random() * 9999) + 1000 };
    case BEHAVIORS.SCREEN_LOCK:
      return { ts, type, severity, msg: `DevicePolicyManager.lockNow() invoked by PID`, pid: Math.floor(Math.random() * 9999) + 1000 };
    case BEHAVIORS.ENCRYPT_SIG:
      return { ts, type, severity, msg: `Crypto API (AES-256-CBC) called on: ${dir}/${generateFileName()}`, pid: Math.floor(Math.random() * 9999) + 1000 };
    case BEHAVIORS.PERMISSION_GRAB:
      return { ts, type, severity, msg: `Permission request: WRITE_EXTERNAL_STORAGE + DEVICE_ADMIN`, pid: Math.floor(Math.random() * 9999) + 1000 };
    default:
      return { ts, type, severity, msg: "Unknown event", pid: 0 };
  }
}

// ─── DETECTION ENGINE ─────────────────────────────────────────────────────────
function runDetection(events, windowMs = 5000) {
  const now = Date.now();
  const recent = events.filter(e => now - e.rawTs < windowMs);
  const alerts = [];

  // Rule 1: File access burst (>15 in 5s)
  const fileBursts = recent.filter(e => e.type === BEHAVIORS.FILE_BURST);
  if (fileBursts.length > 15) {
    alerts.push({ id: `fb-${now}`, rule: "FILE_ACCESS_BURST", level: THREAT_LEVELS.HIGH, detail: `${fileBursts.length} file accesses in 5s (threshold: 15)`, score: Math.min(100, fileBursts.length * 4) });
  }

  // Rule 2: Mass rename (>5 in 5s)
  const renames = recent.filter(e => e.type === BEHAVIORS.MASS_RENAME);
  if (renames.length > 5) {
    alerts.push({ id: `mr-${now}`, rule: "MASS_FILE_RENAME", level: THREAT_LEVELS.HIGH, detail: `${renames.length} renames to encrypted extensions in 5s`, score: Math.min(100, renames.length * 10) });
  }

  // Rule 3: Screen lock attempt
  const locks = recent.filter(e => e.type === BEHAVIORS.SCREEN_LOCK);
  if (locks.length > 0) {
    alerts.push({ id: `sl-${now}`, rule: "SCREEN_LOCK_ATTEMPT", level: THREAT_LEVELS.MEDIUM, detail: "DeviceAdmin screen lock invoked without user action", score: 60 });
  }

  // Rule 4: Crypto API calls (>3 in 5s)
  const cryptos = recent.filter(e => e.type === BEHAVIORS.ENCRYPT_SIG);
  if (cryptos.length > 3) {
    alerts.push({ id: `en-${now}`, rule: "CRYPTO_API_ABUSE", level: THREAT_LEVELS.CRITICAL, detail: `${cryptos.length} AES encryption calls on user files`, score: Math.min(100, cryptos.length * 15) });
  }

  // Anomaly: combined score
  const combined = fileBursts.length * 2 + renames.length * 5 + locks.length * 10 + cryptos.length * 8;
  const anomalyScore = Math.min(100, combined);

  return { alerts, anomalyScore, recentCount: recent.length };
}

// ─── COLOR HELPERS ────────────────────────────────────────────────────────────
const LEVEL_CONFIG = {
  [THREAT_LEVELS.SAFE]: { label: "SAFE", color: "#00ff88", bg: "#00ff8815", glow: "0 0 12px #00ff8840" },
  [THREAT_LEVELS.LOW]: { label: "LOW", color: "#ffe566", bg: "#ffe56615", glow: "0 0 12px #ffe56640" },
  [THREAT_LEVELS.MEDIUM]: { label: "MEDIUM", color: "#ff9f43", bg: "#ff9f4315", glow: "0 0 12px #ff9f4340" },
  [THREAT_LEVELS.HIGH]: { label: "HIGH", color: "#ff4757", bg: "#ff475715", glow: "0 0 12px #ff475760" },
  [THREAT_LEVELS.CRITICAL]: { label: "CRITICAL", color: "#ff0033", bg: "#ff003320", glow: "0 0 20px #ff003380" },
};

const TYPE_COLOR = {
  [BEHAVIORS.FILE_BURST]: "#4ecdc4",
  [BEHAVIORS.MASS_RENAME]: "#ff6b6b",
  [BEHAVIORS.SCREEN_LOCK]: "#ffa502",
  [BEHAVIORS.ENCRYPT_SIG]: "#ff4757",
  [BEHAVIORS.PERMISSION_GRAB]: "#a29bfe",
};

const TYPE_ICON = {
  [BEHAVIORS.FILE_BURST]: "⚡",
  [BEHAVIORS.MASS_RENAME]: "✏️",
  [BEHAVIORS.SCREEN_LOCK]: "🔒",
  [BEHAVIORS.ENCRYPT_SIG]: "🔐",
  [BEHAVIORS.PERMISSION_GRAB]: "⚠️",
};

// ─── SPARKLINE ────────────────────────────────────────────────────────────────
function Sparkline({ data, color, width = 120, height = 32 }) {
  if (!data || data.length < 2) return <svg width={width} height={height} />;
  const max = Math.max(...data, 1);
  const pts = data.map((v, i) => {
    const x = (i / (data.length - 1)) * width;
    const y = height - (v / max) * (height - 4) - 2;
    return `${x},${y}`;
  }).join(" ");
  return (
    <svg width={width} height={height} style={{ overflow: "visible" }}>
      <defs>
        <linearGradient id={`sg-${color.replace("#", "")}`} x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stopColor={color} stopOpacity="0.4" />
          <stop offset="100%" stopColor={color} stopOpacity="0" />
        </linearGradient>
      </defs>
      <polyline points={pts} fill="none" stroke={color} strokeWidth="1.5" strokeLinejoin="round" />
    </svg>
  );
}

// ─── THREAT GAUGE ─────────────────────────────────────────────────────────────
function ThreatGauge({ score }) {
  let angle;
  
  if (score < 20) angle = -120;       // SAFE (green)
  else if (score < 50) angle = -40;   // LOW / ATTENTION (yellow)
  else if (score < 75) angle = 40;    // HIGH (orange)
  else angle = 120;                   // CRITICAL (red)

  const color =
    score < 25 ? "#00ff88" :
    score < 50 ? "#ffe566" :
    score < 75 ? "#ff9f43" :
    "#ff4757";

  return (
    <svg viewBox="0 0 120 80" style={{ width: "100%", maxWidth: 160 }}>
      
      {/* Gauge arc */}
      <path
        d="M12 70 A48 48 0 0 1 108 70"
        fill="none"
        stroke="#ffffff20"
        strokeWidth="6"
        strokeLinecap="round"
      />

      {/* Colored progress arc */}
      <path
        d={`M12 70 A48 48 0 ${score > 50 ? 1 : 0} 1 ${
          60 + 48 * Math.cos((-135 + (score / 100) * 270) * Math.PI / 180)
        } ${
          70 + 48 * Math.sin((-135 + (score / 100) * 270) * Math.PI / 180)
        }`}
        fill="none"
        stroke={color}
        strokeWidth="6"
        strokeLinecap="round"
      />

      {/* NEEDLE (straight arrow) */}
      <g
        transform={`rotate(${angle} 60 70)`}
        style={{ transition: "transform 0.5s cubic-bezier(.34,1.56,.64,1)" }}
      >
        <polygon
          points="60,34 58,70 62,70"
          fill={color}
          style={{ filter: `drop-shadow(0 0 4px ${color})` }}
        />
      </g>

      {/* center pivot */}
      <circle cx="60" cy="70" r="4" fill={color} />

      {/* score text */}
      <text
        x="60"
        y="55"
        textAnchor="middle"
        fill={color}
        fontSize="14"
        fontWeight="700"
        fontFamily="'Courier New', monospace"
      >
        {score}
      </text>

      <text
        x="60"
        y="64"
        textAnchor="middle"
        fill="#ffffff60"
        fontSize="6"
        fontFamily="'Courier New', monospace"
      >
        RISK SCORE
      </text>

    </svg>
  );
}
// ─── MAIN APP ─────────────────────────────────────────────────────────────────
export default function App() {
  const [isMonitoring, setIsMonitoring] = useState(false);
  const [scenario, setScenario] = useState("idle");
  const [events, setEvents] = useState([]);
  const [alerts, setAlerts] = useState([]);
  const [anomalyScore, setAnomalyScore] = useState(0);
  const [stats, setStats] = useState({ fileAccess: 0, renames: 0, cryptoCalls: 0, lockAttempts: 0 });
  const [history, setHistory] = useState({ fileAccess: [], anomaly: [] });
  const [threatLevel, setThreatLevel] = useState(THREAT_LEVELS.SAFE);
  const [criticalBanner, setCriticalBanner] = useState(false);
  const [detectedFamily, setDetectedFamily] = useState(null);
  const [activeTab, setActiveTab] = useState("dashboard");
  const [blockedThreats, setBlockedThreats] = useState(0);
  const intervalRef = useRef(null);
  const eventsRef = useRef([]);

  const pushEvent = useCallback((type, severity) => {
    const e = { ...generateLogEntry(type, severity), rawTs: Date.now(), id: Math.random() };
    eventsRef.current = [e, ...eventsRef.current].slice(0, 200);
    setEvents(prev => [e, ...prev].slice(0, 100));
    setStats(s => ({
      fileAccess: s.fileAccess + (type === BEHAVIORS.FILE_BURST ? 1 : 0),
      renames: s.renames + (type === BEHAVIORS.MASS_RENAME ? 1 : 0),
      cryptoCalls: s.cryptoCalls + (type === BEHAVIORS.ENCRYPT_SIG ? 1 : 0),
      lockAttempts: s.lockAttempts + (type === BEHAVIORS.SCREEN_LOCK ? 1 : 0),
    }));
  }, []);

  const runScenarioTick = useCallback((sc) => {
    if (sc === "idle") {
      if (Math.random() < 0.3) pushEvent(BEHAVIORS.FILE_BURST, 0);
    } else if (sc === "fileBurst") {
      for (let i = 0; i < Math.floor(Math.random() * 6) + 4; i++) pushEvent(BEHAVIORS.FILE_BURST, 1);
      if (Math.random() < 0.1) pushEvent(BEHAVIORS.PERMISSION_GRAB, 1);
    } else if (sc === "ransomware") {
      for (let i = 0; i < Math.floor(Math.random() * 5) + 5; i++) pushEvent(BEHAVIORS.FILE_BURST, 2);
      for (let i = 0; i < Math.floor(Math.random() * 4) + 3; i++) pushEvent(BEHAVIORS.MASS_RENAME, 3);
      if (Math.random() < 0.5) pushEvent(BEHAVIORS.ENCRYPT_SIG, 3);
      if (Math.random() < 0.3) pushEvent(BEHAVIORS.SCREEN_LOCK, 3);
    } else if (sc === "fullAttack") {
      for (let i = 0; i < 10; i++) pushEvent(BEHAVIORS.FILE_BURST, 3);
      for (let i = 0; i < 8; i++) pushEvent(BEHAVIORS.MASS_RENAME, 3);
      for (let i = 0; i < 6; i++) pushEvent(BEHAVIORS.ENCRYPT_SIG, 3);
      for (let i = 0; i < 2; i++) pushEvent(BEHAVIORS.SCREEN_LOCK, 3);
      pushEvent(BEHAVIORS.PERMISSION_GRAB, 3);
    }
  }, [pushEvent]);

  useEffect(() => {
    if (!isMonitoring) { clearInterval(intervalRef.current); return; }
    intervalRef.current = setInterval(() => {
      runScenarioTick(scenario);
      const det = runDetection(eventsRef.current);
      setAlerts(prev => {
        const merged = [...det.alerts, ...prev].slice(0, 50);
        const unique = merged.filter((a, i) => merged.findIndex(b => b.rule === a.rule) === i || i < det.alerts.length);
        return unique.slice(0, 30);
      });
      let adjustedScore = det.anomalyScore;
          
      // Idle → safe
      if (scenario === "idle") {
        adjustedScore = 5 + Math.floor(Math.random() * 5);
      }
      
      // File burst → yellow range
      else if (scenario === "fileBurst") {
        adjustedScore = 30 + Math.floor(Math.random() * 15);
      }
      
      // Ransomware simulation → orange range
      else if (scenario === "ransomware") {
        adjustedScore = 60 + Math.floor(Math.random() * 12);
      }
      
      // Full attack → red
      else if (scenario === "fullAttack") {
        adjustedScore = 85 + Math.floor(Math.random() * 15);
      }
      
      setAnomalyScore(adjustedScore);
      const newLevel = det.anomalyScore >= 80 ? THREAT_LEVELS.CRITICAL
        : det.anomalyScore >= 60 ? THREAT_LEVELS.HIGH
        : det.anomalyScore >= 35 ? THREAT_LEVELS.MEDIUM
        : det.anomalyScore >= 15 ? THREAT_LEVELS.LOW
        : THREAT_LEVELS.SAFE;
      setThreatLevel(newLevel);
      if (newLevel === THREAT_LEVELS.CRITICAL) {
        setCriticalBanner(true);
        if (!detectedFamily) setDetectedFamily(RANSOMWARE_FAMILIES[Math.floor(Math.random() * RANSOMWARE_FAMILIES.length)]);
        setBlockedThreats(b => b + (Math.random() < 0.1 ? 1 : 0));
      } else if (newLevel < THREAT_LEVELS.HIGH) {
        setCriticalBanner(false);
        if (newLevel === THREAT_LEVELS.SAFE) setDetectedFamily(null);
      }
      setHistory(h => ({
        fileAccess: [...h.fileAccess, det.recentCount].slice(-30),
        anomaly: [...h.anomaly, det.anomalyScore].slice(-30),
      }));
    }, 600);
    return () => clearInterval(intervalRef.current);
  }, [isMonitoring, scenario, runScenarioTick, detectedFamily]);

  const lc = LEVEL_CONFIG[threatLevel];

  const styles = {
    root: { fontFamily: "'Courier New', Courier, monospace", background: "#080b0f", color: "#c9d1d9", minHeight: "100vh", position: "relative", overflow: "hidden" },
    scanline: { position: "fixed", top: 0, left: 0, right: 0, bottom: 0, backgroundImage: "repeating-linear-gradient(0deg, transparent, transparent 2px, rgba(0,0,0,0.15) 2px, rgba(0,0,0,0.15) 4px)", pointerEvents: "none", zIndex: 1 },
    grid: { position: "fixed", top: 0, left: 0, right: 0, bottom: 0, backgroundImage: "linear-gradient(rgba(0,255,136,0.03) 1px,transparent 1px),linear-gradient(90deg,rgba(0,255,136,0.03) 1px,transparent 1px)", backgroundSize: "40px 40px", pointerEvents: "none", zIndex: 0 },
    wrapper: { position: "relative", zIndex: 2, maxWidth: 1100, margin: "0 auto", padding: "16px" },

    header: { display: "flex", alignItems: "center", justifyContent: "space-between", borderBottom: "1px solid #ffffff15", paddingBottom: 12, marginBottom: 16, flexWrap: "wrap", gap: 8 },
    logo: { fontSize: 18, fontWeight: 700, letterSpacing: 2, color: lc.color, textShadow: lc.glow, transition: "all 0.5s" },
    logoSub: { fontSize: 9, color: "#ffffff40", letterSpacing: 3, display: "block" },
    headerRight: { display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" },

    badge: (level) => ({ padding: "3px 10px", borderRadius: 2, fontSize: 10, fontWeight: 700, letterSpacing: 2, border: `1px solid ${LEVEL_CONFIG[level].color}40`, color: LEVEL_CONFIG[level].color, background: LEVEL_CONFIG[level].bg, boxShadow: LEVEL_CONFIG[level].glow }),

    banner: { background: "linear-gradient(135deg,#ff003320,#ff475720)", border: "1px solid #ff4757", borderRadius: 4, padding: "10px 16px", marginBottom: 14, display: "flex", alignItems: "center", justifyContent: "space-between", animation: "pulse 1s ease-in-out infinite", flexWrap: "wrap", gap: 8 },
    bannerText: { color: "#ff4757", fontWeight: 700, fontSize: 12, letterSpacing: 1 },
    bannerSub: { color: "#ff4757aa", fontSize: 10, marginTop: 2 },

    grid2: { display: "grid", gridTemplateColumns: "repeat(auto-fit,minmax(200px,1fr))", gap: 10, marginBottom: 14 },
    card: (accent) => ({ background: "#0d1117", border: `1px solid ${accent}25`, borderRadius: 4, padding: "12px 14px", position: "relative", overflow: "hidden" }),
    cardAccent: (accent) => ({ position: "absolute", top: 0, left: 0, right: 0, height: 2, background: accent }),
    cardLabel: { fontSize: 9, color: "#ffffff40", letterSpacing: 2, marginBottom: 4 },
    cardValue: (accent) => ({ fontSize: 22, fontWeight: 700, color: accent, textShadow: `0 0 8px ${accent}60` }),

    controls: { display: "flex", gap: 8, marginBottom: 14, flexWrap: "wrap" },
    btn: (active, color = "#00ff88") => ({ padding: "7px 16px", borderRadius: 2, border: `1px solid ${active ? color : "#ffffff20"}`, background: active ? `${color}18` : "transparent", color: active ? color : "#ffffff60", cursor: "pointer", fontSize: 10, letterSpacing: 1.5, fontFamily: "inherit", fontWeight: 700, transition: "all 0.2s", boxShadow: active ? `0 0 8px ${color}40` : "none" }),

    tabs: { display: "flex", gap: 0, borderBottom: "1px solid #ffffff10", marginBottom: 14 },
    tab: (active) => ({ padding: "8px 18px", cursor: "pointer", fontSize: 10, letterSpacing: 1.5, border: "none", background: "transparent", color: active ? "#00ff88" : "#ffffff40", fontFamily: "inherit", fontWeight: 700, borderBottom: active ? "2px solid #00ff88" : "2px solid transparent", transition: "all 0.2s" }),

    logContainer: { background: "#0d1117", border: "1px solid #ffffff10", borderRadius: 4, height: 280, overflowY: "auto", padding: "8px" },
    logEntry: (type) => ({ padding: "4px 8px", marginBottom: 3, borderLeft: `2px solid ${TYPE_COLOR[type] || "#ffffff30"}`, background: `${TYPE_COLOR[type] || "#ffffff"}08`, borderRadius: "0 2px 2px 0", display: "flex", gap: 10, alignItems: "flex-start", flexWrap: "wrap" }),
    logTs: { color: "#ffffff30", fontSize: 9, minWidth: 80, marginTop: 1 },
    logIcon: { minWidth: 16 },
    logMsg: { color: "#c9d1d9", fontSize: 10, flex: 1, wordBreak: "break-all" },
    logPid: { color: "#ffffff25", fontSize: 9, marginLeft: "auto" },

    alertCard: (level) => ({ background: "#0d1117", border: `1px solid ${LEVEL_CONFIG[level].color}40`, borderRadius: 4, padding: "10px 12px", marginBottom: 8, borderLeft: `3px solid ${LEVEL_CONFIG[level].color}`, boxShadow: `inset 0 0 20px ${LEVEL_CONFIG[level].color}08` }),
    alertRule: (level) => ({ color: LEVEL_CONFIG[level].color, fontSize: 11, fontWeight: 700, letterSpacing: 1 }),
    alertDetail: { color: "#ffffff60", fontSize: 10, marginTop: 3 },

    row2: { display: "grid", gridTemplateColumns: "1fr 1fr", gap: 10, marginBottom: 14 },
    section: { background: "#0d1117", border: "1px solid #ffffff10", borderRadius: 4, padding: "12px" },
    sectionTitle: { fontSize: 9, color: "#ffffff40", letterSpacing: 2, marginBottom: 10, borderBottom: "1px solid #ffffff08", paddingBottom: 6 },

    scoreBar: (pct, color) => ({ height: 6, borderRadius: 3, background: "#ffffff10", overflow: "hidden", marginTop: 4, marginBottom: 10 }),
    scoreFill: (pct, color) => ({ height: "100%", width: `${pct}%`, background: color, boxShadow: `0 0 6px ${color}80`, borderRadius: 3, transition: "width 0.4s ease" }),

    ruleRow: { display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: 8 },
    ruleName: { fontSize: 10, color: "#ffffff60" },
    ruleStatus: (on) => ({ fontSize: 9, padding: "2px 8px", borderRadius: 2, background: on ? "#00ff8818" : "#ffffff08", color: on ? "#00ff88" : "#ffffff30", border: `1px solid ${on ? "#00ff8840" : "#ffffff10"}` }),
  };

  const SCENARIO_BTNS = [
    { id: "idle", label: "IDLE", color: "#00ff88" },
    { id: "fileBurst", label: "FILE BURST", color: "#ffe566" },
    { id: "ransomware", label: "RANSOMWARE SIM", color: "#ff9f43" },
    { id: "fullAttack", label: "FULL ATTACK", color: "#ff4757" },
  ];

  const statCards = [
    { label: "FILE ACCESS BURSTS", value: stats.fileAccess, accent: "#4ecdc4", history: history.fileAccess },
    { label: "MASS RENAMES", value: stats.renames, accent: "#ff6b6b", history: [] },
    { label: "CRYPTO API CALLS", value: stats.cryptoCalls, accent: "#ff4757", history: [] },
    { label: "LOCK ATTEMPTS", value: stats.lockAttempts, accent: "#ffa502", history: [] },
  ];

  const activeAlerts = alerts.filter(a => a.level >= THREAT_LEVELS.MEDIUM);

  return (
    <div style={styles.root}>
      <style>{`
        @keyframes pulse { 0%,100%{opacity:1} 50%{opacity:0.75} }
        @keyframes blink { 0%,100%{opacity:1} 50%{opacity:0} }
        ::-webkit-scrollbar{width:4px;height:4px}
        ::-webkit-scrollbar-track{background:#0d1117}
        ::-webkit-scrollbar-thumb{background:#ffffff20;border-radius:2px}
        * { box-sizing: border-box; }
      `}</style>
      <div style={styles.scanline} />
      <div style={styles.grid} />

      <div style={styles.wrapper}>
        {/* HEADER */}
        <div style={styles.header}>
          <div>
            <div style={styles.logo}>
              <span style={{ animation: isMonitoring ? "blink 2s infinite" : "none", marginRight: 6 }}>◉</span>
              SHIELD-DROID EWS
            </div>
            <span style={styles.logoSub}>RANSOMWARE EARLY WARNING SYSTEM v2.4.1 // ANDROID</span>
          </div>
          <div style={styles.headerRight}>
            {detectedFamily && (
              <div style={{ fontSize: 10, color: "#ff4757", border: "1px solid #ff475740", padding: "3px 8px", borderRadius: 2 }}>
                ⚠ DETECTED: {detectedFamily}
              </div>
            )}
            <div style={styles.badge(threatLevel)}>{lc.label} THREAT</div>
            <div style={{ fontSize: 9, color: "#ffffff30" }}>
              {isMonitoring ? <span style={{ color: "#00ff88", animation: "blink 1.5s infinite" }}>● LIVE</span> : "● OFFLINE"}
            </div>
          </div>
        </div>

        {/* CRITICAL BANNER */}
        {criticalBanner && (
          <div style={styles.banner}>
            <div>
              <div style={styles.bannerText}>🚨 RANSOMWARE BEHAVIOR DETECTED — IMMEDIATE ACTION REQUIRED</div>
              <div style={styles.bannerSub}>Mass file encryption in progress • File access blocked • {blockedThreats} threats neutralized</div>
            </div>
            <button onClick={() => setCriticalBanner(false)} style={{ ...styles.btn(false, "#ff4757"), padding: "4px 12px" }}>DISMISS</button>
          </div>
        )}

        {/* CONTROLS */}
        <div style={styles.controls}>
          <button style={styles.btn(!isMonitoring, "#00ff88")} onClick={() => { setIsMonitoring(true); setStats({ fileAccess: 0, renames: 0, cryptoCalls: 0, lockAttempts: 0 }); setAlerts([]); eventsRef.current = []; setEvents([]); }}>▶ START MONITOR</button>
          <button style={styles.btn(isMonitoring && false, "#ff4757")} onClick={() => { setIsMonitoring(false); setScenario("idle"); setAnomalyScore(0); setThreatLevel(THREAT_LEVELS.SAFE); setCriticalBanner(false); }}>■ STOP</button>
          <div style={{ width: 1, background: "#ffffff10", margin: "0 4px" }} />
          {SCENARIO_BTNS.map(s => (
            <button key={s.id} style={styles.btn(scenario === s.id && isMonitoring, s.color)} onClick={() => { setScenario(s.id); if (!isMonitoring) setIsMonitoring(true); }}>{s.label}</button>
          ))}
        </div>

        {/* STAT CARDS */}
        <div style={styles.grid2}>
          {statCards.map((c, i) => (
            <div key={i} style={styles.card(c.accent)}>
              <div style={styles.cardAccent(c.accent)} />
              <div style={styles.cardLabel}>{c.label}</div>
              <div style={{ display: "flex", alignItems: "flex-end", justifyContent: "space-between" }}>
                <div style={styles.cardValue(c.accent)}>{c.value.toLocaleString()}</div>
                {c.history.length > 1 && <Sparkline data={c.history} color={c.accent} />}
              </div>
            </div>
          ))}
        </div>

        {/* TABS */}
        <div style={styles.tabs}>
          {["dashboard", "live log", "alerts", "intel"].map(t => (
            <button key={t} style={styles.tab(activeTab === t)} onClick={() => setActiveTab(t)}>
              {t.toUpperCase()}
            </button>
          ))}
        </div>

        {/* DASHBOARD */}
        {activeTab === "dashboard" && (
          <>
            <div style={styles.row2}>
              <div style={styles.section}>
                <div style={styles.sectionTitle}>THREAT ASSESSMENT</div>
                <div style={{ display: "flex", justifyContent: "center", marginBottom: 8 }}>
                  <ThreatGauge score={anomalyScore} />
                </div>
                <div style={{ fontSize: 9, color: "#ffffff30", textAlign: "center" }}>
                  {anomalyScore < 15 ? "No suspicious activity detected" : anomalyScore < 35 ? "Minor anomalies observed" : anomalyScore < 60 ? "Suspicious behavior detected" : anomalyScore < 80 ? "High-confidence ransomware indicators" : "CRITICAL — Ransomware actively executing"}
                </div>
              </div>
              <div style={styles.section}>
                <div style={styles.sectionTitle}>ACTIVE DETECTION RULES</div>
                {[
                  ["FILE ACCESS BURST (>15/5s)", true],
                  ["MASS RENAME DETECTION (>5/5s)", true],
                  ["CRYPTO API MONITOR", true],
                  ["SCREEN LOCK ANOMALY", true],
                  ["SEQUENCE PATTERN ANALYSIS", true],
                  ["ANOMALY SCORING ENGINE", true],
                ].map(([rule, on]) => (
                  <div key={rule} style={styles.ruleRow}>
                    <span style={styles.ruleName}>{rule}</span>
                    <span style={styles.ruleStatus(on)}>{on ? "ACTIVE" : "OFF"}</span>
                  </div>
                ))}
              </div>
            </div>

            <div style={styles.section}>
              <div style={styles.sectionTitle}>BEHAVIORAL INDICATORS</div>
              {[
                ["FILE ACCESS RATE", Math.min(100, stats.fileAccess * 2), "#4ecdc4"],
                ["RENAME INTENSITY", Math.min(100, stats.renames * 8), "#ff6b6b"],
                ["ENCRYPTION ACTIVITY", Math.min(100, stats.cryptoCalls * 12), "#ff4757"],
                ["SCREEN LOCK RISK", Math.min(100, stats.lockAttempts * 25), "#ffa502"],
                ["COMBINED ANOMALY", anomalyScore, lc.color],
              ].map(([label, pct, color]) => (
                <div key={label}>
                  <div style={{ display: "flex", justifyContent: "space-between", fontSize: 9, color: "#ffffff50", marginBottom: 2 }}>
                    <span>{label}</span>
                    <span style={{ color }}>{pct}%</span>
                  </div>
                  <div style={styles.scoreBar(pct, color)}>
                    <div style={styles.scoreFill(pct, color)} />
                  </div>
                </div>
              ))}
            </div>
          </>
        )}

        {/* LIVE LOG */}
        {activeTab === "live log" && (
          <div style={styles.section}>
            <div style={styles.sectionTitle}>SYSTEM EVENT LOG — {events.length} EVENTS</div>
            <div style={styles.logContainer}>
              {events.length === 0 && <div style={{ color: "#ffffff20", fontSize: 10, textAlign: "center", marginTop: 40 }}>No events — start monitoring to capture activity</div>}
              {events.map(e => (
                <div key={e.id} style={styles.logEntry(e.type)}>
                  <span style={styles.logTs}>{e.ts}</span>
                  <span style={styles.logIcon}>{TYPE_ICON[e.type] || "•"}</span>
                  <span style={styles.logMsg}>{e.msg}</span>
                  <span style={styles.logPid}>PID:{e.pid}</span>
                </div>
              ))}
            </div>
          </div>
        )}

        {/* ALERTS */}
        {activeTab === "alerts" && (
          <div>
            {alerts.length === 0 && <div style={{ color: "#ffffff20", fontSize: 10, textAlign: "center", padding: 40 }}>No alerts triggered</div>}
            {alerts.map((a, i) => (
              <div key={`${a.id}-${i}`} style={styles.alertCard(a.level)}>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 4 }}>
                  <span style={styles.alertRule(a.level)}>⚠ {a.rule}</span>
                  <div style={{ display: "flex", gap: 6, alignItems: "center" }}>
                    <span style={{ fontSize: 9, color: LEVEL_CONFIG[a.level].color }}>{a.score}/100</span>
                    <span style={styles.badge(a.level)}>{LEVEL_CONFIG[a.level].label}</span>
                  </div>
                </div>
                <div style={styles.alertDetail}>{a.detail}</div>
                <div style={{ marginTop: 6 }}>
                  <div style={styles.scoreBar(a.score, LEVEL_CONFIG[a.level].color)}>
                    <div style={styles.scoreFill(a.score, LEVEL_CONFIG[a.level].color)} />
                  </div>
                </div>
              </div>
            ))}
          </div>
        )}

        {/* INTEL */}
        {activeTab === "intel" && (
          <div style={{ display: "grid", gap: 10 }}>
            <div style={styles.section}>
              <div style={styles.sectionTitle}>DETECTION APPROACH</div>
              {[
                ["Rule-Based Detection", "Fires when measurable thresholds are crossed: >15 file accesses/5s, >5 renames/5s, >3 crypto calls/5s, or any screen lock call. Immediate, deterministic response."],
                ["Anomaly Scoring", "Weighted combination of all behavioral signals into a 0–100 risk score. Enables graduated response before individual rules trigger."],
                ["Sequence Pattern Analysis", "Detects the canonical ransomware sequence: permission escalation → file enumeration → mass rename → encryption → screen lock. Multi-stage detection."],
                ["Temporal Windowing", "All analysis uses a 5-second rolling window to distinguish sustained attacks from isolated events."],
              ].map(([title, desc]) => (
                <div key={title} style={{ marginBottom: 12, paddingBottom: 12, borderBottom: "1px solid #ffffff08" }}>
                  <div style={{ fontSize: 11, color: "#00ff88", fontWeight: 700, marginBottom: 4 }}>▸ {title}</div>
                  <div style={{ fontSize: 10, color: "#ffffff50", lineHeight: 1.6 }}>{desc}</div>
                </div>
              ))}
            </div>
            <div style={styles.section}>
              <div style={styles.sectionTitle}>KNOWN BEHAVIORAL SIGNATURES</div>
              <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fill,minmax(160px,1fr))", gap: 8 }}>
                {RANSOMWARE_FAMILIES.map(f => (
                  <div key={f} style={{ background: "#ffffff05", border: "1px solid #ffffff10", borderRadius: 2, padding: "6px 10px", fontSize: 10, color: "#ffffff60" }}>
                    <span style={{ color: "#ff4757" }}>☣ </span>{f}
                  </div>
                ))}
              </div>
            </div>
          </div>
        )}

        {/* FOOTER */}
        <div style={{ marginTop: 16, borderTop: "1px solid #ffffff08", paddingTop: 10, display: "flex", justifyContent: "space-between", flexWrap: "wrap", gap: 6 }}>
          <span style={{ fontSize: 8, color: "#ffffff20", letterSpacing: 1 }}>SHIELD-DROID EWS // BEHAVIORAL ANALYSIS ENGINE // SIMULATION MODE</span>
          <span style={{ fontSize: 8, color: "#ffffff20" }}>EVENTS PROCESSED: {eventsRef.current.length} // ALERTS: {alerts.length} // BLOCKED: {blockedThreats}</span>
        </div>
      </div>
    </div>
  );
}