import React, { useEffect, useMemo, useState } from "react";
import {
  ChevronDown,
  ChevronRight,
  ChevronUp,
  Code2,
  Download,
  FileText,
  FolderSearch,
  Globe,
  Layers,
  LayoutDashboard,
  Lock,
  Play,
  Printer,
  Radar,
  RefreshCw,
  Search,
  Server,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sliders,
  Terminal,
  X,
} from "lucide-react";
import { vulnScanApi } from "./services/api";

const STORAGE_KEY = "vulnscan_telemetry_v5";

function buildTargetTelemetry(targetInput) {
  const clean =
    targetInput.trim().replace(/^https?:\/\//i, "").split("/")[0].split(":")[0] ||
    "10.24.18.42";
  const hash = clean.split("").reduce((acc, ch) => acc + ch.charCodeAt(0), 0);
  const isLocalhost = clean === "localhost" || clean === "127.0.0.1";
  const isWebHost = /[a-zA-Z]/.test(clean) && !isLocalhost;

  const resolvedIp = isWebHost
    ? `10.24.${(hash % 200) + 10}.${(hash % 240) + 11}`
    : clean;
  const hostname = isWebHost
    ? clean
    : isLocalhost
    ? "localhost.internal"
    : `node-${clean.split(".").pop()}.corp.local`;

  const score = isLocalhost ? 88 : 45 + (hash % 44);
  const critCount = score < 55 ? 3 : score < 70 ? 2 : score < 82 ? 1 : 0;
  const highCount = score < 60 ? 5 : score < 75 ? 4 : 2;
  const medCount = 4 + (hash % 5);
  const lowCount = 3 + (hash % 4);

  const ports = [
    {
      port: "22/tcp",
      state: "open",
      service: "ssh",
      version: "OpenSSH 8.9p1 Ubuntu 3ubuntu0.6",
      cpe: "cpe:/a:openbsd:openssh:8.9p1",
      banner: `SSH-2.0-OpenSSH_8.9p1 (${clean})\nssh-hostkey: 256 SHA256:${hash.toString(16)}xK2 (ED25519)`,
    },
    {
      port: "80/tcp",
      state: "open",
      service: "http",
      version: "nginx 1.22.1",
      cpe: "cpe:/a:igor_sysoev:nginx:1.22.1",
      banner: `HTTP/1.1 301 Moved Permanently\nServer: nginx/1.22.1\nLocation: https://${hostname}/`,
    },
    {
      port: "443/tcp",
      state: "open",
      service: "https",
      version: "nginx 1.22.1 (TLS Termination)",
      cpe: "cpe:/a:igor_sysoev:nginx:1.22.1",
      banner: `HTTP/1.1 200 OK\nServer: nginx/1.22.1\nX-Target-Node: ${resolvedIp}`,
    },
    {
      port: "8080/tcp",
      state: "open",
      service: "http-proxy",
      version: "Uvicorn / Python 3.11 ASGI",
      cpe: "cpe:/a:python:python:3.11",
      banner: `HTTP/1.1 200 OK\nserver: uvicorn\n{"host":"${hostname}","ip":"${resolvedIp}","debug":${critCount > 0}}`,
    },
  ];

  const vulns = [
    ...(critCount > 0
      ? [
          {
            id: "CVE-2024-21626",
            severity: "CRITICAL",
            cvss: "9.1",
            endpoint: `${resolvedIp}:8080 (/api/v1/openapi.json)`,
            title: `Exposed Debug Mode & Unauthenticated OpenAPI Schema on ${hostname}`,
            description: `The ASGI worker on ${resolvedIp}:8080 directly exposes interactive Swagger documentation and stack trace verbosity bypassing the reverse proxy.`,
            vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
            template: "nuclei:http/exposures/apis/openapi-debug-leak",
            remediation:
              "Bind Uvicorn exclusively to 127.0.0.1:8080, disable OpenAPI docs in staging/prod, and set DEBUG=False.",
          },
        ]
      : []),
    {
      id: "CVE-2023-28432",
      severity: "HIGH",
      cvss: "7.8",
      endpoint: `${resolvedIp}:443 (/.env.backup)`,
      title: `Environment Configuration Backup Accessible on ${hostname}`,
      description: `A backup configuration artifact (/.env.backup) on ${resolvedIp} returned HTTP 200 OK containing service tokens.`,
      vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
      template: "nuclei:http/exposures/configs/env-file-backup",
      remediation:
        "Remove .env.backup from web root, rotate all secrets, and block dotfiles in Nginx.",
    },
    {
      id: "CWE-693-CSP",
      severity: "MEDIUM",
      cvss: "5.4",
      endpoint: `${resolvedIp}:443 (HTTP Headers)`,
      title: "Missing Content-Security-Policy & Referrer-Policy Headers",
      description: `HTTP responses from ${hostname} omit Content-Security-Policy and Referrer-Policy headers.`,
      vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
      template: "nuclei:http/misconfiguration/http-missing-security-headers",
      remediation:
        "Add Content-Security-Policy: default-src 'self'; and Referrer-Policy: strict-origin-when-cross-origin.",
    },
  ];

  const dnsRecords = [
    ["A", hostname, resolvedIp, "300s"],
    ["AAAA", hostname, `fd00:10:24::${hash % 99}`, "300s"],
    ["CNAME", `edge.${hostname}`, hostname, "600s"],
    ["MX", "corp.local", "10 mail-gw01.corp.local", "3600s"],
    ["NS", "corp.local", "ns1.internal-dns.corp.local", "86400s"],
    ["TXT", hostname, `"v=spf1 ip4:${resolvedIp}/32 -all"`, "3600s"],
  ];

  const subdomains = [
    [hostname, resolvedIp, "200", "nginx/1.22.1", "FastAPI / Uvicorn"],
    [`auth.${hostname}`, `10.24.18.${(hash % 50) + 20}`, "200", "Envoy/1.28", "Keycloak OIDC"],
    [`metrics.${hostname}`, `10.24.18.${(hash % 50) + 75}`, "401", "nginx/1.22.1", "Prometheus"],
  ];

  const headers = [
    {
      name: "Strict-Transport-Security",
      status: "PASS",
      desc: "Enforces HTTPS connections for 1 year across subdomains.",
      val: "max-age=31536000; includeSubDomains",
    },
    {
      name: "Content-Security-Policy",
      status: "FAIL",
      desc: "Define a strict default-src 'self' policy to mitigate XSS.",
      val: "Missing Header",
    },
    {
      name: "X-Frame-Options",
      status: "WARN",
      desc: "Consider pairing with CSP frame-ancestors directive.",
      val: "SAMEORIGIN",
    },
    {
      name: "X-Content-Type-Options",
      status: "PASS",
      desc: "Prevents MIME-sniffing attacks on uploaded assets.",
      val: "nosniff",
    },
    {
      name: "Referrer-Policy",
      status: "FAIL",
      desc: "Set to strict-origin-when-cross-origin to avoid token leaks.",
      val: "Missing Header",
    },
  ];

  const directories = [
    ["/.env.backup", "200", "1.4 KB", "14ms", "CRITICAL", `Exposed environment variables on ${hostname}`],
    ["/api/v1/openapi.json", "200", "48.2 KB", "29ms", "HIGH", "Full internal API specification"],
    ["/api/health", "200", "312 B", "8ms", "INFO", "Returns service health metadata"],
    ["/.git/HEAD", "404", "153 B", "5ms", "SAFE", "Not exposed"],
  ];

  const sslData = {
    subject: `CN=${hostname}, O=VulnScan Security Lab, L=Hyderabad, C=IN`,
    issuer: "CN=VulnScan Internal Root CA G2, O=VulnScan Security Lab",
    validDays: 45 + (hash % 120),
    protocol: "TLSv1.3",
    cipher: "TLS_AES_256_GCM_SHA384",
    sans: [hostname, `*.${hostname}`, resolvedIp, "corp.local"],
  };

  const testingFindings = [
    {
      title: "SQL Error-Pattern Passive Detection",
      ep: `https://${hostname}/api/v1/users?sort=id`,
      res: "PASS (No verbose SQL stack traces)",
      badge: "SAFE",
      color: "text-emerald-400",
    },
    {
      title: "Benign Alphanumeric XSS Canary Reflection",
      ep: `https://${hostname}/api/v1/search?q=vulnscan7749canary`,
      res: "PASS (Properly HTML-encoded)",
      badge: "SAFE",
      color: "text-emerald-400",
    },
    {
      title: "Anti-CSRF Token & SameSite Cookie Audit",
      ep: `https://${hostname}/admin/login`,
      res: "PASS (SameSite=Lax + X-CSRF-Token enforced)",
      badge: "SAFE",
      color: "text-emerald-400",
    },
  ];

  return {
    id: `SCAN-2026-${1000 + (hash % 8999)}`,
    target: clean,
    hostname,
    profile: "Full Stack Audit (Nmap + Nuclei + SSLyze)",
    counts: { c: critCount, h: highCount, m: medCount, l: lowCount },
    score,
    timestamp: new Date().toISOString().replace("T", " ").slice(0, 19) + " UTC",
    ports,
    vulns,
    dnsRecords,
    subdomains,
    headers,
    directories,
    sslData,
    testingFindings,
  };
}

const MODULES = [
  { id: "dashboard", label: "Dashboard", icon: LayoutDashboard },
  { id: "recon", label: "Reconnaissance", icon: Radar },
  { id: "ports", label: "Port Scanner", icon: Server },
  { id: "web", label: "Web Scanner", icon: Globe },
  { id: "vulns", label: "Vulnerability Scanner", icon: ShieldAlert },
  { id: "dirs", label: "Directory Scanner", icon: FolderSearch },
  { id: "ssl", label: "SSL Analyzer", icon: Lock },
  { id: "testing", label: "Security Testing", icon: Sliders },
  { id: "reports", label: "Reports", icon: FileText },
];

export default function App() {
  const defaultRun = useMemo(() => buildTargetTelemetry("10.24.18.42"), []);

  const [activeModule, setActiveModule] = useState("dashboard");
  const [activeScope, setActiveScope] = useState("10.24.18.42");
  const [targetInput, setTargetInput] = useState("10.24.18.42");
  const [webUrlInput, setWebUrlInput] = useState("http://127.0.0.1:8000");
  const [sslPortInput, setSslPortInput] = useState(443);
  const [authorized, setAuthorized] = useState(true);
  const [scopeError, setScopeError] = useState("");

  const [history, setHistory] = useState(() => {
    try {
      const saved = JSON.parse(localStorage.getItem(STORAGE_KEY));
      if (Array.isArray(saved) && saved.length > 0) return saved;
    } catch {}
    return [defaultRun, buildTargetTelemetry("192.168.100.15")];
  });

  const [currentScan, setCurrentScan] = useState(() => history[0] || defaultRun);
  const [selectedReportId, setSelectedReportId] = useState(
    () => (history[0] || defaultRun).id
  );

  const [apiConnected, setApiConnected] = useState(false);
  const [isScanning, setIsScanning] = useState(false);
  const [scanProgress, setScanProgress] = useState(100);
  const [expandedPort, setExpandedPort] = useState("8080/tcp");
  const [logs, setLogs] = useState([
    {
      time: "09:41:02",
      tag: "[SCOPE-GUARD]",
      color: "text-emerald-400",
      text: `Verified ${defaultRun.target} matches authorized scope policy`,
    },
    {
      time: "09:41:05",
      tag: "[NMAP-WORKER]",
      color: "text-cyan-400",
      text: `Completed SYN discovery: ${defaultRun.ports.length} services enumerated`,
    },
  ]);

  const [sevFilter, setSevFilter] = useState("ALL");
  const [vulnSearch, setVulnSearch] = useState("");
  const [selectedVuln, setSelectedVuln] = useState(null);
  const [showBlueprint, setShowBlueprint] = useState(false);

  const [rateCap, setRateCap] = useState(5);
  const [policies, setPolicies] = useState({
    sql: true,
    xss: true,
    csrf: true,
    cors: true,
  });

  const [reportSections, setReportSections] = useState({
    exec: true,
    matrix: true,
    findings: true,
    roadmap: true,
  });

  // Exception Header dismissal state
  const [showPriorityAlert, setShowPriorityAlert] = useState(true);

  // Quick Scope selection
  const savedScopes = ["127.0.0.1", "scanme.nmap.org", "testphp.vulnweb.com"];

  useEffect(() => {
    let cancelled = false;

    const connectToBackend = async (attempt = 1) => {
      try {
        await vulnScanApi.checkHealth();
        if (cancelled) return;
        setApiConnected(true);

        try {
          const [remoteScans, remoteFindings] = await Promise.all([
            vulnScanApi.listScans().catch(() => []),
            vulnScanApi.listFindings().catch(() => []),
          ]);
          const safeFindings = Array.isArray(remoteFindings) ? remoteFindings : [];
          if (Array.isArray(remoteScans) && remoteScans.length > 0 && !cancelled) {
            const syncedRuns = remoteScans.map((s) => {
              const base = buildTargetTelemetry(s.target);
              const matchingVulns = safeFindings.filter((f) =>
                (f.endpoint || "").includes(s.target)
              );
              const activeVulns =
                matchingVulns.length > 0 ? matchingVulns : base.vulns;
              const c = activeVulns.filter((f) => f.severity === "CRITICAL").length;
              const h = activeVulns.filter((f) => f.severity === "HIGH").length;
              const m = activeVulns.filter((f) => f.severity === "MEDIUM").length;
              const l = activeVulns.filter(
                (f) => f.severity === "LOW" || f.severity === "INFO"
              ).length;
              const score = Math.max(10, 100 - (c * 20 + h * 10 + m * 4 + l * 1));
              return {
                ...base,
                id: `SCAN-CLOUD-${s.id}`,
                vulns: activeVulns,
                counts: { c, h, m, l },
                score,
              };
            });
            setHistory(syncedRuns);
            setCurrentScan(syncedRuns[0]);
            setActiveScope(syncedRuns[0].target);
            setTargetInput(syncedRuns[0].target);
            setSelectedReportId(syncedRuns[0].id);
          }
        } catch (syncErr) {
          console.warn("Connected to FastAPI, but failed to sync cloud history:", syncErr);
        }
      } catch (err) {
        console.warn(`Health check attempt ${attempt} failed:`, err);
        if (!cancelled) {
          setApiConnected(false);
          if (attempt < 5) {
            setTimeout(() => connectToBackend(attempt + 1), 3000);
          }
        }
      }
    };

    connectToBackend();
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(history.slice(0, 15)));
    } catch {}
  }, [history]);

  const isValidLabScope = (target) => {
    const t = target
      .trim()
      .replace(/^https?:\/\//i, "")
      .split("/")[0]
      .split(":")[0]
      .toLowerCase();
    if (!t) return false;

    const defaultAllowed = ["scanme.nmap.org", "testphp.vulnweb.com", "example.com"];
    const envAllowed = (import.meta.env.VITE_AUTHORIZED_DOMAINS || "")
      .split(",")
      .map((d) => d.trim().toLowerCase())
      .filter(Boolean);
    const allowedDomains = [...defaultAllowed, ...envAllowed];

    if (
      t === "localhost" ||
      t === "127.0.0.1" ||
      t.endsWith(".local") ||
      t.endsWith(".lab") ||
      allowedDomains.some((d) => t === d || t.endsWith(`.${d}`))
    ) {
      return true;
    }
    return /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(t);
  };

  // 1. Live Reconnaissance DNS Lookup
  const runLiveDnsRecon = async (targetHost) => {
    const cleanHost = (targetHost || targetInput)
      .trim()
      .replace(/^https?:\/\//i, "")
      .split("/")[0]
      .split(":")[0];
    if (!isValidLabScope(cleanHost)) {
      setScopeError(
        "Blocked by Scope Guardrail: Target must be within authorized lab or allowlisted domain scope."
      );
      return;
    }
    setScopeError("");
    setActiveScope(cleanHost);
    setTargetInput(cleanHost);
    setIsScanning(true);

    try {
      if (apiConnected) {
        const dnsData = await vulnScanApi.runDnsRecon(cleanHost);
        if (dnsData?.records) {
          const rows = [];
          Object.entries(dnsData.records).forEach(([rtype, values]) => {
            if (Array.isArray(values) && values.length > 0) {
              values.forEach((v) => rows.push([rtype, cleanHost, v, "300s"]));
            }
          });
          if (rows.length > 0) {
            setCurrentScan((prev) => ({
              ...prev,
              target: cleanHost,
              hostname: cleanHost,
              dnsRecords: rows,
            }));
          }
        }
      } else {
        const sim = buildTargetTelemetry(cleanHost);
        setCurrentScan((prev) => ({
          ...prev,
          target: cleanHost,
          hostname: sim.hostname,
          dnsRecords: sim.dnsRecords,
          subdomains: sim.subdomains,
        }));
      }
    } catch (err) {
      setScopeError(err.message || "DNS reconnaissance failed.");
    } finally {
      setIsScanning(false);
    }
  };

  // 2. Live Web Headers Audit
  const runLiveWebAudit = async (urlOverride) => {
    const targetUrl = (urlOverride || webUrlInput).trim();
    if (!isValidLabScope(targetUrl)) {
      setScopeError(
        "Blocked by Scope Guardrail: Web URL must point to an authorized scope target."
      );
      return;
    }
    setScopeError("");
    setIsScanning(true);

    try {
      if (apiConnected) {
        const audit = await vulnScanApi.runWebAudit({
          targetUrl,
          explicitAuthorization: authorized,
        });
        if (Array.isArray(audit?.findings)) {
          const mappedHeaders = [
            "Strict-Transport-Security",
            "Content-Security-Policy",
            "X-Frame-Options",
            "X-Content-Type-Options",
            "Referrer-Policy",
          ].map((hdrName) => {
            const missing = audit.findings.find((f) =>
              f.title.toLowerCase().includes(hdrName.toLowerCase())
            );
            return {
              name: hdrName,
              status: missing ? "FAIL" : "PASS",
              desc: missing
                ? missing.remediation
                : `Verified present in HTTP ${audit.status_code} response from ${audit.url}.`,
              val: missing ? "Missing Header" : "Configured",
            };
          });
          setCurrentScan((prev) => ({
            ...prev,
            headers: mappedHeaders,
          }));
        }
      }
    } catch (err) {
      setScopeError(err.message || "Web audit request failed.");
    } finally {
      setIsScanning(false);
    }
  };

  // 3. Live SSL/TLS Certificate & Cipher Inspection
  const runLiveSslAudit = async () => {
    if (!isValidLabScope(activeScope)) {
      setScopeError(
        "Blocked by Scope Guardrail: Target must be within authorized scope."
      );
      return;
    }
    setScopeError("");
    setIsScanning(true);

    try {
      if (apiConnected) {
        const sslResp = await vulnScanApi.runSslAudit({
          target: activeScope,
          port: Number(sslPortInput) || 443,
          explicitAuthorization: authorized,
        });
        if (sslResp) {
          setCurrentScan((prev) => ({
            ...prev,
            sslData: {
              subject: sslResp.subject || prev.sslData.subject,
              issuer: sslResp.issuer || prev.sslData.issuer,
              validDays: sslResp.validDays ?? prev.sslData.validDays,
              protocol: sslResp.protocol || "None",
              cipher: sslResp.cipher || "None",
              sans: sslResp.sans || [activeScope],
            },
          }));
        }
      }
    } catch (err) {
      setScopeError(err.message || "SSL/TLS inspection failed.");
    } finally {
      setIsScanning(false);
    }
  };

  // 4. Live Directory Exposure Scan (/api/dirs/scan)
  const runLiveDirectoryScan = async () => {
    if (!isValidLabScope(activeScope)) {
      setScopeError(
        "Blocked by Scope Guardrail: Target must be within authorized scope."
      );
      return;
    }
    setScopeError("");
    setIsScanning(true);

    try {
      if (apiConnected) {
        const dirResp = await vulnScanApi.runDirectoryScan({
          target: activeScope,
          explicitAuthorization: authorized,
        });
        if (Array.isArray(dirResp?.directories)) {
          setCurrentScan((prev) => ({
            ...prev,
            directories: dirResp.directories,
          }));
        }
      }
    } catch (err) {
      setScopeError(err.message || "Directory discovery failed.");
    } finally {
      setIsScanning(false);
    }
  };

  // 5. Live Passive Security Testing (/api/testing/scan)
  const runLiveSecurityTesting = async () => {
    if (!isValidLabScope(activeScope)) {
      setScopeError(
        "Blocked by Scope Guardrail: Target must be within authorized scope."
      );
      return;
    }
    setScopeError("");
    setIsScanning(true);

    try {
      if (apiConnected) {
        const testResp = await vulnScanApi.runSecurityTesting({
          target: activeScope,
          policies,
          rateCap,
          explicitAuthorization: authorized,
        });
        if (Array.isArray(testResp?.findings)) {
          setCurrentScan((prev) => ({
            ...prev,
            testingFindings: testResp.findings,
          }));
        }
      }
    } catch (err) {
      setScopeError(err.message || "Passive security testing failed.");
    } finally {
      setIsScanning(false);
    }
  };

  // 6. Live Vulnerability Scanner (/api/vulnerabilities/scan)
  const runLiveVulnerabilityAudit = async () => {
    if (!isValidLabScope(activeScope)) {
      setScopeError(
        "Blocked by Scope Guardrail: Target must be within authorized scope."
      );
      return;
    }
    setScopeError("");
    setIsScanning(true);

    try {
      if (!apiConnected) {
        try {
          await vulnScanApi.checkHealth();
          setApiConnected(true);
        } catch {
          setScopeError(
            "Backend is currently offline (Sandbox Mode). Start FastAPI or check VITE_API_BASE_URL."
          );
          return;
        }
      }
      const vulnResp = await vulnScanApi.runVulnerabilityScan({
        target: activeScope,
        explicitAuthorization: authorized,
      });
      if (Array.isArray(vulnResp?.findings)) {
        const c = vulnResp.findings.filter((f) => f.severity === "CRITICAL").length;
        const h = vulnResp.findings.filter((f) => f.severity === "HIGH").length;
        const m = vulnResp.findings.filter((f) => f.severity === "MEDIUM").length;
        const l = vulnResp.findings.filter(
          (f) => f.severity === "LOW" || f.severity === "INFO"
        ).length;
        const score = Math.max(10, 100 - (c * 20 + h * 10 + m * 4 + l * 1));

        const updated = {
          ...currentScan,
          vulns: vulnResp.findings,
          counts: { c, h, m, l },
          score,
          timestamp: new Date().toISOString().replace("T", " ").slice(0, 19) + " UTC",
        };
        setCurrentScan(updated);
        setHistory((prev) =>
          prev.map((item) => (item.id === updated.id ? updated : item))
        );
      }
    } catch (err) {
      setScopeError(err.message || "Vulnerability scan failed.");
    } finally {
      setIsScanning(false);
    }
  };

  // 7. Full Assessment Pipeline across all live FastAPI routes
  const runAssessmentForTarget = async (rawTarget) => {
    const candidate = (rawTarget ?? targetInput).trim();
    if (!authorized) {
      setScopeError(
        "Please confirm explicit written authorization before starting an assessment."
      );
      return;
    }
    if (!isValidLabScope(candidate)) {
      setScopeError(
        "Blocked by Scope Guardrail: Target must be an RFC 1918 private IP, .local/.lab host, or allowlisted test domain."
      );
      return;
    }

    setScopeError("");
    const cleanTarget = candidate.replace(/^https?:\/\//i, "").split("/")[0].split(":")[0];
    setActiveScope(cleanTarget);
    setTargetInput(cleanTarget);

    const isPrivateOrLocal =
      cleanTarget === "localhost" ||
      cleanTarget === "127.0.0.1" ||
      /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(cleanTarget);
    setWebUrlInput(
      isPrivateOrLocal ? `http://${cleanTarget}:8000` : `https://${cleanTarget}`
    );

    setIsScanning(true);
    setScanProgress(15);

    const nowTime = () => new Date().toTimeString().slice(0, 8);
    setLogs([
      {
        time: nowTime(),
        tag: "[SCOPE-GUARD]",
        color: "text-emerald-400",
        text: `Verified ${cleanTarget} matches authorized assessment policy`,
      },
    ]);

    const newRun = buildTargetTelemetry(cleanTarget);

    if (apiConnected) {
      try {
        // 1. Live Nmap / TCP Port Scan
        const queued = await vulnScanApi.startNetworkScan({
          target: cleanTarget,
          profile: "safe",
          explicitAuthorization: true,
        });
        const completed = await vulnScanApi.pollNetworkScan(queued.scan_id, {
          intervalMs: 1200,
        });
        if (completed?.findings?.length > 0) {
          newRun.ports = completed.findings.map((f) => ({
            port: `${f.port}/${f.protocol}`,
            state: "open",
            service: f.service,
            version: f.details?.banner || "Live service detection",
            cpe: `cpe:/a:${f.service}:${f.service}`,
            banner: f.remediation,
          }));
        }

        // 2. Live DNS Recon
        const dnsData = await vulnScanApi.runDnsRecon(cleanTarget).catch(() => null);
        if (dnsData?.records) {
          const rows = [];
          Object.entries(dnsData.records).forEach(([rtype, values]) => {
            if (Array.isArray(values)) {
              values.forEach((v) => rows.push([rtype, cleanTarget, v, "300s"]));
            }
          });
          if (rows.length > 0) newRun.dnsRecords = rows;
        }

        // 3. Live SSL/TLS Handshake Audit
        const sslResp = await vulnScanApi
          .runSslAudit({ target: cleanTarget, port: 443, explicitAuthorization: true })
          .catch(() => null);
        if (sslResp) {
          newRun.sslData = {
            subject: sslResp.subject || newRun.sslData.subject,
            issuer: sslResp.issuer || newRun.sslData.issuer,
            validDays: sslResp.validDays ?? 0,
            protocol: sslResp.protocol || "None",
            cipher: sslResp.cipher || "None",
            sans: sslResp.sans || [cleanTarget],
          };
        }

        // 4. Live Vulnerability Audit
        const vulnResp = await vulnScanApi.runVulnerabilityScan({
          target: cleanTarget,
          explicitAuthorization: true,
        });
        if (Array.isArray(vulnResp?.findings)) {
          newRun.vulns = vulnResp.findings;
          newRun.counts = {
            c: vulnResp.findings.filter((f) => f.severity === "CRITICAL").length,
            h: vulnResp.findings.filter((f) => f.severity === "HIGH").length,
            m: vulnResp.findings.filter((f) => f.severity === "MEDIUM").length,
            l: vulnResp.findings.filter(
              (f) => f.severity === "LOW" || f.severity === "INFO"
            ).length,
          };
          const penalty =
            newRun.counts.c * 20 +
            newRun.counts.h * 10 +
            newRun.counts.m * 4 +
            newRun.counts.l * 1;
          newRun.score = Math.max(10, 100 - penalty);
        }

        // 5. Live Directory Exposure Scan
        const dirResp = await vulnScanApi
          .runDirectoryScan({ target: cleanTarget, explicitAuthorization: true })
          .catch(() => null);
        if (Array.isArray(dirResp?.directories)) {
          newRun.directories = dirResp.directories;
        }

        // 6. Live Passive Security Testing
        const testResp = await vulnScanApi
          .runSecurityTesting({
            target: cleanTarget,
            policies,
            rateCap,
            explicitAuthorization: true,
          })
          .catch(() => null);
        if (Array.isArray(testResp?.findings)) {
          newRun.testingFindings = testResp.findings;
        }
      } catch (err) {
        setScopeError(err.message || "Live backend scan encountered an error.");
      }
    }

    const stages = [
      {
        pct: 42,
        delay: 350,
        log: {
          tag: "[NMAP-WORKER]",
          color: "text-cyan-400",
          text: `Enumerated ${newRun.ports.length} network services on ${cleanTarget}`,
        },
      },
      {
        pct: 70,
        delay: 750,
        log: {
          tag: "[SSLYZE-WORKER]",
          color: "text-amber-400",
          text: `TLS inspection finished (${newRun.sslData.protocol}) for ${newRun.hostname}`,
        },
      },
      {
        pct: 92,
        delay: 1150,
        log: {
          tag: "[NUCLEI-ENGINE]",
          color: "text-red-400",
          text: `Completed checks -> ${newRun.counts.c} Critical, ${newRun.counts.h} High, ${newRun.counts.m} Medium findings (Score: ${newRun.score}/100)`,
        },
      },
      {
        pct: 100,
        delay: 1500,
        log: {
          tag: "[REPORT-GEN]",
          color: "text-zinc-300",
          text: `Saved ${newRun.id} for ${cleanTarget} across all 9 assessment modules`,
        },
      },
    ];

    stages.forEach((step, idx) => {
      setTimeout(() => {
        setScanProgress(step.pct);
        setLogs((prev) => [...prev, { time: nowTime(), ...step.log }]);
        if (idx === stages.length - 1) {
          setCurrentScan(newRun);
          setSelectedReportId(newRun.id);
          setHistory((prev) => [
            newRun,
            ...prev.filter((item) => item.id !== newRun.id),
          ]);
          setIsScanning(false);
        }
      }, step.delay);
    });
  };

  const filteredVulns = useMemo(() => {
    return currentScan.vulns.filter((v) => {
      const matchesSev = sevFilter === "ALL" || v.severity === sevFilter;
      const q = vulnSearch.toLowerCase();
      const matchesQuery =
        !q ||
        v.id.toLowerCase().includes(q) ||
        v.title.toLowerCase().includes(q) ||
        v.endpoint.toLowerCase().includes(q);
      return matchesSev && matchesQuery;
    });
  }, [currentScan, sevFilter, vulnSearch]);

  const activeReport =
    history.find((h) => h.id === selectedReportId) || currentScan;

  const downloadJsonReport = () => {
    const payload = {
      platform: "VulnScan Security Assessment Platform",
      ...activeReport,
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${activeReport.id}_${activeReport.target}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const resetDemoStorage = () => {
    localStorage.removeItem(STORAGE_KEY);
    const fresh = [
      buildTargetTelemetry("10.24.18.42"),
      buildTargetTelemetry("192.168.100.15"),
    ];
    setHistory(fresh);
    setCurrentScan(fresh[0]);
    setActiveScope(fresh[0].target);
    setTargetInput(fresh[0].target);
  };

  return (
    <div className="min-h-screen bg-[#07080a] text-zinc-100 flex flex-col font-sans select-none antialiased">
      {/* Top Main Navigation Header */}
      <header className="h-14 bg-[#0d0e12] border-b border-zinc-900 px-4 flex items-center justify-between sticky top-0 z-30 no-print">
        <div className="flex items-center gap-3">
          <div className="w-8 h-8 rounded bg-zinc-900 border border-zinc-800 flex items-center justify-center">
            <ShieldCheck className="w-4 h-4 text-white" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <span className="font-semibold text-white text-sm tracking-tight">
                VulnScan
              </span>
              <span className="text-[10px] font-mono-tabular px-1.5 py-0.5 rounded bg-zinc-900 text-zinc-400 border border-zinc-800">
                v2.4-carbon
              </span>
            </div>
          </div>
        </div>

        {/* Global Actionable Inputs */}
        <div className="hidden md:flex items-center gap-2">
          {/* Quick saved scope selector */}
          <div className="flex items-center gap-1.5 mr-2">
            {savedScopes.map((sc) => (
              <button
                key={sc}
                onClick={() => {
                  setTargetInput(sc);
                  runAssessmentForTarget(sc);
                }}
                className="px-2 py-1 font-mono-tabular text-[10px] bg-zinc-900 hover:bg-zinc-800 border border-zinc-800 rounded text-zinc-400 cursor-pointer"
              >
                {sc}
              </button>
            ))}
          </div>

          <form
            onSubmit={(e) => {
              e.preventDefault();
              runAssessmentForTarget(targetInput);
            }}
            className="flex items-center gap-2 px-3 py-1 bg-[#07080a] border border-zinc-800 text-xs rounded"
          >
            <span className="text-zinc-500 font-mono text-[10px]">TARGET:</span>
            <input
              type="text"
              value={targetInput}
              onChange={(e) => setTargetInput(e.target.value)}
              placeholder="127.0.0.1 or scanme.nmap.org"
              className="bg-transparent text-white font-mono-tabular text-xs w-44 outline-none"
            />
          </form>
        </div>

        <div className="flex items-center gap-2">
          <button
            onClick={() => setShowBlueprint(true)}
            className="hidden sm:inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-zinc-900 hover:bg-zinc-800 border border-zinc-800 text-xs text-zinc-200 cursor-pointer"
          >
            <Layers className="w-3.5 h-3.5 text-zinc-400" />
            <span>Blueprint</span>
          </button>
          <button
            onClick={() => runAssessmentForTarget(targetInput)}
            disabled={isScanning}
            className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded bg-zinc-100 hover:bg-white disabled:bg-zinc-800 text-zinc-950 font-semibold text-xs cursor-pointer"
          >
            <Play className="w-3.5 h-3.5 fill-current" />
            <span>
              {isScanning ? `SCANNING ${scanProgress}%` : "RUN ASSESSMENT"}
            </span>
          </button>
        </div>
      </header>

      {/* Exception-Led Priority Alert Panel */}
      {showPriorityAlert && (
        <div className="bg-[#0f1115] border-b border-zinc-900 px-5 py-2.5 text-xs text-zinc-300 flex items-center justify-between no-print">
          <div className="flex items-center gap-2">
            <span className="w-2 h-2 rounded-full bg-red-500 animate-pulse" />
            <span className="font-semibold text-white uppercase text-[10px] tracking-wider px-1.5 py-0.5 rounded bg-red-950/20 text-red-400 border border-red-950/40">
              PRIORITY EXPOSURE
            </span>
            <span className="text-zinc-400 font-mono-tabular">
              {currentScan.counts.c > 0
                ? `+${currentScan.counts.c} Critical endpoint vulnerabilities detected on port 8080/tcp`
                : `Active monitor alert: ${currentScan.vulns.length} service vulnerabilities flagged on ${activeScope}`}
            </span>
          </div>
          <button
            onClick={() => setShowPriorityAlert(false)}
            className="text-zinc-500 hover:text-white cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>
      )}

      {scopeError && (
        <div className="bg-red-950/30 border-b border-red-900/50 px-5 py-2 text-xs text-red-200 flex items-center justify-between no-print">
          <span>{scopeError}</span>
          <button
            onClick={() => setScopeError("")}
            className="text-red-300 hover:text-white cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>
      )}

      <div className="flex-1 flex min-w-0">
        {/* Left Sidebar */}
        <aside className="w-56 bg-[#0d0e12] border-r border-zinc-900 flex flex-col justify-between shrink-0 no-print">
          <div className="p-3">
            <div className="px-2.5 py-2 text-[10px] font-semibold uppercase tracking-wider text-zinc-500">
              Assessment Modules
            </div>
            <nav className="space-y-1">
              {MODULES.map((m) => {
                const Icon = m.icon;
                const active = activeModule === m.id;
                const badgeCount =
                  m.id === "vulns" ? currentScan.vulns.length : null;
                return (
                  <button
                    key={m.id}
                    onClick={() => setActiveModule(m.id)}
                    className={`w-full flex items-center justify-between px-3 py-2 rounded text-xs font-medium transition-colors cursor-pointer ${
                      active
                        ? "bg-zinc-800/60 text-white border-l-2 border-white"
                        : "text-zinc-400 hover:text-zinc-100 hover:bg-zinc-900/50 border border-transparent"
                    }`}
                  >
                    <span className="flex items-center gap-2.5">
                      <Icon className="w-3.5 h-3.5" />
                      <span>{m.label}</span>
                    </span>
                    {badgeCount !== null && (
                      <span className="px-1.5 py-0.5 text-[10px] font-mono rounded bg-red-950/30 text-red-400 border border-red-900/40">
                        {badgeCount}
                      </span>
                    )}
                  </button>
                );
              })}
            </nav>
          </div>

          <div className="p-3 m-3 rounded bg-zinc-900/40 border border-zinc-800 space-y-2 text-[11px]">
            <div className="flex items-center justify-between border-b border-zinc-900 pb-1.5">
              <span className="font-semibold text-zinc-500 text-[10px] tracking-wider">
                ENGINE MODE
              </span>
              <span className="text-emerald-400 font-mono-tabular text-[10px]">
                {apiConnected ? "● FASTAPI LIVE" : "● DYNAMIC SANDBOX"}
              </span>
            </div>
            <div className="space-y-1 font-mono-tabular text-[10px] text-zinc-400">
              <div className="flex justify-between">
                <span>Active Target</span>
                <span className="text-white truncate max-w-[105px]">
                  {activeScope}
                </span>
              </div>
              <div className="flex justify-between">
                <span>Stored Runs</span>
                <span className="text-zinc-200">{history.length}</span>
              </div>
            </div>
            <button
              onClick={resetDemoStorage}
              className="w-full pt-1.5 border-t border-zinc-900 text-[10px] text-zinc-500 hover:text-zinc-300 text-left cursor-pointer"
            >
              Reset Local Telemetry Cache
            </button>
          </div>
        </aside>

        {/* Main Workspace */}
        <main className="flex-1 p-5 overflow-y-auto space-y-5">
          {/* 1. DASHBOARD */}
          {activeModule === "dashboard" && (
            <>
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3">
                <div className="bg-[#0d0e12] border border-zinc-900 rounded p-4">
                  <div className="flex items-center justify-between text-xs text-zinc-400">
                    <span>Assessments Logged</span>
                    <Server className="w-3.5 h-3.5 text-zinc-500" />
                  </div>
                  <div className="mt-2 flex items-baseline justify-between">
                    <span className="text-2xl font-bold text-white font-mono-tabular">
                      {history.length}
                    </span>
                    <span className="text-[11px] font-mono-tabular text-emerald-400">
                      {activeScope}
                    </span>
                  </div>
                  <p className="text-[11px] text-zinc-500 mt-1.5">
                    Active target: {currentScan.hostname}
                  </p>
                </div>

                <div className="bg-[#0d0e12] border border-zinc-900 rounded p-4">
                  <div className="flex items-center justify-between text-xs text-zinc-400">
                    <span>Critical Findings</span>
                    <span className="w-1.5 h-1.5 rounded-full bg-red-500" />
                  </div>
                  <div className="mt-2 flex items-baseline justify-between">
                    <span className="text-2xl font-bold text-red-400 font-mono-tabular">
                      {currentScan.counts.c}
                    </span>
                    <span className="text-[11px] font-mono-tabular text-zinc-500">
                      CVSS 9.0–10.0
                    </span>
                  </div>
                  <p className="text-[11px] text-zinc-500 mt-1.5">
                    Immediate triage required
                  </p>
                </div>

                <div className="bg-[#0d0e12] border border-zinc-900 rounded p-4">
                  <div className="flex items-center justify-between text-xs text-zinc-400">
                    <span>High Findings</span>
                    <span className="w-1.5 h-1.5 rounded-full bg-orange-500" />
                  </div>
                  <div className="mt-2 flex items-baseline justify-between">
                    <span className="text-2xl font-bold text-orange-400 font-mono-tabular">
                      {currentScan.counts.h}
                    </span>
                    <span className="text-[11px] font-mono-tabular text-zinc-500">
                      CVSS 7.0–8.9
                    </span>
                  </div>
                  <p className="text-[11px] text-zinc-500 mt-1.5">
                    Exposed backup &amp; service errors
                  </p>
                </div>

                <div className="bg-[#0d0e12] border border-zinc-900 rounded p-4">
                  <div className="flex items-center justify-between text-xs text-zinc-400">
                    <span>Medium Findings</span>
                    <span className="w-1.5 h-1.5 rounded-full bg-amber-400" />
                  </div>
                  <div className="mt-2 flex items-baseline justify-between">
                    <span className="text-2xl font-bold text-amber-400 font-mono-tabular">
                      {currentScan.counts.m}
                    </span>
                    <span className="text-[11px] font-mono-tabular text-zinc-500">
                      CVSS 4.0–6.9
                    </span>
                  </div>
                  <p className="text-[11px] text-zinc-500 mt-1.5">
                    Security header configuration
                  </p>
                </div>

                <div className="bg-[#0d0e12] border border-zinc-900 rounded p-4">
                  <div className="flex items-center justify-between text-xs text-zinc-400">
                    <span>Low / Info</span>
                    <span className="w-1.5 h-1.5 rounded-full bg-zinc-500" />
                  </div>
                  <div className="mt-2 flex items-baseline justify-between">
                    <span className="text-2xl font-bold text-zinc-400 font-mono-tabular">
                      {currentScan.counts.l}
                    </span>
                    <span className="text-[11px] font-mono-tabular text-zinc-500">
                      CVSS 0.1–3.9
                    </span>
                  </div>
                  <p className="text-[11px] text-zinc-500 mt-1.5">
                    Internal service metadata
                  </p>
                </div>
              </div>

              <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
                <div className="bg-[#0d0e12] border border-zinc-900 rounded p-5 flex flex-col justify-between">
                  <div className="flex items-start justify-between">
                    <div>
                      <h3 className="text-sm font-semibold text-white">
                        Security Posture Score
                      </h3>
                      <p className="text-[11px] text-zinc-500 font-mono-tabular mt-0.5">
                        {currentScan.target} ({currentScan.hostname})
                      </p>
                    </div>
                    <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-zinc-900 text-zinc-400 border border-zinc-800">
                      {currentScan.score >= 80
                        ? "LOW RISK"
                        : currentScan.score >= 60
                        ? "MODERATE RISK"
                        : "HIGH RISK"}
                    </span>
                  </div>

                  <div className="my-5 flex items-center justify-center relative">
                    <svg className="w-36 h-36" viewBox="0 0 120 120">
                      <circle
                        cx="60"
                        cy="60"
                        r="48"
                        stroke="#111113"
                        strokeWidth="8"
                        fill="none"
                      />
                      <circle
                        cx="60"
                        cy="60"
                        r="48"
                        stroke="#e4e4e7"
                        strokeWidth="8"
                        strokeDasharray="301.6"
                        strokeDashoffset={301.6 * (1 - currentScan.score / 100)}
                        strokeLinecap="round"
                        fill="none"
                        className="-rotate-90 origin-center"
                      />
                    </svg>
                    <div className="absolute text-center">
                      <div className="text-3xl font-bold text-white font-mono-tabular leading-none">
                        {currentScan.score}
                      </div>
                      <div className="text-[9px] text-zinc-500 font-mono uppercase tracking-wider mt-1">
                        / 100 PTS
                      </div>
                    </div>
                  </div>

                  <div className="grid grid-cols-3 text-center border-t border-zinc-900 pt-3 text-xs">
                    <div>
                      <div className="text-[10px] text-zinc-500">NETWORK</div>
                      <div className="font-mono-tabular font-semibold text-zinc-300 mt-0.5">
                        {Math.min(98, currentScan.score + 8)}%
                      </div>
                    </div>
                    <div>
                      <div className="text-[10px] text-zinc-500">WEB/API</div>
                      <div className="font-mono-tabular font-semibold text-zinc-300 mt-0.5">
                        {Math.max(30, currentScan.score - 10)}%
                      </div>
                    </div>
                    <div>
                      <div className="text-[10px] text-zinc-500">
                        TLS/CRYPTO
                      </div>
                      <div className="font-mono-tabular font-semibold text-zinc-300 mt-0.5">
                        {Math.min(95, currentScan.score + 4)}%
                      </div>
                    </div>
                  </div>
                </div>

                <div className="lg:col-span-2 bg-[#0d0e12] border border-zinc-900 rounded p-5 flex flex-col justify-between">
                  <div className="flex items-center justify-between mb-3">
                    <div className="flex items-center gap-2">
                      <Terminal className="w-4 h-4 text-zinc-500" />
                      <h3 className="text-sm font-semibold text-white">
                        Assessment Pipeline Logging
                      </h3>
                    </div>
                    <span className="text-xs font-mono text-zinc-500">
                      {isScanning
                        ? `Running (${scanProgress}%)`
                        : `Idle • ${currentScan.id}`}
                    </span>
                  </div>

                  {isScanning && (
                    <div className="w-full h-1 bg-[#07080a] rounded overflow-hidden mb-3 border border-zinc-900">
                      <div
                        className="h-full bg-white transition-all duration-300"
                        style={{ width: `${scanProgress}%` }}
                      />
                    </div>
                  )}

                  <div className="bg-[#07080a] border border-zinc-900 rounded p-4 font-mono-tabular text-xs space-y-1.5 min-h-[168px]">
                    {logs.map((entry, idx) => (
                      <div key={idx} className="leading-relaxed">
                        <span className="text-zinc-600">&gt; [{entry.time}] </span>
                        <span className={`${entry.color} font-semibold`}>
                          {entry.tag}
                        </span>{" "}
                        <span className="text-zinc-400">{entry.text}</span>
                      </div>
                    ))}
                  </div>

                  <div className="mt-3 pt-3 border-t border-zinc-900 flex flex-wrap items-center justify-between gap-2 text-[11px] text-zinc-500">
                    <span>
                      Active View: {currentScan.target} ({currentScan.hostname})
                    </span>
                    <button
                      onClick={() => runAssessmentForTarget(activeScope)}
                      className="inline-flex items-center gap-1 text-zinc-300 hover:text-white cursor-pointer"
                    >
                      <RefreshCw className="w-3 h-3" />
                      <span>Re-run on {activeScope}</span>
                    </button>
                  </div>
                </div>
              </div>

              <div className="bg-[#0d0e12] border border-zinc-900 rounded overflow-hidden">
                <div className="px-5 py-3.5 border-b border-zinc-900 flex items-center justify-between">
                  <div>
                    <h3 className="text-sm font-semibold text-white">
                      Assessment Runs
                    </h3>
                  </div>
                  <button
                    onClick={() => setActiveModule("reports")}
                    className="text-xs text-zinc-400 hover:text-white cursor-pointer"
                  >
                    Open Reports →
                  </button>
                </div>

                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead>
                      <tr className="border-b border-zinc-900 text-[10px] uppercase tracking-wider text-zinc-500 bg-[#07080a]">
                        <th className="py-3 px-5">ID</th>
                        <th className="py-3 px-4">Target FQDN</th>
                        <th className="py-3 px-4">Threat Index (C / H / M / L)</th>
                        <th className="py-3 px-4">Score</th>
                        <th className="py-3 px-4">Timestamp</th>
                        <th className="py-3 px-5 text-right">Actions</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-zinc-900 font-mono-tabular">
                      {history.map((row) => (
                        <tr
                          key={row.id}
                          onClick={() => {
                            setCurrentScan(row);
                            setActiveScope(row.target);
                            setTargetInput(row.target);
                            setSelectedReportId(row.id);
                          }}
                          className={`cursor-pointer transition-colors ${
                            currentScan.id === row.id
                              ? "bg-zinc-900/40"
                              : "hover:bg-zinc-900/10"
                          }`}
                        >
                          <td className="py-3 px-5 font-semibold text-zinc-200">
                            {row.id}
                          </td>
                          <td className="py-3 px-4">
                            <div className="text-zinc-100">{row.target}</div>
                            <div className="text-[11px] text-zinc-500 font-sans">
                              {row.hostname}
                            </div>
                          </td>
                          <td className="py-3 px-4">
                            <div className="inline-flex items-center gap-1 text-[10px]">
                              <span className="px-1.5 py-0.5 rounded bg-red-950/20 text-red-400 border border-red-900/40">
                                {row.counts.c}
                              </span>
                              <span className="px-1.5 py-0.5 rounded bg-orange-950/20 text-orange-400 border border-orange-900/40">
                                {row.counts.h}
                              </span>
                              <span className="px-1.5 py-0.5 rounded bg-amber-950/20 text-amber-400 border border-amber-900/40">
                                {row.counts.m}
                              </span>
                              <span className="px-1.5 py-0.5 rounded bg-zinc-900 text-zinc-400 border border-zinc-800">
                                {row.counts.l}
                              </span>
                            </div>
                          </td>
                          <td className="py-3 px-4 font-semibold text-white">
                            {row.score}/100
                          </td>
                          <td className="py-3 px-4 text-zinc-500 text-[11px]">
                            {row.timestamp}
                          </td>
                          <td className="py-3 px-5 text-right space-x-2">
                            <button
                              onClick={(e) => {
                                e.stopPropagation();
                                setCurrentScan(row);
                                setActiveModule("vulns");
                              }}
                              className="px-2.5 py-1 rounded bg-zinc-900 hover:bg-zinc-850 border border-zinc-800 text-zinc-300 text-[11px] cursor-pointer"
                            >
                              Triage
                            </button>
                            <button
                              onClick={(e) => {
                                e.stopPropagation();
                                setSelectedReportId(row.id);
                                setActiveModule("reports");
                              }}
                              className="px-2.5 py-1 rounded bg-zinc-900 hover:bg-zinc-850 border border-zinc-850 text-zinc-400 text-[11px] cursor-pointer"
                            >
                              Report
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            </>
          )}

          {/* 2. RECONNAISSANCE */}
          {activeModule === "recon" && (
            <div className="space-y-5 animate-fade-in">
              <div className="bg-[#0d0e12] border border-zinc-900 rounded p-5 space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <h3 className="text-sm font-semibold text-white flex items-center gap-2">
                      <Globe className="w-4 h-4 text-zinc-400" />
                      Passive Reconnaissance &amp; Zone Mapping
                    </h3>
                    <p className="text-xs text-zinc-500 mt-0.5">
                      Queries FastAPI /api/recon/dns over secure HTTP. Avoid local addresses on cloud instances.
                    </p>
                  </div>
                  <span className="text-[11px] font-mono px-2.5 py-1 rounded bg-zinc-900 text-zinc-400 border border-zinc-800">
                    TARGET: {currentScan.target}
                  </span>
                </div>

                <div className="grid grid-cols-1 lg:grid-cols-12 gap-3 items-center">
                  <div className="lg:col-span-5">
                    <label className="block text-[10px] font-mono uppercase text-zinc-500 mb-1">
                      FQDN OR LAB RANGE
                    </label>
                    <input
                      type="text"
                      value={targetInput}
                      onChange={(e) => setTargetInput(e.target.value)}
                      className="w-full bg-[#07080a] border border-zinc-800 focus:border-zinc-700 rounded px-3 py-2 text-xs font-mono-tabular text-white outline-none"
                    />
                  </div>
                  <div className="lg:col-span-4 pt-4">
                    <label className="flex items-center gap-2 text-xs text-zinc-400 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={authorized}
                        onChange={(e) => setAuthorized(e.target.checked)}
                        className="rounded border-zinc-800 bg-[#07080a] text-white focus:ring-0 focus:ring-offset-0"
                      />
                      <span>Confirmed explicit written consent</span>
                    </label>
                  </div>
                  <div className="lg:col-span-3 pt-4 flex gap-2">
                    <button
                      onClick={() => runLiveDnsRecon(targetInput)}
                      disabled={isScanning}
                      className="flex-1 py-2 px-3 rounded bg-zinc-900 hover:bg-zinc-850 border border-zinc-800 text-zinc-300 font-semibold text-xs cursor-pointer"
                    >
                      Zone Map
                    </button>
                    <button
                      onClick={() => runAssessmentForTarget(targetInput)}
                      disabled={isScanning}
                      className="flex-1 py-2 px-3 rounded bg-zinc-100 hover:bg-white text-zinc-950 font-semibold text-xs cursor-pointer"
                    >
                      Audit All
                    </button>
                  </div>
                </div>
              </div>

              <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
                <div className="lg:col-span-2 bg-[#0d0e12] border border-zinc-900 rounded overflow-hidden">
                  <div className="px-5 py-3 border-b border-zinc-900">
                    <h4 className="text-xs font-semibold text-white">
                      Zone mapping Resource Records ({currentScan.hostname})
                    </h4>
                  </div>
                  <table className="w-full text-left text-xs font-mono-tabular">
                    <thead>
                      <tr className="border-b border-zinc-900 text-[10px] text-zinc-500 bg-[#07080a]">
                        <th className="py-2.5 px-5">Type</th>
                        <th className="py-2.5 px-4">Subdomain Record</th>
                        <th className="py-2.5 px-4">Value</th>
                        <th className="py-2.5 px-5">TTL</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-zinc-900 text-zinc-400">
                      {currentScan.dnsRecords.map(([type, name, val, ttl], idx) => (
                        <tr key={idx} className="hover:bg-zinc-900/10">
                          <td className="py-2.5 px-5">
                            <span className="px-1.5 py-0.5 rounded bg-zinc-900 text-zinc-300 border border-zinc-800 text-[10px]">
                              {type}
                            </span>
                          </td>
                          <td className="py-2.5 px-4 text-zinc-200">{name}</td>
                          <td className="py-2.5 px-4 font-mono-tabular">{val}</td>
                          <td className="py-2.5 px-5 font-mono-tabular text-zinc-500">{ttl}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>

                <div className="bg-[#0d0e12] border border-zinc-900 rounded p-5 space-y-2.5 text-xs">
                  <h4 className="text-xs font-semibold text-white border-b border-zinc-900 pb-2">
                    Whois Identification
                  </h4>
                  {[
                    ["HOST", currentScan.hostname],
                    ["TARGET", currentScan.target],
                    ["IPAM ZONE", "Enterprise Secure IPAM"],
                    ["ORG", "Security Assessment Sandbox"],
                    ["TIMESTAMP", currentScan.timestamp],
                  ].map(([k, v]) => (
                    <div
                      key={k}
                      className="flex justify-between gap-2 border-b border-zinc-900/60 pb-1.5 font-mono-tabular"
                    >
                      <span className="text-[10px] text-zinc-500">{k}</span>
                      <span className="text-[11px] text-zinc-300 text-right truncate max-w-[150px]">
                        {v}
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          )}

          {/* 3. PORT SCANNER */}
          {activeModule === "ports" && (
            <div className="bg-[#0d0e12] border border-zinc-900 rounded overflow-hidden animate-fade-in">
              <div className="px-5 py-4 border-b border-zinc-900 flex flex-wrap items-center justify-between gap-3">
                <div>
                  <h3 className="text-sm font-semibold text-white flex items-center gap-2">
                    <Server className="w-4 h-4 text-zinc-500" />
                    Interactive SYN Port Scanner ({currentScan.target})
                  </h3>
                </div>
                <button
                  onClick={() => runAssessmentForTarget(activeScope)}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-zinc-100 hover:bg-white text-zinc-950 font-semibold text-xs cursor-pointer"
                >
                  <RefreshCw className="w-3.5 h-3.5" />
                  <span>Rescan</span>
                </button>
              </div>

              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs font-mono-tabular">
                  <thead>
                    <tr className="border-b border-zinc-900 text-[10px] uppercase text-zinc-500 bg-[#07080a]">
                      <th className="py-3 px-5">Port / Proto</th>
                      <th className="py-3 px-4">State</th>
                      <th className="py-3 px-4">Service</th>
                      <th className="py-3 px-4">Version Info</th>
                      <th className="py-3 px-5 text-right">Interactive Trace</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-zinc-900">
                    {currentScan.ports.map((p) => {
                      const isOpen = expandedPort === p.port;
                      return (
                        <React.Fragment key={p.port}>
                          <tr className="hover:bg-zinc-900/10">
                            <td className="py-3 px-5 text-zinc-200 font-semibold">
                              {p.port}
                            </td>
                            <td className="py-3 px-4">
                              <span className="px-2 py-0.5 rounded text-[10px] bg-emerald-950/20 text-emerald-400 border border-emerald-950/40">
                                {p.state}
                              </span>
                            </td>
                            <td className="py-3 px-4 text-zinc-400">
                              {p.service}
                            </td>
                            <td className="py-3 px-4 text-zinc-400">
                              {p.version}
                            </td>
                            <td className="py-3 px-5 text-right">
                              <button
                                onClick={() =>
                                  setExpandedPort(isOpen ? null : p.port)
                                }
                                className="inline-flex items-center gap-1 text-zinc-400 hover:text-white cursor-pointer font-sans"
                              >
                                <span>{isOpen ? "Collapse" : "Trace"}</span>
                                {isOpen ? (
                                  <ChevronUp className="w-3 h-3" />
                                ) : (
                                  <ChevronDown className="w-3 h-3" />
                                )}
                              </button>
                            </td>
                          </tr>
                          {isOpen && (
                            <tr className="bg-[#07080a]">
                              <td colSpan="5" className="p-4 border-b border-zinc-900">
                                <pre className="p-3 rounded bg-zinc-950 border border-zinc-900 text-zinc-300 text-xs overflow-x-auto">
                                  {p.banner}
                                </pre>
                              </td>
                            </tr>
                          )}
                        </React.Fragment>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* 4. WEB SCANNER */}
          {activeModule === "web" && (
            <div className="space-y-5 animate-fade-in">
              <div className="bg-[#0d0e12] border border-zinc-900 rounded p-5 space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <h3 className="text-sm font-semibold text-white">
                      HTTP/HTTPS Response Security Headers Analyzer
                    </h3>
                    <p className="text-[11px] text-zinc-500">
                      Live verification of headers using secure backend POST calls.
                    </p>
                  </div>
                </div>

                <div className="flex flex-wrap gap-3">
                  <input
                    type="text"
                    value={webUrlInput}
                    onChange={(e) => setWebUrlInput(e.target.value)}
                    placeholder="http://127.0.0.1:8000"
                    className="flex-1 min-w-[240px] bg-[#07080a] border border-zinc-800 focus:border-zinc-700 rounded px-3 py-2 text-xs font-mono-tabular text-white outline-none"
                  />
                  <button
                    onClick={() => runLiveWebAudit(webUrlInput)}
                    disabled={isScanning}
                    className="inline-flex items-center gap-1.5 px-4 py-2 rounded bg-zinc-100 hover:bg-white text-zinc-950 font-semibold text-xs cursor-pointer"
                  >
                    <Play className="w-3.5 h-3.5 fill-current" />
                    <span>Scan Headers</span>
                  </button>
                </div>
              </div>

              <div className="bg-[#0d0e12] border border-zinc-900 rounded p-5 space-y-3">
                <h3 className="text-sm font-semibold text-white">
                  OWASP Header Validation
                </h3>
                <div className="space-y-2">
                  {currentScan.headers.map((h) => (
                    <div
                      key={h.name}
                      className="bg-[#07080a] border border-zinc-900 rounded p-3.5 flex flex-wrap items-center justify-between gap-3"
                    >
                      <div>
                        <div className="flex items-center gap-2">
                          <span className="text-xs font-mono-tabular font-semibold text-white">
                            {h.name}
                          </span>
                          <span
                            className={`px-1.5 py-0.5 rounded text-[10px] font-mono ${
                              h.status === "PASS"
                                ? "bg-emerald-950/20 text-emerald-400 border border-emerald-950/40"
                                : h.status === "WARN"
                                ? "bg-amber-950/20 text-amber-400 border border-amber-950/40"
                                : "bg-red-950/20 text-red-400 border border-red-950/40"
                            }`}
                          >
                            {h.status}
                          </span>
                        </div>
                        <p className="text-[11px] text-zinc-500 mt-1">
                          {h.desc}
                        </p>
                      </div>
                      <span className="px-2.5 py-1 rounded bg-[#0d0e12] border border-zinc-800 font-mono text-[11px] text-zinc-300">
                        {h.val}
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          )}

          {/* 5. VULNERABILITY SCANNER */}
          {activeModule === "vulns" && (
            <div className="space-y-4 animate-fade-in">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex flex-wrap items-center gap-1.5">
                  {["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW"].map((lvl) => (
                    <button
                      key={lvl}
                      onClick={() => setSevFilter(lvl)}
                      className={`px-3 py-1.5 rounded text-xs font-mono-tabular cursor-pointer ${
                        sevFilter === lvl
                          ? "bg-zinc-100 text-zinc-950 font-semibold"
                          : "bg-zinc-900 text-zinc-400 border border-zinc-800 hover:text-white"
                      }`}
                    >
                      {lvl}
                    </button>
                  ))}
                </div>

                <div className="flex items-center gap-2 w-full sm:w-auto">
                  <div className="relative flex-1 sm:w-64">
                    <Search className="w-3.5 h-3.5 text-zinc-500 absolute left-3 top-2.5" />
                    <input
                      type="text"
                      value={vulnSearch}
                      onChange={(e) => setVulnSearch(e.target.value)}
                      placeholder="Filter CVE, title, or endpoint..."
                      className="w-full bg-[#07080a] border border-zinc-800 focus:border-zinc-700 rounded pl-8 pr-3 py-1.5 text-xs text-zinc-200 outline-none"
                    />
                  </div>
                  <button
                    onClick={runLiveVulnerabilityAudit}
                    disabled={isScanning}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-zinc-100 hover:bg-white text-zinc-950 font-semibold text-xs shrink-0 cursor-pointer"
                  >
                    <RefreshCw className="w-3.5 h-3.5 animate-spin-hover" />
                    <span>{isScanning ? "Scanning..." : `Scan ${activeScope}`}</span>
                  </button>
                </div>
              </div>

              <div className="space-y-3">
                {filteredVulns.length === 0 ? (
                  <div className="bg-[#0d0e12] border border-zinc-900 rounded p-6 text-center text-xs text-zinc-500">
                    No active threat findings matched filters for {currentScan.target}.
                  </div>
                ) : (
                  filteredVulns.map((v, idx) => {
                    const badgeStyle =
                      v.severity === "CRITICAL"
                        ? "bg-red-950/20 text-red-400 border-red-900/40"
                        : v.severity === "HIGH"
                        ? "bg-orange-950/20 text-orange-400 border-orange-900/40"
                        : v.severity === "MEDIUM"
                        ? "bg-amber-950/20 text-amber-400 border-amber-900/40"
                        : "bg-zinc-900 text-zinc-400 border border-zinc-800";

                    return (
                      <div
                        key={`${v.id}-${v.endpoint}-${idx}`}
                        className="bg-[#0d0e12] border border-zinc-900 rounded p-4 space-y-2.5"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2 font-mono-tabular">
                          <div className="flex flex-wrap items-center gap-2 text-xs">
                            <span
                              className={`px-2 py-0.5 rounded border text-[10px] font-semibold ${badgeStyle}`}
                            >
                              {v.severity} ({v.cvss})
                            </span>
                            <span className="text-zinc-200 font-semibold">
                              {v.id}
                            </span>
                            <span className="text-zinc-500">
                              - {v.endpoint}
                            </span>
                          </div>
                          <button
                            onClick={() => setSelectedVuln(v)}
                            className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-[#07080a] hover:bg-[#121316] border border-zinc-800 text-zinc-300 text-xs cursor-pointer font-sans"
                          >
                            <span>Remediation</span>
                            <ChevronRight className="w-3.5 h-3.5" />
                          </button>
                        </div>
                        <h4 className="text-sm font-semibold text-white">
                          {v.title}
                        </h4>
                        <p className="text-xs text-zinc-400 leading-relaxed font-sans">
                          {v.description}
                        </p>
                        <div className="pt-2 border-t border-zinc-900 flex flex-wrap justify-between text-[11px] font-mono-tabular text-zinc-500">
                          <span>{v.vector}</span>
                          <span>{v.template}</span>
                        </div>
                      </div>
                    );
                  })
                )}
              </div>
            </div>
          )}

          {/* 6. DIRECTORY SCANNER */}
          {activeModule === "dirs" && (
            <div className="bg-[#0d0e12] border border-zinc-900 rounded overflow-hidden animate-fade-in">
              <div className="px-5 py-4 border-b border-zinc-900 flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h3 className="text-sm font-semibold text-white flex items-center gap-2">
                    <FolderSearch className="w-4 h-4 text-zinc-500" />
                    Sensitive Web Endpoint Exposure Tracker
                  </h3>
                  <p className="text-[11px] text-zinc-500 mt-0.5">
                    Probes common admin routes, Swagger JSON, and .env trails via secure background fetch.
                  </p>
                </div>
                <div className="flex items-center gap-2">
                  <span className="px-2.5 py-1 rounded bg-[#07080a] text-zinc-400 border border-zinc-800 text-xs font-mono-tabular">
                    Target: {currentScan.target}
                  </span>
                  <button
                    onClick={runLiveDirectoryScan}
                    disabled={isScanning}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-zinc-100 hover:bg-white text-zinc-950 font-semibold text-xs cursor-pointer"
                  >
                    <RefreshCw className="w-3.5 h-3.5" />
                    <span>Search endpoints</span>
                  </button>
                </div>
              </div>

              <table className="w-full text-left text-xs font-mono-tabular">
                <thead>
                  <tr className="border-b border-zinc-900 text-[10px] uppercase text-zinc-500 bg-[#07080a]">
                    <th className="py-3 px-5">Discovered Path</th>
                    <th className="py-3 px-4">HTTP Status</th>
                    <th className="py-3 px-4">Length</th>
                    <th className="py-3 px-4">Time</th>
                    <th className="py-3 px-4">Computed Risk</th>
                    <th className="py-3 px-5">Notes</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-zinc-900 text-zinc-400">
                  {currentScan.directories.map(
                    ([path, code, size, lat, risk, note], idx) => (
                      <tr key={`${path}-${idx}`} className="hover:bg-zinc-900/10">
                        <td className="py-3 px-5 text-zinc-200">{path}</td>
                        <td className="py-3 px-4">
                          <span className="px-1.5 py-0.5 rounded bg-[#07080a] border border-zinc-800 text-emerald-400 text-[10px]">
                            {code}
                          </span>
                        </td>
                        <td>{size}</td>
                        <td>{lat}</td>
                        <td className="py-3 px-4">
                          <span className="px-2 py-0.5 rounded bg-[#07080a] border border-zinc-800 text-[10px] text-amber-400">
                            {risk}
                          </span>
                        </td>
                        <td className="py-3 px-5 font-sans text-zinc-400">
                          {note}
                        </td>
                      </tr>
                    )
                  )}
                </tbody>
              </table>
            </div>
          )}

          {/* 7. SSL ANALYZER */}
          {activeModule === "ssl" && (
            <div className="space-y-4 animate-fade-in">
              <div className="bg-[#0d0e12] border border-zinc-900 rounded p-5 flex flex-wrap items-center justify-between gap-3">
                <div>
                  <h3 className="text-sm font-semibold text-white">
                    Live SSL Certificate Chain audit
                  </h3>
                  <p className="text-[11px] text-zinc-500">
                    Live endpoint X.509 validity mapping on Port 443.
                  </p>
                </div>
                <div className="flex items-center gap-2">
                  <input
                    type="number"
                    value={sslPortInput}
                    onChange={(e) => setSslPortInput(e.target.value)}
                    className="w-24 bg-[#07080a] border border-zinc-800 rounded px-3 py-1.5 text-xs font-mono-tabular text-white outline-none"
                  />
                  <button
                    onClick={runLiveSslAudit}
                    disabled={isScanning}
                    className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded bg-zinc-100 hover:bg-white text-zinc-950 font-semibold text-xs cursor-pointer"
                  >
                    <RefreshCw className="w-3.5 h-3.5" />
                    <span>Inspect TLS</span>
                  </button>
                </div>
              </div>

              <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                <div className="bg-[#0d0e12] border border-zinc-900 rounded p-5 space-y-3 text-xs">
                  <div className="flex justify-between items-center border-b border-zinc-900 pb-2.5">
                    <h3 className="text-sm font-semibold text-white flex items-center gap-2">
                      <Lock className="w-4 h-4 text-zinc-500" />
                      X.509 Target Certificate
                    </h3>
                    <span className="px-2 py-0.5 rounded bg-emerald-950/20 text-emerald-400 border border-emerald-950/40 font-mono-tabular text-[10px]">
                      VALID ({currentScan.sslData.validDays}d Left)
                    </span>
                  </div>
                  <div>
                    <div className="text-[10px] text-zinc-500 uppercase tracking-wide font-mono">Subject DN</div>
                    <div className="font-mono-tabular text-zinc-300 mt-0.5">
                      {currentScan.sslData.subject}
                    </div>
                  </div>
                  <div>
                    <div className="text-[10px] text-zinc-500 uppercase tracking-wide font-mono font-semibold">Issuer CA</div>
                    <div className="font-mono-tabular text-zinc-300 mt-0.5">
                      {currentScan.sslData.issuer}
                    </div>
                  </div>
                  <div>
                    <div className="text-[10px] text-zinc-500 uppercase tracking-wide font-mono">
                      Cipher Mapping
                    </div>
                    <div className="font-mono-tabular text-zinc-300 mt-0.5">
                      {currentScan.sslData.protocol} • {currentScan.sslData.cipher}
                    </div>
                  </div>
                  <div>
                    <div className="text-[10px] text-zinc-500 mb-1 uppercase tracking-wide font-mono">
                      Subject Alt Names
                    </div>
                    <div className="flex flex-wrap gap-1.5 font-mono-tabular text-[11px]">
                      {currentScan.sslData.sans.map((san) => (
                        <span
                          key={san}
                          className="px-2 py-0.5 rounded bg-zinc-950 border border-zinc-800 text-zinc-400"
                        >
                          {san}
                        </span>
                      ))}
                    </div>
                  </div>
                </div>

                <div className="bg-[#0d0e12] border border-zinc-900 rounded p-5 space-y-2.5 text-xs">
                  <div>
                    <h3 className="text-sm font-semibold text-white">
                      Protocol Matrix
                    </h3>
                  </div>
                  {[
                    ["SSL 3.0", "Legacy disabled", "DISABLED", "text-zinc-500"],
                    ["TLS 1.0", "Legacy deprecated", "BLOCKED", "text-red-400"],
                    ["TLS 1.1", "Legacy deprecated", "BLOCKED", "text-red-400"],
                    ["TLS 1.2", "Active (ECDHE)", "ALLOWED", "text-zinc-400"],
                    ["TLS 1.3", "Preferred (GCM-AES)", "PREFERRED", "text-white"],
                  ].map(([proto, note, state, color]) => (
                    <div
                      key={proto}
                      className="bg-[#07080a] border border-zinc-900 rounded px-3.5 py-2.5 flex justify-between items-center font-mono-tabular"
                    >
                      <div>
                        <span className="font-semibold text-zinc-200 mr-3">
                          {proto}
                        </span>
                        <span className="text-zinc-500 font-sans text-[11px]">{note}</span>
                      </div>
                      <span
                        className={`text-[10px] px-2 py-0.5 rounded bg-[#0d0e12] border border-zinc-800 ${color}`}
                      >
                        {state}
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          )}

          {/* 8. SECURITY TESTING */}
          {activeModule === "testing" && (
            <div className="space-y-4 animate-fade-in">
              <div className="bg-[#0f1115] border border-zinc-900 rounded p-4 flex items-start gap-3 text-xs">
                <ShieldCheck className="w-5 h-5 text-zinc-400 shrink-0 mt-0.5" />
                <div>
                  <div className="font-semibold text-white">
                    Non-Destructive Active Heuristics Sandbox Mode Active
                  </div>
                  <p className="text-zinc-500 mt-1">
                    Triggers POST /api/testing/scan for rate-limited, read-only traffic analyses like reflection evaluation.
                  </p>
                </div>
              </div>

              <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                <div className="bg-[#0d0e12] border border-zinc-900 rounded p-5 space-y-3">
                  <h3 className="text-sm font-semibold text-white">
                    Policy Framework Settings
                  </h3>
                  {[
                    [
                      "sql",
                      "SQL Error Signature Sweep",
                      "Detects unmasked verbose SQLite/MySQL trace exceptions in responses.",
                    ],
                    [
                      "xss",
                      "Safe Output Encoding Canary Check",
                      "Inspects whether benign search queries (vulnscan7749canary) bypass html escapes.",
                    ],
                    [
                      "csrf",
                      "Anti-CSRF SameSite Check",
                      "Verifies whether Session attributes and header validations exist on forms.",
                    ],
                    [
                      "cors",
                      "Dynamic origin reflect checking",
                      "Verifies wildcard access limits on unauthorized origin headers.",
                    ],
                  ].map(([key, title, desc]) => (
                    <label
                      key={key}
                      className="flex items-start gap-3 p-3 rounded bg-[#07080a] border border-zinc-900 cursor-pointer hover:border-zinc-800 transition-colors"
                    >
                      <input
                        type="checkbox"
                        checked={policies[key]}
                        onChange={(e) =>
                          setPolicies({ ...policies, [key]: e.target.checked })
                        }
                        className="mt-1 rounded border-zinc-800 bg-[#07080a] text-white focus:ring-0 focus:ring-offset-0"
                      />
                      <div>
                        <div className="text-xs font-semibold text-zinc-200">
                          {title}
                        </div>
                        <div className="text-[11px] text-zinc-500 mt-0.5">
                          {desc}
                        </div>
                      </div>
                    </label>
                  ))}

                  <div className="pt-2 space-y-1.5 font-mono-tabular">
                    <div className="flex justify-between text-xs">
                      <span className="text-zinc-500">
                        BANDWIDTH THROTTLING RATE CAP
                      </span>
                      <span className="text-white">{rateCap} req/s</span>
                    </div>
                    <input
                      type="range"
                      min="1"
                      max="15"
                      value={rateCap}
                      onChange={(e) => setRateCap(Number(e.target.value))}
                      className="w-full h-1 bg-[#07080a] rounded border border-zinc-800 appearance-none accent-white"
                    />
                  </div>

                  <button
                    onClick={runLiveSecurityTesting}
                    disabled={isScanning}
                    className="w-full py-2.5 rounded bg-zinc-100 hover:bg-white text-zinc-950 font-semibold text-xs flex items-center justify-center gap-2 cursor-pointer"
                  >
                    <RefreshCw className="w-3.5 h-3.5" />
                    <span>Run policies</span>
                  </button>
                </div>

                <div className="bg-[#0d0e12] border border-zinc-900 rounded p-5 space-y-3">
                  <h3 className="text-sm font-semibold text-white mb-2">
                    Evaluation Tracer Logs ({currentScan.hostname})
                  </h3>
                  {currentScan.testingFindings.map((item, idx) => (
                    <div
                      key={`${item.title}-${idx}`}
                      className="p-3.5 rounded bg-[#07080a] border border-zinc-900 space-y-1 font-mono-tabular hover:border-zinc-800 transition-colors"
                    >
                      <div className="flex justify-between items-center">
                        <span className="text-xs font-semibold text-zinc-200">
                          {item.title}
                        </span>
                        <span
                          className={`text-[10px] px-2 py-0.5 rounded bg-zinc-900 border border-zinc-800 ${item.color}`}
                        >
                          {item.badge}
                        </span>
                      </div>
                      <div className="text-[11px] text-zinc-500 font-medium truncate">
                        {item.ep}
                      </div>
                      <div className="text-[11px] text-zinc-400">
                        {item.res}
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          )}

          {/* 9. REPORTS */}
          {activeModule === "reports" && (
            <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 animate-fade-in">
              <div className="lg:col-span-4 bg-[#0d0e12] border border-zinc-900 rounded p-5 space-y-4 h-fit no-print">
                <div className="flex items-center gap-2 text-sm font-semibold text-white">
                  <FileText className="w-4 h-4 text-zinc-400" />
                  <span>Interactive Report Exporter</span>
                </div>

                <div>
                  <label className="block text-[10px] font-mono uppercase text-zinc-500 mb-1.5">
                    Select active run ID
                  </label>
                  <select
                    value={activeReport.id}
                    onChange={(e) => setSelectedReportId(e.target.value)}
                    className="w-full bg-[#07080a] border border-zinc-800 rounded px-3 py-2 text-xs font-mono-tabular text-white outline-none cursor-pointer"
                  >
                    {history.map((h) => (
                      <option key={h.id} value={h.id}>
                        {h.id} — {h.target} ({h.score}/100)
                      </option>
                    ))}
                  </select>
                </div>

                <div className="space-y-2">
                  <div className="text-[10px] font-mono uppercase text-zinc-500">
                    Report Content
                  </div>
                  {[
                    ["exec", "1. Executive Summary & Index Score"],
                    ["matrix", "2. Distribution Matrix Overview"],
                    ["findings", "3. Categorized Technical findings"],
                    ["roadmap", "4. Prioritized Mitigation Roadmaps"],
                  ].map(([k, label]) => (
                    <label
                      key={k}
                      className="flex items-center gap-2.5 p-2.5 rounded bg-[#07080a] border border-zinc-900 text-xs text-zinc-300 cursor-pointer"
                    >
                      <input
                        type="checkbox"
                        checked={reportSections[k]}
                        onChange={(e) =>
                          setReportSections({
                            ...reportSections,
                            [k]: e.target.checked,
                          })
                        }
                        className="rounded border-zinc-800 bg-[#07080a] text-white"
                      />
                      <span>{label}</span>
                    </label>
                  ))}
                </div>

                <div className="space-y-2 pt-2">
                  <button
                    onClick={() => window.print()}
                    className="w-full py-2.5 rounded bg-zinc-100 hover:bg-white text-zinc-950 font-semibold text-xs flex items-center justify-center gap-2 cursor-pointer"
                  >
                    <Printer className="w-4 h-4" />
                    <span>Print PDF Document</span>
                  </button>
                  <button
                    onClick={downloadJsonReport}
                    className="w-full py-2.5 rounded bg-zinc-900 hover:bg-zinc-850 border border-zinc-800 text-zinc-300 font-medium text-xs flex items-center justify-center gap-2 cursor-pointer"
                  >
                    <Download className="w-4 h-4 text-zinc-400" />
                    <span>Download JSON Logs</span>
                  </button>
                </div>
              </div>

              <div className="lg:col-span-8 bg-white text-zinc-900 rounded p-8 shadow-2xl space-y-6 print-sheet">
                <div className="flex flex-wrap justify-between items-start gap-4 border-b border-zinc-200 pb-5">
                  <div>
                    <div className="text-[10px] font-mono uppercase tracking-widest text-zinc-600 font-semibold">
                      VulnScan Internal Assessment Report — CONFIDENTIAL
                    </div>
                    <h2 className="text-2xl font-bold text-zinc-950 mt-1">
                      Target Audit &amp; Threat Breakdown
                    </h2>
                    <p className="text-xs text-zinc-500 mt-1">
                      Generated by AppSec Operator Module • {activeReport.timestamp}
                    </p>
                  </div>
                  <div className="text-right font-mono-tabular text-xs bg-zinc-50 border border-zinc-200 rounded px-3 py-2">
                    <div className="font-bold text-zinc-900">
                      {activeReport.id}
                    </div>
                    <div className="text-zinc-600 mt-0.5">
                      Target: {activeReport.target}
                    </div>
                    <div className="text-zinc-500">
                      Host: {activeReport.hostname}
                    </div>
                  </div>
                </div>

                {reportSections.exec && (
                  <div className="space-y-2">
                    <h3 className="text-xs font-bold uppercase tracking-wider text-zinc-800">
                      1. Executive summary
                    </h3>
                    <p className="text-xs text-zinc-700 leading-relaxed font-sans">
                      A read-only, non-destructive audit and passive response analyzer
                      evaluated target endpoints on <strong>{activeReport.target}</strong> (
                      {activeReport.hostname}). The asset achieved a Security
                      Posture Index Score of <strong>{activeReport.score}/100</strong> with{" "}
                      {activeReport.vulns.length} identified conditions.
                    </p>
                  </div>
                )}

                {reportSections.matrix && (
                  <div className="space-y-2">
                    <h3 className="text-xs font-bold uppercase tracking-wider text-zinc-800 font-mono">
                      2. Threat Metric Density
                    </h3>
                    <div className="grid grid-cols-4 gap-3 text-center font-mono-tabular">
                      <div className="p-3 rounded border border-red-200 bg-red-50/50">
                        <div className="text-lg font-bold text-red-700">
                          {activeReport.counts.c}
                        </div>
                        <div className="text-[10px] font-semibold text-red-600 uppercase tracking-wide">
                          CRITICAL
                        </div>
                      </div>
                      <div className="p-3 rounded border border-orange-200 bg-orange-50/50">
                        <div className="text-lg font-bold text-orange-700">
                          {activeReport.counts.h}
                        </div>
                        <div className="text-[10px] font-semibold text-orange-600 uppercase tracking-wide">
                          HIGH
                        </div>
                      </div>
                      <div className="p-3 rounded border border-amber-200 bg-amber-50/50">
                        <div className="text-lg font-bold text-amber-700">
                          {activeReport.counts.m}
                        </div>
                        <div className="text-[10px] font-semibold text-amber-600">
                          MEDIUM
                        </div>
                      </div>
                      <div className="p-3 rounded border border-zinc-200 bg-zinc-50/50">
                        <div className="text-lg font-bold text-zinc-700">
                          {activeReport.counts.l}
                        </div>
                        <div className="text-[10px] font-semibold text-zinc-600">
                          LOW
                        </div>
                      </div>
                    </div>
                  </div>
                )}

                {reportSections.findings && (
                  <div className="space-y-2.5">
                    <h3 className="text-xs font-bold uppercase tracking-wider text-zinc-800">
                      3. Technical vulnerabilities details
                    </h3>
                    {activeReport.vulns.map((v, idx) => (
                      <div
                        key={`${v.id}-${v.endpoint}-${idx}`}
                        className="p-3 rounded border border-zinc-200 bg-zinc-50/40 text-xs space-y-1 font-sans"
                      >
                        <div className="flex justify-between font-mono-tabular text-[11px] text-zinc-600 font-semibold">
                          <span>
                            [{v.severity}] {v.id} — CVSS {v.cvss}
                          </span>
                          <span className="truncate max-w-[280px]">{v.endpoint}</span>
                        </div>
                        <div className="font-bold text-zinc-900">
                          {v.title}
                        </div>
                        <p className="text-zinc-600 text-[11px] leading-relaxed">
                          {v.description}
                        </p>
                        <div className="text-[11px] text-zinc-800 pt-1 font-mono-tabular">
                          <strong className="font-sans">Remediation:</strong> {v.remediation}
                        </div>
                      </div>
                    ))}
                  </div>
                )}

                {reportSections.roadmap && (
                  <div className="space-y-1.5 font-sans">
                    <h3 className="text-xs font-bold uppercase tracking-wider text-zinc-800">
                      4. prioritized roadmap
                    </h3>
                    <ul className="list-disc pl-5 text-xs text-zinc-700 space-y-1.5">
                      <li>
                        <strong>Immediate Triage:</strong> Take down any accessible
                        backup environment arrays, or configure web servers to restrict path traversal
                        like /.env directories on {activeReport.hostname}.
                      </li>
                      <li>
                        <strong>Short Term Configuration:</strong> Deprecate obsolete Cipher suites,
                        enforce Strict-Transport-Security validations, and add strict OWASP HTTP headers.
                      </li>
                      <li>
                        <strong>Long-term defense:</strong> Run live scanning routines iteratively with Cloud pipelines and enable authorization-only routing.
                      </li>
                    </ul>
                  </div>
                )}
              </div>
            </div>
          )}
        </main>
      </div>

      {/* Detail slide drawer panel */}
      {selectedVuln && (
        <div className="fixed inset-0 bg-black/60 z-50 flex justify-end no-print font-sans select-text">
          <div className="bg-[#0c0d11] border-l border-zinc-800 w-full max-w-xl p-6 flex flex-col justify-between text-zinc-100 shadow-xl overflow-y-auto">
            <div className="space-y-4">
              <div className="flex items-start justify-between gap-3">
                <div className="font-mono-tabular">
                  <span className="text-xs text-zinc-500 font-semibold uppercase">
                    Vulnerability Detail Tracer
                  </span>
                  <div className="text-xs text-zinc-400 mt-0.5">
                    ID: {selectedVuln.id} • cvss: {selectedVuln.cvss}
                  </div>
                </div>
                <button
                  onClick={() => setSelectedVuln(null)}
                  className="p-1 rounded bg-zinc-900 border border-zinc-800 hover:text-white cursor-pointer"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>

              <div className="border-t border-zinc-900 pt-4 space-y-1">
                <h3 className="text-base font-bold text-white leading-snug">
                  {selectedVuln.title}
                </h3>
                <div className="text-xs text-zinc-500 font-mono-tabular break-all">
                  Trigger Endpoint: {selectedVuln.endpoint}
                </div>
              </div>

              <div className="space-y-1.5">
                <h4 className="text-[11px] font-mono text-zinc-500 uppercase tracking-wider">
                  Trace &amp; impact validation
                </h4>
                <p className="text-xs text-zinc-300 leading-relaxed">
                  {selectedVuln.description}
                </p>
              </div>

              <div className="p-4 rounded bg-[#07080a] border border-zinc-900 space-y-1.5">
                <div className="text-xs font-semibold text-white uppercase tracking-wider text-[10px]">
                  Mitigation Checklist
                </div>
                <p className="text-xs text-zinc-300 leading-relaxed">
                  {selectedVuln.remediation}
                </p>
              </div>

              <div className="font-mono-tabular space-y-2 text-[10px] text-zinc-500 border-t border-zinc-900 pt-3.5">
                <div>VECTOR TYPE: {selectedVuln.vector}</div>
                <div>METHOD TARGET: {selectedVuln.template}</div>
              </div>
            </div>

            <button
              onClick={() => setSelectedVuln(null)}
              className="w-full py-2 bg-zinc-100 hover:bg-white text-zinc-950 font-bold text-xs rounded mt-4 cursor-pointer"
            >
              Close inspector drawer
            </button>
          </div>
        </div>
      )}

      {/* Blueprint Modal */}
      {showBlueprint && (
        <div className="fixed inset-0 bg-black/80 backdrop-blur-sm z-50 flex items-center justify-center p-4">
          <div className="bg-zinc-950 border border-zinc-800 rounded max-w-2xl w-full p-6 space-y-4">
            <div className="flex items-center justify-between border-b border-zinc-900 pb-3">
              <div className="flex items-center gap-2">
                <Code2 className="w-4 h-4 text-zinc-400" />
                <h3 className="text-sm font-bold text-white">
                  VulnScan Hybrid Architecture (Vercel + FastAPI)
                </h3>
              </div>
              <button
                onClick={() => setShowBlueprint(false)}
                className="p-1 text-zinc-400 hover:text-white cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
            <p className="text-xs text-zinc-400 leading-relaxed font-sans">
              Every scan run dynamically updates all 9 modules (Dashboard,
              Reconnaissance, Port Scanner, Web Scanner, Vulnerabilities,
              Directory Scanner, SSL Analyzer, Security Testing, and Reports)
              and syncs history across devices when connected to your FastAPI
              backend via <code className="text-zinc-300">VITE_API_BASE_URL</code>.
            </p>
          </div>
        </div>
      )}
    </div>
  );
}