const events = [
  ["evt-001", "auth_fail", "mira failed vpn login from 198.51.100.44"],
  ["evt-002", "auth_fail", "daniel failed vpn login from the same source"],
  ["evt-003", "auth_fail", "ops-shared failed vpn login from the same source"],
  ["evt-004", "auth_success", "ops-shared succeeded after failures"],
  ["evt-005", "process", "encoded PowerShell on win-finance-04"],
  ["evt-006", "scheduled_task", "WindowsUpdateSync task created"],
  ["evt-007", "file_create", "reports.7z staged under ProgramData"],
  ["evt-008", "network", "short outbound TLS session after archive creation"]
];

const findings = [
  ["password_spray", "probable password spray", "evt-001 · evt-002 · evt-003", "high"],
  ["vpn_success_after_spray", "vpn success after spray", "evt-003 · evt-004", "high"],
  ["persistence_task_created", "scheduled task persistence", "evt-006 · evt-005 · evt-008", "medium"],
  ["suspicious_archive_staged", "archive staged before outbound session", "evt-007 · evt-005 · evt-008", "medium"]
];

document.querySelector("#events").innerHTML = events.map(([id, type, text]) => `
  <article class="event">
    <b>${id} · ${type}</b>
    <p>${text}</p>
  </article>
`).join("");

document.querySelector("#findingsList").innerHTML = findings.map(([kind, title, evidence, confidence]) => `
  <article class="finding">
    <small>${confidence} confidence</small>
    <b>${title}</b>
    <p>${kind}</p>
    <p>evidence: ${evidence}</p>
  </article>
`).join("");
