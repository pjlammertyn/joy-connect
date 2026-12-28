// SPDX-License-Identifier: MPL-2.0

import { signal, type Signal } from "@lit-labs/signals";

export type Locale = "en" | "nl" | "pseudo";

export const MESSAGES_EN = {
  "app.name": "Joy Connect",
  "app.designer": "Designer",
  "app.viewer": "Viewer",
  "nav.dashboard": "Dashboard",
  "nav.flows": "Flows",
  "nav.messages": "Live Messages",
  "nav.workspaces": "Workspace Map",
  "nav.libraries": "Libraries",
  "nav.connections": "Connections",
  "nav.audit": "Audit Log",
  "nav.admin": "Administration",
  "nav.security": "Security",
  "nav.account": "Account",
  "nav.gallery": "Component Gallery",
  "security.title": "Security",
  "security.tabs.sessions": "Active Sessions",
  "security.tabs.history": "Session History",
  "security.tabs.users": "Users",
  "auth.login": "Sign in",
  "auth.logout": "Sign out",
  "auth.setup": "Initial Setup",
  "auth.setup.token": "Bootstrap Setup Token",
  "auth.username": "Username",
  "auth.password": "Password",
  "auth.password.current": "Current password",
  "auth.password.new": "New password",
  "auth.password.change": "Change password",
  "auth.mfa.title": "Multi-Factor Authentication (TOTP)",
  "auth.mfa.code": "Verification code (6 digits)",
  "auth.mfa.recovery": "Recovery code",
  "auth.mfa.enroll": "Enroll TOTP",
  "auth.mfa.confirm": "Confirm TOTP",
  "auth.mfa.disable": "Disable TOTP",
  "auth.restricted.banner": "MFA enrollment is required for your role before accessing protected actions.",
  "auth.sessions": "Active Sessions",
  "auth.tokens": "Personal API Tokens",
  "auth.unauthenticated": "Please sign in to continue.",
  "flows.create": "New Flow",
  "flows.import": "Import YAML",
  "flows.save": "Save Changes",
  "flows.discard": "Discard Changes",
  "flows.validate": "Validate DAG",
  "flows.export": "Export YAML",
  "flows.rollback": "Rollback",
  "flows.deploy": "Deploy",
  "flows.undeploy": "Undeploy",
  "flows.start": "Start",
  "flows.stop": "Stop",
  "flows.pause": "Pause",
  "flows.conflict.title": "Save Conflict (Revision Changed)",
  "messages.title": "Live Message Browser",
  "messages.reprocess": "Reprocess",
  "messages.retry": "Retry Node",
  "messages.resolve": "Mark Resolved",
  "messages.showContent": "Load Payload Content",
  "scripts.lint": "Lint Script",
  "scripts.test": "Dry-Run Test",
  "audit.verify": "Verify Hash Chain",
  "audit.export.ndjson": "Export NDJSON",
  "audit.export.csv": "Export CSV",
  "sse.connected": "Live updates connected",
  "sse.reconnecting": "Reconnecting live updates...",
  "sse.disconnected": "Live updates disconnected",
  "theme.system": "Theme: System",
  "theme.light": "Theme: Light",
  "theme.dark": "Theme: Dark",
  "shortcuts.title": "Keyboard Shortcuts",
  "error.offline": "Engine connection interrupted. Retrying automatically...",
  "flows.count": "{count, plural, one {# flow} other {# flows}}",
  "greeting.node": "Server node: {node}",
  "messages.searchPlaceholder": "Filter metadata or payload...",
  "messages.payloadContains": "Payload contains",
  "messages.source.live": "LIVE",
  "messages.source.archive": "ARCHIVE",
  "messages.tombstone": "Erase (Tombstone)",
  "messages.tombstoneReason": "Erasure reason",
  "admin.title": "Administration",
  "admin.tabs.secrets": "Secrets",
  "admin.tabs.storage": "Storage",
  "admin.tabs.approvals": "Approvals",
  "admin.tabs.alerts": "Alerts",
  "admin.secrets.add": "Store Secret",
  "admin.secrets.name": "Secret name",
  "admin.secrets.value": "Secret value (write-only)",
  "admin.storage.flush": "Flush Live to Parquet",
  "admin.storage.compact": "Compact Flow Archive",
  "admin.storage.rescan": "Rescan Archive Files",
  "admin.approvals.request": "Submit Approval",
  "admin.approvals.approve": "Approve",
  "admin.approvals.reject": "Reject",
  "admin.alerts.createRule": "Add Alert Rule",
  "admin.alerts.ack": "Acknowledge",
  "connections.title": "Connections & Grants",
  "connections.create": "Save Profile",
  "connections.test": "Test",
  "connections.delete": "Delete",
  "connections.approveGrant": "Approve Grant",
  "libraries.title": "Libraries & Packs",
  "libraries.saveDraft": "Save Draft",
  "libraries.publish": "Publish",
  "libraries.runTests": "Run Unit Tests",
  "workspaces.title": "Workspace Topology",
  "nav.operations": "Operations",
  "palette.title": "Command Palette",
  "palette.placeholder": "Type a route or command...",
  "palette.open": "Commands",
  "workspaces.create": "New Workspace",
  "workspaces.save": "Save Layout",
  "workspaces.delete": "Delete Workspace",
  "workspaces.deployAll": "Deploy in Dependency Order",
  "messages.trace": "Cross-Flow Trace",
  "operations.title": "Operations & Storage",
} as const;

export type MessageKey = keyof typeof MESSAGES_EN;

export const MESSAGES_NL: Record<MessageKey, string> = {
  "app.name": "Joy Connect",
  "app.designer": "Designer",
  "app.viewer": "Viewer",
  "nav.dashboard": "Dashboard",
  "nav.flows": "Stromen",
  "nav.messages": "Live berichten",
  "nav.workspaces": "Werkruimtekaart",
  "nav.libraries": "Bibliotheken",
  "nav.connections": "Verbindingen",
  "nav.audit": "Auditlog",
  "nav.admin": "Beheer",
  "nav.security": "Beveiliging",
  "nav.account": "Account",
  "nav.gallery": "Componentengalerij",
  "security.title": "Beveiliging",
  "security.tabs.sessions": "Actieve sessies",
  "security.tabs.history": "Sessiegeschiedenis",
  "security.tabs.users": "Gebruikers",
  "auth.login": "Aanmelden",
  "auth.logout": "Afmelden",
  "auth.setup": "Eerste configuratie",
  "auth.setup.token": "Bootstrap-token",
  "auth.username": "Gebruikersnaam",
  "auth.password": "Wachtwoord",
  "auth.password.current": "Huidig wachtwoord",
  "auth.password.new": "Nieuw wachtwoord",
  "auth.password.change": "Wachtwoord wijzigen",
  "auth.mfa.title": "Tweestapsverificatie (TOTP)",
  "auth.mfa.code": "Verificatiecode (6 cijfers)",
  "auth.mfa.recovery": "Herstelcode",
  "auth.mfa.enroll": "TOTP instellen",
  "auth.mfa.confirm": "TOTP bevestigen",
  "auth.mfa.disable": "TOTP uitschakelen",
  "auth.restricted.banner": "TOTP-instelling is vereist voor uw rol voordat u beveiligde acties kunt uitvoeren.",
  "auth.sessions": "Actieve sessies",
  "auth.tokens": "Persoonlijke API-tokens",
  "auth.unauthenticated": "Meld u aan om door te gaan.",
  "flows.create": "Nieuwe stroom",
  "flows.import": "YAML importeren",
  "flows.save": "Wijzigingen opslaan",
  "flows.discard": "Wijzigingen verwerpen",
  "flows.validate": "DAG valideren",
  "flows.export": "YAML exporteren",
  "flows.rollback": "Terugdraaien",
  "flows.deploy": "Uitrollen",
  "flows.undeploy": "Intrekken",
  "flows.start": "Starten",
  "flows.stop": "Stoppen",
  "flows.pause": "Pauzeren",
  "flows.conflict.title": "Opslagconflict (revisie gewijzigd)",
  "messages.title": "Live berichtenbrowser",
  "messages.reprocess": "Opnieuw verwerken",
  "messages.retry": "Knooppunt opnieuw proberen",
  "messages.resolve": "Als opgelost markeren",
  "messages.showContent": "Inhoud laden",
  "scripts.lint": "Script controleren",
  "scripts.test": "Proefrun uitvoeren",
  "audit.verify": "Hashketen verifiëren",
  "audit.export.ndjson": "Exporteer NDJSON",
  "audit.export.csv": "Exporteer CSV",
  "sse.connected": "Live-updates verbonden",
  "sse.reconnecting": "Opnieuw verbinden met live-updates...",
  "sse.disconnected": "Live-updates verbroken",
  "theme.system": "Thema: Systeem",
  "theme.light": "Thema: Licht",
  "theme.dark": "Thema: Donker",
  "shortcuts.title": "Sneltoetsen",
  "error.offline": "Verbinding met engine verbroken. Automatisch opnieuw proberen...",
  "flows.count": "{count, plural, one {# stroom} other {# stromen}}",
  "greeting.node": "Serverknooppunt: {node}",
  "messages.searchPlaceholder": "Filter metadata of inhoud...",
  "messages.payloadContains": "Inhoud bevat",
  "messages.source.live": "LIVE",
  "messages.source.archive": "ARCHIEF",
  "messages.tombstone": "Wissen (Tombstone)",
  "messages.tombstoneReason": "Reden voor wissen",
  "admin.title": "Beheer",
  "admin.tabs.secrets": "Geheimen",
  "admin.tabs.storage": "Opslag",
  "admin.tabs.approvals": "Goedkeuringen",
  "admin.tabs.alerts": "Meldingen",
  "admin.secrets.add": "Geheim opslaan",
  "admin.secrets.name": "Naam van geheim",
  "admin.secrets.value": "Waarde (alleen-schrijven)",
  "admin.storage.flush": "Spoel live naar Parquet",
  "admin.storage.compact": "Compacteer stroomarchief",
  "admin.storage.rescan": "Archiefbestanden opnieuw scannen",
  "admin.approvals.request": "Goedkeuring aanvragen",
  "admin.approvals.approve": "Goedkeuren",
  "admin.approvals.reject": "Afwijzen",
  "admin.alerts.createRule": "Meldingsregel toevoegen",
  "admin.alerts.ack": "Bevestigen",
  "connections.title": "Verbindingen en machtigingen",
  "connections.create": "Profiel opslaan",
  "connections.test": "Testen",
  "connections.delete": "Verwijderen",
  "connections.approveGrant": "Machtiging goedkeuren",
  "libraries.title": "Bibliotheken en pakketten",
  "libraries.saveDraft": "Concept opslaan",
  "libraries.publish": "Publiceren",
  "libraries.runTests": "Unit-tests uitvoeren",
  "workspaces.title": "Werkruimtetopologie",
  "nav.operations": "Operaties",
  "palette.title": "Opdrachtpalet",
  "palette.placeholder": "Typ een route of opdracht...",
  "palette.open": "Opdrachten",
  "workspaces.create": "Nieuwe werkruimte",
  "workspaces.save": "Indeling opslaan",
  "workspaces.delete": "Werkruimte verwijderen",
  "workspaces.deployAll": "Uitrollen in afhankelijkheidsvolgorde",
  "messages.trace": "Ketenoverzicht",
  "operations.title": "Operaties en opslag",
};

export function findMissingKeys(): { locale: string; key: string }[] {
  const missing: { locale: string; key: string }[] = [];
  for (const key of Object.keys(MESSAGES_EN) as MessageKey[]) {
    if (!(key in MESSAGES_NL) || !MESSAGES_NL[key]) {
      missing.push({ locale: "nl", key });
    }
  }
  return missing;
}

const PSEUDO_MAP: Record<string, string> = {
  a: "à",
  e: "é",
  i: "î",
  o: "ô",
  u: "û",
  A: "À",
  E: "É",
  I: "Î",
  O: "Ô",
  U: "Û",
};

export function toPseudoLocale(input: string): string {
  const converted = input.replace(/[aeiouAEIOU]/g, (c) => PSEUDO_MAP[c] ?? c);
  return `[!! ${converted} !!]`;
}

export function formatMessage(
  template: string,
  params: Record<string, string | number> = {},
): string {
  // Support basic ICU plural syntax: {count, plural, one {...} other {...}}
  const withPlurals = template.replace(
    /\{(\w+),\s*plural,\s*one\s*\{([^}]*)\}\s*other\s*\{([^}]*)\}\}/g,
    (_, key: string, oneForm: string, otherForm: string) => {
      const n = Number(params[key] ?? 0);
      const chosen = n === 1 ? oneForm : otherForm;
      return chosen.replace(/#/g, String(n));
    },
  );
  return withPlurals.replace(/\{(\w+)\}/g, (_, key: string) =>
    key in params ? String(params[key]) : `{${key}}`,
  );
}

export class I18nService {
  readonly locale: Signal.State<Locale> = signal<Locale>("en");

  setLocale(loc: Locale) {
    this.locale.set(loc);
    if (typeof document !== "undefined" && document.documentElement) {
      document.documentElement.lang = loc === "pseudo" ? "en" : loc;
    }
  }

  t(key: MessageKey, params: Record<string, string | number> = {}): string {
    const loc = this.locale.get();
    const raw = loc === "nl" ? MESSAGES_NL[key] : MESSAGES_EN[key];
    const formatted = formatMessage(raw ?? key, params);
    return loc === "pseudo" ? toPseudoLocale(formatted) : formatted;
  }

  formatNumber(n: number): string {
    const loc = this.locale.get() === "pseudo" ? "en" : this.locale.get();
    return new Intl.NumberFormat(loc).format(n);
  }

  formatDate(d: Date | string): string {
    const dt = typeof d === "string" ? new Date(d) : d;
    const loc = this.locale.get() === "pseudo" ? "en" : this.locale.get();
    return new Intl.DateTimeFormat(loc, { dateStyle: "medium", timeStyle: "short" }).format(dt);
  }
}
