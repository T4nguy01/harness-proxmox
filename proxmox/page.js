// Proxmox page: watch and control several servers, each on its own.
// Reading: the API cache. Writing: always "prepare" (the server says what will happen), then "do".
// The page decides nothing: permissions, states and confirmations are checked by api.py.
let lang = "en"; // "fr" or "en", from Harness, set on each mount
const tx = (en, fr) => (lang === "fr" ? fr : en);
const both = (v) => (v && typeof v === "object" ? v[lang] || v.en : v || ""); // texts of the cache come in both languages
const dicts = [], onLang = (f) => dicts.push(f); // word lists, filled again when the language changes
const locale = () => (lang === "fr" ? "fr-FR" : "en-GB");
const GiB = 1024 ** 3;
const nf = (n, d = 0) => n.toLocaleString(locale(), { maximumFractionDigits: d });
const size = (n) => (n >= 1000 * GiB ? nf(n / GiB / 1024, 1) + tx(" TB", " To") : n >= 0.95 * GiB ? nf(n / GiB, 1) + tx(" GB", " Go") : nf((n || 0) / 1024 ** 2) + tx(" MB", " Mo"));
const pct = (a, b) => (b ? Math.round((a * 100) / b) : 0);
const count = (n, one, many) => n + " " + ((lang === "fr" ? n > 1 : n !== 1) ? many : one);
const date = (t) => (t ? new Date(t * 1000).toLocaleString(locale(), { dateStyle: "short", timeStyle: "short" }) : "");
const day = (t) => (t ? new Date(t * 1000).toLocaleDateString(locale()) : "");
const duration = (s) => (s >= 86400 ? count(Math.floor(s / 86400), tx("day", "jour"), tx("days", "jours")) : s >= 3600 ? Math.floor(s / 3600) + " h"
  : s >= 60 ? Math.floor(s / 60) + " min" : Math.max(0, Math.round(s || 0)) + " s");
const ago = (t) => (Date.now() / 1000 - t < 60 ? tx("just now", "à l'instant") : tx(duration(Date.now() / 1000 - t) + " ago", "il y a " + duration(Date.now() / 1000 - t)));

// Same limits as the alerts (collect.py): a bar only changes colour when the alert exists.
const MEM_WARN = 90, DISK_WARN = 85;

// Proxmox API words in plain language; an unknown word is shown as it is.
let STATE;
onLang(() => { STATE = { running: tx("Running", "En marche"), stopped: tx("Stopped", "Arrêtée"), paused: tx("Paused", "En pause"), suspended: tx("Suspended", "Suspendue") }; });
let KIND;
onLang(() => { KIND = { qemu: tx("Virtual machine", "Machine virtuelle"), lxc: tx("Container", "Conteneur") }; });
let SMART;
onLang(() => { SMART = { PASSED: tx("Healthy", "Bon état"), OK: tx("Healthy", "Bon état"), FAILED: tx("Failing", "En défaut"), UNKNOWN: tx("Unknown", "Inconnu") }; });
let TASK;
onLang(() => { TASK = {
  aptupdate: tx("Update check", "Recherche de mises à jour"), vncshell: tx("Server console opened", "Console du serveur ouverte"), vncproxy: tx("Machine screen opened", "Écran d'une machine ouvert"),
  spiceproxy: tx("Machine screen opened", "Écran d'une machine ouvert"), termproxy: tx("Terminal opened", "Terminal ouvert"), qmstart: tx("Start", "Démarrage"), qmstop: tx("Forced stop", "Arrêt forcé"),
  qmshutdown: tx("Clean shutdown", "Arrêt propre"), qmreboot: tx("Restart", "Redémarrage"), qmreset: tx("Reset", "Réinitialisation"), qmsnapshot: tx("Snapshot", "Instantané"),
  qmdelsnapshot: tx("Snapshot removal", "Suppression d'un instantané"), qmrollback: tx("Return to a snapshot", "Retour à un instantané"), qmigrate: "Migration",
  qmcreate: tx("Creation", "Création"), qmclone: tx("Copy", "Copie"), qmdestroy: tx("Deletion", "Suppression"), qmrestore: tx("Restore", "Restauration"), vzstart: tx("Start", "Démarrage"),
  vzstop: tx("Forced stop", "Arrêt forcé"), vzshutdown: tx("Clean shutdown", "Arrêt propre"), vzcreate: tx("Creation", "Création"), vzdestroy: tx("Deletion", "Suppression"), vzdump: tx("Backup", "Sauvegarde"),
  qmsuspend: tx("Pause", "Mise en pause"), qmresume: tx("Resume", "Reprise"), qmmove: tx("Disk move", "Déplacement d'un disque"), qmconfig: tx("Change", "Modification"), qmtemplate: tx("Conversion to template", "Transformation en modèle"),
  vzreboot: tx("Restart", "Redémarrage"), vzsuspend: tx("Pause", "Mise en pause"), vzresume: tx("Resume", "Reprise"), vzsnapshot: tx("Snapshot", "Instantané"), vzdelsnapshot: tx("Snapshot removal", "Suppression d'un instantané"),
  vzrollback: tx("Return to a snapshot", "Retour à un instantané"), vzclone: tx("Copy", "Copie"), vzrestore: tx("Restore", "Restauration"), vzmigrate: "Migration", vztemplate: tx("Conversion to template", "Transformation en modèle"),
  move_volume: tx("Disk move", "Déplacement d'un disque"), resize: tx("Disk growth", "Agrandissement d'un disque"), imgdel: tx("File deletion", "Suppression d'un fichier"), srvstart: tx("Service start", "Démarrage d'un service"),
  srvstop: tx("Service stop", "Arrêt d'un service"), srvrestart: tx("Service restart", "Redémarrage d'un service"), srvreload: tx("Service reload", "Rechargement d'un service"),
  startall: tx("Start of all machines", "Démarrage de toutes les machines"), stopall: tx("Shutdown of all machines", "Arrêt de toutes les machines"), download: tx("Download", "Téléchargement"),
}; });
const ROUTINE = ["aptupdate", "vncshell", "vncproxy", "spiceproxy", "termproxy"];
let NET;
onLang(() => { NET = { bridge: tx("Bridge", "Pont réseau"), eth: tx("Network card", "Carte réseau"), bond: tx("Bond", "Agrégat"), vlan: "VLAN", OVSBridge: tx("Bridge", "Pont réseau") }; });

// Each alert: the tab where to act, and what can be done.
let HINTS;
onLang(() => {
  const disk = ["storage", tx("Back up the machines, then plan to replace the disk.", "Sauvegarder les machines, puis prévoir le remplacement du disque.")];
  HINTS = {
    unreadable: ["servers", tx("Test the connection: address, token, network.", "Tester la connexion : adresse, jeton, réseau.")],
    node_offline: ["servers", tx("Check that the node is on and connected to the network.", "Vérifier que le nœud est allumé et relié au réseau.")],
    services: ["system", tx("See System > Services to check whether you need them.", "Voir Système > Services pour vérifier s'ils sont utiles.")],
    no_updates: ["system", tx("The read token does not have this permission.", "Le jeton de lecture n'a pas ce droit.")],
    node_memory: ["machines", tx("Reduce the memory of a machine, or stop one.", "Réduire la mémoire d'une machine, ou en arrêter une.")],
    guest_stopped: ["machines", tx("If this was not intended, open the machine and start it.", "Si l'arrêt n'est pas voulu, ouvrir la machine et la démarrer.")],
    many_guests: ["system", tx("Some details are read only when you open a machine.", "Certains détails ne sont lus qu'à l'ouverture d'une machine.")],
    no_backup: ["backups", tx("Create an automatic backup in the Backups tab.", "Créer une sauvegarde automatique dans l'onglet Sauvegardes.")],
    storage_full: ["storage", tx("Free some space: old backups, snapshots.", "Libérer de la place : anciennes sauvegardes, instantanés.")],
    storage_down: ["storage", tx("Check that the disk or the share is connected.", "Vérifier que le disque ou le partage est bien branché.")],
    disk_failed: disk, disk_worn: disk,
    task_failed: ["activity", tx("Open the task to read its details.", "Ouvrir la tâche pour lire son détail.")],
    updates: ["system", tx("See the list. Updates are installed from the server's terminal.", "Voir la liste. L'installation se fait dans le terminal du serveur.")],
    certificate: ["system", tx("Renew the certificate, then check it again in Servers.", "Renouveler le certificat, puis le vérifier à nouveau dans Serveurs.")],
    old_snapshot: ["machines", tx("An old snapshot takes up space: delete it if it is no longer useful.", "Un vieil instantané occupe de la place : le supprimer s'il ne sert plus.")],
    incomplete: ["system", tx("Some of the data could not be read.", "Une partie des données n'a pas pu être lue.")],
  };
});

let VIEWS;
onLang(() => { VIEWS = [
  ["overview", tx("Overview", "Vue d'ensemble"), "layout-dashboard"], ["machines", "Machines", "monitor"], ["backups", tx("Backups", "Sauvegardes"), "database-backup"],
  ["storage", tx("Storage", "Stockage"), "hard-drive"], ["activity", tx("Activity", "Activité"), "history"], ["system", tx("System", "Système"), "settings"],
  ["servers", tx("Servers", "Serveurs"), "server"],
]; });

// Permissions asked of Proxmox for the control token: nothing more than what the page uses.
const BASIC = ["VM.Audit", "VM.PowerMgmt", "VM.Snapshot", "VM.Snapshot.Rollback", "VM.Backup", "VM.Clone", "VM.Allocate", "VM.Config.CPU",
  "VM.Config.Memory", "VM.Config.Disk", "VM.Config.CDROM", "VM.Config.Options", "VM.Config.Network", "VM.Config.HWType", "Datastore.Audit",
  "Datastore.AllocateSpace", "Datastore.AllocateTemplate", "SDN.Use", "Sys.Audit"];
let LEVELS;
onLang(() => { LEVELS = {
  essential: [tx("Essential", "Essentiel"), tx("Machines, snapshots, on-demand backups, cloning, creation and deletion.", "Machines, instantanés, sauvegardes à la demande, clonage, création et suppression."), BASIC],
  full: [tx("Full", "Complet"), tx("Adds automatic backups, services, update checks, image downloads by address, server restart and shutdown.", "En plus : sauvegardes automatiques, services, recherche de mises à jour, téléchargement d'images par adresse, redémarrage et arrêt du serveur."),
    [...BASIC, "Sys.Modify", "Sys.PowerMgmt", "Sys.AccessNetwork"]],
}; });

const CSS = `
.px { container-type: inline-size; }
.px .ui-page { gap: 20px; }
.px-head { display: flex; align-items: center; gap: 8px 12px; }
.px-head > div:first-child { flex: 1 1 220px; min-width: 0; }
.px-tabs { display: flex; gap: 4px; overflow-x: auto; border-bottom: 1px solid var(--border); scrollbar-width: none; }
.px-tabs::-webkit-scrollbar { display: none; }
.px-tabs.more-r { mask-image: linear-gradient(to left, transparent, #000 40px); }
.px-tabs.more-l { mask-image: linear-gradient(to right, transparent, #000 40px); }
.px-tabs.more-l.more-r { mask-image: linear-gradient(to right, transparent, #000 40px, #000 calc(100% - 40px), transparent); }
.px-tab { all: unset; box-sizing: border-box; cursor: pointer; flex: none; display: inline-flex; align-items: center; gap: 6px; height: 40px; padding: 0 10px;
  font-size: 13px; font-weight: 500; color: var(--muted-foreground); border-bottom: 2px solid transparent; }
.px-tab:hover { color: var(--foreground); }
.px-tab[aria-current] { color: var(--foreground); border-color: var(--primary); }
.px-tab:focus-visible, .px summary:focus-visible, .px-row:focus-visible { outline: 2px solid var(--ring); outline-offset: -2px; border-radius: 6px; }
.px svg.px-i { width: 16px; height: 16px; flex: none; color: var(--muted-foreground); }
.px-tab[aria-current] svg.px-i { color: var(--primary); }
.px-view { display: flex; flex-direction: column; gap: 28px; }
.px-sec { display: flex; flex-direction: column; gap: 10px; min-width: 0; }
.px-sec > header { display: flex; flex-wrap: wrap; align-items: baseline; gap: 2px 10px; }
.px-sec > header .ui-small { flex: 1 1 200px; }
.px-panel { border: 1px solid var(--border); border-radius: calc(var(--ui-radius) + 4px); background: var(--card); overflow: hidden; }
.px-row { all: unset; box-sizing: border-box; cursor: pointer; display: grid; grid-template-columns: 8px minmax(0, 1fr) auto 16px; align-items: center; gap: 2px 12px;
  width: 100%; padding: 10px 14px; border-top: 1px solid var(--border); font-size: 14px; }
.px-row:first-child { border-top: 0; }
.px-row:hover { background: color-mix(in oklab, var(--accent) 50%, transparent); }
.px-row b { font-weight: 500; overflow-wrap: anywhere; }
.px-row .ui-small { grid-column: 2; }
.px-row .ui-badge { grid-column: 3; grid-row: 1 / span 2; }
.px-go { grid-column: 4; grid-row: 1 / span 2; width: 6px; height: 6px; border: solid var(--muted-foreground); border-width: 1.5px 1.5px 0 0; transform: rotate(45deg); }
.px-cards { display: grid; gap: 12px; grid-template-columns: repeat(auto-fit, minmax(min(100%, 290px), 1fr)); }
.px-two { grid-template-columns: repeat(auto-fit, minmax(min(100%, max(230px, 40%)), 1fr)); }
.px-cards > .ui-card { gap: 16px; min-width: 0; }
.px-title { display: flex; align-items: center; gap: 8px; font-size: 15px; font-weight: 600; overflow-wrap: anywhere; }
.px-foot { display: flex; flex-wrap: wrap; align-items: center; gap: 6px 8px; margin-top: auto; padding-top: 12px; border-top: 1px solid var(--border); }
.px-foot > :last-child:not(:first-child) { margin-left: auto; }
.px .ui-btn > .px-i, .px .ui-btn > .px-i * { color: inherit; opacity: 1; }
.px-cards:has(> .px-guest) { grid-template-columns: repeat(auto-fill, minmax(min(100%, 290px), 1fr)); }
.px-foot span { display: inline-flex; align-items: center; gap: 6px; }
.px-link { display: inline-flex; align-items: center; gap: 5px; font-size: 13px; color: var(--primary); text-decoration: none; min-height: 28px; }
.px-link:hover { text-decoration: underline; }
.px-link svg { width: 13px; height: 13px; }
.px-meters { display: grid; gap: 12px; }
.px-meter { display: grid; grid-template-columns: 1fr auto; gap: 5px 10px; font-size: 13px; }
.px-meter .ui-small { color: var(--muted-foreground); }
.px-meter .ui-progress { grid-column: 1 / -1; }
.px-meter.warn .ui-progress > span { background: var(--warning); }
.px-meter.warn b { color: var(--warning); }
.px-meter b { font-weight: 600; font-variant-numeric: tabular-nums; }
.px-chart { position: relative; display: grid; gap: 6px; min-width: 0; }
.px-chart > div:first-child { display: flex; justify-content: space-between; gap: 8px; font-size: 13px; }
.px-plot { position: relative; height: 72px; margin-right: 38px; touch-action: pan-y; }
.px-plot svg { display: block; width: 100%; height: 100%; overflow: visible; }
.px-plot i { position: absolute; left: calc(100% + 6px); transform: translateY(-50%); white-space: nowrap; font-style: normal; font-size: 11px; line-height: 1; color: var(--muted-foreground); }
.px-cur { position: absolute; top: 0; bottom: 0; width: 1px; background: var(--muted-foreground); pointer-events: none; }
.px-hours { display: flex; justify-content: space-between; margin-right: 38px; font-size: 11px; color: var(--muted-foreground); }
.px-facts { display: grid; gap: 12px 16px; grid-template-columns: repeat(auto-fit, minmax(min(100%, 108px), 1fr)); margin: 0; }
.px-sys .px-facts { grid-template-columns: repeat(2, minmax(0, 1fr)); }
@container (min-width: 561px) { .px-sys .px-facts { grid-template-columns: repeat(4, minmax(0, 1fr)); } }
.px-facts dt { font-size: 12px; color: var(--muted-foreground); }
.px-facts dd { margin: 2px 0 0; font-size: 14px; overflow-wrap: anywhere; }
.px .px-warn { color: var(--warning); }
.px-nw { white-space: nowrap; }
.px details { border-top: 1px solid var(--border); padding-top: 10px; }
.px-panel > details { padding: 0; }
.px-panel > details:first-child { border-top: 0; }
.px-panel > details > summary { padding: 11px 14px; }
.px-panel > details > :not(summary) { border-top: 1px solid var(--border); }
.px-panel > details > p { padding: 12px 14px; margin: 0; }
.px summary { cursor: pointer; font-size: 14px; font-weight: 500; display: flex; align-items: center; gap: 8px; min-height: 24px; list-style: none; }
.px summary::-webkit-details-marker { display: none; }
.px summary::before { content: ""; width: 6px; height: 6px; margin: 0 4px 0 2px; border: solid var(--muted-foreground); border-width: 0 1.5px 1.5px 0; transform: rotate(-45deg); flex: none; }
.px details[open] > summary::before { transform: rotate(45deg); }
.px summary .ui-small { margin-left: auto; font-weight: 400; text-align: right; }
.px-t td { overflow-wrap: anywhere; }
.px-t td .ui-small { display: block; }
.px-t td .ui-badge { white-space: nowrap; }
.px-check { display: inline-flex; align-items: center; gap: 8px; font-size: 13px; cursor: pointer; min-height: 32px; }
.px-explore { display: flex; flex-wrap: wrap; gap: 8px; }
.px-explore .ui-select { width: auto; } .px-explore .ui-input { flex: 1 1 200px; width: auto; min-width: 0; }
.px pre { overflow: auto; max-height: 480px; margin: 0; }
@container (max-width: 560px) {
  .px-row .ui-badge { grid-column: 2; grid-row: 3; justify-self: start; margin-top: 4px; }
  .px-go { grid-row: 1 / span 3; }
  .px-t thead { display: none; }
  .px-t, .px-t tbody, .px-t tr, .px-t td { display: block; width: 100%; box-sizing: border-box; }
  .px-t tr { padding: 10px 14px; border-top: 1px solid var(--border); }
  .px-t tbody tr:first-child { border-top: 0; }
  .px-t td { display: flex; justify-content: space-between; align-items: baseline; gap: 16px; border: 0; padding: 3px 0; height: auto; text-align: right; }
  .px-t td::before { content: attr(data-label); font-size: 12px; color: var(--muted-foreground); text-align: left; }
  .px-t td:first-child { text-align: left; font-weight: 500; }
  .px-t td:first-child::before, .px-t td:empty { display: none; }
}
@media (max-width: 559px) { .px-guest > .px-acts, .px-foot { display: grid; grid-template-columns: 1fr 1fr; gap: 8px; } .px-guest > .px-acts > .ui-btn, .px-foot > .ui-btn { justify-content: center; } .px-foot > :last-child:not(:first-child) { margin-left: 0; } .px-foot > :last-child:nth-child(odd) { grid-column: 1 / -1; } }
@media (max-width: 419px) { .px-foot { grid-template-columns: minmax(0, 1fr); } .px-srv .px-line { grid-template-columns: minmax(0, 1fr); } .px-srv .px-line > .px-acts { justify-self: start; } }
@media (max-width: 767px) { .px-tab, .px-link { min-height: 44px; } .px-panel > details > summary { min-height: 44px; } }
.px-servers { display: flex; flex-wrap: wrap; gap: 8px; }
.px-chip { all: unset; box-sizing: border-box; cursor: pointer; display: inline-flex; align-items: center; gap: 8px; min-height: 36px; padding: 0 14px; border: 1px solid var(--border);
  border-radius: 999px; background: var(--card); font-size: 13px; font-weight: 500; color: var(--muted-foreground); max-width: 100%; }
.px-chip:hover { color: var(--foreground); }
.px-chip[aria-pressed=true] { color: var(--foreground); border-color: var(--primary); background: color-mix(in oklab, var(--primary) 12%, var(--card)); }
.px-chip:focus-visible, .px-back:focus-visible { outline: 2px solid var(--ring); outline-offset: 2px; }
.px-chip svg.px-i { width: 14px; height: 14px; }
.px-stats { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); border: 1px solid var(--border); border-radius: calc(var(--ui-radius) + 4px); background: var(--card); overflow: hidden; }
.px-stat { padding: 16px 18px; display: grid; gap: 4px; border-left: 1px solid var(--border); align-content: start; }
.px-stat:first-child { border-left: 0; }
.px-stat b { font-size: 26px; line-height: 1.1; font-weight: 600; font-variant-numeric: tabular-nums; letter-spacing: -.02em; }
.px-stat b small { font-size: 15px; font-weight: 500; color: var(--muted-foreground); letter-spacing: 0; }
.px-stat.warn b { color: var(--warning); }
.px-acts { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
.px-card-link { all: unset; cursor: pointer; font-size: 16px; font-weight: 600; overflow-wrap: anywhere; }
.px-card-link:hover { text-decoration: underline; }
.px-card-link:focus-visible { outline: 2px solid var(--ring); outline-offset: 2px; border-radius: 4px; }
.px-guest { display: flex; flex-direction: column; }
.px-guest > .px-acts { margin-top: auto; padding-top: 12px; border-top: 1px solid var(--border); }
.px-line { display: grid; grid-template-columns: minmax(0, 1fr) auto; align-items: center; gap: 6px 16px; padding: 12px 14px; border-top: 1px solid var(--border); font-size: 14px; }
.px-line:first-child { border-top: 0; }
.px-line > div:first-child { display: grid; gap: 2px; min-width: 0; overflow-wrap: anywhere; }
.px-line b { font-weight: 500; }
.px-back { all: unset; cursor: pointer; display: inline-flex; align-items: center; gap: 6px; font-size: 13px; color: var(--primary); min-height: 32px; align-self: flex-start; }
.px-back i { width: 6px; height: 6px; border: solid currentColor; border-width: 0 0 1.5px 1.5px; transform: rotate(45deg); }
.px-hero { display: grid; gap: 18px; }
.px-hero .px-title { font-size: 20px; }
.px-hero .px-meters { grid-template-columns: repeat(auto-fit, minmax(min(100%, 220px), 1fr)); gap: 14px 24px; }
.px-split { display: grid; gap: 28px 20px; grid-template-columns: repeat(auto-fit, minmax(min(100%, 440px), 1fr)); align-items: start; }
.px-dlg { margin: auto; width: min(560px, calc(100vw - 24px)); max-height: min(88vh, 860px); padding: 0; border: 1px solid var(--border); border-radius: calc(var(--ui-radius) + 8px);
  background: var(--card); color: var(--foreground); box-shadow: 0 24px 64px rgb(0 0 0 / .32); overflow: hidden; }
.px-dlg[open] { display: flex; flex-direction: column; animation: px-in .18s ease-out; }
.px-dlg::backdrop { background: rgb(0 0 0 / .5); }
.px-dlg > header { display: grid; grid-template-columns: minmax(0, 1fr) auto; gap: 4px 12px; padding: 18px 20px 14px; border-bottom: 1px solid var(--border); }
.px-dlg h2 { margin: 0; font-size: 18px; line-height: 1.3; font-weight: 600; overflow-wrap: anywhere; }
.px-dlg h2:focus { outline: none; }
.px-target { grid-column: 1 / -1; display: inline-flex; align-items: center; gap: 8px; font-size: 13px; color: var(--muted-foreground); overflow-wrap: anywhere; }
.px-target b { color: var(--foreground); font-weight: 600; }
.px-main { display: flex; flex-direction: column; gap: 16px; padding: 18px 20px; overflow-y: auto; font-size: 14px; }
.px-main p { margin: 0; }
.px-dlg > footer { display: flex; flex-wrap: wrap; justify-content: flex-end; gap: 8px; padding: 14px 20px; border-top: 1px solid var(--border); }
.px-dlg > footer:empty { display: none; }
.px-effects { margin: 0; padding: 0; list-style: none; display: grid; gap: 10px; }
.px-effects li { display: grid; grid-template-columns: 16px minmax(0, 1fr); gap: 10px; line-height: 1.45; }
.px-effects svg { margin-top: 2px; }
.px-effects .warn svg.px-i { color: var(--warning); }
.px-field { display: grid; gap: 6px; }
.px-field[hidden], .px [hidden] { display: none !important; }
.px-stepper { list-style: none; margin: 0; padding: 0; display: flex; gap: 6px 18px; flex-wrap: wrap; font-size: 13px; color: var(--muted-foreground); }
.px-stepper li { display: flex; align-items: center; gap: 7px; }
.px-stepper i, .px-welcome-steps i { font-style: normal; flex: none; width: 22px; height: 22px; border-radius: 50%; display: grid; place-items: center; font-size: 12px; font-weight: 600; background: var(--fill-1); color: var(--muted-foreground); }
.px-stepper i svg { width: 13px; height: 13px; }
.px-stepper [aria-current] { color: var(--foreground); font-weight: 600; }
.px-stepper [aria-current] i { background: var(--primary); color: var(--primary-foreground); }
.px-test { list-style: none; margin: 0; padding: 0; display: grid; gap: 12px; }
.px-test li { display: grid; grid-template-columns: 20px 1fr; gap: 10px; align-items: start; }
.px-test svg { width: 18px; height: 18px; margin-top: 1px; }
.px-test b { display: block; font-weight: 600; font-size: 14px; }
.px-test .off { opacity: .6; }
.px-dash { width: 10px; height: 2px; background: currentColor; margin: 9px 4px; }
.px-ok { color: var(--success); } .px-warn-i { color: var(--warning); } .px-bad { color: var(--destructive); }
.px-check { display: flex; gap: 10px; align-items: flex-start; font-size: 14px; cursor: pointer; padding: 4px 0; }
.px-check input { flex: none; margin-top: 2px; }
.px-welcome { display: grid; grid-template-columns: minmax(0, 5fr) minmax(0, 7fr); gap: 40px; align-items: start; padding: 32px 0; }
.px-welcome-head { display: grid; gap: 14px; justify-items: start; }
.px .px-welcome-head h2 { margin: 0; font-weight: 600; font-size: 26px; line-height: 1.2; letter-spacing: -.02em; text-wrap: balance; }
.px-welcome-head p { margin: 0; color: var(--muted-foreground); max-width: 44ch; }
.px-welcome-steps { list-style: none; margin: 0; padding: 0; display: grid; gap: 26px; }
.px-welcome-steps li { display: grid; grid-template-columns: 22px minmax(0, 1fr); gap: 12px; }
.px-welcome-steps li > div { display: grid; gap: 8px; min-width: 0; }
.px-welcome-steps b { font-weight: 600; }
@media (max-width: 820px) { .px-welcome { grid-template-columns: minmax(0, 1fr); gap: 28px; padding: 16px 0; } }
.px-field > label, .px-field > .px-lab { font-size: 13px; font-weight: 500; }
.px-unit { display: flex; align-items: center; gap: 8px; } .px-unit .ui-input { flex: 0 1 140px; }
.px-pick { display: flex; flex-wrap: wrap; gap: 4px 16px; }
.px-form { display: grid; gap: 16px; }
.px-choice { display: grid; grid-template-columns: 18px minmax(0, 1fr); gap: 2px 10px; padding: 12px 14px; border: 1px solid var(--border); border-radius: var(--ui-radius); cursor: pointer; }
.px-choice:has(:checked) { border-color: var(--primary); background: color-mix(in oklab, var(--primary) 8%, transparent); }
.px-choice input { grid-row: 1 / span 2; margin: 2px 0 0; accent-color: var(--primary); }
.px-spin { width: 16px; height: 16px; flex: none; border-radius: 50%; border: 2px solid var(--border); border-top-color: var(--primary); animation: px-spin .8s linear infinite; }
.px-run { display: grid; gap: 14px; }
.px-run .px-now { display: flex; align-items: center; gap: 12px; font-size: 15px; font-weight: 500; }
.px-run .ui-progress.wait > span { width: 35%; animation: px-slide 1.4s ease-in-out infinite; }
.px-log { max-height: 220px !important; font-size: 12px; white-space: pre-wrap; overflow-wrap: anywhere; }
.px-nowrap { white-space: nowrap; }
.px-fp { white-space: pre-wrap; overflow-wrap: anywhere; line-height: 1.7; }
.px-cards.px-wide { grid-template-columns: repeat(auto-fill, minmax(min(100%, 380px), 1fr)); }
.px-stack { display: grid; gap: 10px; min-width: 0; }
.px-stack > .ui-btn { justify-self: start; }
.px-stack > * { max-width: 100%; }
.px-stack > .px-panel, .px-stack > .ui-callout, .px-stack > pre { width: 100%; box-sizing: border-box; }
.px-copy { position: relative; }
.px-copy pre { white-space: pre-wrap; overflow-wrap: anywhere; font-size: 12px; }
.px-steps { margin: 0; padding: 0; list-style: none; display: grid; gap: 18px; counter-reset: s; }
.px-steps > li { display: grid; gap: 10px; counter-increment: s; }
.px-steps > li > b::before { content: counter(s) ". "; color: var(--primary); }
.px-dock { position: sticky; bottom: 12px; z-index: 5; display: grid; gap: 8px; margin-top: 16px; justify-items: end; pointer-events: none; }
.px-dock:empty { display: none; }
.px-job { pointer-events: auto; display: grid; grid-template-columns: 18px minmax(0, 1fr) auto auto; align-items: center; gap: 10px; width: min(440px, 100%); box-sizing: border-box; padding: 10px 12px; font-size: 13px;
  border: 1px solid var(--border); border-radius: calc(var(--ui-radius) + 4px); background: var(--card); box-shadow: 0 8px 28px rgb(0 0 0 / .22); }
.px-job b { display: block; font-weight: 500; overflow-wrap: anywhere; }
.px svg.px-ok { color: var(--success); } .px svg.px-bad { color: var(--destructive); }
@keyframes px-in { from { opacity: 0; transform: translateY(8px); } }
@keyframes px-spin { to { transform: rotate(1turn); } }
@keyframes px-slide { from { margin-left: -35%; } to { margin-left: 100%; } }
@media (prefers-reduced-motion: reduce) { .px-dlg[open] { animation: none; } .px-spin { animation-duration: 3s; } .px-run .ui-progress.wait > span { animation: none; width: 100%; opacity: .4; } }
@container (max-width: 700px) { .px-stats { grid-template-columns: 1fr 1fr; } .px-stat:nth-child(odd) { border-left: 0; } .px-stat:nth-child(n+3) { border-top: 1px solid var(--border); } }
@container (max-width: 560px) {
  .px-line.wide { grid-template-columns: minmax(0, 1fr); }
  .px-t td .px-acts { justify-content: flex-end; }
}
@media (max-width: 767px) {
  .px-chip, .px-back, .px .ui-btn, .px .ui-input, .px .ui-select, .px-check { min-height: 44px; }
  .px-dlg { margin: auto; width: 100vw; max-width: 100vw; margin: auto 0 0; border-radius: 16px 16px 0 0; max-height: 92vh; }
  .px-dlg > footer .ui-btn { flex: 1 1 auto; justify-content: center; }
}
.px-main { background: linear-gradient(var(--card) 30%, transparent) top / 100% 36px no-repeat local, linear-gradient(transparent, var(--card) 70%) bottom / 100% 36px no-repeat local,
  radial-gradient(farthest-side at 50% 0, rgb(0 0 0 / .28), transparent) top / 100% 10px no-repeat scroll, radial-gradient(farthest-side at 50% 100%, rgb(0 0 0 / .28), transparent) bottom / 100% 10px no-repeat scroll; }
.px .ui-callout .ui-btn { margin: 4px 0 0; }
.px .ui-code { white-space: pre-wrap; overflow-wrap: anywhere; }
@container (max-width: 560px) {
  .px-servers { flex-wrap: nowrap; overflow-x: auto; scrollbar-width: none; margin: 0 -4px; padding: 2px 4px; }
  .px-chip { flex: none; }
  .px-t td:has(> .px-acts)::before { display: none; }
  .px-t td:has(> .px-acts) { justify-content: flex-end; padding-top: 8px; }
  .px-t td:has(> .px-acts:empty) { display: none; }
}
`;

let icon = () => document.createElement("span");
const saved = { view: "overview", server: "", routine: false, all: false, open: new Set(), guest: null, files: {} }; // kept from one visit to the next

// Creates an element; text always goes through textContent (never innerHTML with data).
function h(tag, cls, ...kids) {
  const el = document.createElement(tag);
  if (cls) el.className = cls;
  el.append(...kids.flat(Infinity).filter((k) => k !== undefined && k !== null && k !== false && k !== "").map((k) => (k instanceof Node ? k : String(k))));
  return el;
}
const ic = (name) => { const i = icon(name); i.classList.add("px-i"); i.setAttribute("aria-hidden", "true"); return i; };
const small = (...t) => h("span", "ui-small", ...t);
const badge = (text, tone) => h("span", "ui-badge" + (tone ? " ui-" + tone : ""), text);
const dot = (tone) => h("span", "ui-dot" + (tone ? " ui-" + tone : ""));

function section(title, note, ...kids) {
  return h("section", "px-sec", h("header", "", h("h2", "ui-h2", title), note && small(note)), ...kids);
}

function table(headers, rows, empty = tx("Nothing to show.", "Rien à afficher.")) {
  if (!rows.length) return h("p", "ui-muted ui-small", empty);
  const tr = (r) => h("tr", "", r.map((c, i) => {
    const td = h("td", "", c);
    td.dataset.label = headers[i];
    return td;
  }));
  return h("div", "ui-table-wrap", h("table", "ui-table px-t", h("thead", "", h("tr", "", headers.map((x) => h("th", "", x)))), h("tbody", "", rows.map(tr))));
}
const panel = (...kids) => h("div", "px-panel", ...kids);
const tablePanel = (headers, rows, empty) => (rows.length ? panel(table(headers, rows)) : table(headers, rows, empty));

// Folding block; its open state survives a refresh.
function fold(key, title, note, content) {
  const d = h("details", "", h("summary", "", title, note && small(note)), content);
  d.open = saved.open.has(key);
  d.addEventListener("toggle", () => saved.open[d.open ? "add" : "delete"](key));
  return d;
}

function facts(list) {
  return h("dl", "px-facts", list.filter(([, v]) => v !== undefined && v !== null && v !== "")
    .map(([k, v, warn]) => h("div", "", h("dt", "", k), h("dd", warn ? "px-warn" : "", v))));
}

function meter(label, value, max, detail, limit = 101) {
  const p = pct(value, max);
  const fill = h("span");
  fill.style.width = Math.min(100, p) + "%";
  const track = h("div", "ui-progress", fill);
  Object.entries({ role: "progressbar", "aria-label": label, "aria-valuenow": p, "aria-valuemin": 0, "aria-valuemax": 100 })
    .forEach(([k, v]) => track.setAttribute(k, v));
  return h("div", "px-meter" + (p >= limit ? " warn" : ""), h("span", "", label + " ", small(detail)), h("b", "", p + tx("%", " %")), track);
}

// Curve of the last 24 h, fixed scale from 0 to 100 %, value read on hover or touch.
function chart(label, values, end, limit) {
  const start = end - 86400; // PVE 8.4 returns about 35 h for "day"
  const pts = values.filter(([t, v]) => t >= start && Number.isFinite(v));
  if (pts.length < 2) return null;
  const NS = "http://www.w3.org/2000/svg";
  const node = (tag, attrs) => { const e = document.createElementNS(NS, tag); Object.entries(attrs).forEach(([k, v]) => e.setAttribute(k, v)); return e; };
  const X = (t) => ((t - start) * 100) / 86400, Y = (v) => 100 - Math.min(100, v);
  const max = Math.max(...pts.map((p) => p[1]));
  const svg = node("svg", { viewBox: "0 0 100 100", preserveAspectRatio: "none", role: "img", "aria-label": label + tx(" over 24 h, maximum ", " sur 24 h, maximum ") + Math.round(max) + tx("%", " %") });
  [0, 50, 100].forEach((y) => svg.append(node("line", { x1: 0, x2: 100, y1: y, y2: y, stroke: "var(--border)", "vector-effect": "non-scaling-stroke" })));
  if (limit && max >= limit) svg.append(node("line", { x1: 0, x2: 100, y1: Y(limit), y2: Y(limit), stroke: "var(--warning)", "stroke-dasharray": "4 4", "vector-effect": "non-scaling-stroke" }));
  const line = pts.map(([t, v]) => X(t) + "," + Y(v)).join(" ");
  svg.append(node("polygon", { points: `${X(pts[0][0])},100 ${line} ${X(pts.at(-1)[0])},100`, fill: "var(--primary)", "fill-opacity": .12 }),
    node("polyline", { points: line, fill: "none", stroke: "var(--primary)", "stroke-width": 1.5, "stroke-linejoin": "round", "vector-effect": "non-scaling-stroke" }));
  const axis = [[0, "100 %"], [50, "50 %"], [100, "0 %"]].map(([y, t]) => { const i = h("i", "", t); i.style.top = y + "%"; return i; });
  const rest = "maximum " + Math.round(max) + tx("%", " %");
  const read = small(rest);
  if (limit && max >= limit) read.classList.add("px-warn");
  const cur = h("div", "px-cur");
  cur.hidden = true;
  const plot = h("div", "px-plot", svg, axis, cur);
  const show = (e) => {
    const box = plot.getBoundingClientRect();
    const t = start + ((e.clientX - box.left) / box.width) * 86400;
    const p = pts.reduce((a, b) => (Math.abs(b[0] - t) < Math.abs(a[0] - t) ? b : a));
    cur.hidden = false;
    cur.style.left = X(p[0]) + "%";
    read.textContent = date(p[0]) + tx(": ", " : ") + Math.round(p[1]) + tx("%", " %");
  };
  plot.addEventListener("pointermove", show);
  plot.addEventListener("pointerdown", show);
  plot.addEventListener("pointerleave", (e) => {
    if (e.pointerType === "touch") return; // with a finger, the value stays displayed
    cur.hidden = true; read.textContent = rest;
  });
  const hour = (t) => new Date(t * 1000).toLocaleTimeString(locale(), { hour: "2-digit", minute: "2-digit" });
  return h("div", "px-chart", h("div", "", h("span", "", label + tx(" over 24 h", " sur 24 h")), read), plot,
    h("div", "px-hours", h("span", "", tx("yesterday, ", "hier, ") + hour(start)), h("span", "", hour(start + 43200)), h("span", "", hour(end))));
}

// ---- Reading the data ----------------------------------------------------------------------------------------------

const details = (s, node) => (s.node_details || {})[node] || {};
const eachNode = (servers, key) => servers.flatMap((s) => Object.entries(s.node_details || {}).flatMap(([node, d]) => (d[key] || []).map((x) => ({ s, node, x }))));
const guests = (servers) => servers.flatMap((s) => (s.guests || []).map((g) => ({ s, g })));
const guestName = (s, id) => ((s.guests || []).find((g) => String(g.vmid) === String(id)) || {}).name;
// True when Proxmox refused this request: say "not readable", never "none" nor "all good".
const denied = (s, re) => Object.keys(s.unavailable || {}).some((k) => re.test(k));
const plannedBadge = (s, id) => (denied(s, /not-backed-up/) ? badge(tx("Unknown", "Inconnue")) : isPlanned(s, id) ? badge(tx("Scheduled", "Planifiée"), "success") : badge(tx("Not scheduled", "Non planifiée"), "warning"));
const isPlanned = (s, id) => !((s.backups || {}).missing || []).some((m) => String(m.vmid) === String(id));
const mustRun = (s, g) => String(((s.configs || {})[g.vmid] || {}).onboot) === "1";
const snapshots = (s, id) => ((s.snapshots || {})[id] || []).filter((x) => x.name !== "current");
// Dates of the files really there (if the token sees them) and of the successful tasks.
const backupFiles = (s) => upNodes(s).flatMap((n) => (saved.files["backups-" + s.key + n] || {}).items || []);
const lastBackup = (s, id) => Math.max(0, ...backupFiles(s).filter((x) => String(x.vmid) === String(id)).map((x) => x.ctime || 0), ...Object.values(s.node_details || {}).flatMap((d) => d.tasks || [])
  .filter((t) => t.type === "vzdump" && String(t.id) === String(id) && t.status === "OK").map((t) => t.starttime));
const when = (t) => h("span", "px-nw", date(t));
const backupText = (s, id) => {
  const t = lastBackup(s, id);
  return t ? when(t) : h("span", "px-warn", denied(s, /\/tasks/) ? tx("Not readable", "Non lisible") : tx("None recently", "Aucune récente"));
};
const stateTone = (s, g) => (g.status === "running" ? "success" : mustRun(s, g) ? "warning" : "");
// "virtio=AA:BB,bridge=vmbr0" -> { virtio: "AA:BB", bridge: "vmbr0" }; the part without "=" goes to "_".
const parts = (v) => Object.fromEntries(String(v).split(",").map((p) => (p.includes("=") ? [p.slice(0, p.indexOf("=")), p.slice(p.indexOf("=") + 1)] : ["_", p])));

// ---- Action engine -------------------------------------------------------------------------------------------------

// Filled on mount: context, servers, permissions, tracked tasks.
const A = { ctx: null, root: null, data: [], rights: {}, jobs: new Map(), journal: [], alive: false, draw() {}, load() {}, go() {}, dock() {} };
const api = (path, opt) => A.ctx.api(path + (path.includes("?") ? "&" : "?") + "lang=" + lang, opt);
const post = (path, body) => api(path, { method: "POST", body });
const qs = (o) => "?" + Object.entries(o).map(([k, v]) => k + "=" + encodeURIComponent(v)).join("&");
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const errText = (e) => (e && e.message) || String(e);

function btn(label, onclick, { icon: name, tone = "outline", sm = true, title, off } = {}) {
  const b = h("button", "ui-btn" + (tone ? " ui-" + tone : "") + (sm ? " ui-sm" : ""), name && ic(name), label);
  b.type = "button";
  if (title) { b.title = title; b.setAttribute("aria-label", title); }
  if (off) b.disabled = true;
  b.addEventListener("click", onclick);
  return b;
}
const capital = (text) => (typeof text === "string" && text ? text[0].toUpperCase() + text.slice(1) : text);
// An error fragment from the server, shown as a sentence.
const sentence = (x) => (typeof x === "string" ? String(capital(x)).replace(/([^.!?…\s])\s*$/, "$1.") : x);
const callout = (tone, text, ...kids) => h("div", "ui-callout ui-" + tone, ic(tone === "success" ? "check-circle" : tone === "info" ? "info" : "triangle-alert"), h("div", "", tone === "error" ? sentence(text) : capital(text), ...kids));
// One or two words for a server that cannot be read.
const CAUSES = { no_token: ["no token", "sans jeton"], token: ["token refused", "jeton refusé"], bad_token: ["token refused", "jeton refusé"], rights: ["missing permission", "droit manquant"], certificate: ["certificate", "certificat"], fingerprint: ["certificate", "certificat"] };
const cause = (s) => tx(...(CAUSES[s.token ? s.error_code : "no_token"] || ["unreachable", "injoignable"]));

// Why an action is impossible; empty string when it is possible. The server always checks again.
function blocked(s, aid, g) {
  if (!s.ok) return tx("Server unreachable.", "Serveur injoignable.");
  if (!s.control) return tx("Server in read-only mode.", "Serveur en lecture seule.");
  if (!s.control_token) return tx("No control token.", "Jeton de contrôle absent.");
  const a = (A.actions || {})[aid] || {};
  if (g && a.types && a.types.length && !a.types.includes(g.type)) return tx("Does not apply to a container.", "Sans objet pour un conteneur.");
  if (g && a.states && a.states.length && !a.states.includes(g.status)) {
    return g.status === "stopped" ? tx("Only possible while the machine is running.", "Possible seulement quand la machine est en marche.") : a.states.includes("stopped") ? tx("Stop the machine first.", "Arrêter d'abord la machine.") : tx("Not possible in the current state.", "Impossible dans l'état actuel.");
  }
  const r = A.rights[s.key];
  const missing = r && ((g && a.scope === "guest" ? (r.guests || {})[g.vmid] : r.general) || {})[aid];
  return missing && missing.length ? tx("Missing permission: ", "Droit manquant : ") + missing.join(", ") + "." : "";
}

// Single dialog: header with the target server, scrolling body, buttons at the bottom.
function modal(title, s, note) {
  A.dialog?.close();
  const d = h("dialog", "px-dlg"), head = h("h2", "", title), body = h("div", "px-main"), foot = h("footer");
  const close = btn("", () => d.close(), { icon: "x", tone: "ghost", title: tx("Close", "Fermer") });
  const target = h("div", "px-target");
  head.id = "px-dlg-title";
  head.tabIndex = -1;
  d.setAttribute("aria-labelledby", head.id);
  body.setAttribute("aria-live", "polite");
  const m = {
    el: d, body, foot, onclose: null, get open() { return d.open; },
    title: (t) => { head.textContent = t; },
    target: (text, addr) => { target.replaceChildren(ic("server"), h("span", "", tx("Server ", "Serveur "), h("b", "", s ? s.label : ""), text ? " · " + text : "")); target.title = addr || ""; },
    show: (kids, buttons = []) => { body.replaceChildren(...[kids].flat().filter(Boolean)); foot.replaceChildren(...buttons.filter(Boolean)); body.scrollTop = 0; },
    close: () => d.close(),
  };
  if (s) m.target(note, s.host);
  d.append(h("header", "", head, close, s ? target : ""), body, foot);
  d.addEventListener("close", () => { if (A.dialog === d) A.dialog = null; d.remove(); m.onclose?.(); });
  A.dialog = d;
  A.root.append(d);
  d.showModal();
  head.focus();
  return m;
}
const waiting = (text) => h("div", "px-run", h("div", "px-now", h("span", "px-spin"), text));

// Fields: {name, label, type, value, options, unit, hint, required, when(values), out(value)}
let fieldId = 0;
function form(fields) {
  const el = h("form", "px-form"), items = [];
  el.noValidate = false;
  for (const f of fields) {
    if (f instanceof Node) { el.append(f); continue; }
    const id = "px-f" + ++fieldId;
    let box, get;
    if (f.type === "check") {
      const i = h("input", "ui-check"); i.type = "checkbox"; i.checked = !!f.value; i.id = id;
      box = h("div", "px-field", h("label", "px-check", i, f.label), f.hint && small(f.hint));
      get = () => i.checked;
    } else if (f.type === "pick") {
      const boxes = f.options.map(([v, t]) => { const i = h("input", "ui-check"); i.type = "checkbox"; i.checked = (f.value || []).includes(v); return [v, i, h("label", "px-check", i, t)]; });
      box = h("fieldset", "px-field", h("legend", "px-lab", f.label), h("div", "px-pick", boxes.map((b) => b[2])), f.hint && small(f.hint));
      box.style.cssText = "border:0;padding:0;margin:0;min-width:0";
      get = () => boxes.filter((b) => b[1].checked).map((b) => b[0]);
    } else if (f.type === "choice") {
      const radios = f.options.map(([v, t, note]) => { const i = h("input"); i.type = "radio"; i.name = id; i.value = v; i.checked = v === f.value; return [v, i, h("label", "px-choice", i, h("b", "", t), note && small(note))]; });
      box = h("div", "px-field", h("span", "px-lab", f.label), radios.map((r) => r[2]), f.hint && small(f.hint));
      box.setAttribute("role", "radiogroup");
      box.setAttribute("aria-label", f.label);
      get = () => (radios.find((r) => r[1].checked) || [])[0];
    } else {
      let i;
      if (f.type === "select") {
        i = h("select", "ui-select", f.options.map(([v, t]) => new Option(t, v)));
        if (f.value !== undefined) i.value = f.value;
        if (i.selectedIndex < 0 && f.options.length) i.selectedIndex = 0;
      } else if (f.type === "area") { i = h("textarea", "ui-textarea"); i.rows = f.rows || 3; i.value = f.value || ""; } else {
        i = h("input", "ui-input"); i.type = f.type || "text"; i.value = f.value ?? "";
        ["min", "max", "step", "pattern", "placeholder", "maxLength", "autocomplete"].forEach((k) => { if (f[k] !== undefined) i[k] = f[k]; });
        i.autocapitalize = "off"; i.spellcheck = false;
        if (!f.autocomplete) i.autocomplete = f.type === "password" ? "new-password" : "off";
      }
      i.id = id; i.required = !!f.required;
      const lab = h("label", "", f.label); lab.htmlFor = id;
      const note = f.hint && small(f.hint);
      if (note) { note.id = id + "n"; i.setAttribute("aria-describedby", note.id); }
      box = h("div", "px-field", lab, f.unit ? h("div", "px-unit", i, small(f.unit)) : i, note);
      get = () => (f.type === "number" ? (i.value === "" ? null : Number(i.value)) : f.type === "password" ? i.value : i.value.trim());
    }
    items.push({ f, box, get });
    el.append(box);
  }
  const raw = () => Object.fromEntries(items.map(({ f, get }) => [f.name, get()]));
  const sync = () => {
    const v = raw();
    items.filter((i) => i.f.when).forEach((i) => {
      i.box.hidden = !i.f.when(v);
      i.box.querySelectorAll("input,select,textarea").forEach((x) => { x.disabled = i.box.hidden; }); // a hidden field does not block validation
    });
  };
  el.addEventListener("input", sync);
  sync();
  return {
    el, raw,
    values: () => {
      const v = raw();
      return Object.fromEntries(items.filter(({ f }) => !f.local && (!f.when || f.when(v))).map(({ f }) => [f.name, f.out ? f.out(v[f.name], v) : v[f.name]]).filter(([, x]) => x !== undefined && x !== null));
    },
  };
}
const memField = (name, label, mo, hint) => {
  const shown = Math.round((mo / 1024) * 100) / 100;
  return { name, label, type: "number", value: shown, min: 0, step: "any", unit: tx("GB", "Go"), hint, required: true, out: (v) => (v === shown ? mo : Math.round(v * 1024)) };
};

// Refusals given before anything is sent to Proxmox: nothing was done.
const REFUSALS = new Set(["read_only", "no_token", "rights", "expired", "changed", "confirm", "not_found", "bad_request", "bad_body", "csrf"]);

// State reached once the task succeeded.
let RESULT;
onLang(() => { RESULT = { start: tx(" is running.", " est en marche."), resume: tx(" is running.", " est en marche."), shutdown: tx(" is stopped.", " est arrêtée."), stop: tx(" is stopped.", " est arrêtée."), reboot: tx(" has restarted.", " a redémarré."), suspend: tx(" is paused.", " est en pause."), delete: tx(" is deleted.", " est supprimée.") }; });

// One action, from the form to the result. fields: a list, or a function (possibly async) that returns it.
async function run(s, aid, target, { fields, params = {}, title, note, make, done } = {}) {
  const act = (A.actions || {})[aid] || { label: aid };
  const m = modal(title || act.label, s, note);
  const cancel = (t = tx("Cancel", "Annuler")) => btn(t, m.close, { tone: "secondary", sm: false });
  let f = null, sent = params;

  const fail = (e, back) => m.show([callout("error", errText(e))], [cancel(tx("Close", "Fermer")), back && btn(fields ? tx("Back to the form", "Revenir au formulaire") : tx("Prepare again", "Préparer à nouveau"), back, { tone: "", sm: false })]);

  const askForm = async (error) => {
    if (!f) {
      m.show(waiting(tx("Reading the available choices…", "Lecture des choix possibles…")));
      try { f = form(typeof fields === "function" ? await fields() : fields); } catch (e) { return fail(e, () => askForm()); }
      if (!m.open) return;
    }
    const next = h("button", "ui-btn", tx("Continue", "Continuer"));
    next.type = "submit";
    f.el.id = "px-form";
    next.setAttribute("form", "px-form");
    f.el.onsubmit = (e) => { e.preventDefault(); const v = f.values(); sent = make ? make(v, f.raw()) : { ...params, ...v }; prepare(); };
    m.show([error && callout("error", errText(error)), f.el], [cancel(), next]);
    if (!matchMedia("(pointer: coarse)").matches) f.el.querySelector("input:not([type=checkbox]):not([type=radio]),select,textarea")?.focus();
  };

  const prepare = async () => {
    m.show(waiting(tx("Checking with the server…", "Vérification auprès du serveur…")));
    try { confirm(await post("prepare", { server: s.key, action: aid, target, params: sent })); } catch (e) { if (m.open) (fields ? askForm(e) : fail(e, prepare)); }
  };

  const confirm = (p) => {
    if (!m.open) return;
    m.title(p.title);
    m.target([p.subject !== p.node && p.subject, (s.nodes || []).length > 1 && p.node && tx("node ", "nœud ") + p.node].filter(Boolean).join(" · "), p.host);
    const go = btn(p.label || act.label, () => send(p, input?.value || ""), { tone: p.danger ? "danger" : "", sm: false });
    let input = null, typed = "";
    if (p.confirm) {
      input = h("input", "ui-input");
      Object.assign(input, { id: "px-confirm", autocomplete: "off", autocapitalize: "off", spellcheck: false });
      const lab = h("label", "", tx("To confirm, type ", "Pour confirmer, taper "), h("b", "", p.confirm));
      lab.htmlFor = input.id;
      typed = h("div", "px-field", lab, input);
      go.disabled = true;
      input.addEventListener("input", () => { go.disabled = input.value.trim() !== p.confirm; });
      input.addEventListener("keydown", (e) => { if (e.key === "Enter" && !go.disabled) go.click(); });
    }
    m.show([
      h("ul", "px-effects", p.effects.map((x) => h("li", "", ic("arrow-right"), h("span", "", x))), p.warnings.map((x) => h("li", "warn", ic("triangle-alert"), h("span", "", x)))),
      typed,
    ], [fields ? btn(tx("Edit", "Modifier"), () => { m.title(title || act.label); askForm(); }, { tone: "secondary", sm: false }) : cancel(), go]);
    if (input && !matchMedia("(pointer: coarse)").matches) input.focus();
  };

  const send = async (p, confirmText) => {
    m.show(waiting(tx("Sending to ", "Envoi à ") + s.label + "…"));
    let r;
    try { r = await post("do", { ticket: p.ticket, confirm: confirmText }); } catch (e) {
      // A cut after sending does not tell whether the action happened: never send it again without checking.
      if (REFUSALS.has(e && e.code)) return fail(e, fields ? () => askForm() : prepare);
      r = { state: "unknown", message: tx("No answer arrived: the action may have happened.", "La réponse n'est pas arrivée : l'action a peut-être eu lieu.") };
    }
    done?.(r);
    if (r.state === "started" && r.upid) {
      const job = watch(s, r.upid, r.title || p.title);
      if (RESULT[aid] && p.subject) job.after = p.subject.replace(/ \(.*$/, "") + RESULT[aid];
      job.place = p.subject !== p.node && (p.subject || "").replace(/\), .*$/, ")"); // without the previous state
      return follow(m, job);
    }
    A.reload(s.key);
    const tone = { ok: "success", accepted: "info", unknown: "warning" }[r.state] || "error";
    const text = r.message || { ok: tx("Done.", "C'est fait."), accepted: tx("Command accepted by the server.", "Commande acceptée par le serveur."), unknown: tx("Unknown result.", "Résultat inconnu.") }[r.state] || tx("Failed.", "Échec.");
    m.show([callout(tone, text), r.state === "unknown" && h("p", "ui-muted", tx("Check the real state on the page (Refresh) before trying again.", "Regarder l'état réel dans la page (Actualiser) avant de recommencer."))], [btn(tx("Close", "Fermer"), m.close, { tone: "", sm: false })]);
  };

  if (fields) askForm(); else prepare();
}

// Task tracking: one poll per task, shown in the dialog or in the bottom strip.
function watch(s, upid, title) {
  if (A.jobs.has(upid)) return A.jobs.get(upid);
  const job = { s, upid, title, state: "run", pct: null, log: [], message: "", shown: false, listeners: new Set() };
  A.jobs.set(upid, job);
  const tell = () => { job.listeners.forEach((fn) => fn()); A.dock(); };
  (async () => {
    let misses = 0;
    for (let n = 0; A.alive && job.state === "run"; n++) {
      await sleep(n < 3 ? 700 : misses ? 5000 : 1500);
      if (!A.alive) return;
      try {
        const t = await api("task" + qs({ server: s.key, upid }));
        misses = 0; job.message = "";
        job.log = (t.log || []).map((l) => (typeof l === "string" ? l : l.t || "")).filter(Boolean);
        const last = job.log.slice(-30).join("\n").match(/(\d{1,3})(?:[.,]\d+)?\s?%/g);
        if (last) job.pct = Math.min(100, parseInt(last.at(-1), 10));
        if (t.done) {
          job.state = t.exitstatus === "OK" ? "ok" : /^WARN/.test(t.exitstatus || "") ? "warn" : "bad";
          job.message = t.exitstatus || "";
          A.reload(s.key);
        }
      } catch (e) {
        job.message = tx("Tracking interrupted: ", "Suivi interrompu : ") + errText(e);
        if (++misses >= 12) job.state = "lost";
      }
      tell();
    }
  })();
  tell();
  return job;
}

function follow(m, job) {
  job.shown = true;
  A.dock();
  const head = h("div", "px-now"), fill = h("span"), track = h("div", "ui-progress", fill), msg = h("div"), pre = h("pre", "ui-code px-log");
  track.setAttribute("role", "progressbar");
  track.setAttribute("aria-label", tx("Progress", "Avancement"));
  const log = h("details", "", h("summary", "", tx("Details from Proxmox", "Détail donné par Proxmox")), pre);
  m.title(job.title);
  const draw = () => {
    const over = job.state !== "run";
    if (over && job.place) m.target(job.place);
    head.replaceChildren(job.state === "run" ? h("span", "px-spin") : ic(job.state === "ok" ? "check-circle" : "triangle-alert"),
      { run: tx("In progress", "En cours") + (job.pct != null ? " : " + job.pct + tx("%", " %") : "…"), ok: job.after || tx("Finished.", "Terminé."), warn: tx("Finished with a warning.", "Terminé avec un avertissement."), bad: tx("Failed.", "Échec."), lost: tx("Lost track of the task.", "Suivi perdu.") }[job.state]);
    head.firstChild.classList.add(job.state === "ok" ? "px-ok" : job.state === "bad" ? "px-bad" : "px-run-i");
    track.hidden = over;
    track.classList.toggle("wait", job.pct == null);
    fill.style.width = job.pct == null ? "" : job.pct + "%";
    if (job.pct != null) track.setAttribute("aria-valuenow", job.pct);
    msg.replaceChildren(job.state === "bad" ? callout("error", tx("Proxmox answered: ", "Réponse de Proxmox : ") + job.message) : job.state === "warn" ? callout("warning", tx("Read the details below.", "Lire le détail ci-dessous."))
      : job.state === "lost" ? callout("warning", tx("The server no longer answers. The task may still be running: check the Activity tab.", "Le serveur ne répond plus. La tâche continue peut-être : regarder l'onglet Activité.")) : job.message && !over ? small(job.message) : "");
    pre.textContent = job.log.slice(-200).join("\n") || tx("No details yet.", "Aucun détail pour le moment.");
    pre.scrollTop = pre.scrollHeight;
    if (job.state === "bad" && !log.dataset.auto) { log.open = true; log.dataset.auto = 1; }
    m.foot.replaceChildren(...(over ? [btn(tx("Close", "Fermer"), m.close, { tone: "", sm: false })] : [
      btn(tx("Stop the task", "Interrompre"), () => run(job.s, "task_stop", { node: job.upid.split(":")[1] }, { params: { upid: job.upid } }), { tone: "ghost", sm: false }),
      btn(tx("Continue in the background", "Continuer en arrière-plan"), m.close, { tone: "secondary", sm: false })]));
  };
  m.show(h("div", "px-run", head, track, msg, log));
  job.listeners.add(draw);
  m.onclose = () => { job.listeners.delete(draw); job.shown = false; if (job.state !== "run") A.jobs.delete(job.upid); A.dock(); };
  draw();
}

// Log of a past task.
async function taskLog(s, x, title) {
  const m = modal(title, s, date(x.starttime));
  m.show(waiting(tx("Reading…", "Lecture…")));
  try {
    const t = await api("task" + qs({ server: s.key, upid: x.upid }));
    const lines = (t.log || []).map((l) => (typeof l === "string" ? l : l.t || "")).filter(Boolean);
    m.show([t.done ? callout(t.exitstatus === "OK" ? "success" : "warning", t.exitstatus === "OK" ? tx("Task succeeded.", "Tâche réussie.") : tx("Proxmox answered: ", "Réponse de Proxmox : ") + t.exitstatus) : callout("info", tx("Task in progress.", "Tâche en cours.")),
      h("pre", "ui-code px-log", lines.join("\n") || tx("Proxmox kept no details.", "Proxmox n'a gardé aucun détail."))],
    [!t.done && btn(tx("Follow", "Suivre"), () => { const j = watch(s, x.upid, title); follow(m, j); }, { sm: false }), btn(tx("Close", "Fermer"), m.close, { tone: "", sm: false })]);
  } catch (e) { m.show([callout("error", errText(e))], [btn(tx("Close", "Fermer"), m.close, { tone: "", sm: false })]); }
}

// Action button: absent when it does not apply, greyed out with its reason when refused.
function action(s, aid, target, { g, label, icon: name, tone = "outline", ...opts } = {}) {
  const why = blocked(s, aid, g);
  const danger = ((A.actions || {})[aid] || {}).danger;
  const text = label || ((A.actions || {})[aid] || {}).label || aid;
  const b = btn(text, () => run(s, aid, target, opts), { icon: name, tone, off: !!why });
  if (danger && (tone === "outline" || tone === "ghost")) b.style.color = "var(--destructive)";
  if (why) b.title = why;
  return b;
}
// "Name, explanation, button" line: the explanation gives way to the reason of the refusal.
function line(s, aid, target, title, text, opts = {}) {
  const why = blocked(s, aid, opts.g);
  return h("div", "px-line", h("div", "", h("b", "", title), small(why && s.control ? why : text)), action(s, aid, target, opts));
}
const modeBadge = (s) => (s.control ? badge(tx("Control", "Contrôle"), "primary") : badge(tx("Read-only", "Lecture seule")));
const lockNote = (s) => (s.control ? "" : callout("info", tx("Actions are turned off on ", "Les actions sont désactivées sur ") + s.label + ". ",
  btn(s.control_token ? tx("Turn on control", "Activer le contrôle") : tx("Add the control token", "Ajouter le jeton de contrôle"), () => (s.control_token ? controlOn(s) : controlToken(s)), { tone: "" })));

function copyBox(text) {
  const b = btn(tx("Copy", "Copier"), async () => {
    try { await navigator.clipboard.writeText(text); b.textContent = tx("Copied", "Copié"); } catch { getSelection().selectAllChildren(pre); b.textContent = tx("Selected: copy it", "Sélectionné : copier"); }
  }, { tone: "secondary" });
  const pre = h("pre", "ui-code", text);
  return h("div", "px-stack", pre, b);
}
// ---- Form fields ---------------------------------------------------------------------------------------------------

const options = (s, node, kind) => api("options" + qs({ server: s.key, node, kind }));
const upNodes = (s) => (s.nodes || []).filter((n) => n.status === "online").map((n) => n.name);
const storeChoices = (place, content) => place.storages.filter((x) => x.content.includes(content)).sort((a, b) => b.avail - a.avail)
  .map((x) => [x.storage, x.storage + " (" + size(x.avail) + tx(" free)", " libres)")]);
const storeField = (place, content, label = tx("Storage", "Stockage")) => {
  const list = storeChoices(place, content);
  if (!list.length) throw new Error(tx("No storage on this server accepts this kind of file.", "Aucun stockage de ce serveur n'accepte ce type de fichier."));
  return { name: "storage", label, type: "select", options: list };
};
const fileName = (volid) => String(volid).split("/").pop();
let MODES;
onLang(() => { MODES = [["snapshot", tx("No interruption", "Sans arrêt"), tx("The machine keeps running.", "La machine continue de tourner.")], ["suspend", tx("Short pause", "Courte pause"), tx("The machine freezes for a moment.", "La machine se fige un moment.")], ["stop", tx("With shutdown", "Avec arrêt"), tx("The safest: clean shutdown, copy, restart.", "La plus sûre : arrêt propre, copie, redémarrage.")]]; });
let NAME;
onLang(() => { NAME = { pattern: "[A-Za-z0-9]([A-Za-z0-9.\\-]*[A-Za-z0-9])?", hint: tx("Letters, digits and hyphens.", "Lettres, chiffres et tirets."), maxLength: 60, required: true }; });

const backupFields = (s, node) => async () => [
  storeField(await options(s, node, "place"), "backup", tx("Where to store it", "Où la ranger")),
  { name: "mode", label: tx("Method", "Méthode"), type: "choice", value: "snapshot", options: MODES },
  { name: "notes", label: tx("Note (optional)", "Note (facultatif)"), maxLength: 200 },
  { name: "protected", label: tx("Protect against deletion", "Protéger contre la suppression"), type: "check" },
];
const snapFields = (g) => [
  { name: "snapname", label: tx("Name", "Nom"), value: tx("before-", "avant-") + new Date().toISOString().slice(0, 10), pattern: "[A-Za-z][A-Za-z0-9_\\-]{1,39}", maxLength: 40, required: true, hint: tx("Starts with a letter, no spaces.", "Commence par une lettre, sans espace.") },
  { name: "description", label: tx("Description (optional)", "Description (facultatif)"), maxLength: 200 },
  ...(g.type === "qemu" && g.status === "running" ? [{ name: "vmstate", label: tx("Keep the memory too", "Garder aussi la mémoire"), type: "check", hint: tx("When you return, the machine resumes exactly where it was. Slower and larger.", "Au retour, la machine reprend exactement où elle en était. Plus long et plus lourd.") }] : []),
];
const cloneFields = (s, g) => async () => {
  const place = await options(s, g.node, "place");
  return [
    { name: "name", label: tx("Name of the copy", "Nom de la copie"), value: (g.name || "machine") + "-copie", ...NAME },
    g.template && { name: "full", label: tx("Type of copy", "Type de copie"), type: "choice", value: "1", options: [["1", tx("Full", "Complète"), tx("Independent of the template.", "Indépendante du modèle.")], ["0", tx("Linked", "Liée"), tx("Quick and light, but depends on the template.", "Rapide et légère, mais dépend du modèle.")]], out: (v) => v === "1" },
    { name: "storage", label: tx("Where to store it", "Où la ranger"), type: "select", options: [["", tx("Same storage as the original", "Même stockage que l'originale")], ...storeChoices(place, g.type === "lxc" ? "rootdir" : "images")], when: (v) => v.full !== "0", out: (v) => v || undefined },
  ].filter(Boolean);
};
const untouched = (field) => ({ ...field, out: (v) => (v === field.value || v === "" ? undefined : field.conv ? field.conv(v) : v) });
const configFields = (g, d) => {
  const c = d.config, order = /order=(\d+)/.exec(c.startup || "");
  return [
    { name: "name", label: tx("Name", "Nom"), value: d.name, ...NAME },
    { name: "cores", label: tx("Processor", "Processeur"), type: "number", min: 1, max: 128, step: 1, unit: tx("cores", "cœurs"), value: c.cores || (g.type === "lxc" ? "" : 1), required: g.type !== "lxc", hint: g.type === "lxc" && !c.cores ? tx("Empty: all the server's cores.", "Vide : tous les cœurs du serveur.") : "", out: (v) => v ?? undefined },
    memField("memory", tx("Memory", "Mémoire"), d.memory, g.status === "running" ? tx("Depending on the machine, the change applies at the next restart.", "Selon la machine, le changement s'applique au prochain redémarrage.") : ""),
    g.type === "qemu" && c.balloon !== undefined && untouched({ name: "balloon", label: tx("Minimum memory", "Mémoire minimum"), type: "number", min: 0, step: "any", unit: tx("GB", "Go"), value: Math.round((c.balloon / 1024) * 100) / 100, hint: tx("The server can take back unused memory down to this limit. 0: sharing turned off.", "Le serveur peut reprendre la mémoire inutilisée jusqu'à ce seuil. 0 : partage désactivé."), conv: (v) => Math.round(v * 1024) }),
    g.type === "lxc" && memField("swap", tx("Swap", "Mémoire d'échange"), Number(c.swap ?? 512)),
    { name: "onboot", label: tx("Start automatically with the server", "Démarrer automatiquement avec le serveur"), type: "check", value: String(c.onboot) === "1" },
    untouched({ name: "order", label: tx("Start order (optional)", "Ordre de démarrage (facultatif)"), type: "number", min: 0, max: 999, step: 1, value: order ? Number(order[1]) : "", hint: tx("Lower numbers start first.", "Les plus petits numéros démarrent d'abord.") }),
    { name: "protection", label: tx("Protect against deletion", "Protéger contre la suppression"), type: "check", value: String(c.protection) === "1" },
    { name: "tags", label: tx("Tags (optional)", "Étiquettes (facultatif)"), value: String(c.tags || "").split(/[;, ]+/).filter(Boolean).join(" "), hint: tx("Lowercase words, separated by spaces.", "Mots en minuscules, séparés par des espaces."), out: (v) => v.split(/[;, ]+/).filter(Boolean) },
    { name: "description", label: tx("Note (optional)", "Note (facultatif)"), type: "area", value: c.description || "" },
  ].filter(Boolean);
};
const createVm = (s, node) => async () => {
  const [place, iso] = await Promise.all([options(s, node, "place"), options(s, node, "iso")]);
  return [
    { name: "name", label: tx("Name", "Nom"), placeholder: tx("example: web-server", "exemple : serveur-web"), ...NAME },
    { name: "os", label: tx("System to install", "Système à installer"), type: "select", options: Object.entries(place.os), value: "l26" },
    { name: "iso", label: tx("Installation image", "Image d'installation"), type: "select", options: [...iso.items.map((i) => [i.volid, fileName(i.volid)]), ["", tx("None for now", "Aucune pour l'instant")]], out: (v) => v || undefined, hint: iso.items.length ? "" : tx("No image on this server: download one in the Storage tab.", "Aucune image sur ce serveur : en télécharger une dans l'onglet Stockage.") },
    { name: "cores", label: tx("Processor", "Processeur"), type: "number", min: 1, max: 128, step: 1, value: 2, unit: tx("cores", "cœurs"), required: true },
    memField("memory", tx("Memory", "Mémoire"), 2048),
    { name: "disk", label: tx("Disk size", "Taille du disque"), type: "number", min: 1, step: 1, value: 32, unit: tx("GB", "Go"), required: true },
    storeField(place, "images", tx("Where to store the disk", "Où ranger le disque")),
    { name: "bridge", label: tx("Network", "Réseau"), type: "select", options: place.bridges.map((b) => [b, b]) },
    { name: "onboot", label: tx("Start automatically with the server", "Démarrer automatiquement avec le serveur"), type: "check" },
    { name: "start", label: tx("Start as soon as it is created", "Démarrer dès la création"), type: "check" },
  ];
};
const createCt = (s, node) => async () => {
  const [place, tpl] = await Promise.all([options(s, node, "place"), options(s, node, "vztmpl")]);
  if (!tpl.items.length) throw new Error(tx("No system template on this server: download one in the Storage tab, then come back here.", "Aucun modèle de système sur ce serveur : en télécharger un dans l'onglet Stockage, puis revenir ici."));
  return [
    { name: "name", label: tx("Name", "Nom"), placeholder: tx("example: dns", "exemple : dns"), ...NAME },
    { name: "template", label: tx("System", "Système"), type: "select", options: tpl.items.map((i) => [i.volid, fileName(i.volid)]) },
    { name: "password", label: tx("Administrator password (root)", "Mot de passe administrateur (root)"), type: "password", min: 8, maxLength: 64, required: true, pattern: ".{8,64}", hint: tx("At least 8 characters. Harness does not keep it anywhere.", "8 caractères au moins. Il n'est gardé nulle part par Harness.") },
    { name: "cores", label: tx("Processor", "Processeur"), type: "number", min: 1, max: 128, step: 1, value: 1, unit: tx("cores", "cœurs"), required: true },
    memField("memory", tx("Memory", "Mémoire"), 512),
    { name: "disk", label: tx("Disk size", "Taille du disque"), type: "number", min: 1, step: 1, value: 8, unit: tx("GB", "Go"), required: true },
    storeField(place, "rootdir", tx("Where to store the disk", "Où ranger le disque")),
    { name: "bridge", label: tx("Network", "Réseau"), type: "select", options: place.bridges.map((b) => [b, b]) },
    { name: "auto", local: true, label: tx("Address", "Adresse"), type: "choice", value: "1", options: [["1", tx("Automatic", "Automatique"), tx("Your router chooses it.", "La box ou le routeur la choisit.")], ["0", tx("Fixed", "Fixe"), tx("Fill it in below.", "À remplir ci-dessous.")]] },
    { name: "ip", label: tx("Fixed address", "Adresse fixe"), placeholder: "192.168.1.50/24", required: true, when: (v) => v.auto === "0" },
    { name: "gateway", label: tx("Gateway", "Passerelle"), placeholder: "192.168.1.1", when: (v) => v.auto === "0", out: (v) => v || undefined },
    { name: "onboot", label: tx("Start automatically with the server", "Démarrer automatiquement avec le serveur"), type: "check" },
    { name: "start", label: tx("Start as soon as it is created", "Démarrer dès la création"), type: "check" },
  ];
};

let DAYS;
onLang(() => { DAYS = [["mon", tx("Monday", "Lundi")], ["tue", tx("Tuesday", "Mardi")], ["wed", tx("Wednesday", "Mercredi")], ["thu", tx("Thursday", "Jeudi")], ["fri", tx("Friday", "Vendredi")], ["sat", tx("Saturday", "Samedi")], ["sun", tx("Sunday", "Dimanche")]]; });
const readSchedule = (t) => {
  const m = /^(?:([a-z,]+) )?(\d{1,2}:\d{2})$/.exec(String(t || "").trim());
  const days = m && m[1] ? m[1].split(",") : [];
  return m && days.every((d) => DAYS.some(([k]) => k === d)) ? { days, time: m[2].padStart(5, "0") } : null;
};
const scheduleText = (t) => {
  const r = readSchedule(t);
  if (!r) return t || tx("No schedule", "Sans horaire");
  return (r.days.length && r.days.length < 7 ? r.days.map((d) => DAYS.find(([k]) => k === d)[1].toLowerCase()).join(", ").replace(/^./, (x) => x.toUpperCase()) : tx("Every day", "Tous les jours")) + tx(" at ", " à ") + r.time;
};
const jobIds = (j) => (String(j.all) === "1" ? "all" : String(j.vmid || "").split(",").filter(Boolean).map(Number));
const jobFields = (s, j) => async () => {
  const place = await options(s, upNodes(s)[0], "place");
  const now = j ? readSchedule(j.schedule) : { days: [], time: "02:30" }, ids = j ? jobIds(j) : "all";
  const store = storeField(place, "backup", tx("Where to store them", "Où les ranger"));
  if (j) store.value = j.storage;
  return [
    j && !now && callout("info", tx("Current schedule: ", "Horaire actuel : ") + j.schedule + tx(". Leave the time empty to keep it.", ". Laisser l'heure vide pour le garder.")),
    { name: "days", local: true, label: tx("Days", "Jours"), type: "pick", options: DAYS, value: now ? (now.days.length ? now.days : DAYS.map(([k]) => k)) : [], hint: tx("Tick them all for a daily backup.", "Tout cocher pour une sauvegarde chaque jour.") },
    { name: "time", local: true, label: tx("Time", "Heure"), type: "time", value: now ? now.time : "", required: !!now },
    { name: "what", local: true, label: "Machines", type: "choice", value: ids === "all" ? "all" : "some", options: [["all", tx("All", "Toutes"), tx("Including machines created later.", "Y compris les machines créées plus tard.")], ["some", tx("A selection", "Une sélection")]] },
    { name: "vmids", label: tx("Machines to back up", "Machines à sauvegarder"), type: "pick", value: ids === "all" ? [] : ids, options: (s.guests || []).map((g) => [g.vmid, g.name || String(g.vmid)]), when: (v) => v.what === "some" },
    store,
    { name: "mode", label: tx("Method", "Méthode"), type: "choice", value: (j && j.mode) || "snapshot", options: MODES },
    { name: "comment", label: tx("Note (optional)", "Note (facultatif)"), value: (j && j.comment) || "", maxLength: 200 },
  ].filter(Boolean);
};
const jobMake = (v, raw) => ({ ...v, vmids: raw.what === "all" ? "all" : v.vmids, ...(raw.time ? { schedule: (raw.days.length && raw.days.length < 7 ? raw.days.join(",") + " " : "") + raw.time } : {}) });

// List read on demand from Proxmox, kept until the next reading.
function later(key, load, render) {
  const box = h("div", "px-stack"), kept = saved.files[key];
  const put = (v) => box.replaceChildren(...[render(v)].flat().filter(Boolean));
  if (kept) { put(kept); return box; }
  box.append(waiting(tx("Reading…", "Lecture…")));
  load().then((v) => { saved.files[key] = v; put(v); }, (e) => box.replaceChildren(callout("error", errText(e), " ", btn(tx("Try again", "Réessayer"), () => A.draw()))));
  return box;
}

// The screen opens in the Proxmox interface: a Harness extension cannot relay this stream.
const consoleUrl = (s, g) => "https://" + (s.host.includes(":") ? "[" + s.host + "]" : s.host) + ":" + (s.port || 8006) + "/?" + (g ? (g.type === "lxc" ? "console=lxc&xtermjs=1" : "console=kvm&novnc=1") + "&vmid=" + g.vmid + "&node=" + encodeURIComponent(g.node) : "");
function outLink(href, label, title, name = "monitor") {
  const a = h("a", "ui-btn ui-outline ui-sm", ic(name), label);
  Object.assign(a, { href, target: "_blank", rel: "noopener noreferrer", title });
  a.setAttribute("aria-label", title);
  return a;
}
const screenLink = (s, g) => outLink(consoleUrl(s, g), g.type === "lxc" ? "Terminal" : tx("Screen", "Écran"), tx("Open the screen of ", "Ouvrir l'écran de ") + g.name + tx(" in Proxmox (new tab, Proxmox sign-in required)", " dans Proxmox (nouvel onglet, connexion Proxmox nécessaire)"));
const proxmoxLink = (s) => outLink(consoleUrl(s), tx("Open Proxmox", "Ouvrir Proxmox"), tx("Open the Proxmox interface of ", "Ouvrir l'interface Proxmox de ") + s.label + tx(" (new tab)", " (nouvel onglet)"), "external-link");
// ---- Tabs ----------------------------------------------------------------------------------------------------------

// Alerts of the reading, plus what the page knows and the alert does not say: stopped services, refused requests.
function points(s) {
  const extra = (s.nodes || []).filter((n) => n.status === "online").flatMap((n) => {
    const d = details(s, n.name), off = (d.services || []).filter(brokenService).map((x) => x.name);
    return [off.length && { level: "warn", code: "services", text: (off.length > 1 ? tx("Stopped services: ", "Services arrêtés : ") : tx("Stopped service: ", "Service arrêté : ")) + off.join(", ") }, !d.updates && { level: "info", code: "no_updates", text: tx("Updates not readable", "Mises à jour non lisibles") }].filter(Boolean);
  });
  return [...(s.alerts || []), ...extra];
}
// Single node: its name adds nothing, the server is already shown next to it.
function shortText(s, a) {
  const text = both(a.text);
  const only = (s.nodes || []).length === 1 && s.nodes[0].name, cut = only && [`Node ${only}: `, `Nœud ${only} : `, `${only}: `, `${only} : `].find((x) => text.startsWith(x));
  return cut ? text.slice(cut.length).replace(/^./, (x) => x.toUpperCase()) : text;
}
function alertsPanel(servers) {
  const all = servers.flatMap((s) => (s.ok ? points(s) : [{ level: "error", code: "unreadable", text: tx("Server not readable: ", "Serveur illisible : ") + (both(s.error) || tx("data unavailable", "données indisponibles")) }]).map((a) => ({ s, a })));
  const rank = { error: 0, warn: 1 };
  all.sort((x, y) => (rank[x.a.level] ?? 2) - (rank[y.a.level] ?? 2));
  const waiting = A.data.filter((s) => s.pending && (!saved.server || s.key === saved.server));
  if (!all.length && waiting.length) return section(tx("Needs attention", "À regarder"), "", callout("info", tx("First reading in progress: ", "Premier relevé en cours : ") + waiting.map((s) => s.label).join(", ") + "."));
  if (!all.length) return section(tx("Needs attention", "À regarder"), "", callout("success", tx("All good: no alerts.", "Tout va bien : aucune alerte.")));
  const shown = saved.alerts ? all : all.slice(0, 6);
  return section(tx("Needs attention", "À regarder"), count(all.length, tx("item", "point"), tx("items", "points")) + tx(", most serious first", ", du plus grave au moins grave"), panel(shown.map(({ s, a }) => {
    const [view, hint] = HINTS[a.code] || ["system", ""], text = both(a.text);
    const g = view === "machines" && (s.guests || []).find((x) => (x.name && text.startsWith(x.name + " ")) || text.startsWith(x.vmid + tx(":", " :")));
    const row = h("button", "px-row", dot(a.level === "error" ? "error" : a.level === "warn" ? "warning" : "primary"), h("b", "", shortText(s, a)), badge(s.label), hint && small(hint), h("i", "px-go"));
    row.type = "button";
    row.addEventListener("click", () => (g ? openGuest(s, g) : A.go(view, s.key)));
    return row;
  })), shown.length < all.length && btn(tx("Show all ", "Afficher les ") + all.length + tx(" items", " points"), () => { saved.alerts = true; A.draw(); }));
}

// On a narrow screen, long content folds.
const wrapNarrow = (key, title, ...kids) => {
  const list = kids.filter(Boolean);
  return !list.length ? "" : A.root.clientWidth > 560 ? list : fold(key, title, "", h("div", "px-stack", list));
};

function serverCard(s, n) {
  const d = details(s, n.name), st = d.status || {}, on = n.status === "online";
  const head = h("div", "ui-card-header", h("div", "ui-icon-box", icon("server")), h("div", "",
    h("div", "px-title", s.label + ((s.nodes || []).length > 1 ? " · " + n.name : "")),
    small("Proxmox " + s.version + (on ? tx(" · up for ", " · allumé depuis ") + duration(n.uptime) : ""))), on ? badge(tx("Online", "En ligne"), "success") : badge(tx("Offline", "Hors ligne"), "error"));
  if (!on) return h("article", "ui-card", head);
  const full = (s.storages || []).filter((x) => x.node === n.name && x.maxdisk && x.status === "available").sort((a, b) => b.disk / b.maxdisk - a.disk / a.maxdisk)[0];
  const hist = d.history || [];
  return h("article", "ui-card", head,
    h("div", "px-meters",
      meter(tx("Processor", "Processeur"), (n.cpu || 0) * 100, 100, count(n.maxcpu, tx("logical core", "cœur logique"), tx("logical cores", "cœurs logiques"))),
      meter(tx("Memory", "Mémoire"), n.mem, n.maxmem, size(n.mem) + tx(" of ", " sur ") + size(n.maxmem), MEM_WARN),
      full ? meter(tx("Fullest storage", "Stockage le plus rempli"), full.disk, full.maxdisk, full.storage + ", " + size(full.disk) + tx(" of ", " sur ") + size(full.maxdisk), DISK_WARN)
        : st.rootfs && meter(tx("System disk", "Disque système"), st.rootfs.used, st.rootfs.total, size(st.rootfs.used) + tx(" of ", " sur ") + size(st.rootfs.total), DISK_WARN)),
    wrapNarrow("hist-" + s.key + n.name, tx("Last 24 hours", "Dernières 24 heures"),
      chart(tx("Processor", "Processeur"), hist.map((p) => [p.t, p.cpu == null ? NaN : p.cpu * 100]), s.fetched_at),
      chart(tx("Memory", "Mémoire"), hist.map((p) => [p.t, p.maxmem && p.mem != null ? (p.mem * 100) / p.maxmem : NaN]), s.fetched_at, MEM_WARN)),
    h("div", "px-foot", btn(tx("See its machines", "Voir ses machines"), () => A.go("machines", s.key), { icon: "monitor" }), proxmoxLink(s)));
}

function overview(servers) {
  const ok = servers.filter((s) => s.ok), list = guests(ok).filter(({ g }) => !g.template);
  const nodes = ok.flatMap((s) => (s.nodes || []).filter((n) => n.status === "online"));
  const free = nodes.reduce((t, n) => t + n.maxmem - n.mem, 0), tight = nodes.some((n) => pct(n.mem, n.maxmem) >= MEM_WARN);
  const alerts = servers.reduce((t, s) => t + (s.ok ? points(s).length : 1), 0);
  const blind = ok.some((s) => denied(s, /not-backed-up/)), safe = list.filter(({ s, g }) => isPlanned(s, g.vmid)).length;
  const stat = (label, value, note, warn) => h("div", "px-stat" + (warn ? " warn" : ""), small(label), h("b", "", value), small(note));
  const on = list.filter(({ g }) => g.status === "running").length;
  return [
    ok.length ? h("div", "px-stats",
      stat(tx("Running machines", "Machines en marche"), [String(on), h("small", "", " / " + list.length)], count(ok.length, tx("server online", "serveur en ligne"), tx("servers online", "serveurs en ligne"))),
      stat(tx("Free memory", "Mémoire libre"), size(free), tight ? tx("One server is almost full", "Un serveur est presque plein") : tx("Enough", "Suffisante"), tight),
      stat(tx("Automatic backup", "Sauvegarde automatique"), blind ? "–" : [String(safe), h("small", "", " / " + list.length)], blind ? tx("Not readable", "Non lisible") : safe < list.length ? count(list.length - safe, tx("machine not covered", "machine non couverte"), tx("machines not covered", "machines non couvertes")) : tx("All machines", "Toutes les machines"), !blind && safe < list.length),
      stat(tx("Needs attention", "À regarder"), String(alerts), alerts ? tx("Details below", "Détail ci-dessous") : tx("Nothing to report", "Rien à signaler"), alerts > 0)) : "",
    alertsPanel(servers),
    ok.length ? section(ok.length > 1 ? tx("Servers", "Serveurs") : tx("Server", "Serveur"), tx("Current load and last 24 hours", "Charge actuelle et dernières 24 heures"), h("div", "px-cards", ok.flatMap((s) => (s.nodes || []).map((n) => serverCard(s, n))))) : "",
  ];
}

// ---- Machines ------------------------------------------------------------------------------------------------------

function openGuest(s, g) { saved.guest = { server: s.key, vmid: g.vmid }; A.go("machines"); A.root.scrollIntoView({ block: "start" }); }
const T = (g) => ({ vmid: g.vmid });
const powerButtons = (s, g, more) => (g.template ? [] : g.status === "stopped" ? [action(s, "start", T(g), { g, icon: "play", tone: "" })] : g.status === "paused" ? [action(s, "resume", T(g), { g, icon: "play", tone: "" })]
  : [action(s, "shutdown", T(g), { g }), action(s, "reboot", T(g), { g, icon: "refresh-cw" }), more && screenLink(s, g)]).filter(Boolean);
const guestBadge = (s, g) => (g.template ? badge(tx("Template", "Modèle"), "primary") : badge(STATE[g.status] || g.status, stateTone(s, g)));
const createButtons = (s) => upNodes(s).flatMap((node, i, all) => {
  const tail = all.length > 1 ? tx(" on ", " sur ") + node : "";
  return [action(s, "create_vm", { node }, { label: tx("Create a virtual machine", "Créer une machine virtuelle") + tail, icon: "plus", fields: createVm(s, node) }), action(s, "create_ct", { node }, { label: tx("Create a container", "Créer un conteneur") + tail, icon: "plus", fields: createCt(s, node) })];
});

function guestCard(s, g) {
  const on = g.status === "running", name = h("button", "px-card-link", g.name || tx("Unnamed", "Sans nom"));
  name.type = "button";
  name.addEventListener("click", () => openGuest(s, g));
  const box = h("div", "ui-icon-box" + (on ? "" : " ui-neutral"), icon(g.type === "lxc" ? "package" : "monitor"));
  return h("article", "ui-card px-guest",
    h("div", "ui-card-header", box, h("div", "", name, small((KIND[g.type] || g.type) + " " + g.vmid)), guestBadge(s, g)),
    on ? h("div", "px-meters", meter(tx("Processor", "Processeur"), (g.cpu || 0) * 100, 100, count(g.maxcpu, tx("core", "cœur"), tx("cores", "cœurs"))), meter(tx("Memory", "Mémoire"), g.mem, g.maxmem, size(g.mem) + tx(" of ", " sur ") + size(g.maxmem)))
      : small(count(g.maxcpu, tx("core", "cœur"), tx("cores", "cœurs")) + " · " + size(g.maxmem) + tx(" of memory", " de mémoire") + (!g.template && mustRun(s, g) ? tx(" · should start with the server", " · devrait démarrer avec le serveur") : "")),
    h("div", "ui-small", tx("Last backup: ", "Dernière sauvegarde : "), backupText(s, g.vmid)),
    h("div", "px-acts", powerButtons(s, g, true), btn(tx("Manage", "Gérer"), () => openGuest(s, g), { icon: "settings", tone: "secondary" })));
}

function machines(servers) {
  const f = saved.guest, s0 = f && servers.find((s) => s.key === f.server), g0 = s0 && (s0.guests || []).find((g) => g.vmid === f.vmid);
  if (g0) return guestSheet(s0, g0);
  return servers.map((s) => {
    const list = [...(s.guests || [])].sort((a, b) => (a.template || 0) - (b.template || 0) || (b.status === "running") - (a.status === "running") || String(a.name).localeCompare(b.name));
    return section(s.label, list.filter((g) => g.status === "running").length + tx(" running of ", " en marche sur ") + list.length, lockNote(s),
      list.length ? h("div", "px-cards", list.map((g) => guestCard(s, g))) : h("p", "ui-muted", tx("No machine on this server.", "Aucune machine sur ce serveur.")), h("div", "px-acts", createButtons(s)));
  });
}

function guestSheet(s, g0) {
  const back = h("button", "px-back", h("i"), tx("All machines", "Toutes les machines"));
  back.type = "button";
  back.addEventListener("click", () => { saved.guest = null; A.draw(); });
  const box = h("div", "px-view");
  const key = "guest-" + s.key + g0.vmid;
  const draw = (d) => { if (d) saved.files[key] = d; box.replaceChildren(...sheetBody(s, { ...g0, ...(d ? { status: d.status, name: d.name } : {}) }, d)); };
  draw(saved.files[key]);
  // The reading may be 5 minutes old: the sheet asks the server for the real state.
  if (!saved.files[key]) api("guest" + qs({ server: s.key, vmid: g0.vmid })).then((d) => { if (A.alive) draw(d); }, (e) => box.prepend(callout("error", tx("Could not read the machine: ", "Lecture de la machine impossible : ") + errText(e))));
  return [back, box];
}

function sheetBody(s, g, d) {
  const on = g.status === "running", off = g.status === "stopped", t = T(g), c = (d && d.config) || (s.configs || {})[g.vmid] || {};
  const L = (aid, title, text, opts = {}) => line(s, aid, t, title, text, { g, ...opts });
  const nets = Object.entries(c).filter(([k]) => /^net\d+$/.test(k)).map(([, v]) => parts(v).bridge).filter(Boolean);
  const many = (s.nodes || []).length > 1;
  const group = (title, note, ...lines) => { const kids = lines.flat().filter(Boolean); return kids.length ? section(title, note, panel(kids)) : ""; };
  const hero = h("section", "ui-card px-hero",
    h("div", "ui-card-header", h("div", "ui-icon-box" + (on ? "" : " ui-neutral"), icon(g.type === "lxc" ? "package" : "monitor")),
      h("div", "", h("div", "px-title", g.name || tx("Unnamed", "Sans nom")), small((KIND[g.type] || g.type) + " " + g.vmid + tx(" · server ", " · serveur ") + s.label + (many ? tx(" · node ", " · nœud ") + g.node : ""))), guestBadge(s, g)),
    d && d.lock ? callout("warning", tx("An operation is in progress on this machine (", "Une opération est en cours sur cette machine (") + d.lock + ").") : "",
    on ? h("div", "px-meters", meter(tx("Processor", "Processeur"), (g.cpu || 0) * 100, 100, count(g.maxcpu, tx("core", "cœur"), tx("cores", "cœurs"))), meter(tx("Memory", "Mémoire"), g.mem, g.maxmem, size(g.mem) + tx(" of ", " sur ") + size(g.maxmem))) : "",
    facts([[tx("Running for", "En marche depuis"), on && g.uptime && duration(g.uptime)], [tx("Processor", "Processeur"), !on && count(g.maxcpu, tx("core", "cœur"), tx("cores", "cœurs"))], [tx("Memory", "Mémoire"), !on && size(g.maxmem)], [tx("Network", "Réseau"), nets.join(", ")],
      [tx("Starts with the server", "Démarre avec le serveur"), Object.keys(c).length ? (String(c.onboot) === "1" ? tx("Yes", "Oui") : tx("No", "Non")) : ""], [tx("Automatic backup", "Sauvegarde automatique"), plannedBadge(s, g.vmid)], [tx("Last backup", "Dernière sauvegarde"), backupText(s, g.vmid)], [tx("Tags", "Étiquettes"), String(c.tags || "").replaceAll(";", ", ")]].filter((f) => f[1])),
    h("div", "px-acts", powerButtons(s, g, false), on && screenLink(s, g), action(s, "config", t, { g, label: tx("Edit", "Modifier"), icon: "settings", tone: "secondary", fields: async () => configFields(g, await api("guest" + qs({ server: s.key, vmid: g.vmid }))) })),
    on && small((g.type === "lxc" ? tx("The terminal", "Le terminal") : tx("The screen", "L'écran")) + tx(" opens in the Proxmox interface. Sign in there first, in this browser.", " s'ouvre dans l'interface Proxmox. S'y connecter d'abord dans ce navigateur.")));

  const snaps = d ? d.snapshots : snapshots(s, g.vmid), disks = (d && d.disks) || [];
  const snapLine = (x) => h("div", "px-line wide", h("div", "", h("b", "", x.name), small([x.snaptime && date(x.snaptime) + ", " + ago(x.snaptime), x.description, x.vmstate && tx("with memory", "avec la mémoire")].filter(Boolean).join(" · "))),
    h("div", "px-acts", action(s, "rollback", t, { g, label: tx("Return to this state", "Revenir à cet état"), params: { snapname: x.name } }), action(s, "snapshot_delete", t, { g, label: tx("Delete", "Supprimer"), params: { snapname: x.name } })));
  const addDisk = async () => [{ name: "size", label: tx("Size", "Taille"), type: "number", min: 1, step: 1, value: 10, unit: tx("GB", "Go"), required: true }, storeField(await options(s, g.node, "place"), g.type === "lxc" ? "rootdir" : "images"),
    g.type === "lxc" && { name: "mount", label: tx("Folder in the container", "Dossier dans le conteneur"), placeholder: "/mnt/donnees", required: true }].filter(Boolean);
  const diskLine = (x) => h("div", "px-line wide", h("div", "", h("b", "", x.id === "rootfs" ? tx("Main disk", "Disque principal") : tx("Disk ", "Disque ") + x.id), small([x.size ? size(x.size) : "", tx("on ", "sur ") + x.storage, x.mount].filter(Boolean).join(" · "))),
    h("div", "px-acts", action(s, "disk_resize", t, { g, label: tx("Grow", "Agrandir"), tone: "outline", note: tx("disk ", "disque ") + x.id, params: { disk: x.id }, fields: [{ name: "add", label: tx("Size to add", "Taille à ajouter"), type: "number", min: 1, step: 1, value: 10, unit: tx("GB", "Go"), required: true, hint: tx("A disk that has grown cannot shrink again.", "Un disque agrandi ne peut plus être réduit.") }] }),
      action(s, "disk_move", t, { g, label: tx("Move", "Déplacer"), params: { disk: x.id }, fields: async () => {
        const f = storeField(await options(s, g.node, "place"), g.type === "lxc" ? "rootdir" : "images", tx("New storage", "Nouveau stockage"));
        f.options = f.options.filter(([v]) => v !== x.storage);
        if (!f.options.length) throw new Error(tx("No other storage on this server can take this disk.", "Aucun autre stockage de ce serveur ne peut recevoir ce disque."));
        return [f];
      } })));
  const cd = d && d.cdrom && d.cdrom !== "none" ? fileName(d.cdrom) : "";

  return [hero, lockNote(s), h("div", "px-split",
    section(tx("Snapshots", "Instantanés"), tx("A picture of the machine, to go back in time. It does not replace a backup.", "Une photo de la machine, pour revenir en arrière. Ne remplace pas une sauvegarde."), panel(
      L("snapshot", tx("Take a snapshot", "Prendre un instantané"), tx("Useful just before an update or a change of settings.", "Utile juste avant une mise à jour ou un réglage."), { label: tx("Take", "Prendre"), fields: snapFields(g) }), snaps.map(snapLine))),
    section(tx("Backups", "Sauvegardes"), tx("A complete copy, stored in one file.", "Une copie complète, rangée dans un fichier."), panel(L("backup", tx("Back up now", "Sauvegarder maintenant"), tx("Copies the whole machine to the chosen storage.", "Copie toute la machine sur le stockage choisi."), { label: tx("Back up", "Sauvegarder"), icon: "database-backup", fields: backupFields(s, g.node) })),
      later("backup-" + s.key + g.node + g.vmid, () => options(s, g.node, "backup"), (r) => backupTable(r.items.filter((i) => String(i.vmid) === String(g.vmid)).map((x) => ({ s, x })), r.refused))),
    disks.length || g.type === "qemu" ? section(tx("Disks", "Disques"), "", panel(disks.map(diskLine), L("disk_add", tx("Add a disk", "Ajouter un disque"), tx("An empty disk, to set up afterwards in the system.", "Un disque vide, à préparer ensuite dans le système."), { label: tx("Add", "Ajouter"), icon: "plus", fields: addDisk }),
      g.type === "qemu" && L("cdrom", tx("Virtual disc drive", "Lecteur de disque virtuel"), cd ? tx("Contains ", "Contient ") + cd + "." : tx("Empty.", "Vide."), { label: tx("Change", "Changer"), fields: async () => [{ name: "volid", label: tx("Image to insert", "Image à insérer"), type: "select", value: (d && d.cdrom) || "", options: [["", tx("None: empty the drive", "Aucune : vider le lecteur")], ...(await options(s, g.node, "iso")).items.map((i) => [i.volid, fileName(i.volid)])] }], make: (v) => ({ volid: v.volid || null }) }))) : "",
    group(tx("Copy and move", "Copier et déplacer"), "", L("clone", tx("Clone", "Cloner"), tx("Creates a second, identical machine.", "Crée une seconde machine identique."), { label: tx("Clone", "Cloner"), fields: cloneFields(s, g) }),
      many && L("migrate", tx("Move to another node", "Déplacer vers un autre nœud"), tx("The machine changes server within the same cluster.", "La machine change de serveur dans le même cluster."), { label: tx("Move", "Déplacer"), fields: [{ name: "target", label: tx("To", "Vers"), type: "select", options: upNodes(s).filter((n) => n !== g.node).map((n) => [n, n]) }] }),
      !g.template && L("template", tx("Convert to template", "Transformer en modèle"), tx("A base for making copies. A converted machine no longer starts.", "Sert de base pour créer des copies. Une machine transformée ne démarre plus."), { label: tx("Convert", "Transformer") })),
    group(tx("Other commands", "Autres commandes"), tx("Use these if the normal shutdown is not enough.", "À utiliser si l'arrêt normal ne suffit pas."),
      on && L("suspend", tx("Pause", "Mettre en pause"), tx("Freezes the machine. Its memory stays in use.", "Fige la machine. Sa mémoire reste occupée."), { label: "Pause" }),
      on && g.type === "qemu" && L("hibernate", tx("Hibernate to disk", "Mettre en veille sur disque"), tx("Saves the state, then frees the server's memory.", "Enregistre l'état puis libère la mémoire du serveur."), { label: tx("Hibernate", "Veille") }),
      !off && L("stop", tx("Force stop", "Forcer l'arrêt"), tx("Like pulling the plug: unsaved data is lost.", "Comme débrancher la prise : les données non enregistrées sont perdues."), { label: tx("Force", "Forcer") }),
      !off && g.type === "qemu" && L("reset", tx("Reset", "Réinitialiser"), tx("Like the reset button of a computer.", "Comme le bouton de redémarrage brutal d'un ordinateur."), { label: tx("Reset", "Réinitialiser") }),
      L("delete", tx("Delete the machine", "Supprimer la machine"), tx("Erases the machine and its disks. Cannot be undone.", "Efface la machine et ses disques. Irréversible."), { label: tx("Delete", "Supprimer"), icon: "trash", fields: [{ name: "purge", label: tx("Also remove it from automatic backups", "La retirer aussi des sauvegardes automatiques"), type: "check", value: true, hint: tx("Existing backup files are kept.", "Les fichiers de sauvegarde déjà faits sont gardés.") }] }))),
  Object.keys(c).length ? panel(fold("conf-" + s.key + g.vmid, tx("Full configuration", "Configuration complète"), Object.keys(c).length + tx(" settings, read-only", " réglages, en lecture"), table([tx("Setting", "Réglage"), tx("Value", "Valeur")], Object.entries(c).sort(([a], [b]) => a.localeCompare(b)).map(([k, v]) => [k, String(v)])))) : ""].filter(Boolean);
}
// ---- Backups -------------------------------------------------------------------------------------------------------

function restoreMenu(s, x) {
  const g = (s.guests || []).find((v) => String(v.vmid) === String(x.vmid)), node = { node: x.node };
  const m = modal(tx("Restore a backup", "Restaurer une sauvegarde"), s, tx("backup from ", "sauvegarde du ") + date(x.ctime));
  m.show(panel(
    line(s, "restore_new", node, tx("Create a new machine", "Créer une nouvelle machine"), tx("The current machine is not touched. The safest choice.", "La machine actuelle n'est pas touchée. Le choix le plus sûr."), { label: tx("Create", "Créer"), fields: async () => {
      const place = await options(s, x.node, "place");
      return [storeField(place, x.kind === "lxc" ? "rootdir" : "images", tx("Where to store its disks", "Où ranger ses disques")), { name: "vmid", label: tx("Machine number", "Numéro de la machine"), type: "number", min: 100, step: 1, value: place.nextid, required: true }];
    }, make: (v) => ({ ...v, volid: x.volid }) }),
    g ? line(s, "restore", T(g), tx("Replace ", "Remplacer ") + (g.name || g.vmid), tx("Everything changed since the backup is lost.", "Tout ce qui a changé depuis la sauvegarde est perdu."), { g, label: tx("Replace", "Remplacer"), params: { volid: x.volid } })
      : h("div", "px-line", h("div", "", h("b", "", tx("Replace machine ", "Remplacer la machine ") + x.vmid), small(tx("This machine no longer exists: create a new one.", "Cette machine n'existe plus : en créer une nouvelle.")))),
  ), [btn(tx("Cancel", "Annuler"), m.close, { tone: "secondary", sm: false })]);
}
function backupMenu(s, x) {
  const m = modal(tx("Backup from ", "Sauvegarde du ") + date(x.ctime), s, guestName(s, x.vmid) || "machine " + x.vmid);
  m.show(panel(
    line(s, "backup_protect", { node: x.node }, x.protected ? tx("Stop protecting", "Ne plus protéger") : tx("Protect", "Protéger"), x.protected ? tx("It can be deleted again.", "Elle pourra de nouveau être supprimée.") : tx("Prevents any deletion, even an automatic one.", "Empêche toute suppression, même automatique."),
      { label: x.protected ? tx("Unprotect", "Déprotéger") : tx("Protect", "Protéger"), params: { volid: x.volid, protected: !x.protected } }),
    line(s, "backup_delete", { node: x.node }, tx("Delete", "Supprimer"), tx("Erases this file. Cannot be undone.", "Efface ce fichier. Irréversible."), { label: tx("Delete", "Supprimer"), icon: "trash", params: { volid: x.volid } })),
  [btn(tx("Close", "Fermer"), m.close, { tone: "secondary", sm: false })]);
}

function backupTable(items, refused = [], full) {
  const act = ({ s, x }) => h("div", "px-acts", btn(tx("Restore", "Restaurer"), () => restoreMenu(s, x), { off: !s.control, title: tx("Restore the backup from ", "Restaurer la sauvegarde du ") + date(x.ctime) }),
    btn(tx("More", "Plus"), () => backupMenu(s, x), { tone: "ghost", off: !s.control, title: tx("Protect or delete the backup from ", "Protéger ou supprimer la sauvegarde du ") + date(x.ctime) }));
  const cols = [full && ["Machine", ({ s, x }) => h("div", "", guestName(s, x.vmid) || "Machine " + x.vmid, small(s.label))],
    ["Date", ({ x }) => h("div", "", when(x.ctime), small([ago(x.ctime), x.notes].filter(Boolean).join(" · ")))],
    [tx("Size", "Taille"), ({ x }) => h("div", "px-nowrap", size(x.size), !!x.protected && small(tx("protected", "protégée")))], ["Actions", act]].filter(Boolean);
  return [refused.length ? callout("warning", tx("Storage not readable: ", "Stockage non lisible : ") + refused.join(" ; ")) : "", items.length || !refused.length ? tablePanel(cols.map((c) => c[0]), items.map((i) => cols.map((c) => c[1](i))), tx("No backup file.", "Aucun fichier de sauvegarde.")) : ""].flat().filter(Boolean);
}

function backups(servers) {
  const jobs = servers.flatMap((s) => ((s.backups || {}).job_list || []).map((j) => ({ s, j })));
  const snaps = guests(servers).flatMap(({ s, g }) => snapshots(s, g.vmid).map((x) => ({ s, g, x })));
  const who = (s, j) => { const ids = jobIds(j); return ids === "all" ? tx("All machines", "Toutes les machines") : ids.map((i) => guestName(s, i) || i).join(", ") || (j.pool ? tx("Group ", "Groupe ") + j.pool : ""); };
  return [...servers.map(lockNote),
    section(tx("Machine protection", "Protection des machines"), "", tablePanel(["Machine", tx("Automatic", "Automatique"), tx("Last successful", "Dernière réussie"), "Action"], guests(servers).filter(({ g }) => !g.template).map(({ s, g }) => {
      const t = lastBackup(s, g.vmid);
      return [h("div", "", g.name || g.vmid, small(s.label)), plannedBadge(s, g.vmid), t ? h("div", "", when(t), small(ago(t))) : backupText(s, g.vmid),
        h("div", "px-acts", action(s, "backup", T(g), { g, label: tx("Back up", "Sauvegarder"), icon: "database-backup", fields: backupFields(s, g.node) }))];
    }), tx("No readable machine.", "Aucune machine lisible.")), small(tx("“None recently”: nothing in the readable files nor in the server's last 50 tasks. An older one may exist.", "« Aucune récente » : rien dans les fichiers lisibles ni dans les 50 dernières tâches du serveur. Une plus ancienne peut exister."))),
    section(tx("Automatic backups", "Sauvegardes automatiques"), tx("Proxmox runs them on its own, even when Harness is off", "Proxmox les lance seul, même si Harness est éteint"),
      jobs.length ? panel(jobs.map(({ s, j }) => {
        const t = { id: j.id }, on = String(j.enabled ?? 1) !== "0";
        return h("div", "px-line wide", h("div", "", h("b", "", scheduleText(j.schedule), " ", on ? badge("Active", "success") : badge(tx("Paused", "Suspendue"))), small([s.label, who(s, j), tx("on ", "sur ") + j.storage, j.comment].filter(Boolean).join(" · "))),
          h("div", "px-acts", action(s, "job_run", t, { label: tx("Run", "Lancer"), icon: "play" }), action(s, "job_update", t, { label: tx("Edit", "Modifier"), fields: jobFields(s, j), make: jobMake }),
            action(s, "job_toggle", t, { label: on ? tx("Pause", "Suspendre") : tx("Resume", "Réactiver"), tone: "ghost", params: { enabled: !on } }), action(s, "job_delete", t, { label: tx("Delete", "Supprimer"), tone: "ghost" })));
      })) : h("p", "ui-muted ui-small", servers.some((s) => denied(s, /^\/cluster\/backup$/)) ? tx("Proxmox refused this request.", "Proxmox a refusé cette lecture.") : tx("No automatic backup. Without one, a disk failure would lose the machines.", "Aucune sauvegarde automatique. Sans elle, une panne de disque ferait perdre les machines.")),
      h("div", "px-acts", servers.map((s) => action(s, "job_create", {}, { label: tx("Schedule", "Planifier") + (servers.length > 1 ? tx(" on ", " sur ") + s.label : tx(" a backup", " une sauvegarde")), icon: "plus", fields: jobFields(s), make: jobMake })))),
    section(tx("Backup files", "Fichiers de sauvegarde"), "", servers.flatMap((s) => upNodes(s).map((node, i, all) => [servers.length + all.length > 2 && h("b", "", s.label + (all.length > 1 ? " · " + node : "")),
      later("backups-" + s.key + node, () => options(s, node, "backup"), (r) => backupTable(r.items.map((x) => ({ s, x })), r.refused, true))]))),
    section(tx("Snapshots", "Instantanés"), tx("A picture of a machine at one moment; it does not replace a backup", "Une photo d'une machine à un moment donné ; ne remplace pas une sauvegarde"), tablePanel(["Machine", tx("Name", "Nom"), "Date", "Action"],
      snaps.map(({ s, g, x }) => [h("div", "", g.name || g.vmid, small(s.label)), h("div", "", x.name, small(x.description || "")), when(x.snaptime), h("div", "px-acts", btn(tx("Manage", "Gérer"), () => openGuest(s, g)))]), tx("No snapshot.", "Aucun instantané."))),
  ];
}

// ---- Storage -------------------------------------------------------------------------------------------------------

let USES;
onLang(() => { USES = { images: tx("machine disks", "disques des machines"), rootdir: tx("container disks", "disques des conteneurs"), backup: tx("backups", "sauvegardes"), iso: tx("installation images", "images d'installation"), vztmpl: tx("container templates", "modèles de conteneur") }; });
function storage(servers) {
  const stores = servers.flatMap((s) => (s.storages || []).map((x) => ({ s, x })));
  const disks = eachNode(servers, "disks"), thin = eachNode(servers, "lvmthin"), zfs = eachNode(servers, "zfs");
  const isoFields = (s, node) => async () => [
    { name: "url", label: tx("File address", "Adresse du fichier"), type: "url", placeholder: "https://…/image.iso", required: true, hint: tx("The Proxmox server downloads it itself.", "Le serveur Proxmox la télécharge lui-même.") },
    { name: "filename", label: tx("File name (optional)", "Nom du fichier (facultatif)"), placeholder: "debian-13.iso", out: (v, all) => v || (all.url || "").split(/[?#]/)[0].split("/").pop() },
    storeField(await options(s, node, "place"), "iso"),
    { name: "sha256", label: tx("SHA-256 checksum (recommended)", "Empreinte SHA-256 (conseillé)"), hint: tx("Given by the official site: proves the file is intact.", "Donnée par le site officiel : prouve que le fichier est intact."), out: (v) => v || undefined }];
  const tplFields = (s, node) => async () => {
    const [place, t] = await Promise.all([options(s, node, "place"), options(s, node, "templates")]);
    return [{ name: "template", label: tx("System", "Système"), type: "select", options: t.items.map((i) => [i.template, i.title + (i.os ? " (" + i.os + ")" : "")]), value: (t.items.find((i) => /debian-1[2-9].*standard/.test(i.template)) || {}).template }, storeField(place, "vztmpl")];
  };
  return [...servers.map(lockNote),
    section(tx("Storage spaces", "Espaces de stockage"), tx("An orange bar means it is filled to ", "Une barre orange signale un remplissage de ") + DISK_WARN + tx("% or more", " % ou plus"), h("div", "px-cards px-two", stores.map(({ s, x }) => h("article", "ui-card",
      h("div", "ui-card-header", h("div", "ui-icon-box", icon("database")), h("div", "", h("div", "px-title", x.storage), small(s.label + (x.maxdisk ? " · " + size(x.maxdisk - x.disk) + tx(" free", " libres") : ""))),
        x.status && x.status !== "available" ? badge(tx("Unavailable", "Indisponible"), "error") : ""),
      x.maxdisk ? h("div", "px-meters", meter(tx("Used", "Utilisé"), x.disk, x.maxdisk, size(x.disk) + tx(" of ", " sur ") + size(x.maxdisk), DISK_WARN)) : "",
      x.content ? small(tx("Contains: ", "Contient : ") + String(x.content).split(",").map((k) => USES[k]).filter(Boolean).join(", ")) : "")))),
    section(tx("Images and templates", "Images et modèles"), tx("To install new machines", "Pour installer de nouvelles machines"), servers.flatMap((s) => upNodes(s).map((node, i, all) => h("div", "px-stack",
      servers.length + all.length > 2 && h("b", "", s.label + (all.length > 1 ? " · " + node : "")),
      later("files-" + s.key + node, async () => { const [a, b] = await Promise.all([options(s, node, "iso"), options(s, node, "vztmpl")]); return { items: [...a.items.map((x) => ({ ...x, what: tx("Installation image", "Image d'installation") })), ...b.items.map((x) => ({ ...x, what: tx("Container template", "Modèle de conteneur") }))], refused: [...a.refused, ...b.refused] }; },
        (r) => [r.refused.length ? callout("warning", tx("Storage not readable: ", "Stockage non lisible : ") + r.refused.join(" ; ")) : "", tablePanel([tx("File", "Fichier"), "Type", tx("Size", "Taille")], r.items.map((x) => [fileName(x.volid), x.what, size(x.size)]), tx("No image and no template.", "Aucune image ni aucun modèle."))]),
      h("div", "px-acts", action(s, "iso_download", { node }, { label: tx("Download an image", "Télécharger une image"), icon: "download", fields: isoFields(s, node) }), action(s, "template_download", { node }, { label: tx("Download a template", "Télécharger un modèle"), icon: "download", fields: tplFields(s, node) })))))),
    section(tx("Physical disks", "Disques physiques"), tx("State reported by the disk itself (SMART)", "État annoncé par le disque lui-même (SMART)"), tablePanel([tx("Disk", "Disque"), tx("State", "État"), tx("Remaining life", "Durée de vie restante"), tx("Size", "Taille"), tx("Server", "Serveur")], disks.map(({ s, x }) => [
      h("div", "", (x.model || tx("Unknown model", "Modèle inconnu")).replaceAll("_", " "), small((x.type || "").toUpperCase() + " · " + x.devpath)),
      badge(SMART[x.health] || x.health || tx("Unknown", "Inconnu"), /PASSED|OK/.test(x.health) ? "success" : x.health === "FAILED" ? "error" : ""),
      typeof x.wearout === "number" ? x.wearout + tx("%", " %") : tx("Not reported", "Non communiquée"), size(x.size), s.label]), tx("No readable disk.", "Aucun disque lisible."))),
    thin.length ? section(tx("LVM-thin volumes", "Volumes LVM-thin"), tx("The pool that holds the machines' disks", "Réserve où sont rangés les disques des machines"), tablePanel(["Volume", tx("Data", "Données"), tx("Metadata", "Métadonnées"), tx("Server", "Serveur")], thin.map(({ s, x }) => [
      x.vg + "/" + x.lv, size(x.used) + tx(" of ", " sur ") + size(x.lv_size) + " (" + pct(x.used, x.lv_size) + tx("%", " %") + ")", pct(x.metadata_used, x.metadata_size) + tx("%", " %"), s.label]))) : "",
    zfs.length ? section(tx("ZFS volumes", "Volumes ZFS"), "", tablePanel(["Volume", tx("State", "État"), tx("Used", "Utilisé"), tx("Server", "Serveur")], zfs.map(({ s, x }) => [
      x.name, badge(x.health || tx("Unknown", "Inconnu"), x.health === "ONLINE" ? "success" : "warning"), size(x.alloc) + tx(" of ", " sur ") + size(x.size), s.label]))) : "",
  ];
}

// ---- Activity ------------------------------------------------------------------------------------------------------

let JSTATE;
onLang(() => { JSTATE = { sent: [tx("In progress", "En cours"), "primary"], ok: [tx("Succeeded", "Réussie"), "success"], failed: [tx("Failed", "Échec"), "error"], unknown: [tx("Unknown result", "Résultat inconnu"), "warning"], accepted: [tx("Accepted", "Acceptée"), "primary"] }; });
const byWhom = (u) => (!u ? tx("Unknown author", "Auteur inconnu") : A.data.some((s) => s.control_id === u) ? tx("From this page", "Par cette page") : tx("By ", "Par ") + u.replace(/@.*/, ""));
function activity(servers) {
  const all = eachNode(servers, "tasks").sort((a, b) => b.x.starttime - a.x.starttime);
  const failed = (x) => x.status && x.status !== "OK";
  const kept = all.filter(({ x }) => saved.routine || failed(x) || !ROUTINE.includes(x.type)), shown = saved.all ? kept : kept.slice(0, 12);
  const box = h("input", "ui-check");
  box.type = "checkbox"; box.checked = saved.routine;
  box.addEventListener("change", () => { saved.routine = box.checked; A.draw(); });
  const result = (x) => (!x.status ? badge(tx("In progress", "En cours"), "primary") : x.status === "OK" ? badge(tx("Succeeded", "Réussie"), "success") : ROUTINE.includes(x.type) ? badge(tx("Interrupted", "Interrompue")) : /^WARN/.test(x.status) ? badge(tx("Warning", "Avertissement"), "warning") : badge(tx("Failed", "Échec"), "error"));
  const mine = A.journal.filter((e) => servers.some((s) => s.key === e.server)), few = saved.allMine ? mine : mine.slice(0, 8);
  return [
    section(tx("Actions made from this page", "Actions faites depuis cette page"), tx("Kept in the extension's log", "Gardées dans le journal de l'extension"), tablePanel(["Action", tx("Result", "Résultat"), tx("When", "Quand"), tx("Server", "Serveur")], few.map((e) => {
      const [text, tone] = JSTATE[e.state] || [e.state, ""];
      return [h("div", "", e.title || e.action, e.message && e.message !== "OK" ? small(e.message) : ""), badge(text, tone), when(e.t), e.label];
    }), tx("No action yet.", "Aucune action pour le moment.")), few.length < mine.length && btn(tx("Show all ", "Afficher les ") + mine.length + " actions", () => { saved.allMine = true; A.draw(); })),
    section(tx("Proxmox tasks", "Tâches de Proxmox"), shown.length + tx(" shown of ", " affichées sur ") + all.length + tx(" read", " lues"), h("label", "px-check", box, tx("Also show opened consoles and update checks", "Afficher aussi les consoles ouvertes et les recherches de mises à jour")),
      tablePanel([tx("Task", "Tâche"), tx("Result", "Résultat"), tx("Start", "Début"), tx("Duration", "Durée"), tx("Server", "Serveur"), tx("Details", "Détail")], shown.map(({ s, node, x }) => {
        const name = (TASK[x.type] || x.type) + (x.id ? " · " + (guestName(s, x.id) || (/^\d+$/.test(x.id) ? "machine " + x.id : x.id)) : "");
        return [h("div", "", name, small(failed(x) ? tx("Proxmox answered: ", "Réponse de Proxmox : ") + x.status : byWhom(x.user))), result(x), when(x.starttime), x.endtime ? duration(x.endtime - x.starttime) : "", s.label,
          h("div", "px-acts", x.upid && btn(tx("Read", "Lire"), () => taskLog(s, x, name), { tone: "ghost", title: tx("Read the details of: ", "Lire le détail de : ") + name }), !x.status && x.upid && action(s, "task_stop", { node }, { label: tx("Stop the task", "Interrompre"), params: { upid: x.upid } }))];
      }), tx("No tasks.", "Aucune tâche.")), shown.length < kept.length && btn(tx("Show all ", "Afficher les ") + kept.length + tx(" tasks", " tâches"), () => { saved.all = true; A.draw(); })),
  ];
}

// ---- System --------------------------------------------------------------------------------------------------------

const words = (o, skip = []) => Object.entries(o).filter(([k]) => !skip.includes(k)).map(([k, v]) => k + tx(": ", " : ") + (typeof v === "object" ? JSON.stringify(v) : v)).join(" · ");
// Cutting these would isolate the server: api.py refuses them too.
const VITAL = ["pveproxy", "pvedaemon", "pve-cluster", "corosync", "sshd", "ssh", "pve-firewall", "proxmox-firewall", "networking", "systemd-journald"];
function serviceMenu(s, node, x) {
  const m = modal("Service " + x.name, s, x.desc);
  const L = (what, title, text) => line(s, "service", { node }, title, text, { label: title, params: { service: x.name, do: what } });
  m.show(panel(x.state === "running" ? [L("restart", tx("Restart", "Redémarrer"), tx("Brief interruption of the service.", "Courte coupure du service.")), L("reload", tx("Reload", "Recharger"), tx("Re-reads its settings without interruption, if the service supports it.", "Relit ses réglages sans coupure, si le service sait le faire.")), L("stop", tx("Stop", "Arrêter"), tx("The service stays off until it is started again.", "Le service reste éteint jusqu'à son prochain démarrage."))]
    : L("start", tx("Start", "Démarrer"), tx("Starts the service.", "Met le service en marche."))), [btn(tx("Close", "Fermer"), m.close, { tone: "secondary", sm: false })]);
}
const brokenService = (x) => x.state !== "running" && /^enabled/.test(x["unit-state"] || "");
function system(servers) {
  return servers.flatMap((s) => (s.nodes || []).map((n) => {
    const d = details(s, n.name), st = d.status || {}, cl = s.cluster || {}, id = s.key + n.name;
    const services = d.services || [];
    const up = services.filter((x) => x.state === "running");
    const broken = services.filter(brokenService);
    const why = (x) => (x.state === "running" ? badge(tx("Running", "En marche"), "success") : broken.includes(x) ? badge(tx("Stopped", "Arrêté"), "warning") : badge(x["unit-state"] === "not-found" ? tx("Not installed", "Non installé") : tx("Not used", "Non utilisé")));
    const certs = (s.certificates || {})[n.name] || [];
    const left = (c) => Math.round((c.notafter - Date.now() / 1000) / 86400);
    const soon = certs.length ? Math.min(...certs.map(left)) : 0;
    const net = d.network || [], pci = d.pci || [];
    const members = (cl.status || []).filter((x) => x.type === "node");
    const lan = (members.find((x) => x.name === n.name) || {}).ip;
    const rules = [...(cl.firewall || []), ...(d.firewall || [])];
    const refused = Object.entries(s.unavailable || {}).map(([k, v]) => [k, both(v)]);
    const empty = (list) => (list.length ? "" : tx("none", "aucune"));
    const READS = { srv: /\/services$/, cert: /\/certificates/, net: /\/network$/, pci: /\/pci$/, clu: /^\/cluster\/(status|ha)/, rep: /\/replication$/, fw: /\/firewall/ };
    const item = (key, title, note, content) => (READS[key] && denied(s, READS[key])
      ? fold(key + id, title, tx("not readable", "non lisible"), h("p", "ui-muted ui-small", tx("Proxmox refused this request: see “Refused requests”.", "Proxmox a refusé cette lecture : voir « Lectures refusées ».")))
      : fold(key + id, title, note, content));
    const L = (aid, title, text, opts) => line(s, aid, { node: n.name }, title, text, opts);
    const lines = (list) => table([tx("Details", "Détail")], list.map((x) => [words(x, ["digest"])]));
    if (n.status !== "online") {
      return section(s.label, tx("Node ", "Nœud ") + n.name, h("div", "ui-callout ui-error", ic("triangle-alert"), tx("Server offline: nothing can be read for now.", "Serveur hors ligne : aucun détail lisible pour le moment.")));
    }
    return section(s.label, tx("Node ", "Nœud ") + n.name,
      h("div", "ui-card px-sys", facts([
        [tx("Proxmox version", "Version de Proxmox"), s.version], [tx("Local address", "Adresse locale"), lan],
        [tx("Up for", "Allumé depuis"), duration(n.uptime)], [tx("Processor", "Processeur"), ((st.cpuinfo || {}).model || "").replace(/\((R|TM)\)/g, "").replace(/ CPU @ (\d+)\.(\d+)GHz/, tx(", $1.$2 GHz", ", $1,$2 GHz"))],
        [tx("Linux kernel", "Noyau Linux"), (st["current-kernel"] || {}).release || st.kversion],
        [tx("Load over 1, 5 and 15 min", "Charge sur 1, 5 et 15 min"), st.loadavg && st.loadavg.map((x) => String(x).replace(".", tx(".", ","))).join(" · ")],
        [tx("System disk", "Disque système"), st.rootfs && size(st.rootfs.used) + tx(" of ", " sur ") + size(st.rootfs.total)],
        [tx("Swap", "Mémoire d'échange"), st.swap && st.swap.total ? size(st.swap.used) + tx(" of ", " sur ") + size(st.swap.total) : tx("None", "Aucune")],
      ])),
      lockNote(s),
      panel(L("updates_check", tx("Check for updates", "Rechercher les mises à jour"), tx("Refreshes the list. Installing still has to be done in the server's terminal: Proxmox does not allow it remotely.", "Actualise la liste. L'installation reste à faire dans le terminal du serveur : Proxmox ne la permet pas à distance."), { label: tx("Check", "Rechercher"), icon: "refresh-cw" }),
        L("start_all", tx("Start the automatic machines", "Démarrer les machines automatiques"), tx("Only those set to start with the server.", "Seulement celles réglées pour démarrer avec le serveur."), { label: tx("Start", "Démarrer") }),
        L("stop_all", tx("Shut down all machines on ", "Arrêter toutes les machines de ") + s.label, tx("Clean shutdown, one by one. The server stays on.", "Arrêt propre, une par une. Le serveur reste allumé."), { label: tx("Shut down", "Arrêter") }),
        L("host_reboot", tx("Restart ", "Redémarrer ") + s.label, tx("All its machines are cut off for several minutes.", "Toutes ses machines sont coupées pendant plusieurs minutes."), { label: tx("Restart", "Redémarrer") }),
        L("host_shutdown", tx("Power off ", "Éteindre ") + s.label, tx("Someone will have to press its button to turn it on again.", "Il faudra appuyer sur son bouton pour le rallumer."), { label: tx("Power off", "Éteindre") })),
      panel(
        d.updates ? item("maj", tx("Updates", "Mises à jour"), d.updates.length ? d.updates.length + tx(" pending", " en attente") : tx("up to date", "à jour"),
          d.updates.length ? table([tx("Package", "Paquet"), tx("Installed", "Installée"), tx("Available", "Disponible")], d.updates.map((x) => [x.Package, x.OldVersion || "", x.Version || ""])) : h("p", "ui-muted ui-small", tx("No pending updates.", "Aucune mise à jour en attente.")))
          : item("maj", tx("Updates", "Mises à jour"), tx("not readable", "non lisible"), h("p", "ui-muted ui-small", tx("Proxmox 8 refuses this list to a read-only token.", "Proxmox 8 refuse cette liste à un accès en lecture seule."))),
        item("srv", "Services", broken.length ? broken.length + tx(" to look at", " à regarder") : up.length + tx(" running", " en marche"), table(["Service", tx("State", "État"), tx("Role", "Rôle"), "Action"],
          [...services].sort((a, b) => broken.includes(b) - broken.includes(a) || (b.state === "running") - (a.state === "running")).map((x) => [x.name, why(x), x.desc || "",
            VITAL.includes(x.name) ? small(tx("Vital: protected", "Vital : protégé")) : x["unit-state"] === "not-found" ? "" : btn(tx("Manage", "Gérer"), () => serviceMenu(s, n.name, x), { off: !!blocked(s, "service"), title: tx("Manage the service ", "Gérer le service ") + x.name })]))),
        item("cert", tx("Certificates", "Certificats"), certs.length ? (soon < 0 ? tx("a certificate has expired", "un certificat expiré") : tx("the first one expires in ", "le premier expire dans ") + count(soon, tx("day", "jour"), tx("days", "jours"))) : tx("none", "aucun"), table([tx("Certificate", "Certificat"), tx("Expires on", "Expire le"), tx("Left", "Reste")],
          certs.map((c) => [c.filename, day(c.notafter), left(c) < 0 ? tx("Expired", "Expiré") : count(left(c), tx("day", "jour"), tx("days", "jours"))]))),
        item("net", tx("Network", "Réseau"), count(net.length, "interface", "interfaces"), table(["Interface", "Type", tx("Address", "Adresse"), tx("Gateway", "Passerelle"), tx("State", "État")],
          net.map((x) => [x.iface, NET[x.type] || x.type, x.cidr || x.address || "–", x.gateway || "–", x.active ? badge("Active", "success") : badge("Inactive")]))),
        item("pci", tx("Internal hardware", "Matériel interne"), count(pci.length, tx("component", "composant"), tx("components", "composants")), table([tx("Component", "Composant"), tx("Vendor", "Fabricant"), tx("Slot", "Emplacement")], pci.map((x) => [x.device_name || tx("Unknown", "Inconnu"), x.vendor_name || "", x.id]))),
        item("clu", tx("Cluster and high availability", "Cluster et haute disponibilité"), members.length > 1 ? members.length + tx(" nodes", " nœuds") : tx("single server", "serveur seul"),
          members.length > 1 || (cl.ha || []).length ? lines([...(cl.status || []), ...(cl.ha || [])]) : h("p", "ui-muted ui-small", tx("This server is not part of a cluster: no automatic failover to another server.", "Ce serveur ne fait pas partie d'un cluster : aucune bascule automatique vers un autre serveur."))),
        item("rep", tx("Replication", "Réplication"), empty(d.replication || []) || d.replication.length + tx(" in place", " en place"), (d.replication || []).length ? lines(d.replication) : h("p", "ui-muted ui-small", tx("No automatic copy to another server.", "Aucune copie automatique vers un autre serveur."))),
        item("fw", tx("Proxmox firewall", "Pare-feu de Proxmox"), rules.length ? count(rules.length, tx("rule", "règle"), tx("rules", "règles")) : tx("no rules", "aucune règle"), rules.length ? lines(rules) : h("p", "ui-muted ui-small", tx("No rule is defined in Proxmox.", "Aucune règle n'est définie dans Proxmox."))),
        refused.length ? item("ref", tx("Refused requests", "Lectures refusées"), String(refused.length), table([tx("Path", "Chemin"), tx("Proxmox answer", "Réponse de Proxmox")], refused)) : ""));
  }));
}

function explorer(servers, ctx) {
  const sel = h("select", "ui-select", servers.map((s) => new Option(s.label, s.key)));
  sel.setAttribute("aria-label", tx("Server", "Serveur"));
  sel.hidden = servers.length < 2;
  const input = h("input", "ui-input");
  input.value = "/cluster/status";
  input.setAttribute("aria-label", tx("API path", "Chemin de l'API"));
  input.setAttribute("autocapitalize", "off");
  input.spellcheck = false;
  const out = h("pre", "ui-code", tx("Choose a path, then press Read.", "Choisir un chemin, puis appuyer sur Lire."));
  out.id = "px-out";
  out.tabIndex = 0;
  const go = h("button", "ui-btn", tx("Read", "Lire"));
  go.id = "px-go";
  const form = h("form", "px-explore", sel, input, go);
  const read = async () => {
    out.textContent = tx("Reading…", "Lecture…");
    try {
      const r = await api("explore?server=" + encodeURIComponent(sel.value) + "&path=" + encodeURIComponent(input.value.trim()));
      out.textContent = JSON.stringify(r.data, null, 2);
    } catch (e) {
      out.textContent = tx("Error: ", "Erreur : ") + (e.message || e);
    }
  };
  form.addEventListener("submit", (e) => { e.preventDefault(); read(); });
  const node = (((servers[0] || {}).nodes || [])[0] || {}).name || "pve";
  const examples = [[tx("Server state", "État du serveur"), `/nodes/${node}/status`], [tx("All resources", "Toutes les ressources"), "/cluster/resources"], [tx("Token permissions", "Droits du jeton"), "/access/permissions"],
    [tx("Disks", "Disques"), `/nodes/${node}/disks/list`], [tx("Network", "Réseau"), `/nodes/${node}/network`]];
  return [section(tx("Explorer", "Explorateur"), tx("To go further: the raw Proxmox answer, read-only", "Pour aller plus loin : la réponse brute de Proxmox, en lecture seule"), h("div", "ui-row", examples.map(([label, path]) => {
    const b = h("button", "ui-btn ui-outline ui-sm", label);
    b.type = "button";
    b.addEventListener("click", () => { input.value = path; read(); });
    return b;
  })), form, out)];
}


// ---- Servers -------------------------------------------------------------------------------------------------------

// A token goes from the browser to the Harness vault (Settings -> Keys), without going through the extension.
async function secret(method, name, body) {
  const r = await fetch("/api/secrets/" + name, { method, credentials: "same-origin", headers: { "X-Maxxing": "1", "Content-Type": "application/json" }, body: body && JSON.stringify(body) });
  if (r.ok) return;
  throw new Error(r.status === 409 ? tx("A key with the same name already exists in Keys.", "Une clé du même nom existe déjà dans Keys.")
    : tx("The Harness vault refused the key (code ", "Le coffre de Harness a refusé la clé (code ") + r.status + ").");
}
// Shape checked before anything is stored: a truncated copy and paste is the common case.
function joinToken(v) {
  let [id, value] = [v.token_id.trim(), v.token.trim()];
  if (value.includes("=")) [id, value] = value.split("=").map((x) => x.trim()); // the whole "user@realm!name=secret" was pasted
  if (!/^[^\s@=!]+@[^\s@=!]+![^\s@=!]+$/.test(id)) throw new Error(tx("The token ID looks like this: user@pve!name.", "L'identifiant du jeton a cette forme : utilisateur@pve!nom."));
  if (!/^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(value)) throw new Error(tx("The secret is incomplete. It has 36 characters, with four dashes.", "Le secret est incomplet. Il fait 36 caractères, avec quatre tirets."));
  return id + "=" + value;
}
const saveToken = (s, kind, v, exists) => secret("PUT", s[kind === "control" ? "control_key" : "token_key"],
  { value: joinToken(v), note: "Proxmox " + s.label + (kind === "control" ? tx(": control token", " : jeton de contrôle") : tx(": read token", " : jeton de lecture")), expose: false, create: !exists });

// Small dialog: explanation, fields, submit. go(values, dialog) does the work; an error leaves the input in place.
function ask(title, s, { kids = [], fields = [], label = tx("Save", "Enregistrer"), danger, confirm, step, go }) {
  const m = modal(title, s), f = form([...kids, ...fields, ...(confirm ? [{ name: "confirm", label: tx("To confirm, type “" + confirm + "”", "Pour confirmer, taper « " + confirm + " »"), required: true }] : [])]);
  const err = h("div"), b = h("button", "ui-btn" + (danger ? " ui-danger" : ""), label);
  f.el.id = "px-form"; b.type = "submit"; b.setAttribute("form", "px-form");
  if (confirm) { b.disabled = true; f.el.addEventListener("input", () => { b.disabled = f.raw().confirm !== confirm; }); }
  f.el.onsubmit = async (e) => {
    e.preventDefault();
    if (b.disabled) return;
    b.disabled = true; err.replaceChildren(waiting(tx("Checking…", "Vérification…")));
    try { await go(f.values(), m); } catch (x) { err.replaceChildren(callout("error", errText(x))); err.scrollIntoView({ block: "nearest" }); }
    b.disabled = !!confirm && f.raw().confirm !== confirm;
  };
  m.show([step && stepper(step), f.el, err], [btn(tx("Cancel", "Annuler"), m.close, { tone: "secondary", sm: false }), b]);
  return m;
}
const stepper = (now) => h("ol", "px-stepper", [tx("Address", "Adresse"), tx("Certificate", "Certificat"), tx("Token", "Jeton")].map((t, i) => {
  const li = h("li", i + 1 < now ? "done" : "", h("i", "", i + 1 < now ? ic("check") : String(i + 1)), t);
  if (i + 1 === now) li.setAttribute("aria-current", "step");
  return li;
}));

// Result of a full test, one line per step. A step that was not reached is not shown as a success.
const STEP_ICON = { ok: ["check-circle", "px-ok"], warn: ["triangle-alert", "px-warn-i"], fail: ["triangle-alert", "px-bad"] };
function testList(steps) {
  const names = { address: tx("Address", "Adresse"), certificate: tx("Certificate", "Certificat"), token: tx("Read token", "Jeton de lecture"), rights: tx("Permissions", "Droits"), control: tx("Control token", "Jeton de contrôle") };
  const missing = ["address", "certificate", "token", "rights"].filter((id) => !steps.some((x) => x.id === id));
  return h("ul", "px-test", [...steps.map((x) => {
    const [name, tone] = STEP_ICON[x.state] || STEP_ICON.warn, mark = ic(name);
    mark.classList.add(tone);
    return h("li", "", mark, h("div", "", h("b", "", names[x.id] || x.id), small(x.text)));
  }), ...missing.map((id) => h("li", "off", h("i", "px-dash"), h("div", "", h("b", "", names[id]), small(tx("Not tested", "Non testé")))))]);
}
const runTest = async (s) => (await post("server_test", { server: s.key })).steps;
function testServer(s) {
  const m = modal(tx("Connection test", "Test de connexion"), s);
  const go = async () => {
    m.show(waiting(tx("Testing the address, the certificate and the token…", "Essai de l'adresse, du certificat et du jeton…")));
    let kids;
    try { kids = testList(await runTest(s)); } catch (e) { kids = callout("error", errText(e)); }
    if (m.open) m.show(kids, [btn(tx("Test again", "Tester à nouveau"), go, { tone: "secondary", sm: false }), btn(tx("Close", "Fermer"), m.close, { tone: "", sm: false })]);
    A.reload(s.key);
  };
  go();
}
// End of a change: test for real, then say what works. A failure leaves the form open.
async function finish(m, s, text) {
  const steps = await runTest(s), bad = steps.find((x) => x.state === "fail");
  A.reload(s.key);
  if (bad) throw new Error(bad.text);
  const warn = steps.some((x) => x.state === "warn");
  m.show([callout(warn ? "warning" : "success", text), testList(steps)], [btn(tx("Close", "Fermer"), m.close, { tone: "secondary", sm: false }), btn(tx("See the overview", "Voir la vue d'ensemble"), () => { m.close(); A.go("overview", s.key); }, { tone: "", sm: false })]);
}

const READ_ID = "harness@pve!read", CONTROL_ID = "harness-control@pve!control";
const READ_CMD = "pveum user add harness@pve\npveum acl modify / --users harness@pve --roles PVEAuditor\npveum user token add harness@pve read --privsep 0";
const PRINT_CMD = "openssl x509 -in /etc/pve/local/pve-ssl.pem -noout -fingerprint -sha256";
const CUSTOM_CMD = "openssl x509 -in /etc/pve/local/pveproxy-ssl.pem -noout -fingerprint -sha256";
const controlCmd = (level) => "pveum role add HarnessControl --privs \"" + LEVELS[level][2].join(" ") + "\"\npveum user add harness-control@pve\npveum acl modify / --users harness-control@pve --roles HarnessControl\npveum user token add harness-control@pve control --privsep 0";
const tokenFields = (id) => [
  { name: "token_id", label: tx("Token ID", "Identifiant du jeton"), value: id, required: true, maxLength: 120, hint: tx("Shown by Proxmox as “full-tokenid”.", "Proxmox l'affiche sous le nom « full-tokenid ».") },
  { name: "token", label: tx("Secret", "Secret"), type: "password", required: true, autocomplete: "off", hint: tx("The “value” line. Proxmox shows it only once. It goes straight to Keys, the Harness vault.", "La ligne « value ». Proxmox ne l'affiche qu'une fois. Elle va directement dans Keys, le coffre de Harness.") }];
const shellNote = () => h("p", "ui-small", tx("In Proxmox, select the server in the left column, then “Shell”. Paste:", "Dans Proxmox, choisir le serveur dans la colonne de gauche, puis « Shell ». Coller :"));
const readHelp = (open) => {
  const d = h("details", "", h("summary", "", tx("Create a read-only token (three commands)", "Créer un jeton en lecture seule (trois commandes)")), h("div", "px-stack", shellNote(), copyBox(READ_CMD),
    small(tx("The PVEAuditor role can look at everything and change nothing. In a cluster, run this on one node only.", "Le rôle PVEAuditor peut tout regarder et ne rien changer. Dans un cluster, le faire sur un seul nœud.")),
    small(tx("Already done once? “Already exists” is harmless. For a new secret, first run: pveum user token remove harness@pve read", "Déjà fait une fois ? « Already exists » est sans gravité. Pour un nouveau secret, lancer d'abord : pveum user token remove harness@pve read"))));
  d.open = !!open;
  return d;
};

// What the certificate says, and the choice it leaves. pick() returns the trust to save, or refuses.
function trustBox(r) {
  if (r.trusted) return { kids: [callout("success", tx("Certificate signed by a known authority for this name. It will be checked at every connection.", "Certificat signé par une autorité connue pour ce nom. Il sera vérifié à chaque connexion."))], pick: () => ({ tls: "ca", fingerprint: "" }) };
  const box = h("input", "ui-check");
  box.type = "checkbox";
  return {
    kids: [callout("warning", tx("No known authority vouches for this certificate. This is normal for Proxmox, which signs its own. Compare its fingerprint once: only this certificate will then be accepted.", "Aucune autorité connue ne garantit ce certificat. C'est normal : Proxmox signe le sien. Comparer son empreinte une fois ; seul ce certificat sera ensuite accepté."), r.reason && h("p", "ui-small", capital(r.reason) + ".")),
      h("div", "px-stack", small(tx("Fingerprint shown by the server", "Empreinte présentée par le serveur")), h("pre", "ui-code px-fp", r.fingerprint)),
      h("div", "px-stack", h("p", "ui-small", tx("In the Proxmox shell, this command must give the same result:", "Dans le Shell de Proxmox, cette commande doit donner le même résultat :")), copyBox(PRINT_CMD),
        h("details", "", h("summary", "", tx("The result is different?", "Le résultat est différent ?")), h("div", "px-stack", h("p", "ui-small", tx("If you installed your own certificate, use this command instead. If the result still differs, stop: another device may be answering.", "Si un certificat personnel est installé, utiliser plutôt cette commande. Si le résultat diffère encore, arrêter : un autre appareil répond peut-être.")), copyBox(CUSTOM_CMD)))),
      h("label", "px-check", box, tx("I compared them: the fingerprint is identical", "J'ai comparé : l'empreinte est identique"))],
    pick: () => {
      if (!box.checked) throw new Error(tx("Compare the fingerprint first, then tick the box.", "Comparer d'abord l'empreinte, puis cocher la case."));
      return { tls: "pin", fingerprint: r.fingerprint };
    },
  };
}
const addressFields = (v = {}) => [
  { name: "label", label: tx("Display name", "Nom affiché"), value: v.label, placeholder: tx("example: Home lab", "exemple : Bureau"), maxLength: 40, required: true },
  { name: "host", label: tx("Address", "Adresse"), value: v.host, placeholder: "192.0.2.20", required: true, maxLength: 253, hint: tx("IP address or name of the server. For a cluster, one node is enough.", "Adresse IP ou nom du serveur. Pour un cluster, un seul nœud suffit.") },
  { name: "port", label: "Port", type: "number", min: 1, max: 65535, step: 1, value: v.port || 8006, required: true }];

function addServer() {
  const address = () => ask(tx("Add a server", "Ajouter un serveur"), null, { step: 1, label: tx("Continue", "Continuer"), fields: addressFields(),
    go: async (x) => certificate({ ...x, ...(await post("probe", { host: x.host, port: x.port })) }) });
  const certificate = (v) => {
    const trust = trustBox(v);
    ask(tx("Check that this is the right server", "Vérifier que c'est le bon serveur"), null, { step: 2, label: tx("Continue", "Continuer"), kids: [h("p", "", h("b", "", v.label), " · " + v.host + ":" + v.port), ...trust.kids], go: async () => token({ ...v, ...trust.pick() }) });
  };
  const token = (v) => {
    let made = null, stored = false;
    ask(tx("Give read access", "Donner l'accès en lecture"), null, { step: 3, label: tx("Add and test", "Ajouter et tester"), kids: [readHelp(true)], fields: tokenFields(READ_ID),
      go: async (x, m) => {
        joinToken(x);
        made ||= await post("server_add", { label: v.label, host: v.host, port: v.port, tls: v.tls, fingerprint: v.fingerprint });
        const s = { ...made, key: made.id, label: v.label, host: v.host };
        await saveToken(s, "read", x, stored);
        if (!stored) m.foot.prepend(btn(tx("Remove this server", "Retirer ce serveur"), () => removeServer({ ...s, token: true }), { tone: "ghost", sm: false }));
        stored = true;
        saved.server = "";
        await finish(m, s, v.label + tx(" is added, in read-only mode.", " est ajouté, en lecture seule."));
      } });
  };
  address();
}

function editServer(s) {
  ask(tx("Edit the server", "Modifier le serveur"), s, { fields: addressFields(s), kids: s.control ? [small(tx("If the address or the port changes, the server goes back to read-only.", "Si l'adresse ou le port change, le serveur repasse en lecture seule."))] : [],
    go: async (x, m) => {
      if (x.host.toLowerCase() === s.host.toLowerCase() && x.port === s.port) { await post("server_edit", { server: s.key, ...x }); m.close(); A.load(); return; }
      const v = { ...x, ...(await post("probe", { host: x.host, port: x.port })) }, trust = trustBox(v);
      ask(tx("Check the new address", "Vérifier la nouvelle adresse"), s, { kids: [h("p", "", v.host + ":" + v.port), ...trust.kids,
          s.token && h("p", "ui-small", tx("Unless this server shows the same certificate, its tokens are erased from Keys and asked again: they are never sent to another machine.", "Sauf si ce serveur présente le même certificat, ses jetons sont effacés de Keys et redemandés : ils ne partent jamais vers une autre machine."))].filter(Boolean),
        go: async (_, d) => {
          const r = await post("server_edit", { server: s.key, label: v.label, host: v.host, port: v.port, ...trust.pick() });
          const moved = { ...s, label: v.label, host: v.host, port: v.port };
          delete A.rights[s.key];
          if (!r.new_keys) return finish(d, moved, tx("The new address works.", "La nouvelle adresse fonctionne."));
          for (const [has, key] of [[s.token, s.token_key], [s.control_token, s.control_key]]) if (has) await secret("DELETE", key).catch(() => {});
          d.close(); A.load();
          readToken({ ...moved, token: false, control_token: false, token_key: r.token_key, control_key: r.control_key });
        } });
    } });
}

function readToken(s) {
  ask(s.token ? tx("Replace the read token", "Remplacer le jeton de lecture") : tx("Add the read token", "Ajouter le jeton de lecture"), s, { kids: [readHelp(!s.token)], fields: tokenFields(s.token_id || READ_ID),
    go: async (v, m) => { await saveToken(s, "read", v, s.token); s = { ...s, token: true }; await finish(m, s, tx("The token works.", "Le jeton fonctionne.")); } });
}

function controlToken(s) {
  const box = h("div", "px-stack");
  const draw = (level) => box.replaceChildren(...[h("details", "", h("summary", "", tx("See the " + LEVELS[level][2].length + " permissions requested", "Voir les " + LEVELS[level][2].length + " droits demandés")), h("p", "ui-small", LEVELS[level][2].join(", "))),
    level === "full" && callout("warning", tx("Sys.Modify can change many settings of the Proxmox server. Keep it for a server you alone are responsible for.", "Sys.Modify permet de changer beaucoup de réglages du serveur Proxmox. À réserver à un serveur dont on est seul responsable.")),
    shellNote(), copyBox(controlCmd(level)),
    small(tx("Already done once? Replace “role add” with “role modify” to change the permissions. For a new secret, first run: pveum user token remove harness-control@pve control", "Déjà fait une fois ? Remplacer « role add » par « role modify » pour changer les droits. Pour un nouveau secret, lancer d'abord : pveum user token remove harness-control@pve control"))].filter(Boolean));
  draw("essential");
  const m = ask(s.control_token ? tx("Replace the control token", "Remplacer le jeton de contrôle") : tx("Add the control token", "Ajouter le jeton de contrôle"), s, {
    kids: [h("p", "ui-small", tx("Optional. A second token, kept apart from the read token, lets this page act on your machines.", "Facultatif. Un second jeton, séparé du jeton de lecture, permet à cette page d'agir sur les machines."))],
    fields: [{ name: "level", local: true, label: tx("Permissions", "Étendue des droits"), type: "choice", value: "essential", options: Object.entries(LEVELS).map(([k, [t, note]]) => [k, t, note]) }, box, ...tokenFields(s.control_token ? s.control_id : CONTROL_ID)],
    go: async (v, d) => {
      await saveToken(s, "control", v, s.control_token);
      s = { ...s, control_token: true };
      delete A.rights[s.key];
      const bad = (await runTest(s)).find((x) => x.state === "fail");
      A.load();
      if (bad) throw new Error(bad.text);
      d.close();
      if (!s.control) controlOn(s);
    } });
  m.el.addEventListener("change", (e) => { if (e.target.type === "radio") draw(e.target.value); });
}

function controlOn(s) {
  const line = (text) => h("li", "", ic("arrow-right"), h("span", "", text));
  ask(tx("Turn on control", "Activer le contrôle"), s, { label: tx("Turn on", "Activer"), confirm: s.label, kids: [h("ul", "px-effects",
    line(tx("The buttons of this page will be able to act on this server.", "Les boutons de la page pourront agir sur ce serveur.")),
    line(tx("Each action first shows its consequences, and the most serious ones ask you to type a name.", "Chaque action montre d'abord ses conséquences, et les plus graves demandent de taper un nom.")),
    line(tx("Everything is recorded in the Activity tab.", "Tout est noté dans l'onglet Activité.")))],
  go: async (v, m) => { await post("server_control", { server: s.key, on: true, confirm: v.confirm }); delete A.rights[s.key]; m.close(); A.load(); } });
}

function checkCertificate(s) {
  const m = modal(tx("Check the certificate", "Vérifier le certificat"), s), close = () => [btn(tx("Close", "Fermer"), m.close, { tone: "", sm: false })];
  m.show(waiting(tx("Reading the certificate…", "Lecture du certificat…")));
  post("probe", { host: s.host, port: s.port }).then((r) => {
    if (!m.open) return;
    if (s.tls === "ca" ? r.trusted : r.fingerprint === s.fingerprint) { m.show(callout("success", s.tls === "ca" ? tx("The certificate is valid, signed by a known authority.", "Le certificat est valide, signé par une autorité connue.") : tx("The certificate is the one you accepted.", "Le certificat est bien celui qui a été accepté.")), close()); return; }
    const trust = trustBox(r);
    ask(tx("The certificate has changed", "Le certificat a changé"), s, { label: tx("Accept the new one", "Accepter le nouveau"), danger: true, confirm: s.label,
      kids: [callout("warning", tx("Normal after a renewal. Otherwise, another device may be answering in place of the server. The server goes back to read-only.", "Normal après un renouvellement. Sinon, un autre appareil répond peut-être à la place du serveur. Le serveur repasse en lecture seule.")),
        ...(s.fingerprint ? [h("div", "px-stack", small(tx("Accepted before", "Accepté auparavant")), h("pre", "ui-code px-fp", s.fingerprint))] : []), ...trust.kids],
      go: async (v, d) => { await post("server_trust", { server: s.key, confirm: v.confirm, ...trust.pick() }); await finish(d, s, tx("New certificate accepted.", "Nouveau certificat accepté.")); } });
  }, (e) => m.show(callout("error", errText(e)), close()));
}

function removeServer(s) {
  ask(tx("Remove this server from the page", "Retirer ce serveur de la page"), s, { label: tx("Remove", "Retirer"), danger: true, confirm: s.label, kids: [h("p", "ui-small", tx("The Proxmox server and its machines are not touched. Only this page forgets it.", "Le serveur Proxmox et ses machines ne sont pas touchés. Seule cette page l'oublie.")), h("p", "ui-small", tx("Its tokens stay valid on Proxmox. To cancel them, delete their accounts there: pveum user delete harness@pve (and harness-control@pve).", "Ses jetons restent valides sur Proxmox. Pour les annuler, y supprimer leurs comptes : pveum user delete harness@pve (et harness-control@pve)."))],
    fields: [{ name: "keys", label: tx("Also erase its tokens from Keys", "Effacer aussi ses jetons de Keys"), type: "check", value: true }],
    go: async (v, m) => {
      await post("server_remove", { server: s.key, confirm: v.confirm });
      if (v.keys) for (const [has, key] of [[s.token, s.token_key], [s.control_token, s.control_key]]) if (has) await secret("DELETE", key);
      saved.server = ""; m.close(); A.load();
    } });
}

// First start, no server yet: what is needed, in order.
function welcome() {
  const step = (n, title, ...kids) => h("li", "", h("i", "", String(n)), h("div", "", h("b", "", title), ...kids));
  const list = h("ol", "px-welcome-steps",
    step(1, tx("Create a read-only token", "Créer un jeton en lecture seule"), shellNote(), copyBox(READ_CMD), small(tx("Keep the window open: Proxmox shows the secret only once.", "Garder la fenêtre ouverte : Proxmox n'affiche le secret qu'une fois."))),
    step(2, tx("Add your server", "Ajouter le serveur"), small(tx("Its address, its certificate, then the token. The connection is tested before you leave.", "Son adresse, son certificat, puis le jeton. La connexion est essayée avant la fin."))),
    step(3, tx("Allow actions, if you want", "Autoriser les actions, si besoin"), small(tx("Start, stop, back up, create… A second token is needed. Without it, this page only looks.", "Démarrer, arrêter, sauvegarder, créer… Il faut un second jeton. Sans lui, la page ne fait que regarder."))));
  return [h("div", "px-welcome", h("div", "px-welcome-head", h("div", "ui-icon-box", icon("server")), h("h2", "", tx("Connect your first Proxmox server", "Connecter un premier serveur Proxmox")),
    h("p", "", tx("See your machines, storage and backups in one place. A single node, a cluster, or several servers.", "Machines, stockage et sauvegardes au même endroit. Un nœud seul, un cluster, ou plusieurs serveurs.")),
    btn(tx("Add a server", "Ajouter un serveur"), addServer, { icon: "plus", tone: "", sm: false })), list)];
}

function serversView(servers) {
  const row = (title, text, ...kids) => h("div", "px-line", h("div", "", h("b", "", title), small(text)), h("div", "px-acts", kids));
  const state = (has, id) => (has ? tx("Stored in Keys", "Enregistré dans Keys") + " · " + id : tx("Missing", "Absent"));
  const readOnly = async (s) => { try { await post("server_control", { server: s.key, on: false }); A.load(); } catch (e) { modal(tx("Read-only", "Lecture seule"), s).show(callout("error", errText(e))); } };
  const card = (s) => h("article", "ui-card px-srv",
    h("div", "ui-card-header", h("div", "ui-icon-box" + (s.ok ? "" : " ui-neutral"), icon("server")), h("div", "", h("div", "px-title", s.label), small(s.host + ":" + s.port + (s.version ? " · Proxmox " + s.version : "") + ((s.nodes || []).length > 1 ? " · " + count(s.nodes.length, tx("node", "nœud"), tx("nodes", "nœuds")) : ""))),
      s.pending ? badge(tx("Reading…", "Lecture…")) : s.ok ? badge(tx("Online", "En ligne"), "success") : !s.token ? badge(tx("To finish", "À terminer"), "warning") : badge(tx("Unreachable", "Injoignable"), "error")),
    s.ok || s.pending ? "" : !s.token ? callout("info", tx("One step left: add the read token.", "Il reste une étape : ajouter le jeton de lecture.")) : callout("error", both(s.error) || tx("data unavailable", "données indisponibles")),
    panel(row(tx("Mode: ", "Mode : ") + (s.control ? tx("control", "contrôle") : tx("read-only", "lecture seule")), s.control ? tx("This page can act on the server.", "La page peut agir sur le serveur.") : tx("No action is possible.", "Aucune action n'est possible."),
      s.control ? btn(tx("Switch to read-only", "Passer en lecture seule"), () => readOnly(s), { tone: "secondary" }) : s.token && btn(tx("Turn on control", "Activer le contrôle"), () => (s.control_token ? controlOn(s) : controlToken(s)), { tone: "secondary" })),
    row(tx("Read token", "Jeton de lecture"), state(s.token, s.token_id), btn(s.token ? tx("Replace", "Remplacer") : tx("Add", "Ajouter"), () => readToken(s), s.token ? {} : { tone: "" })),
    row(tx("Control token (optional)", "Jeton de contrôle (facultatif)"), state(s.control_token, s.control_id), btn(s.control_token ? tx("Replace", "Remplacer") : tx("Add", "Ajouter"), () => controlToken(s))),
    row(tx("Certificate", "Certificat"), s.tls === "ca" ? tx("Checked with the known authorities", "Vérifié auprès des autorités connues") : tx("Own certificate, accepted by its fingerprint", "Certificat propre au serveur, accepté par son empreinte"), btn(tx("Check", "Vérifier"), () => checkCertificate(s)))),
    h("div", "px-foot", s.token && btn(tx("Test", "Tester"), () => testServer(s), { icon: "activity", tone: "secondary" }), btn(tx("Edit", "Modifier"), () => editServer(s), { icon: "pencil" }), proxmoxLink(s), btn(tx("Remove", "Retirer"), () => removeServer(s), { tone: "ghost", icon: "trash" })));
  return [section(tx("Servers", "Serveurs"), tx("Each server has its own tokens; a failure of one does not affect the others", "Chaque serveur a ses propres jetons ; la panne de l'un ne touche pas les autres"), h("div", "px-cards px-wide", servers.map(card)),
    h("div", "px-acts", btn(tx("Add a server", "Ajouter un serveur"), addServer, { icon: "plus", tone: "", sm: false })))];
}

// ---- Mount ---------------------------------------------------------------------------------------------------------

function backTo(label, view) {
  const b = h("button", "px-back", h("i"), label);
  b.type = "button";
  b.addEventListener("click", () => A.go(view));
  return b;
}

export function mount(el, ctx) {
  lang = ctx.lang === "fr" ? "fr" : "en";
  dicts.forEach((f) => f());
  icon = (name) => ctx.icon(name);
  const stamp = h("p", "ui-small");
  stamp.style.margin = "2px 0 0";
  const refresh = btn(tx("Refresh", "Actualiser"), async () => { refresh.disabled = true; await A.reload(); }, { icon: "refresh-cw", tone: "secondary", sm: false });
  refresh.id = "px-refresh";
  const chips = h("div", "px-servers"), tabs = h("nav", "px-tabs"), body = h("div", "px-view"), dock = h("div", "px-dock");
  chips.setAttribute("role", "group");
  chips.setAttribute("aria-label", tx("Displayed server", "Serveur affiché"));
  tabs.setAttribute("aria-label", tx("Proxmox sections", "Rubriques Proxmox"));
  dock.setAttribute("aria-live", "polite");
  body.id = "px-body";
  const root = h("div", "px", h("style", "", CSS), h("div", "ui-page", h("div", "px-head", h("div", "", h("h1", "ui-h1", "Proxmox"), stamp), refresh), chips, tabs, body, dock));
  el.replaceChildren(root);

  let timer = 0, first = true, stampText = () => "", turn = 0;
  const setStamp = (fn) => { stampText = fn; stamp.textContent = fn(); };
  const clock = setInterval(() => { stamp.textContent = stampText(); }, 30000);
  const edges = () => {
    tabs.classList.toggle("more-l", tabs.scrollLeft > 4);
    tabs.classList.toggle("more-r", tabs.scrollLeft + tabs.clientWidth < tabs.scrollWidth - 4);
  };
  tabs.addEventListener("scroll", edges, { passive: true });
  const sizes = new ResizeObserver(edges);
  sizes.observe(tabs);

  const go = (view, server) => {
    if (view !== "machines") saved.guest = null;
    saved.view = view;
    if (server !== undefined) saved.server = server;
    draw();
    tabs.querySelector("[aria-current]")?.scrollIntoView({ block: "nearest", inline: "center" });
  };

  const draw = () => {
    const data = A.data;
    if (!data.some((s) => s.key === saved.server)) saved.server = "";
    const chip = (key, ...kids) => {
      const b = h("button", "px-chip", kids);
      b.type = "button";
      b.setAttribute("aria-pressed", String(saved.server === key));
      b.addEventListener("click", () => { saved.guest = null; go(saved.view, key); });
      return b;
    };
    const plus = h("button", "px-chip", ic("plus"), tx("Add", "Ajouter"));
    plus.type = "button";
    plus.setAttribute("aria-label", tx("Add a server", "Ajouter un serveur"));
    plus.addEventListener("click", addServer);
    chips.replaceChildren(...[data.length > 1 && chip("", tx("All servers", "Tous les serveurs")),
      ...data.map((s) => chip(s.key, dot(s.pending ? "primary" : s.ok ? "success" : "error"), s.label, small(s.pending ? tx("reading…", "lecture…") : !s.ok ? cause(s) : s.control ? tx("control", "contrôle") : tx("read-only", "lecture seule")))), plus].filter(Boolean));
    if (data.length === 1) chips.firstChild.setAttribute("aria-pressed", "true");
    const servers = data.filter((s) => !saved.server || s.key === saved.server), ok = servers.filter((s) => s.ok);
    tabs.replaceChildren(...VIEWS.map(([id, label, name]) => {
      const b = h("button", "px-tab", ic(name), label);
      b.type = "button";
      b.dataset.view = id;
      if (id === (saved.view === "explorer" ? "system" : saved.view)) b.setAttribute("aria-current", "page");
      b.addEventListener("click", () => { saved.guest = null; go(id); tabs.querySelector("[aria-current]")?.focus({ preventScroll: true }); });
      return b;
    }));
    edges();
    const down = () => servers.filter((s) => !s.ok).map((s) => (s.pending ? callout("info", s.label + tx(": first reading in progress…", " : première lecture en cours…"))
      : callout("error", s.label + tx(": ", " : ") + (both(s.error) || tx("data unavailable", "données indisponibles")) + " ", btn(tx("See this server", "Voir ce serveur"), () => go("servers", s.key)))));
    const views = {
      overview: () => overview(servers.filter((s) => !s.pending)), machines: () => [...(saved.guest ? [] : down()), ...machines(ok)], storage: () => [...down(), ...storage(ok)],
      backups: () => [...down(), ...backups(ok)], activity: () => [...down(), ...activity(ok)], system: () => [...down(), ...system(ok), h("div", "px-acts", btn(tx("Advanced explorer", "Explorateur avancé"), () => go("explorer"), { icon: "search", tone: "ghost" }))],
      servers: () => serversView(servers), explorer: () => [backTo(tx("System", "Système"), "system"), ...explorer(servers, ctx)],
    };
    body.dataset.view = saved.view;
    chips.hidden = tabs.hidden = refresh.hidden = !data.length;
    if (!data.length) { body.replaceChildren(...welcome()); return; }
    body.replaceChildren(...(views[saved.view] || views.overview)().flat().filter(Boolean));
  };

  // Tasks tracked outside a dialog: bottom strip.
  const drawDock = () => dock.replaceChildren(...[...A.jobs.values()].filter((j) => !j.shown).map((j) => {
    const over = j.state !== "run";
    const mark = over ? ic(j.state === "ok" ? "check-circle" : "triangle-alert") : h("span", "px-spin");
    if (over) mark.classList.add(j.state === "ok" ? "px-ok" : "px-bad");
    return h("div", "px-job", mark, h("div", "", h("b", "", j.title), small(j.s.label + " · " + { run: tx("in progress", "en cours") + (j.pct != null ? ", " + j.pct + tx("%", " %") : "…"), ok: tx("finished", "terminé"), warn: tx("finished with a warning", "terminé avec un avertissement"), bad: tx("failed", "échec"), lost: tx("lost track", "suivi perdu") }[j.state])),
      btn(tx("See", "Voir"), () => follow(modal(j.title, j.s), j), { tone: "secondary" }), over ? btn("", () => { A.jobs.delete(j.upid); drawDock(); }, { icon: "x", tone: "ghost", title: tx("Hide", "Masquer") }) : "");
  }));

  // Real permissions of the control token: grey out impossible buttons and say why.
  const loadRights = async () => {
    const todo = A.data.filter((s) => s.ok && s.control && s.control_token && !A.rights[s.key]);
    if (!todo.length) return;
    await Promise.all(todo.flatMap((s) => upNodes(s).map(async (n) => { try { saved.files["backups-" + s.key + n] ||= await options(s, n, "backup"); } catch { /* fallback: dates of the tasks */ } })).concat(todo.map(async (s) => { try { A.rights[s.key] = await api("rights" + qs({ server: s.key })); } catch { /* the server checks again before acting */ } })));
    if (A.alive && todo.some((s) => A.rights[s.key])) draw();
  };

  // The server returns its last reading and starts a new one if it is old: read again until the collection ends.
  const load = async (tries = 0) => {
    clearTimeout(timer);
    const mine = ++turn;
    try {
      const [r, j] = await Promise.all([api("status"), api("journal").catch(() => null)]);
      if (!A.alive || mine !== turn) return;
      const next = r.registry.map((g) => { const s = r.servers[g.id] || {}; return { ...s, ...g, key: g.id, pending: !s.ok && (!s.error || s.error_code === "waiting") }; });
      const mark = (list) => JSON.stringify(list.map((s) => [s.key, s.label, s.fetched_at, s.ok, s.error, s.control, s.token, s.control_token, s.fingerprint]));
      const changed = mark(next) !== mark(A.data);
      if (JSON.stringify(next.map((s) => s.fetched_at)) !== JSON.stringify(A.data.map((s) => s.fetched_at))) { saved.files = {}; A.rights = {}; }
      A.data = next;
      A.actions = r.actions;
      const items = j ? j.items : A.journal, moved = JSON.stringify(items) !== JSON.stringify(A.journal);
      A.journal = items;
      // After a page reload, resume tracking the tasks still running.
      if (first) items.filter((e) => e.state === "sent" && e.upid && r.now - e.t < 86400).forEach((e) => { const s = next.find((x) => x.key === e.server); if (s) watch(s, e.upid, e.title); });
      if (changed || first || (moved && saved.view === "activity")) draw();
      first = false;
      const oldest = next.length ? Math.min(...next.map((s) => s.fetched_at || 0)) : 0, busy = r.running.length > 0 && tries < 40;
      setStamp(() => (oldest ? tx("Read on ", "Relevé du ") + date(oldest) + ", " + ago(oldest) : next.length ? tx("First reading", "Premier relevé") : tx("No server", "Aucun serveur")) + (busy ? tx(" · updating…", " · mise à jour…") : ""));
      refresh.disabled = busy;
      timer = setTimeout(() => (document.hidden && !busy ? idle() : load(busy ? tries + 1 : 0)), busy ? 2000 : 60000);
      loadRights();
    } catch (e) {
      if (!A.alive || mine !== turn) return;
      refresh.disabled = false;
      setStamp(() => tx("Could not read: ", "Lecture impossible : ") + errText(e));
      if (!A.data.length) body.replaceChildren(callout("error", tx("The page could not read the data. Press Refresh.", "La page n'a pas pu lire les données. Appuyer sur Actualiser.")));
      timer = setTimeout(() => load(), 20000);
    }
  };
  const idle = () => { timer = setTimeout(() => (document.hidden ? idle() : load()), 60000); };

  const reload = async (server) => {
    saved.files = {};
    try { await post("refresh", server ? { server } : {}); } catch { /* load will show the error */ }
    return load();
  };
  Object.assign(A, { ctx, root, data: [], rights: {}, jobs: new Map(), journal: [], actions: {}, dialog: null, alive: true, draw, load, go, reload, dock: drawDock });
  const wait = h("div", "ui-skeleton");
  wait.style.height = "240px";
  body.append(wait);
  load();
  return () => { A.alive = false; A.dialog?.close(); clearTimeout(timer); clearInterval(clock); sizes.disconnect(); };
}
