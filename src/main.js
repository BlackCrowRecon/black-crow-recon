const { app, BrowserWindow, ipcMain, Notification, session, shell, safeStorage, dialog } = require("electron");
const { exec, execSync } = require("child_process");
const path = require("path");
const fs = require("fs");
const crypto = require("crypto");

app.setName("Black Crow Recon");
// Windows taskbar identity — without this the app groups under "Electron" with Electron's icon.
try { app.setAppUserModelId("com.blackcrow.recon"); } catch {}

// Secure DNS (DNS-over-HTTPS) for the whole app, including the built-in browser. Encrypts every DNS
// lookup so the ISP / local network can't log which sites are visited, and Quad9 additionally blocks
// known-malicious domains. Must be set before app is ready. Two providers for resilience.
app.commandLine.appendSwitch("dns-over-https-mode", "secure");
app.commandLine.appendSwitch("dns-over-https-templates", "https://dns.quad9.net/dns-query https://cloudflare-dns.com/dns-query");

let win;
let splash;

// ═══════════════════════════════════════════════════════════════
// DEPENDENCY CHECK + AUTO-INSTALL
// ═══════════════════════════════════════════════════════════════

function checkDeps() {
  const deps = [];

  // Check nmap (might not be on PATH — check common locations)
  const nmapPaths = ["nmap", "C:\\Program Files (x86)\\Nmap\\nmap.exe", "C:\\Program Files\\Nmap\\nmap.exe"];
  let nmapFound = false;
  for (const p of nmapPaths) {
    try { execSync(`"${p}" --version`, { stdio: "pipe", timeout: 5000 }); nmapFound = true; break; } catch {}
  }
  deps.push(nmapFound ? { name: "Nmap", status: "installed" } : { name: "Nmap", status: "missing", install: "winget install Insecure.Nmap --accept-package-agreements --accept-source-agreements" });

  // Check npcap (needed for nmap raw scanning)
  try {
    const npcap = fs.existsSync("C:\\Program Files\\Npcap") || fs.existsSync("C:\\Windows\\System32\\Npcap");
    deps.push({ name: "Npcap", status: npcap ? "installed" : "missing", install: "winget install Insecure.Npcap --accept-package-agreements --accept-source-agreements" });
  } catch { deps.push({ name: "Npcap", status: "missing" }); }

  // Check PowerShell 7+ (for -Parallel)
  try {
    execSync("pwsh --version", { stdio: "pipe", timeout: 5000 });
    deps.push({ name: "PowerShell 7", status: "installed" });
  } catch { deps.push({ name: "PowerShell 7", status: "optional", install: "winget install Microsoft.PowerShell --accept-package-agreements --accept-source-agreements" }); }

  return deps;
}

// ═══════════════════════════════════════════════════════════════
// SPLASH + WINDOW
// ═══════════════════════════════════════════════════════════════

function createSplash() {
  splash = new BrowserWindow({
    width: 500, height: 400, frame: false, transparent: true, resizable: false, alwaysOnTop: true,
    icon: path.join(__dirname, "blackcrow.png"),
    webPreferences: { preload: path.join(__dirname, "preload.js"), contextIsolation: true },
  });
  splash.loadFile(path.join(__dirname, "splash.html"));
  splash.center();
}

function createWindow() {
  win = new BrowserWindow({
    width: 1100, height: 800, minWidth: 850, minHeight: 650, show: false,
    backgroundColor: "#07090d", autoHideMenuBar: true,
    icon: path.join(__dirname, "blackcrow.png"), title: "Black Crow Recon",
    webPreferences: { preload: path.join(__dirname, "preload.js"), contextIsolation: true, nodeIntegration: false, webviewTag: true },
  });
  win.loadFile(path.join(__dirname, "index.html"));
  win.once("ready-to-show", () => {
    setTimeout(() => { if (splash && !splash.isDestroyed()) splash.close(); win.show(); }, 3200);
  });
  if (process.env.BCR_CAPTURE) win.webContents.once("did-finish-load", () => captureModules());
}
// Dev-only: capture a clean screenshot of each module tab to Documents\blackcrowmodules.
// Gated behind BCR_CAPTURE env var — never runs in normal use.
async function captureModules(){
  try {
    const dir = path.join(app.getPath("documents"), "blackcrowmodules");
    fs.mkdirSync(dir, { recursive: true });
    try { if (splash && !splash.isDestroyed()) splash.close(); } catch {}
    try { win.setContentSize(1360, 850); win.show(); } catch {}
    await new Promise(r=>setTimeout(r,1800));
    try { await win.webContents.executeJavaScript(`(function(){['vaultGate','elevBanner','intelBanner'].forEach(function(id){var v=document.getElementById(id); if(v) v.style.display='none';}); return true;})()`); } catch {}
    const tabs = [["filescan","1-file-scanner"],["spyware","2-spyware-scanner"],["network","3-network-sniffer"],["devices","4-devices"],["opsec","5-opsec-guide"],["dictionary","6-dictionary"]];
    for (const [tab,name] of tabs){
      try {
        await win.webContents.executeJavaScript(`try{ switchTab(${JSON.stringify(tab)}); }catch(e){}`);
        await new Promise(r=>setTimeout(r,1500));
        const img = await win.webContents.capturePage();
        fs.writeFileSync(path.join(dir, name+".png"), img.toPNG());
        console.log("captured", name);
      } catch(e){ console.log("capture fail", tab, e.message); }
    }
    console.log("CAPTURE DONE ->", dir);
    setTimeout(()=>{ try{ app.quit(); }catch{} }, 900);
  } catch(e){ console.log("captureModules error", e.message); }
}

// Admin/elevation check — `net session` only succeeds when elevated. Cached (state can't change at runtime).
let _elevated;
function isElevated(){
  if (_elevated !== undefined) return _elevated;
  try { execSync("net session", { stdio:"ignore", timeout:5000 }); _elevated=true; }
  catch { _elevated=false; }
  return _elevated;
}
// Escape a value for safe interpolation inside a PowerShell SINGLE-quoted string ('...').
// psAsync only escapes double-quotes, so any non-static data in a '...${x}...' must go through this.
function psq(s){ return String(s==null?"":s).replace(/'/g,"''"); }
const isIpish = (s)=>/^[0-9a-fA-F:.]{3,45}$/.test(String(s||""));
function psAsync(cmd) {
  return new Promise((resolve) => {
    exec(`powershell -NoProfile -Command "${cmd.replace(/"/g, '\\"')}"`, { timeout: 30000, encoding: "utf8" }, (err, stdout) => {
      resolve(err ? "" : (stdout || "").trim());
    });
  });
}

function runCmd(cmd) {
  return new Promise((resolve) => {
    exec(cmd, { timeout: 60000, encoding: "utf8" }, (err, stdout) => {
      resolve(err ? "" : (stdout || "").trim());
    });
  });
}

// In-memory reverse-DNS cache (ip -> hostname) so a rescan doesn't spawn a fresh
// PowerShell Resolve-DnsName for every device again. Cleared only on app restart.
const dnsCache = {};
async function resolveHostname(ip) {
  if (Object.prototype.hasOwnProperty.call(dnsCache, ip)) return dnsCache[ip];
  let hostname = "";
  try { hostname = (await psAsync(`(Resolve-DnsName '${ip}' -DnsOnly -EA SilentlyContinue | Select-Object -First 1).NameHost`)).trim(); } catch {}
  dnsCache[ip] = hostname;
  return hostname;
}

// IPs that are never real unicast hosts: "this network" (0.x), multicast (224-239.x),
// reserved/broadcast (240-255.x), and APIPA (169.254.x). Windows keeps Permanent
// neighbor entries for the whole multicast block, so without this they appear as
// phantom "Unknown" devices and pollute the new-device baseline.
function isNonHostIp(ip) {
  const o = parseInt((ip || "").split(".")[0], 10);
  return !(o >= 1 && o <= 223) || (ip || "").startsWith("169.254.");
}
// Link-layer multicast/broadcast MACs: IPv4 multicast (01:00:5e), IPv6 (33:33), broadcast.
function isMulticastMac(mac) {
  return /^(01:00:5e|33:33|ff:ff:ff)/.test(mac || "");
}

// ═══════════════════════════════════════════════════════════════
// SPYWARE DATABASE
// ═══════════════════════════════════════════════════════════════

const DB = [
  { id:"win-diagtrack", name:"Windows Telemetry (DiagTrack)", cat:"Windows Telemetry", risk:"high", type:"service", target:"DiagTrack", desc:"Sends app usage, browsing history, device info, and crash dumps to Microsoft continuously.", impact:"Stops all telemetry. Windows Update still works.", reEnable:"Restarts telemetry to Microsoft." },
  { id:"win-dmwappush", name:"WAP Push Message Routing", cat:"Windows Telemetry", risk:"medium", type:"service", target:"dmwappushservice", desc:"Backup telemetry channel for DiagTrack.", impact:"Stops secondary telemetry routing.", reEnable:"Re-enables backup telemetry." },
  { id:"win-dps", name:"Diagnostic Policy Service", cat:"Windows Telemetry", risk:"medium", type:"service", target:"DPS", desc:"Sends diagnostic data to Microsoft. Powers the useless Troubleshooter.", impact:"Removes Troubleshooter. Everything else works.", reEnable:"Restores Troubleshooter." },
  { id:"win-pcasvc", name:"Program Compatibility Assistant", cat:"Windows Telemetry", risk:"low", type:"service", target:"PcaSvc", desc:"Tracks every app you run and reports compatibility data.", impact:"Removes compatibility popups.", reEnable:"Restores compatibility tracking." },
  { id:"win-whesvc", name:"Windows Health & Experiences", cat:"Windows Telemetry", risk:"high", type:"service", target:"whesvc", desc:"Behavioral profiling for targeted suggestions.", impact:"Stops usage tracking.", reEnable:"Restarts behavioral profiling." },
  { id:"win-wersvc", name:"Windows Error Reporting", cat:"Windows Telemetry", risk:"low", type:"service", target:"WerSvc", desc:"Sends crash reports with memory dumps containing sensitive data.", impact:"Stops crash reporting.", reEnable:"Restarts crash uploads." },
  { id:"win-diagsvc", name:"Diagnostic Execution Service", cat:"Windows Telemetry", risk:"low", type:"service", target:"diagsvc", desc:"Executes remote diagnostic actions from Microsoft.", impact:"Prevents remote diagnostics.", reEnable:"Allows remote diagnostics." },
  { id:"win-cdpsvc", name:"Connected Devices Platform", cat:"Windows Telemetry", risk:"medium", type:"service", target:"CDPSvc", desc:"Cross-device activity sync and tracking.", impact:"Stops cross-device sync.", reEnable:"Restarts cross-device sharing." },
  { id:"intel-dptf", name:"Intel Dynamic Tuning Telemetry", cat:"Intel Telemetry", risk:"high", type:"service", target:"dptftcs", desc:"Sends thermal and CPU usage data to Intel.", impact:"Thermals managed by hardware.", reEnable:"Restarts Intel telemetry." },
  { id:"intel-ipf", name:"Intel Innovation Platform", cat:"Intel Telemetry", risk:"medium", type:"service", target:"ipfsvc", desc:"Intel hardware telemetry framework.", impact:"No hardware features affected.", reEnable:"Restarts Intel data collection." },
  { id:"intel-jhi", name:"Intel Management Engine", cat:"Intel Telemetry", risk:"high", type:"service", target:"jhi_service", desc:"Intel ME backdoor — separate processor with full system access.", impact:"Normal computing unaffected.", reEnable:"Restores Intel ME interface." },
  { id:"intel-wmi", name:"Intel ME WMI Provider", cat:"Intel Telemetry", risk:"medium", type:"service", target:"WMIRegistrationService", desc:"Exposes Intel ME for remote queries.", impact:"Removes remote ME access.", reEnable:"Restores ME WMI." },
  { id:"nv-telem", name:"NVIDIA Telemetry Container", cat:"NVIDIA Telemetry", risk:"high", type:"service", target:"NvTelemetryContainer", desc:"GPU usage and game telemetry to NVIDIA.", impact:"GPU and games work perfectly.", reEnable:"Restarts GPU telemetry." },
  { id:"nv-net", name:"NVIDIA Network Service", cat:"NVIDIA Telemetry", risk:"medium", type:"service", target:"NvNetworkService", desc:"NVIDIA network service for telemetry upload.", impact:"Local GPU unaffected.", reEnable:"Restarts NVIDIA network." },
  { id:"edge-update", name:"Microsoft Edge Update", cat:"Microsoft Tracking", risk:"medium", type:"service", target:"edgeupdate", desc:"Keeps Edge updated and phones home.", impact:"Stops Edge auto-updates.", reEnable:"Restores Edge updates." },
  { id:"lghub", name:"Logitech G HUB Updater", cat:"Third-Party", risk:"low", type:"service", target:"LGHUBUpdaterService", desc:"Logitech updater with usage telemetry.", impact:"Peripherals still work.", reEnable:"Restarts Logitech updates." },
  { id:"google-upd", name:"Google Update Service", cat:"Third-Party", risk:"medium", type:"service", target:"gupdate", desc:"Google background update and usage data.", impact:"Update Chrome manually.", reEnable:"Restarts Google updates." },
  { id:"brave-upd", name:"Brave Update Service", cat:"Third-Party", risk:"low", type:"service", target:"brave", desc:"Brave browser update service.", impact:"Update Brave manually.", reEnable:"Restarts Brave updates." },
  { id:"task-consolidator", name:"Telemetry Consolidator", cat:"Scheduled Tasks", risk:"high", type:"task", target:"Consolidator", desc:"Consolidates and uploads telemetry to Microsoft.", impact:"Stops periodic data upload.", reEnable:"Restarts telemetry consolidation." },
  { id:"task-usbceip", name:"USB Device Telemetry", cat:"Scheduled Tasks", risk:"medium", type:"task", target:"UsbCeip", desc:"Tracks every USB device connection.", impact:"USB devices work normally.", reEnable:"Restarts USB tracking." },
  { id:"task-appraiser", name:"Compatibility Appraiser", cat:"Scheduled Tasks", risk:"high", type:"task", target:"Microsoft Compatibility Appraiser", desc:"Full application inventory sent to Microsoft. Heavy CPU.", impact:"Saves CPU and disk.", reEnable:"Restarts app scanning." },
  { id:"task-sustain", name:"Sustainability Telemetry", cat:"Scheduled Tasks", risk:"medium", type:"task", target:"SustainabilityTelemetry", desc:"Power usage patterns to Microsoft.", impact:"No effect on performance.", reEnable:"Restarts power tracking." },
  { id:"app-cortana", name:"Cortana", cat:"Bloatware", risk:"high", type:"appx", target:"Microsoft.549981C3F5F10", desc:"Mic, search, file indexing — all to Microsoft.", impact:"Taskbar search still works.", reEnable:"Reinstall from Store." },
  { id:"app-feedback", name:"Feedback Hub", cat:"Bloatware", risk:"medium", type:"appx", target:"Microsoft.WindowsFeedbackHub", desc:"Background telemetry always running.", impact:"Use web for bug reports.", reEnable:"Reinstall from Store." },
  { id:"app-getstarted", name:"Tips / Get Started", cat:"Bloatware", risk:"low", type:"appx", target:"Microsoft.Getstarted", desc:"Tracks usage for targeted suggestions.", impact:"Stops tip popups.", reEnable:"Reinstall from Store." },
  { id:"app-weather", name:"MSN Weather", cat:"Bloatware", risk:"low", type:"appx", target:"Microsoft.BingWeather", desc:"Continuous location tracking for Bing ads.", impact:"Use browser for weather.", reEnable:"Reinstall from Store." },
  { id:"app-news", name:"MSN News", cat:"Bloatware", risk:"low", type:"appx", target:"Microsoft.BingNews", desc:"Reading habits sent to Microsoft ad network.", impact:"Use browser with ad blocker.", reEnable:"Reinstall from Store." },

  // ── EXPANDED WINDOWS TELEMETRY SERVICES ──
  { id:"win-wisvc", name:"Windows Insider Service", cat:"Windows Telemetry", risk:"high", type:"service", target:"wisvc", desc:"Sends extensive telemetry for Windows Insider builds.", impact:"Only needed for Insider Preview.", reEnable:"Restores Insider service." },
  { id:"win-retaildemo", name:"Retail Demo Service", cat:"Windows Telemetry", risk:"medium", type:"service", target:"RetailDemo", desc:"Store display mode — no consumer use, still phones home.", impact:"No effect on normal use.", reEnable:"Restores retail demo mode." },
  { id:"win-maps", name:"Downloaded Maps Manager", cat:"Windows Telemetry", risk:"low", type:"service", target:"MapsBroker", desc:"Background map downloading with location data sharing.", impact:"Use browser maps instead.", reEnable:"Restores offline maps." },
  { id:"win-lfsvc", name:"Geolocation Service", cat:"Windows Telemetry", risk:"high", type:"service", target:"lfsvc", desc:"Windows location tracking — shares precise GPS/WiFi position.", impact:"Apps can't get location via Windows API.", reEnable:"Restores Windows location." },
  { id:"win-wersvc2", name:"Windows Problem Reports", cat:"Windows Telemetry", risk:"low", type:"service", target:"wercplsupport", desc:"Problem reports UI that uploads crash data.", impact:"Hides the problem report prompt.", reEnable:"Restores problem reports." },
  { id:"win-xblauth", name:"Xbox Live Auth Manager", cat:"Xbox Telemetry", risk:"medium", type:"service", target:"XblAuthManager", desc:"Xbox Live identity and telemetry even if you don't game.", impact:"Xbox Live sign-in breaks. Games still work.", reEnable:"Restores Xbox Live auth." },
  { id:"win-xblgamesave", name:"Xbox Live Game Save", cat:"Xbox Telemetry", risk:"low", type:"service", target:"XblGameSave", desc:"Syncs game saves to Microsoft cloud.", impact:"Saves stay local only.", reEnable:"Restores cloud game saves." },
  { id:"win-xboxnetapi", name:"Xbox Live Networking", cat:"Xbox Telemetry", risk:"medium", type:"service", target:"XboxNetApiSvc", desc:"Xbox networking and NAT traversal telemetry.", impact:"Xbox multiplayer breaks. Everything else fine.", reEnable:"Restores Xbox networking." },

  // ── THIRD PARTY TELEMETRY SERVICES ──
  { id:"adobe-armsvc", name:"Adobe ARM Update Service", cat:"Third-Party", risk:"medium", type:"service", target:"AdobeARMservice", desc:"Adobe updater that phones home with installed product data.", impact:"Update Adobe products manually.", reEnable:"Restarts Adobe updates." },
  { id:"adobe-genuval", name:"Adobe Genuine Validation", cat:"Third-Party", risk:"medium", type:"service", target:"AGSService", desc:"Checks if your Adobe software is legitimate — sends product data to Adobe.", impact:"Removes license nag checks.", reEnable:"Restarts Adobe validation." },
  { id:"teams-upd", name:"Microsoft Teams Update", cat:"Third-Party", risk:"low", type:"service", target:"TeamsUpdaterService", desc:"Teams auto-updater with telemetry.", impact:"Update Teams manually.", reEnable:"Restarts Teams updates." },
  { id:"zoom-upd", name:"Zoom Updater", cat:"Third-Party", risk:"medium", type:"service", target:"ZoomCptService", desc:"Zoom background updater with system data collection.", impact:"Update Zoom manually.", reEnable:"Restarts Zoom updates." },
  { id:"spotify-upd", name:"Spotify Update Service", cat:"Third-Party", risk:"low", type:"service", target:"SpotifyWebHelper", desc:"Spotify background helper with usage telemetry.", impact:"Spotify still works. Update manually.", reEnable:"Restarts Spotify helper." },
  { id:"onedrive", name:"OneDrive File Sync", cat:"Microsoft Tracking", risk:"high", type:"service", target:"OneSyncSvc", desc:"Syncs files to Microsoft cloud — they can scan your documents.", impact:"Files stay local only.", reEnable:"Restores OneDrive sync." },

  // ── EXPANDED SCHEDULED TASKS ──
  { id:"task-ceip", name:"Customer Experience Program", cat:"Scheduled Tasks", risk:"high", type:"task", target:"Customer Experience Improvement Program", desc:"Periodic full telemetry upload to Microsoft.", impact:"Stops scheduled telemetry uploads.", reEnable:"Restarts CEIP task." },
  { id:"task-dmclient", name:"Device Census", cat:"Scheduled Tasks", risk:"high", type:"task", target:"DmClient", desc:"Inventories your hardware and software for Microsoft.", impact:"Stops hardware/software inventory.", reEnable:"Restarts device census." },
  { id:"task-proxy", name:"Proxy Auth Helper", cat:"Scheduled Tasks", risk:"medium", type:"task", target:"ProactiveScan", desc:"Proactive scanning that reports results to Microsoft.", impact:"No effect on security.", reEnable:"Restarts proactive scanning." },
  { id:"task-office-telem", name:"Office Telemetry", cat:"Scheduled Tasks", risk:"high", type:"task", target:"OfficeTelemetryAgentFallBack", desc:"Microsoft Office usage data — documents opened, features used.", impact:"Office works perfectly.", reEnable:"Restarts Office telemetry." },
  { id:"task-edge-telem", name:"Edge Update Tasks", cat:"Scheduled Tasks", risk:"medium", type:"task", target:"MicrosoftEdgeUpdateTaskMachine", desc:"Edge browser update and telemetry task.", impact:"Update Edge manually.", reEnable:"Restarts Edge update task." },
  { id:"task-sched-defrag", name:"Scheduled Defrag Telemetry", cat:"Scheduled Tasks", risk:"low", type:"task", target:"ScheduledDefrag", desc:"Reports disk health and defrag data to Microsoft.", impact:"Run defrag manually if needed.", reEnable:"Restarts scheduled defrag." },
  { id:"task-clip", name:"Clipboard History Sync", cat:"Scheduled Tasks", risk:"high", type:"task", target:"ClipboardSyncProvider", desc:"Syncs clipboard contents to Microsoft cloud across devices.", impact:"Clipboard stays local only.", reEnable:"Restarts clipboard cloud sync." },
  { id:"task-siuf", name:"Feedback Notifications", cat:"Scheduled Tasks", risk:"low", type:"task", target:"SiufNotification", desc:"Windows feedback popup — tracks interaction patterns.", impact:"No more feedback prompts.", reEnable:"Restarts feedback notifications." },

  // ── BLOATWARE (expanded) ──
  { id:"app-people", name:"Microsoft People", cat:"Bloatware", risk:"low", type:"appx", target:"Microsoft.People", desc:"Contacts app that syncs to Microsoft cloud.", impact:"Use browser for contacts.", reEnable:"Reinstall from Store." },
  { id:"app-maps", name:"Windows Maps", cat:"Bloatware", risk:"medium", type:"appx", target:"Microsoft.WindowsMaps", desc:"Location tracking and map usage sent to Microsoft.", impact:"Use browser maps.", reEnable:"Reinstall from Store." },
  { id:"app-xbox", name:"Xbox App", cat:"Bloatware", risk:"medium", type:"appx", target:"Microsoft.GamingApp", desc:"Xbox app with persistent background telemetry.", impact:"Install from Store if you game.", reEnable:"Reinstall from Store." },
  { id:"app-xboxbar", name:"Xbox Game Bar", cat:"Bloatware", risk:"medium", type:"appx", target:"Microsoft.XboxGamingOverlay", desc:"Game overlay that records usage patterns and screenshots.", impact:"Disable Win+G overlay.", reEnable:"Reinstall from Store." },
  { id:"app-solitaire", name:"Microsoft Solitaire", cat:"Bloatware", risk:"low", type:"appx", target:"Microsoft.MicrosoftSolitaireCollection", desc:"Solitaire with ads and Microsoft account tracking.", impact:"Play ad-free solitaire elsewhere.", reEnable:"Reinstall from Store." },
  { id:"app-3dviewer", name:"3D Viewer", cat:"Bloatware", risk:"low", type:"appx", target:"Microsoft.Microsoft3DViewer", desc:"Unused 3D app with background processes.", impact:"Nobody uses this.", reEnable:"Reinstall from Store." },
  { id:"app-mixedreality", name:"Mixed Reality Portal", cat:"Bloatware", risk:"low", type:"appx", target:"Microsoft.MixedReality.Portal", desc:"VR portal — running even without a headset.", impact:"Install from Store if you have VR.", reEnable:"Reinstall from Store." },
  { id:"app-onenote", name:"OneNote (UWP)", cat:"Bloatware", risk:"low", type:"appx", target:"Microsoft.Office.OneNote", desc:"UWP version of OneNote syncs notes to Microsoft cloud.", impact:"Use desktop OneNote or alternatives.", reEnable:"Reinstall from Store." },
  { id:"app-skype", name:"Skype", cat:"Bloatware", risk:"medium", type:"appx", target:"Microsoft.SkypeApp", desc:"Pre-installed Skype with persistent background connections.", impact:"Use Signal or browser for calls.", reEnable:"Reinstall from Store." },
  { id:"app-zune", name:"Groove Music / Zune", cat:"Bloatware", risk:"low", type:"appx", target:"Microsoft.ZuneMusic", desc:"Music player that tracks listening habits.", impact:"Use VLC or browser.", reEnable:"Reinstall from Store." },
  { id:"app-zunevideo", name:"Movies & TV", cat:"Bloatware", risk:"low", type:"appx", target:"Microsoft.ZuneVideo", desc:"Video player that tracks viewing habits.", impact:"Use VLC.", reEnable:"Reinstall from Store." },
  { id:"app-yourphone", name:"Phone Link", cat:"Bloatware", risk:"high", type:"appx", target:"Microsoft.YourPhone", desc:"Syncs phone notifications, texts, photos, and calls to Microsoft cloud.", impact:"Phone and PC still work separately.", reEnable:"Reinstall from Store." },
  { id:"app-clipchamp", name:"Clipchamp Video Editor", cat:"Bloatware", risk:"low", type:"appx", target:"Clipchamp.Clipchamp", desc:"Pre-installed video editor with cloud processing.", impact:"Use DaVinci Resolve or Kdenlive.", reEnable:"Reinstall from Store." },
  { id:"app-teams", name:"Microsoft Teams (Pre-installed)", cat:"Bloatware", risk:"medium", type:"appx", target:"MSTeams", desc:"Teams auto-installs and runs at startup with persistent telemetry.", impact:"Install from web if needed.", reEnable:"Reinstall from Store." },

  // ── REGISTRY TELEMETRY KEYS ──
  { id:"reg-adid", name:"Advertising ID", cat:"Windows Privacy Registry", risk:"high", type:"registry", target:"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\AdvertisingInfo", key:"DisabledByGroupPolicy", onValue:1, offValue:0, desc:"Windows assigns you a unique advertising ID shared with apps and advertisers.", impact:"Apps can't get your ad ID.", reEnable:"Restores advertising ID." },
  { id:"reg-tailored", name:"Tailored Experiences", cat:"Windows Privacy Registry", risk:"high", type:"registry", target:"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Privacy", key:"TailoredExperiencesWithDiagnosticDataEnabled", onValue:0, offValue:1, desc:"Microsoft uses your diagnostic data to personalize ads, tips, and recommendations.", impact:"Stops personalized suggestions.", reEnable:"Restores tailored experiences." },
  { id:"reg-acthistory", name:"Activity History", cat:"Windows Privacy Registry", risk:"high", type:"registry", target:"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\System", key:"EnableActivityFeed", onValue:0, offValue:1, desc:"Tracks every app you open, every document you edit, every website you visit — sends to Microsoft.", impact:"Stops activity timeline.", reEnable:"Restores activity tracking." },
  { id:"reg-acthistcloud", name:"Activity History Cloud Sync", cat:"Windows Privacy Registry", risk:"high", type:"registry", target:"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\System", key:"UploadUserActivities", onValue:0, offValue:1, desc:"Uploads your full activity history to Microsoft cloud for cross-device sync.", impact:"Activities stay local.", reEnable:"Restores cloud activity sync." },
  { id:"reg-location", name:"Location Tracking (Global)", cat:"Windows Privacy Registry", risk:"high", type:"registry", target:"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\LocationAndSensors", key:"DisableLocation", onValue:1, offValue:0, desc:"Global Windows location tracking — apps, Cortana, and Microsoft all get your position.", impact:"No app gets location via Windows.", reEnable:"Restores location tracking." },
  { id:"reg-telemetry", name:"Telemetry Level", cat:"Windows Privacy Registry", risk:"high", type:"registry", target:"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\DataCollection", key:"AllowTelemetry", onValue:0, offValue:3, desc:"Controls how much telemetry Windows sends. 0=Security only. 3=Full (everything).", impact:"Minimum telemetry. Updates still work.", reEnable:"Restores full telemetry." },
  { id:"reg-handwriting", name:"Handwriting Data Collection", cat:"Windows Privacy Registry", risk:"medium", type:"registry", target:"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\TabletPC", key:"PreventHandwritingDataSharing", onValue:1, offValue:0, desc:"Sends your handwriting and typing patterns to Microsoft to 'improve recognition.'", impact:"Handwriting still works locally.", reEnable:"Restores handwriting data sharing." },
  { id:"reg-inputpers", name:"Input Personalization", cat:"Windows Privacy Registry", risk:"medium", type:"registry", target:"HKLM\\SOFTWARE\\Policies\\Microsoft\\InputPersonalization", key:"AllowInputPersonalization", onValue:0, offValue:1, desc:"Collects voice, inking, and typing data to build a personal profile on Microsoft servers.", impact:"Voice and ink still work.", reEnable:"Restores input personalization." },
  { id:"reg-feedback", name:"Feedback Frequency", cat:"Windows Privacy Registry", risk:"low", type:"registry", target:"HKCU\\Software\\Microsoft\\Siuf\\Rules", key:"NumberOfSIUFInPeriod", onValue:0, offValue:1, desc:"How often Windows nags you for feedback — each prompt sends system data.", impact:"No more feedback prompts.", reEnable:"Restores feedback prompts." },
  { id:"reg-webresults", name:"Bing Web Results in Search", cat:"Windows Privacy Registry", risk:"high", type:"registry", target:"HKCU\\Software\\Policies\\Microsoft\\Windows\\Explorer", key:"DisableSearchBoxSuggestions", onValue:1, offValue:0, desc:"Taskbar search sends every keystroke to Bing — even when searching local files.", impact:"Search only finds local files.", reEnable:"Restores Bing web results." },
  { id:"reg-cortana", name:"Cortana Consent", cat:"Windows Privacy Registry", risk:"high", type:"registry", target:"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Windows Search", key:"AllowCortana", onValue:0, offValue:1, desc:"Cortana cloud processing — voice recordings, search history, and personal data to Microsoft.", impact:"Search still works without Cortana.", reEnable:"Restores Cortana." },
  { id:"reg-wifi-sense", name:"WiFi Sense / Hotspot Sharing", cat:"Windows Privacy Registry", risk:"medium", type:"registry", target:"HKLM\\SOFTWARE\\Microsoft\\WcmSvc\\wifinetworkmanager\\config", key:"AutoConnectAllowedOEM", onValue:0, offValue:1, desc:"Auto-connects to open hotspots and shares your WiFi passwords with contacts.", impact:"Manual WiFi connections only.", reEnable:"Restores auto-connect." },
  { id:"reg-p2pupdate", name:"Windows Update P2P", cat:"Windows Privacy Registry", risk:"medium", type:"registry", target:"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\DeliveryOptimization", key:"DODownloadMode", onValue:0, offValue:3, desc:"Uses your bandwidth to distribute Windows updates to strangers on the internet.", impact:"Updates download from Microsoft only.", reEnable:"Restores P2P update sharing." },
  { id:"reg-timeline", name:"Timeline / Task View Data", cat:"Windows Privacy Registry", risk:"high", type:"registry", target:"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\System", key:"EnableCdp", onValue:0, offValue:1, desc:"Connected Devices Platform for cross-device timeline tracking.", impact:"Timeline feature disabled.", reEnable:"Restores timeline." },
  { id:"reg-clipboard-cloud", name:"Cloud Clipboard", cat:"Windows Privacy Registry", risk:"high", type:"registry", target:"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\System", key:"AllowCrossDeviceClipboard", onValue:0, offValue:1, desc:"Syncs your clipboard contents to Microsoft cloud — passwords, addresses, messages you copy.", impact:"Clipboard stays on this device.", reEnable:"Restores cloud clipboard." },

  // ── HIDDEN / SNEAKY REGISTRY SETTINGS ──
  { id:"reg-smartscreen", name:"SmartScreen URL Reporting", cat:"Hidden Windows Tracking", risk:"high", type:"registry", target:"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\System", key:"EnableSmartScreen", onValue:0, offValue:1, desc:"Every file you download and every app you run is hashed and sent to Microsoft for 'safety checking.' Microsoft sees everything you install.", impact:"Removes SmartScreen prompts. Windows Defender still works independently.", reEnable:"Restores SmartScreen." },
  { id:"reg-spotlight", name:"Windows Spotlight Data Collection", cat:"Hidden Windows Tracking", risk:"medium", type:"registry", target:"HKCU\\Software\\Policies\\Microsoft\\Windows\\CloudContent", key:"DisableWindowsSpotlightFeatures", onValue:1, offValue:0, desc:"Those pretty lock screen images aren't free — Microsoft tracks which images you like, how long you look, and what you click. It's A/B testing on your lock screen.", impact:"Static lock screen image instead.", reEnable:"Restores Spotlight." },
  { id:"reg-cloudsearch", name:"Cloud Search", cat:"Hidden Windows Tracking", risk:"high", type:"registry", target:"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Windows Search", key:"AllowCloudSearch", onValue:0, offValue:1, desc:"Windows Search sends your queries to Microsoft cloud even for local file searches. Every filename and search term goes to Bing.", impact:"Search stays local.", reEnable:"Restores cloud search." },
  { id:"reg-suggest-apps", name:"Suggested Apps (Silent Install)", cat:"Hidden Windows Tracking", risk:"high", type:"registry", target:"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\ContentDeliveryManager", key:"SilentInstalledAppsEnabled", onValue:0, offValue:1, desc:"Windows SILENTLY INSTALLS apps you never asked for — Candy Crush, Facebook, Spotify appear in your Start menu without consent. Microsoft is paid to put them there.", impact:"No more surprise app installations.", reEnable:"Restores silent app installs." },
  { id:"reg-suggest-tips", name:"Settings App Suggestions", cat:"Hidden Windows Tracking", risk:"medium", type:"registry", target:"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\ContentDeliveryManager", key:"SubscribedContent-338393Enabled", onValue:0, offValue:1, desc:"Microsoft injects ads and 'suggestions' into your Settings app — promoting their own products based on what you do.", impact:"Clean Settings app.", reEnable:"Restores Settings suggestions." },
  { id:"reg-lockscreen-ads", name:"Lock Screen Tips & Ads", cat:"Hidden Windows Tracking", risk:"medium", type:"registry", target:"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\ContentDeliveryManager", key:"RotatingLockScreenOverlayEnabled", onValue:0, offValue:1, desc:"Ads and 'tips' on your lock screen — you paid for this OS and they still show you ads.", impact:"Clean lock screen.", reEnable:"Restores lock screen ads." },
  { id:"reg-startmenu-suggest", name:"Start Menu Suggestions", cat:"Hidden Windows Tracking", risk:"medium", type:"registry", target:"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\ContentDeliveryManager", key:"SystemPaneSuggestionsEnabled", onValue:0, offValue:1, desc:"'Suggested' apps in Start menu based on Microsoft's profiling of your usage patterns.", impact:"Start menu shows only your apps.", reEnable:"Restores Start suggestions." },
  { id:"reg-preinstalled", name:"Pre-installed App Reinstall", cat:"Hidden Windows Tracking", risk:"high", type:"registry", target:"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\ContentDeliveryManager", key:"OemPreInstalledAppsEnabled", onValue:0, offValue:1, desc:"Windows re-installs OEM bloatware after you remove it — it comes back after major updates. Microsoft gets paid per install.", impact:"Bloatware stays removed.", reEnable:"Allows bloatware reinstall." },
  { id:"reg-connected-standby", name:"Connected Standby Wake", cat:"Hidden Windows Tracking", risk:"medium", type:"registry", target:"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WcmSvc\\GroupPolicy", key:"fMinimizeConnections", onValue:1, offValue:0, desc:"Your PC wakes up during sleep to sync mail, updates, and telemetry. Your 'sleeping' laptop is still phoning home.", impact:"True sleep — no background connections.", reEnable:"Restores connected standby." },
  { id:"reg-recall", name:"Windows Recall", cat:"Hidden Windows Tracking", risk:"high", type:"registry", target:"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsAI", key:"DisableAIDataAnalysis", onValue:1, offValue:0, desc:"Screenshots your screen every few seconds and stores a searchable database of everything you see. Microsoft calls it 'AI-powered recall.' Security researchers call it a surveillance goldmine.", impact:"Disables Recall screenshot capture.", reEnable:"Restores Recall." },
  { id:"reg-findmydevice", name:"Find My Device", cat:"Hidden Windows Tracking", risk:"medium", type:"registry", target:"HKLM\\SOFTWARE\\Policies\\Microsoft\\FindMyDevice", key:"AllowFindMyDevice", onValue:0, offValue:1, desc:"Windows periodically sends your device location to Microsoft so you can 'find' it. Microsoft always knows where your laptop is.", impact:"Microsoft can't track device location.", reEnable:"Restores Find My Device." },
  { id:"reg-webcam-telem", name:"Camera Privacy Override", cat:"Hidden Windows Tracking", risk:"high", type:"registry", target:"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\webcam", key:"Value", onValue:"Deny", offValue:"Allow", desc:"Controls whether apps can access your webcam. Some apps request access silently through the consent store.", impact:"All apps blocked from webcam until you allow.", reEnable:"Restores webcam access for apps." },
  { id:"reg-mic-telem", name:"Microphone Privacy Override", cat:"Hidden Windows Tracking", risk:"high", type:"registry", target:"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\microphone", key:"Value", onValue:"Deny", offValue:"Allow", desc:"Controls whether apps can access your microphone. Apps like Cortana, Teams, and browsers request mic access through this store.", impact:"All apps blocked from mic until you allow.", reEnable:"Restores mic access for apps." },

  { id:"reg-app-launch-track", name:"App Launch Tracking", cat:"Hidden Windows Tracking", risk:"high", type:"registry", target:"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced", key:"Start_TrackProgs", onValue:0, offValue:1, desc:"Windows tracks every program you launch — when, how often, and how long. Used for 'Most Used' in Start menu but the data goes to Microsoft.", impact:"Start menu 'Most Used' list stops updating. All apps still accessible.", reEnable:"Restores app launch tracking." },
  { id:"reg-inventory-collector", name:"Inventory Collector", cat:"Hidden Windows Tracking", risk:"high", type:"registry", target:"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\AppCompat", key:"DisableInventory", onValue:1, offValue:0, desc:"Inventories every application installed on your machine and sends the list to Microsoft for 'compatibility' purposes.", impact:"Stops application inventory reporting.", reEnable:"Restores app inventory collection." },
  { id:"reg-steps-recorder", name:"Steps Recorder", cat:"Hidden Windows Tracking", risk:"medium", type:"registry", target:"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\AppCompat", key:"DisableUAR", onValue:1, offValue:0, desc:"Problem Steps Recorder captures screenshots of every click when active — the feature is always installed and available.", impact:"Disables Steps Recorder.", reEnable:"Restores Steps Recorder." },
  { id:"reg-error-reporting", name:"Error Reporting Queue", cat:"Hidden Windows Tracking", risk:"medium", type:"registry", target:"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Windows Error Reporting", key:"Disabled", onValue:1, offValue:0, desc:"Windows Error Reporting queues crash data and memory dumps — containing whatever was in RAM including passwords, keys, and personal data.", impact:"Stops error report queueing and upload.", reEnable:"Restores error reporting." },
  { id:"reg-wifi-hotspot2", name:"Hotspot 2.0 Auto-Connect", cat:"Hidden Windows Tracking", risk:"medium", type:"registry", target:"HKLM\\SOFTWARE\\Microsoft\\WlanSvc\\AnqpCache", key:"OsuRegistrationStatus", onValue:0, offValue:1, desc:"Hotspot 2.0 (Passpoint) auto-connects to commercial WiFi hotspots and shares device credentials. Your device announces itself to nearby hotspots.", impact:"Manual WiFi connections only.", reEnable:"Restores Hotspot 2.0." },
  { id:"reg-edge-prelaunch", name:"Edge Pre-launch at Boot", cat:"Hidden Windows Tracking", risk:"medium", type:"registry", target:"HKLM\\SOFTWARE\\Policies\\Microsoft\\MicrosoftEdge\\Main", key:"AllowPrelaunch", onValue:0, offValue:1, desc:"Edge pre-launches hidden processes at boot — consuming RAM and phoning home before you even open a browser.", impact:"Edge only runs when you open it.", reEnable:"Restores Edge pre-launch." },
  { id:"reg-edge-tab-preload", name:"Edge Tab Preloading", cat:"Hidden Windows Tracking", risk:"medium", type:"registry", target:"HKLM\\SOFTWARE\\Policies\\Microsoft\\MicrosoftEdge\\TabPreloader", key:"AllowTabPreloading", onValue:0, offValue:1, desc:"Edge preloads its new tab page in the background — connecting to MSN and loading ads before you've even opened a tab.", impact:"Edge tabs load on demand only.", reEnable:"Restores tab preloading." },
  { id:"reg-lockscreen-camera", name:"Lock Screen Camera Access", cat:"Hidden Windows Tracking", risk:"high", type:"registry", target:"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Personalization", key:"NoLockScreenCamera", onValue:1, offValue:0, desc:"Allows camera access from the lock screen before you've even logged in. Anyone who picks up your device can activate the camera.", impact:"Camera only accessible after login.", reEnable:"Restores lock screen camera." },

  // ── HIDDEN SERVICES MOST PEOPLE DON'T KNOW ABOUT ──
  { id:"win-sysmain", name:"SysMain (Superfetch)", cat:"Hidden Windows Tracking", risk:"medium", type:"service", target:"SysMain", desc:"Preloads apps based on your usage patterns — to do this, it tracks and profiles every app you open and when.", impact:"Slightly slower first app launch. No tracking.", reEnable:"Restores app preloading + usage profiling." },
  { id:"win-tiledatamodel", name:"Tile Data Model Server", cat:"Hidden Windows Tracking", risk:"low", type:"service", target:"tiledatamodelsvc", desc:"Tracks Start menu tile interactions — what you pin, click, and rearrange. Usage data for Microsoft.", impact:"Start menu tiles still work.", reEnable:"Restores tile tracking." },
  { id:"win-wlidsvc", name:"Microsoft Account Sign-in", cat:"Hidden Windows Tracking", risk:"medium", type:"service", target:"wlidsvc", desc:"Microsoft Account identity service — links your local account to Microsoft cloud identity for tracking across services.", impact:"Local account still works. Microsoft Store may break.", reEnable:"Restores MS account sign-in." },
  { id:"win-pushtoinstall", name:"Push to Install Service", cat:"Hidden Windows Tracking", risk:"high", type:"service", target:"PushToInstall", desc:"Allows Microsoft to remotely trigger app installations on your device through the Store — without your interaction.", impact:"No more remote installs.", reEnable:"Restores remote app push." },
  { id:"win-wap", name:"WAP Push Service", cat:"Hidden Windows Tracking", risk:"medium", type:"service", target:"WAPPush", desc:"Wireless Application Protocol push — legacy carrier messaging that still runs and can receive remote commands.", impact:"No effect on modern messaging.", reEnable:"Restores WAP push." },
];

// ═══════════════════════════════════════════════════════════════
// NETWORK SNIFFER
// ═══════════════════════════════════════════════════════════════

const SUSPICIOUS_PORTS = new Set([4444,5555,6666,1337,31337,8888,9999,12345,54321,1234,6667,6668,6669,4443,8443,3389,5900,5901,2222,6697,1080,3128,8080,9090,4321,5000,7777,8000,13337,27374,65535,1433,3306,5432,6379,27017,11211,9200,2049,515,631]);
const KNOWN_SAFE = new Set(["chrome.exe","msedge.exe","firefox.exe","brave.exe","discord.exe","steam.exe","steamwebhelper.exe","spotify.exe","code.exe","svchost.exe","system","searchhost.exe","widgets.exe","explorer.exe","runtimebroker.exe","sihost.exe","taskhostw.exe","ctfmon.exe","dllhost.exe","conhost.exe","wininit.exe","winlogon.exe","lsass.exe","services.exe","csrss.exe","smss.exe","fontdrvhost.exe","dwm.exe","audiodg.exe","spoolsv.exe","msedgewebview2.exe","applicationframehost.exe","textinputhost.exe","lockapp.exe","systemsettings.exe","shellexperiencehost.exe","startmenuexperiencehost.exe","gamingservices.exe","securityhealthservice.exe","mpcmdrun.exe","nissrv.exe","msmpeng.exe","smartscreen.exe"]);

const TELEMETRY_IPS = {
  "13.107.4.50":"Microsoft Telemetry","13.107.5.88":"Microsoft Telemetry","23.99.49.121":"Microsoft Telemetry",
  "23.102.21.4":"Microsoft Telemetry","40.68.222.18":"Microsoft Telemetry","40.69.153.67":"Microsoft Telemetry",
  "40.77.228.92":"Microsoft Telemetry","40.115.3.210":"Microsoft Telemetry","52.114.74.11":"Microsoft Teams",
  "52.114.76.76":"Microsoft Teams","52.114.77.33":"Microsoft Teams","65.52.108.33":"Microsoft Telemetry",
  "65.55.252.43":"Microsoft Telemetry","64.4.54.254":"Microsoft Telemetry","207.68.166.254":"Microsoft Telemetry",
  "204.79.197.200":"Bing/Microsoft","131.253.61.68":"Microsoft Telemetry","134.170.30.202":"Microsoft Telemetry",
  "137.116.81.24":"Microsoft Telemetry","157.56.106.189":"Microsoft Telemetry",
};

// Separate from telemetry — these are cloud/CDN ranges used by many legitimate apps
const CLOUD_PROVIDERS = {
  "172.217.":"Google Cloud/CDN","142.250.":"Google Cloud/CDN","216.58.":"Google Cloud/CDN",
  "74.125.":"Google Cloud/CDN","142.251.":"Google Cloud/CDN","173.194.":"Google Cloud/CDN",
  "34.":"AWS/GCP (Cloud)","52.":"AWS (Cloud)","54.":"AWS (Cloud)","3.":"AWS (Cloud)",
  "13.":"Azure/AWS (Cloud)","20.":"Azure (Cloud)","40.":"Azure (Cloud)",
  "104.16.":"Cloudflare","104.17.":"Cloudflare","104.18.":"Cloudflare","104.19.":"Cloudflare",
  "104.20.":"Cloudflare","104.21.":"Cloudflare","104.22.":"Cloudflare","104.24.":"Cloudflare",
  "104.25.":"Cloudflare","104.26.":"Cloudflare","104.27.":"Cloudflare",
  "162.159.":"Cloudflare","172.64.":"Cloudflare","172.65.":"Cloudflare",
  "151.101.":"Fastly CDN","199.232.":"Fastly CDN",
  "143.204.":"CloudFront CDN","99.86.":"CloudFront CDN",
};

// OPSEC-approved tools — these are the good guys
const TRUSTED_OPSEC_PROCS = {
  "protonvpn.exe": { name: "ProtonVPN", note: "Swiss VPN with no-logs policy. Your traffic is encrypted to Proton's servers." },
  "protonvpnservice.exe": { name: "ProtonVPN Service", note: "ProtonVPN background service — encrypting your traffic." },
  "mullvadvpn.exe": { name: "Mullvad VPN", note: "Privacy-first VPN. No account needed, accepts cash. One of the most trusted VPNs." },
  "mullvad-daemon.exe": { name: "Mullvad Daemon", note: "Mullvad background service — encrypting your traffic." },
  "signal.exe": { name: "Signal", note: "E2E encrypted messaging. Zero-knowledge architecture. The gold standard." },
  "tor.exe": { name: "Tor", note: "Onion routing through 3 relays. Maximum anonymity." },
  "firefox.exe": { name: "Firefox", note: "Open-source browser. Configure with privacy settings for best results." },
  "librewolf.exe": { name: "LibreWolf", note: "Privacy-hardened Firefox fork. No telemetry, no phoning home." },
  "mullvadbrowser.exe": { name: "Mullvad Browser", note: "Tor Browser without Tor — standardized fingerprint, no tracking." },
  "keepassxc.exe": { name: "KeePassXC", note: "Local-only password manager. No cloud, no sync, no data leaves your machine." },
  "bitwarden.exe": { name: "Bitwarden", note: "Open-source password manager with E2E encryption." },
  "thunderbird.exe": { name: "Thunderbird", note: "Open-source email client. Pair with ProtonMail Bridge for encrypted email." },
  "veracrypt.exe": { name: "VeraCrypt", note: "Full-disk encryption with plausible deniability (hidden volumes)." },
  "wireguard.exe": { name: "WireGuard", note: "Modern VPN protocol — fast, secure, minimal attack surface." },
  "openvpn.exe": { name: "OpenVPN", note: "Open-source VPN. Well-audited, widely deployed." },
  "openvpn-gui.exe": { name: "OpenVPN GUI", note: "OpenVPN graphical interface." },
  "i2p.exe": { name: "I2P", note: "Invisible Internet Project — anonymous overlay network." },
  "element.exe": { name: "Element (Matrix)", note: "Decentralized E2E encrypted messaging on Matrix protocol." },
  "session.exe": { name: "Session", note: "Onion-routed messenger. No phone number needed. Decentralized." },
  "briar.exe": { name: "Briar", note: "Mesh messaging — works without internet via Tor, WiFi, or Bluetooth." },
  "onionshare.exe": { name: "OnionShare", note: "Share files, host websites, and chat over Tor. Zero configuration." },
  "bleachbit.exe": { name: "BleachBit", note: "Open-source system cleaner. Securely deletes files and clears traces." },
  "qbittorrent.exe": { name: "qBittorrent", note: "Open-source torrent client. No ads, no miners, no telemetry." },
  "torbrowser.exe": { name: "Tor Browser", note: "Maximum anonymity browser. All traffic routed through Tor network." },
  "pihole": { name: "Pi-hole", note: "Network-wide ad and tracker blocking at DNS level." },
  "nextdns.exe": { name: "NextDNS", note: "Encrypted DNS with ad/tracker blocking." },
  "portmaster.exe": { name: "Portmaster", note: "Application firewall with per-app network control." },
  "simplewall.exe": { name: "simplewall", note: "Lightweight Windows firewall with outbound filtering." },
};

const TRUSTED_OPSEC_DOMAINS = [
  { re: /proton|protonvpn|protonmail|pm\.me/i, name: "Proton", note: "Swiss privacy company — ProtonMail, ProtonVPN, ProtonDrive. Zero-knowledge." },
  { re: /mullvad/i, name: "Mullvad", note: "Swedish VPN — no accounts, no logs, accepts cash." },
  { re: /signal\.org|whispersystems/i, name: "Signal", note: "Signal Foundation — E2E encrypted messaging infrastructure." },
  { re: /torproject|tor\.net/i, name: "Tor Project", note: "Tor relay network — onion routing for anonymity." },
  { re: /bitwarden/i, name: "Bitwarden", note: "Open-source password manager." },
  { re: /duckduckgo/i, name: "DuckDuckGo", note: "Privacy search engine — no tracking, no profiling." },
  { re: /quad9|dns9/i, name: "Quad9 DNS", note: "Swiss non-profit DNS with malware blocking. No logging." },
  { re: /nextdns/i, name: "NextDNS", note: "Encrypted DNS with customizable blocking." },
  { re: /mozilla\.org|firefox/i, name: "Mozilla", note: "Firefox and Mozilla services — open-source, privacy-focused." },
  { re: /eff\.org/i, name: "EFF", note: "Electronic Frontier Foundation — digital rights organization." },
  { re: /privacyguides|privacytools/i, name: "Privacy Guides", note: "Privacy recommendation resource." },
];

const PORT_NAMES = {
  80:"HTTP",443:"HTTPS",22:"SSH",21:"FTP",23:"Telnet",25:"SMTP",53:"DNS",110:"POP3",143:"IMAP",
  3389:"RDP",5900:"VNC",5901:"VNC",4444:"Meterpreter",5555:"ADB/Backdoor",6666:"IRC/Backdoor",
  6667:"IRC",6668:"IRC",6669:"IRC",6697:"IRC-SSL",1337:"Leet/Backdoor",31337:"Back Orifice",
  8888:"Alt-HTTP",9999:"Alt-HTTP",12345:"NetBus",54321:"Backdoor",1234:"Backdoor",4443:"Alt-HTTPS",
  8443:"Alt-HTTPS",2222:"Alt-SSH",1080:"SOCKS",3128:"Squid Proxy",8080:"HTTP Proxy",9090:"WebSocket",
  1433:"SQL Server",3306:"MySQL",5432:"PostgreSQL",6379:"Redis",27017:"MongoDB",11211:"Memcached",
  9200:"Elasticsearch",2049:"NFS",515:"LPD Print",631:"CUPS Print",27374:"SubSeven",
};

// Telemetry / tracking / ad domains — matched against RESOLVED hostnames (dynamic; catches
// these by domain on ANY IP, unlike the static TELEMETRY_IPS list). Distinctive patterns only.
const TELEMETRY_DOMAIN_PATTERNS = [
  [/(?:^|\.)(?:telemetry|vortex|watson|settings-win|self|v10|v20)\.?.*data\.microsoft\.com$/i, "Microsoft telemetry"],
  [/(?:^|\.)(?:telemetry|vortex|watson)\.microsoft\.com$/i, "Microsoft telemetry"],
  [/(?:^|\.)events\.data\.microsoft\.com$/i, "Microsoft telemetry"],
  [/(?:^|\.)(?:google-analytics|analytics\.google|googletagmanager)\.com$/i, "Google Analytics"],
  [/(?:^|\.)(?:doubleclick|googlesyndication|googleadservices)\.(?:net|com)$/i, "Google Ads/tracking"],
  [/(?:^|\.)(?:amazon-adsystem|adsystem\.amazon|media-amazon)\.com$/i, "Amazon ads"],
  [/(?:^|\.)(?:graph|connect|pixel)\.facebook\.com$|(?:^|\.)facebook\.net$|(?:^|\.)fbcdn\.net$/i, "Facebook/Meta tracking"],
  [/(?:^|\.)(?:scorecardresearch|quantserve|criteo|taboola|outbrain|adnxs|rubiconproject|pubmatic)\.com$/i, "Ad tracker"],
  [/(?:^|\.)(?:crashlytics|sentry\.io|bugsnag|app-measurement|firebaselogging)\.com$|(?:^|\.)sentry\.io$/i, "Crash/app telemetry"],
  [/(?:^|\.)(?:segment\.(?:io|com)|mixpanel|amplitude|fullstory|hotjar|heap|optimizely)\.com$/i, "Analytics SDK"],
  [/(?:^|\.)(?:adobedtm|demdex|omtrdc|everesttech)\.net$|(?:^|\.)2o7\.net$/i, "Adobe tracking"],
  [/(?:^|\.)(?:branch\.io|adjust\.com|appsflyer\.com|kochava\.com|singular\.net)$/i, "Attribution tracker"],
];

async function sniffNetwork() {
  const findings = [];

  // TCP established connections.
  let conns = [];
  try { const p = JSON.parse(await psAsync(`Get-NetTCPConnection -State Established -EA SilentlyContinue | Select-Object LocalPort,RemoteAddress,RemotePort,OwningProcess | ConvertTo-Json`)); conns = Array.isArray(p) ? p : (p ? [p] : []); } catch {}

  // UDP sockets — connectionless, so no remote peer; we surface notable/suspicious local ports.
  let udp = [];
  try { const p = JSON.parse(await psAsync(`Get-NetUDPEndpoint -EA SilentlyContinue | Where-Object { $_.LocalAddress -ne '127.0.0.1' -and $_.LocalAddress -ne '::1' } | Select-Object LocalAddress,LocalPort,OwningProcess | ConvertTo-Json`)); udp = Array.isArray(p) ? p : (p ? [p] : []); } catch {}

  if (!conns.length && !udp.length) return { findings, stats: {} };

  // Process map (name + path).
  const procMap = {};
  try {
    const p = JSON.parse(await psAsync(`Get-Process -EA SilentlyContinue | Select-Object Id,ProcessName,Path | ConvertTo-Json`));
    (Array.isArray(p)?p:[p]).forEach(x => { procMap[x.Id] = { name: x.ProcessName, path: x.Path || "" }; });
  } catch {}

  // ── Concurrent reverse DNS for EVERY unique remote IP (no 30-cap). One batched job:
  // fire all GetHostEntryAsync, wait up to 2.5s, collect whatever resolved. ──
  const dnsMap = {};
  const uniqIps = [...new Set(conns.map(c=>c.RemoteAddress).filter(ip => ip && ip!=="127.0.0.1" && ip!=="::1" && ip!=="0.0.0.0" && ip!=="::"))];
  if (uniqIps.length) {
    const list = uniqIps.map(ip=>`'${ip}'`).join(",");
    try {
      const r = JSON.parse(await psAsync(`$ips=@(${list}); $work=$ips | ForEach-Object { [pscustomobject]@{ip=$_; t=[System.Net.Dns]::GetHostEntryAsync($_)} }; try{ [System.Threading.Tasks.Task]::WaitAll([System.Threading.Tasks.Task[]]@($work.t), 2500) | Out-Null }catch{}; $res=@{}; foreach($w in $work){ try{ if($w.t.Status -eq 'RanToCompletion'){ $res[$w.ip]=$w.t.Result.HostName } }catch{} }; $res | ConvertTo-Json`));
      if (r && typeof r === "object") Object.assign(dnsMap, r);
    } catch {}
  }

  // ── Code-signature check for every unique process binary (cached). Unsigned/untrusted
  // binaries making outbound connections are a strong malware/C2 signal. ──
  const sigMap = {};
  const uniqPaths = [...new Set(Object.values(procMap).map(p=>p.path).filter(Boolean))].slice(0, 60);
  if (uniqPaths.length) {
    const list = uniqPaths.map(p=>`'${p.replace(/'/g,"''")}'`).join(",");
    try {
      const r = JSON.parse(await psAsync(`$paths=@(${list}); $res=@{}; foreach($p in $paths){ try{ $s=Get-AuthenticodeSignature -FilePath $p -EA SilentlyContinue; $res[$p]=$s.Status.ToString() }catch{} }; $res | ConvertTo-Json`));
      if (r && typeof r === "object") Object.assign(sigMap, r);
    } catch {}
  }
  const isUnsigned = path => path && sigMap[path] && sigMap[path] !== "Valid";

  const procConnCounts = {}, procDataMap = {};
  let totalConns = 0, telemetryConns = 0;
  // Black Crow's own processes (main + Chromium renderer/gpu/utility) all run from this exe.
  // Never flag ourselves as telemetry/cloud/unsigned — it's the user running this app.
  const selfPath = (process.execPath || "").toLowerCase();

  for (const c of conns) {
    if (c.RemoteAddress==="127.0.0.1"||c.RemoteAddress==="::1"||c.RemoteAddress==="0.0.0.0"||c.RemoteAddress==="::") continue;
    totalConns++;
    const procInfo = procMap[c.OwningProcess] || { name: "unknown", path: "" };
    const proc = procInfo.name.toLowerCase()+".exe";
    const procPath = procInfo.path || "";

    procConnCounts[proc] = (procConnCounts[proc] || 0) + 1;
    if (!procDataMap[proc]) procDataMap[proc] = { path: procPath, ips: new Set(), ports: new Set() };
    procDataMap[proc].ips.add(c.RemoteAddress);
    procDataMap[proc].ports.add(c.RemotePort);

    const hostname = dnsMap[c.RemoteAddress] || "";
    const isSelfApp = !!procPath && procPath.toLowerCase() === selfPath;

    // Telemetry: confirmed exact IP OR resolved-domain pattern (dynamic). Skip our own app.
    let telemMatch = isSelfApp ? null : (TELEMETRY_IPS[c.RemoteAddress] || null);
    if (!telemMatch && !isSelfApp && hostname) { for (const [re, label] of TELEMETRY_DOMAIN_PATTERNS) { if (re.test(hostname)) { telemMatch = label; break; } } }
    if (telemMatch) telemetryConns++;

    let cloudMatch = null;
    if (!telemMatch && !isSelfApp) { for (const [prefix, label] of Object.entries(CLOUD_PROVIDERS)) { if (prefix.endsWith(".") && c.RemoteAddress.startsWith(prefix)) { cloudMatch = label; break; } } }

    const alerts = [];
    const portName = PORT_NAMES[c.RemotePort] || "";
    const trustedProc = TRUSTED_OPSEC_PROCS[proc];
    let trustedDomain = null;
    if (hostname) { for (const td of TRUSTED_OPSEC_DOMAINS) { if (td.re.test(hostname)) { trustedDomain = td; break; } } }
    const isTrusted = trustedProc || trustedDomain || isSelfApp;

    if (isTrusted) {
      const t = trustedProc || trustedDomain;
      alerts.push({type:"OPSEC Approved", detail: t ? `${t.name} — ${t.note}` : "Black Crow Recon — this app's own connection (you're running it; no telemetry)", risk:"safe"});
    }
    if (telemMatch && !isTrusted) alerts.push({type:"Telemetry / Tracking",detail:`${telemMatch} — ${c.RemoteAddress}${hostname?' / '+hostname:''}`,risk:"medium"});

    // Unsigned binary making outbound connections — strong malware/C2 signal.
    if (isUnsigned(procPath) && !isTrusted) alerts.push({type:"Unsigned Process",detail:`${proc} is not code-signed (${sigMap[procPath]}) yet is making outbound connections to ${c.RemoteAddress}:${c.RemotePort}. Legitimate software is almost always signed — verify this binary.`,risk:"high"});

    if (!isTrusted) {
      if (SUSPICIOUS_PORTS.has(c.RemotePort)) alerts.push({type:"Suspicious Port",detail:`Outbound to port ${c.RemotePort}${portName?' ('+portName+')':''} — common C2/backdoor port`,risk:"high"});
      if (SUSPICIOUS_PORTS.has(c.LocalPort)&&!KNOWN_SAFE.has(proc)) alerts.push({type:"Suspicious Listener",detail:`Local port ${c.LocalPort}${PORT_NAMES[c.LocalPort]?' ('+PORT_NAMES[c.LocalPort]+')':''} open by non-system process`,risk:"high"});
      if (!KNOWN_SAFE.has(proc)&&c.RemotePort!==443&&c.RemotePort!==80) alerts.push({type:"Unknown Outbound",detail:`${proc} → ${c.RemoteAddress}:${c.RemotePort}${portName?' ('+portName+')':''}${hostname?' — '+hostname:''}`,risk:"medium"});
      if (c.RemotePort!==443&&c.RemotePort!==80&&c.RemotePort!==53&&!KNOWN_SAFE.has(proc)) alerts.push({type:"Non-Standard Port",detail:`${proc} using port ${c.RemotePort}${portName?' ('+portName+')':''}`,risk:"low"});
      if ([1433,3306,5432,6379,27017,11211,9200].includes(c.RemotePort)) alerts.push({type:"Database Connection",detail:`Connection to ${portName||'database'} on ${c.RemoteAddress}:${c.RemotePort}`,risk:"medium"});
    }

    if (cloudMatch && !isTrusted && !alerts.some(a=>a.risk==="high"||a.risk==="medium")) {
      const opsecNote = cloudMatch.includes("Google") ? "Google logs your IP, connection time, and app identity. Even non-tracking requests give Google metadata about your activity."
        : cloudMatch.includes("AWS") ? "Amazon Web Services sees your IP and request patterns. Many apps route through AWS — Amazon builds connection profiles."
        : cloudMatch.includes("Azure") ? "Microsoft Azure sees your IP and connection patterns even from non-Microsoft apps."
        : cloudMatch.includes("Cloudflare") ? "Cloudflare proxies ~20% of the web. They see your IP and every request to sites behind their network."
        : cloudMatch.includes("Fastly") || cloudMatch.includes("CloudFront") ? "CDN provider sees your IP and what content you're requesting."
        : "Cloud provider sees your IP and connection metadata.";
      alerts.push({type:"OPSEC: Cloud Infrastructure",detail:`${proc} → ${cloudMatch} (${c.RemoteAddress}${hostname?' / '+hostname:''}). App may be legitimate but ${opsecNote}`,risk:"low"});
    }

    if (!alerts.length && !isTrusted) alerts.push({type:"Active Connection",detail:`${proc} → ${c.RemoteAddress}:${c.RemotePort}${portName?' ('+portName+')':''}${hostname?' — '+hostname:''}. Every outbound connection leaks your IP and reveals what software you use.`,risk:"info"});

    findings.push({
      process: proc, processPath: procPath, pid: c.OwningProcess,
      remoteIp: c.RemoteAddress, remotePort: c.RemotePort, localPort: c.LocalPort,
      hostname, portName, proto: "TCP",
      signed: procPath ? (sigMap[procPath] || "unknown") : "system",
      telemetry: telemMatch || null, cloud: cloudMatch || null,
      trusted: isTrusted ? ((trustedProc || trustedDomain) ? (trustedProc || trustedDomain).name : "Black Crow Recon") : null,
      connCount: 0, alerts
    });
  }

  // ── UDP sockets on notable/suspicious local ports (no remote peer — Windows doesn't
  // track UDP connection state). De-duped per process+port. ──
  const seenUdp = new Set();
  for (const u of udp) {
    const port = u.LocalPort;
    const procInfo = procMap[u.OwningProcess] || { name: "unknown", path: "" };
    const proc = procInfo.name.toLowerCase()+".exe";
    const key = proc+":"+port;
    if (seenUdp.has(key)) continue;
    const notable = SUSPICIOUS_PORTS.has(port) || (port < 1024 && !KNOWN_SAFE.has(proc)) || !!PORT_NAMES[port];
    if (!notable) continue;
    seenUdp.add(key);
    const portName = PORT_NAMES[port] || "";
    const risk = SUSPICIOUS_PORTS.has(port) ? "high" : "low";
    findings.push({
      process: proc, processPath: procInfo.path || "", pid: u.OwningProcess,
      remoteIp: u.LocalAddress, remotePort: port, localPort: port,
      hostname: "", portName, proto: "UDP",
      signed: procInfo.path ? (sigMap[procInfo.path] || "unknown") : "system",
      telemetry: null, cloud: null, trusted: null, connCount: 0,
      alerts: [{ type:"UDP Socket", detail:`${proc} has a UDP socket on port ${port}${portName?' ('+portName+')':''}. UDP is connectionless so Windows doesn't track remote peers, but ${risk==="high"?'this is a known C2/backdoor port':'non-system UDP services are used for QUIC, telemetry, and P2P'}.`, risk }]
    });
  }

  findings.forEach(f => { f.connCount = procConnCounts[f.process] || 1; });

  const procSummary = Object.entries(procConnCounts)
    .sort((a,b) => b[1]-a[1]).slice(0, 15)
    .map(([proc, count]) => ({ process: proc, connections: count, path: procDataMap[proc]?.path || "", uniqueIps: procDataMap[proc]?.ips.size || 0, uniquePorts: procDataMap[proc]?.ports.size || 0 }));

  return {
    findings,
    stats: { totalConnections: totalConns, telemetryConnections: telemetryConns, uniqueProcesses: Object.keys(procConnCounts).length, procSummary }
  };
}

// ═══════════════════════════════════════════════════════════════
// FILE SCANNER — local static malware triage (heuristics + YARA / CAPA / PE-sieve)
// STATIC ONLY: every step READS the file/process; nothing is ever executed.
// ═══════════════════════════════════════════════════════════════

function scannerToolPath(names){
  for (const n of names){ try { const r = execSync(`where ${n}`, { stdio:["pipe","pipe","pipe"], timeout:2500 }).toString().trim().split(/\r?\n/)[0]; if (r) return r; } catch {} }
  return null;
}
// Bundled engines ship inside the app: dev → <project>/engines, packaged → resources/engines.
function enginesDir(){ return app.isPackaged ? path.join(process.resourcesPath, "engines") : path.join(__dirname, "..", "engines"); }
function firstExisting(paths){ for (const p of paths){ try { if (p && fs.existsSync(p)) return p; } catch {} } return null; }
function dirHasYara(d){ try { return fs.existsSync(d) && fs.readdirSync(d).some(f=>/\.ya?ra?$/i.test(f)); } catch { return false; } }
function enginesStatus(){
  const ed = enginesDir();
  // bundled binary first, then PATH, then known install dirs
  const yara = firstExisting([path.join(ed,"yara","yara64.exe"), path.join(ed,"yara","yara.exe")])
    || scannerToolPath(["yara64.exe","yara.exe"])
    || firstExisting(["C:\\Program Files\\YARA\\yara64.exe","C:\\ProgramData\\chocolatey\\bin\\yara64.exe"]);
  const yarac = firstExisting([path.join(ed,"yara","yarac64.exe")]) || scannerToolPath(["yarac64.exe"]);
  const capa = firstExisting([path.join(ed,"capa","capa.exe")]) || scannerToolPath(["capa.exe","capa"]);
  const pesieve = firstExisting([path.join(ed,"pesieve","pe-sieve64.exe"), path.join(ed,"pesieve","pe-sieve.exe"), path.join(ed,"pesieve","pe-sieve32.exe")])
    || scannerToolPath(["pe-sieve64.exe","pe-sieve.exe","pe-sieve32.exe"]);
  // rules: scan BOTH the bundled set and the user-updated set (Update Rules writes to userData)
  const bundledRules = path.join(ed, "yara-rules");
  const userRules = path.join(app.getPath("userData"), "yara-rules");
  const ruleDirs = [bundledRules, userRules].filter(dirHasYara);
  const hasRules = ruleDirs.length > 0;
  return { yara: !!yara, capa: !!capa, pesieve: !!pesieve, rules: hasRules,
    _yara:yara, _yarac:yarac, _capa:capa, _pesieve:pesieve,
    _ruleDirs:ruleDirs, _userRules:userRules, _rulesDir:(ruleDirs[0]||userRules) };
}

function shannonEntropy(buf){
  if (!buf || !buf.length) return 0;
  const counts = new Array(256).fill(0);
  for (let i=0;i<buf.length;i++) counts[buf[i]]++;
  let e=0; const len=buf.length;
  for (let i=0;i<256;i++){ if(!counts[i]) continue; const p=counts[i]/len; e -= p*Math.log2(p); }
  return e;
}
function detectFileType(buf, filePath){
  const ext = (path.extname(filePath)||"").toLowerCase();
  if (buf.length>=2 && buf[0]===0x4d && buf[1]===0x5a) return { type:"PE32 EXE", isPE:true };
  if (buf.length>=20 && buf[0]===0x4c && buf[1]===0 && buf[2]===0 && buf[3]===0 && buf[4]===0x01 && buf[5]===0x14 && buf[6]===0x02) return { type:"Shortcut (LNK)" };
  if (buf.length>=4 && buf[0]===0x50 && buf[1]===0x4b){ if (/\.(docx|xlsx|pptx|docm|xlsm|pptm)$/i.test(ext)) return { type:"Office/OOXML" }; return { type:"Archive (ZIP)" }; }
  if (buf.length>=8 && buf[0]===0xd0 && buf[1]===0xcf && buf[2]===0x11 && buf[3]===0xe0) return { type:"Office/OLE" };
  if (buf.length>=4 && buf.slice(0,4).toString("latin1")==="%PDF") return { type:"PDF" };
  if (buf.length>=4 && buf[0]===0x7f && buf[1]===0x45 && buf[2]===0x4c && buf[3]===0x46) return { type:"ELF (Linux)" };
  if (/\.(ps1|bat|cmd|vbs|js|jse|hta|wsf|scr)$/i.test(ext)) return { type:"Script" };
  return { type: ext ? ext.slice(1).toUpperCase()+" file" : "Unknown" };
}
const SUSPICIOUS_APIS = ["CreateRemoteThread","VirtualAllocEx","WriteProcessMemory","NtUnmapViewOfSection","QueueUserAPC","SetWindowsHookEx","VirtualProtect","GetProcAddress","LoadLibraryA","WinExec","ShellExecuteA","URLDownloadToFileA","InternetOpenA","WSASocketA","CryptEncrypt","IsDebuggerPresent","CheckRemoteDebuggerPresent","NtQueryInformationProcess","RegSetValueExA","CreateServiceA","AdjustTokenPrivileges","CreateProcessA"];
// Walk the PE import directory. Returns { names, entries } where entries are ordered
// "dll.func" strings (lowercased) — the input to imphash.
function parseImports(buf, peOff, secList){
  const names=[], entries=[];
  try {
    const optOff = peOff+24; if (optOff+2 > buf.length) return { names, entries };
    const pe32plus = buf.readUInt16LE(optOff)===0x20b;
    const ddOff = optOff + (pe32plus?112:96);            // start of data directories
    if (ddOff+16 > buf.length) return { names, entries };
    const impRva = buf.readUInt32LE(ddOff+8);            // data directory [1] = import table
    if (!impRva) return { names, entries };
    const rva2off=(rva)=>{ for(const s of secList){ const span=Math.max(s.vsize,s.rawSize); if(s.va<=rva && rva < s.va+span){ const o=s.rawPtr+(rva-s.va); return (o>=0 && o<buf.length)?o:-1; } } return -1; };
    const cstr=(off)=>{ if(off<0||off>=buf.length) return ""; let e=off; while(e<buf.length && buf[e]!==0 && e-off<256) e++; return buf.slice(off,e).toString("latin1"); };
    let dOff = rva2off(impRva); const seen=new Set();
    for (let i=0; dOff>=0 && dOff+20<=buf.length && i<256; i++, dOff+=20){
      const oft=buf.readUInt32LE(dOff), nameRva=buf.readUInt32LE(dOff+12), ft=buf.readUInt32LE(dOff+16);
      if (oft===0 && nameRva===0 && ft===0) break;        // null terminator
      const thunkRva = oft || ft; if (!thunkRva) continue;
      const dll = cstr(rva2off(nameRva)).toLowerCase().replace(/\.(dll|ocx|sys|cpl|drv)$/,"");   // for imphash
      let tOff = rva2off(thunkRva); const step = pe32plus?8:4;
      for (let k=0; tOff>=0 && tOff+step<=buf.length && k<4096; k++, tOff+=step){
        const val = pe32plus ? buf.readBigUInt64LE(tOff) : BigInt(buf.readUInt32LE(tOff));
        if (val===0n) break;
        const ordinalFlag = pe32plus ? (val & 0x8000000000000000n)!==0n : (val & 0x80000000n)!==0n;
        if (ordinalFlag) continue;                          // import by ordinal — no name
        const ibn = rva2off(Number(val & 0x7fffffffn));
        if (ibn<0) continue;
        const fn = cstr(ibn+2);                             // skip 2-byte hint
        if (fn){ if(dll) entries.push(dll+"."+fn.toLowerCase()); if(!seen.has(fn)){ seen.add(fn); names.push(fn); } if (names.length>=300) return { names, entries }; }
      }
    }
  } catch {}
  return { names, entries };
}
function parsePE(buf){
  const out = { isPE:false, timestamp:"", sections:[], imports:[], suspiciousImports:[], imphash:"" };
  try {
    if (buf.length<0x40 || buf[0]!==0x4d || buf[1]!==0x5a) return out;
    const peOff = buf.readUInt32LE(0x3c);
    if (peOff+24 > buf.length || buf.readUInt32LE(peOff)!==0x00004550) return out;
    out.isPE = true;
    const numSections = buf.readUInt16LE(peOff+6);
    const ts = buf.readUInt32LE(peOff+8);
    // Modern reproducible builds put a content hash in TimeDateStamp, not a real date —
    // only keep it if it parses to a plausible year (else it's noise, not a forged date).
    if (ts){ const d=new Date(ts*1000), y=d.getUTCFullYear(); out.timestamp = (y>=1990 && y<=new Date().getUTCFullYear()+1) ? d.toISOString().slice(0,10) : ""; }
    const optSize = buf.readUInt16LE(peOff+20);
    let secOff = peOff + 24 + optSize; const secList=[];
    for (let i=0;i<numSections && secOff+40<=buf.length;i++,secOff+=40){
      const name = buf.slice(secOff, secOff+8).toString("latin1").replace(/\0+$/,"");
      const vsize = buf.readUInt32LE(secOff+8), va = buf.readUInt32LE(secOff+12);
      const rawSize = buf.readUInt32LE(secOff+16), rawPtr = buf.readUInt32LE(secOff+20);
      let ent = 0;
      if (rawPtr && rawSize && rawPtr+rawSize<=buf.length) ent = shannonEntropy(buf.slice(rawPtr, rawPtr+rawSize));
      out.sections.push({ name: name||"?", entropy: Math.round(ent*100)/100 });
      secList.push({ va, vsize, rawSize, rawPtr });
    }
    // real import table — names actually linked, not strings that merely appear in the file
    const imp = parseImports(buf, peOff, secList);
    out.imports = imp.names;
    out.imphash = imp.entries.length ? crypto.createHash("md5").update(imp.entries.join(",")).digest("hex") : "";
    if (out.imports.length){ const set=new Set(SUSPICIOUS_APIS); out.suspiciousImports = out.imports.filter(a=>set.has(a)); }
    else { const ascii = buf.toString("latin1"); for (const api of SUSPICIOUS_APIS){ if (ascii.includes(api)) out.suspiciousImports.push(api); } } // fallback when import table is unreadable (packed)
  } catch {}
  return out;
}
function extractIocs(buf){
  const out = { urls:[], ips:[], commands:[], registry:[], wallets:[] };
  let txt=""; try { txt = buf.toString("latin1"); } catch { return out; }
  const seen=new Set(); const add=(arr,v)=>{ v=String(v).trim(); if(v && !seen.has(v) && arr.length<25){ seen.add(v); arr.push(v); } };
  let m;
  const urlRe=/https?:\/\/[A-Za-z0-9\-._~:\/?#\[\]@!$&'()*+,;=%]{6,300}/gi; while((m=urlRe.exec(txt))) add(out.urls,m[0].replace(/[.,;:'")\]}]+$/,"")); // valid URL chars only — stops at binary garbage; trim trailing punctuation
  const ipRe=/\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?::\d{1,5})?\b/g; while((m=ipRe.exec(txt))){ const ip=m[0].split(":")[0]; if(!/^(0|127|255|10|169\.254)\.|^192\.168\./.test(ip)) add(out.ips,m[0]); }
  // expanded command set — LOLBins + destructive / evasion commands
  const cmdRe=/(?:powershell|pwsh|cmd\.exe|cmd\s+\/c|wscript|cscript|rundll32|regsvr32|mshta|certutil|bitsadmin|vssadmin|wmic|schtasks|reg\s+(?:add|delete)|netsh|sc\s+create|net\s+user|taskkill|wevtutil|icacls|cipher\s+\/w)[^\r\n"']{0,160}/gi; while((m=cmdRe.exec(txt))) add(out.commands,m[0]);
  const regRe=/HK(?:LM|CU|CR|U|EY_[A-Z_]+)\\[^\s"'<>\r\n]{4,160}/g; while((m=regRe.exec(txt))) add(out.registry,m[0]);
  // crypto wallets — distinctive formats only (low false-positive): BTC bech32 + Monero
  const btc=/\bbc1[ac-hj-np-z02-9]{25,62}\b/g; while((m=btc.exec(txt))) add(out.wallets,"BTC "+m[0]);
  const xmr=/\b4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b/g; while((m=xmr.exec(txt))) add(out.wallets,"XMR "+m[0]);
  return out;
}
// ── Fuzzy hash (ssdeep-style CTPH, pure JS, no external tool) ──
// Produces "blocksize:h1:h2" so near-identical files share a similar signature.
// Self-consistent for in-app clustering / a local known-bad fuzzy DB.
function fuzzyHash(buf){
  const SLEN=64, MINB=3, B64="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  if (!buf || buf.length < 16) return "";
  let blocksize=MINB; while (blocksize*SLEN < buf.length) blocksize*=2;
  const HASH_INIT=0x28021967, PRIME=0x01000193;
  const sum=(h,b)=>((Math.imul(h,PRIME))^b)>>>0;
  let tries=0;
  while (true){
    let sig1="", sig2="", h1=HASH_INIT, h2=HASH_INIT;
    // ssdeep 7-byte rolling hash
    const win=new Array(7).fill(0); let r1=0,r2=0,r3=0,n=0;
    for (let i=0;i<buf.length;i++){
      const b=buf[i];
      r2=(r2 - r1 + 7*b)>>>0; r1=(r1 + b - win[n])>>>0; win[n]=b; n=(n+1)%7; r3=((r3<<5)^b)>>>0;
      const rh=(r1+r2+r3)>>>0;
      h1=sum(h1,b); h2=sum(h2,b);
      if (rh % blocksize === blocksize-1 && sig1.length < SLEN-1){ sig1+=B64[h1%64]; h1=HASH_INIT; }
      if (rh % (blocksize*2) === blocksize*2-1 && sig2.length < SLEN/2-1){ sig2+=B64[h2%64]; h2=HASH_INIT; }
    }
    sig1+=B64[h1%64]; sig2+=B64[h2%64];
    if (blocksize>MINB && sig1.length < SLEN/2 && ++tries<=4){ blocksize=Math.floor(blocksize/2); continue; }
    return blocksize+":"+sig1+":"+sig2;
  }
}
function fuzzyLev(a,b){ const m=a.length,n=b.length; if(!m)return n; if(!n)return m; let prev=Array.from({length:n+1},(_,j)=>j); for(let i=1;i<=m;i++){ const cur=[i]; for(let j=1;j<=n;j++) cur[j]=Math.min(prev[j]+1,cur[j-1]+1,prev[j-1]+(a[i-1]===b[j-1]?0:1)); prev=cur; } return prev[n]; }
// Similarity 0–100 between two fuzzy hashes (for matching against a known-bad list).
function fuzzyCompare(a,b){
  if(!a||!b) return 0; const pa=String(a).split(":"), pb=String(b).split(":");
  if(pa.length<3||pb.length<3) return 0; const bsA=+pa[0], bsB=+pb[0];
  let s1,s2; if(bsA===bsB){ s1=pa[1]; s2=pb[1]; } else if(bsA===bsB*2){ s1=pa[2]; s2=pb[1]; } else if(bsB===bsA*2){ s1=pa[1]; s2=pb[2]; } else return 0;
  if(s1===s2) return 100; const ml=Math.max(s1.length,s2.length)||1;
  return Math.max(0, Math.round(100*(1 - fuzzyLev(s1,s2)/ml)));
}
// ── Lightweight in-process deobfuscation (base64 / hex / single-byte XOR) ──
// Decodes hidden blobs and re-extracts IOCs from them — the high-signal part of FLOSS without
// running the sample or shipping an external tool.
function deobfStrings(buf){
  const out={ urls:[], ips:[], commands:[], found:0 };
  if (!buf || !buf.length) return out;
  const seen=new Set(); const add=(arr,v)=>{ v=String(v).slice(0,300).trim(); if(v && !seen.has(v) && arr.length<15){ seen.add(v); arr.push(v); } };
  const harvest=(s)=>{ if(!s) return; if(s.length>1048576) s=s.slice(0,1048576); let m;
    const u=/https?:\/\/[^\s"'<>\\)]{6,200}/gi; while((m=u.exec(s))) add(out.urls,m[0]);
    const ip=/\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g; while((m=ip.exec(s))){ if(!/^(0|127|255|10|169\.254)\.|^192\.168\./.test(m[0])) add(out.ips,m[0]); }
    const c=/(?:powershell|cmd\.exe|rundll32|regsvr32|mshta|certutil|bitsadmin|Invoke-\w+|DownloadString|FromBase64String|IEX)[^\r\n"']{0,160}/gi; while((m=c.exec(s))) add(out.commands,m[0]);
  };
  // Only the first 4 MB, and bound each blob to 512 chars — a multi-MB base64/hex run is resource
  // data, not a hidden IOC, and decoding it would blow memory/stack (the crash this replaces).
  const region = buf.length>4194304 ? buf.slice(0,4194304) : buf;
  const txt=region.toString("latin1"); let m, cnt;
  cnt=0; const b64=/[A-Za-z0-9+/]{20,512}={0,2}/g; while((m=b64.exec(txt)) && cnt<200){ cnt++; try{ const d=Buffer.from(m[0],"base64").toString("latin1"); if(/[ -~]{6,}/.test(d.slice(0,4096))) harvest(d); }catch{} }
  cnt=0; const hex=/(?:[0-9A-Fa-f]{2}){10,512}/g; while((m=hex.exec(txt)) && cnt<200){ cnt++; try{ harvest(Buffer.from(m[0],"hex").toString("latin1")); }catch{} }
  // single-byte XOR brute over a capped sample — only report clear URLs (low false-positive)
  const sample=buf.slice(0, Math.min(buf.length, 64*1024));
  for (let k=1;k<256;k++){ const xb=Buffer.allocUnsafe(sample.length); for(let i=0;i<sample.length;i++) xb[i]=sample[i]^k; const s=xb.toString("latin1"); if(s.includes("http://")||s.includes("https://")){ const um=s.match(/https?:\/\/[ -~]{6,120}/); if(um) add(out.urls, um[0]+" (xor key "+k+")"); } }
  out.found=out.urls.length+out.ips.length+out.commands.length;
  return out;
}
async function fileSignature(filePath){
  try {
    const ps = `$s=Get-AuthenticodeSignature -FilePath '${filePath.replace(/'/g,"''")}' -EA SilentlyContinue; $c=$s.SignerCertificate; [pscustomobject]@{status=$s.Status.ToString(); subject=$c.Subject; issuer=$c.Issuer; notAfter=$(if($c){$c.NotAfter.ToString('o')}else{''})} | ConvertTo-Json`;
    const o = JSON.parse(await psAsync(ps));
    const cn=(s)=>{ const m=String(s||"").match(/CN=([^,]+)/); return m?m[1].trim():""; };
    let status = o.status||"Unknown";
    // Non-PE types (txt, images) can't be Authenticode-signed — normalize to "no signature."
    if (/UnknownError|NotSupported|Incompatible/i.test(status)) status = "NotSigned";
    const signer = cn(o.subject), issuer = cn(o.issuer);
    const out = { status, signer, issuer };
    // Cert anomalies — a Valid status already means trusted+unexpired, but capture the rest.
    out.tampered = status === "HashMismatch";                 // file modified AFTER signing
    out.untrusted = status === "NotTrusted" || status === "UnknownTrust";
    out.selfSigned = !!(o.subject && o.issuer && o.subject === o.issuer && status !== "Valid");
    if (o.notAfter){ const exp=new Date(o.notAfter); if(!isNaN(exp) && exp < new Date()) out.expired = true; }
    return out;
  } catch { return { status:"NotSigned", signer:"" }; }
}
async function runYaraScan(yaraBin, ruleDirs, filePath){
  const out=[]; const dirs = Array.isArray(ruleDirs) ? ruleDirs : [ruleDirs];
  try {
    // classic YARA needs rule FILES, not a directory — gather every .yar across the rule dirs.
    // Build rule-name -> source-file map so each match is attributed to its real ruleset.
    const files=[]; const srcOf={};
    for (const d of dirs){
      let fl=[]; try { fl = fs.readdirSync(d).filter(f=>/\.ya?ra?$/i.test(f)); } catch {}
      for (const f of fl){
        const full=path.join(d,f); files.push(full);
        try { const txt=fs.readFileSync(full,"utf8"); let rm; const rr=/^[ \t]*(?:private[ \t]+|global[ \t]+)*rule[ \t]+([A-Za-z_][A-Za-z0-9_]*)/gm;
          while((rm=rr.exec(txt))){ if(!(rm[1] in srcOf)) srcOf[rm[1]]=f.replace(/\.ya?ra?$/i,""); } } catch {}
      }
    }
    if (!files.length) return out;
    const ruleArgs = files.map(f=>`"${f}"`).join(" ");
    const raw = await new Promise(res=>{ exec(`"${yaraBin}" -w ${ruleArgs} "${filePath}"`, { timeout:30000, maxBuffer:1024*1024*5 }, (e,so)=>res(so||"")); });
    for (const line of String(raw).split(/\r?\n/)){
      const t=line.trim(); if(!t || t.startsWith("error")) continue;
      const m=t.match(/^(\S+)(?:\s+\[([^\]]*)\])?\s+/);
      if (m && m[1]) out.push({ rule:m[1], tags:(m[2]?m[2].split(","):[]).map(x=>x.trim()).filter(Boolean), source: srcOf[m[1]] || "local rules" });
    }
  } catch {}
  return out;
}
async function runCapaScan(capaBin, filePath){
  try {
    // capa does full static disassembly (slow — can be 1–3 min). It's opt-in (toggle), so give it
    // real headroom; on timeout it returns null and the pipeline moves on.
    const raw = await new Promise(res=>{ exec(`"${capaBin}" -j "${filePath}"`, { timeout:240000, maxBuffer:1024*1024*64 }, (e,so)=>res(so||"")); });
    const j = JSON.parse(raw);
    const groups = { injection:[], persistence:[], network:[], antiAnalysis:[], crypto:[], collection:[] };
    const rules = (j.rules && typeof j.rules==="object") ? Object.values(j.rules) : [];
    for (const r of rules){
      const name = (r.meta && r.meta.name) || ""; if (!name) continue;
      const ns = ((r.meta && r.meta.namespace) || "").toLowerCase();
      // map by capa NAMESPACE (structured), not loose keywords — so generic process/file ops aren't mislabeled injection
      const key = /inject|hollow|shellcode|remote.thread/.test(ns) ? "injection"
        : /persistence|autostart|registry.run|\bservice\b|scheduled.task/.test(ns) ? "persistence"
        : /communication|\bhttp\b|\bdns\b|\bftp\b|socket|\bc2\b|network/.test(ns) ? "network"
        : /anti-analysis|anti-debug|anti-vm|evasion|packer|obfuscat/.test(ns) ? "antiAnalysis"
        : /encrypt|crypto|ransom|encoding|hashing|\bxor\b|\brc4\b|base64/.test(ns) ? "crypto"
        : /keylog|keyboard|clipboard|screenshot|capture|credential|collection|steal/.test(ns) ? "collection" : null;
      if (key && groups[key].length<10 && !groups[key].includes(name)) groups[key].push(name);
    }
    return groups;
  } catch { return null; }
}
async function runPeSieveScan(peBin, pid){
  try {
    const raw = await new Promise(res=>{ exec(`"${peBin}" /pid ${parseInt(pid,10)} /json /quiet`, { timeout:30000, maxBuffer:1024*1024*10 }, (e,so)=>res(so||"")); });
    let j=null; try{ j=JSON.parse(raw); }catch{}
    const s = j && (j.scan_report || j.summary || j) || {};
    const susp = (s.summary && (s.summary.total_suspicious||s.summary.suspicious)) || s.total_suspicious || s.suspicious || 0;
    const findings = susp>0 ? [`${susp} suspicious memory region(s) — possible hollowing/injection`] : [];
    return { scanned:true, suspicious: susp>0, findings };
  } catch { return { scanned:false, suspicious:false, findings:[] }; }
}
function httpsGetJson(url,_hop){ return new Promise((resolve,reject)=>{ if((_hop||0)>5) return reject(new Error("too many redirects")); const req=require("https").get(url,{headers:{"User-Agent":"blackcrow"}},res=>{ if(res.statusCode>=300&&res.statusCode<400&&res.headers.location){ res.resume(); return resolve(httpsGetJson(res.headers.location,(_hop||0)+1)); } let d=""; res.setEncoding("utf8"); res.on("data",c=>d+=c); res.on("end",()=>{ try{ resolve(JSON.parse(d)); }catch(e){ reject(e); } }); }); req.on("error",reject); req.setTimeout(60000,()=>req.destroy(new Error("timeout"))); }); }
function httpsGetFile(url,dest,_hop){ return new Promise((resolve,reject)=>{ if((_hop||0)>5) return reject(new Error("too many redirects")); const req=require("https").get(url,{headers:{"User-Agent":"blackcrow"}},res=>{ if(res.statusCode>=300&&res.statusCode<400&&res.headers.location){ res.resume(); return resolve(httpsGetFile(res.headers.location,dest,(_hop||0)+1)); } if(res.statusCode!==200){ res.resume(); return reject(new Error("HTTP "+res.statusCode)); } const f=fs.createWriteStream(dest); res.pipe(f); f.on("finish",()=>f.close(()=>resolve())); f.on("error",reject); }); req.on("error",reject); req.setTimeout(180000,()=>req.destroy(new Error("timeout"))); }); }
function httpsGetBuffer(url,ms,_hop){ return new Promise((resolve,reject)=>{ if((_hop||0)>5) return reject(new Error("too many redirects")); const req=require("https").get(url,{headers:{"User-Agent":"blackcrow"}},res=>{ if(res.statusCode>=300&&res.statusCode<400&&res.headers.location){ res.resume(); return resolve(httpsGetBuffer(res.headers.location,ms,(_hop||0)+1)); } if(res.statusCode!==200){ res.resume(); return reject(new Error("HTTP "+res.statusCode)); } const chunks=[]; res.on("data",c=>chunks.push(c)); res.on("end",()=>resolve(Buffer.concat(chunks))); }); req.on("error",reject); req.setTimeout(ms||180000,()=>req.destroy(new Error("timeout"))); }); }
// Extract a ZIP's entries (deflate or stored) — for the big abuse.ch ZIP feeds.
function unzipEntries(buf){
  const out=[];
  try {
    let eocd=-1; for(let i=buf.length-22;i>=0&&i>buf.length-65557;i--){ if(buf.readUInt32LE(i)===0x06054b50){eocd=i;break;} }
    if(eocd<0) return out;
    const count=buf.readUInt16LE(eocd+10); let off=buf.readUInt32LE(eocd+16);
    for(let n=0;n<count&&off+46<=buf.length;n++){
      if(buf.readUInt32LE(off)!==0x02014b50) break;
      const compSize=buf.readUInt32LE(off+20);
      const nameLen=buf.readUInt16LE(off+28), extraLen=buf.readUInt16LE(off+30), commentLen=buf.readUInt16LE(off+32), lhOff=buf.readUInt32LE(off+42);
      const name=buf.slice(off+46,off+46+nameLen).toString("utf8");
      if(lhOff+30<=buf.length && buf.readUInt32LE(lhOff)===0x04034b50){
        const method=buf.readUInt16LE(lhOff+8), lNameLen=buf.readUInt16LE(lhOff+26), lExtraLen=buf.readUInt16LE(lhOff+28);
        const dataStart=lhOff+30+lNameLen+lExtraLen, comp=buf.slice(dataStart,dataStart+compSize);
        let data=null; try { data = method===0 ? comp : require("zlib").inflateRawSync(comp); } catch {}
        if(data) out.push({ name, data });
      }
      off+=46+nameLen+extraLen+commentLen;
    }
  } catch {}
  return out;
}
function settingsPath(){ return path.join(app.getPath("userData"),"bcr-settings.json"); }
function readSettings(){ try{ return JSON.parse(fs.readFileSync(settingsPath(),"utf8")); }catch{ return {}; } }
function writeSettings(o){ try{ fs.writeFileSync(settingsPath(), JSON.stringify(o)); }catch{} }
function buildIndicators(r, filePath){
  const ind=[]; const base=path.basename(filePath).toLowerCase(); const loc=String(filePath).toLowerCase();
  const isPE = r.pe && r.pe.isPE;
  if (isPE && /\.(pdf|docx?|jpe?g|png|txt|mp4|zip)\.exe$/i.test(base)) ind.push({id:"dblext",label:"Disguised executable",fact:`Double extension '${path.basename(filePath)}' — header is PE`,severity:"high"});
  else if (isPE && /\.(pdf|docx?|jpe?g|png|txt)$/i.test(base)) ind.push({id:"mismatch",label:"Extension/header mismatch",fact:`Extension ${path.extname(base)} but header is PE`,severity:"high"});
  const unsigned = !(r.signature && r.signature.status==="Valid");
  // Injection-API references are normal for signed system binaries (they EXPORT these names),
  // so only flag them on an UNSIGNED file — that's where it's actually a signal.
  if (r.pe && unsigned){ const inj=r.pe.suspiciousImports.filter(a=>/RemoteThread|VirtualAllocEx|WriteProcessMemory|QueueUserAPC|NtUnmapView/.test(a)); if(inj.length) ind.push({id:"inj",label:"Imports injection APIs",fact:inj.join(", "),severity:"high"}); }
  const hi = r.pe && r.pe.sections.find(s=>s.entropy>=7.2);
  if (hi) ind.push({id:"entropy",label:"High-entropy section",fact:`${hi.name} entropy ${hi.entropy} — packed/encrypted`,severity:"med"});
  else if (r.entropy>=7.4) ind.push({id:"entropy2",label:"High overall entropy",fact:`Entropy ${r.entropy} — packed/encrypted`,severity:"med"});
  if (/\\temp\\|\\appdata\\local\\temp|\\downloads\\|\\public\\|\$recycle/.test(loc)) ind.push({id:"loc",label:"Suspicious location",fact:`Located in ${path.dirname(filePath)}`,severity:"med"});
  if (unsigned){ const ns=!r.signature||r.signature.status==="NotSigned"; ind.push({id:"sig",label:ns?"Unsigned binary":"Invalid signature",fact:`Authenticode: ${(r.signature&&r.signature.status)||"Unknown"}`,severity: ns?"med":"high"}); }
  if (isPE && r.pe.timestamp && unsigned){ const y=parseInt(r.pe.timestamp.slice(0,4),10); if(y && y<2000) ind.push({id:"ts",label:"Old compile timestamp",fact:`Compiled ${r.pe.timestamp}`,severity:"low"}); }
  return ind;
}
// ── Behavior/capability engine — type-routed, in-process, no external tools ──
// Win32 PEs: map the import table to capabilities. .NET / import-poor: scan metadata strings.
// Scripts/Office/PDF/Archive: pattern checks. Milliseconds, never executes the file.
const CAP_APIS = [
  // True keylogging = installing an input HOOK (used by spyware). Distinct from hotkey polling below.
  { cap:"Keylogging (input hook)", sev:"high", apis:["SetWindowsHookEx","RegisterRawInputDevices","GetRawInputData"], net:["KeyboardHook","SetWindowsHookEx","KeyLogger"] },
  // Polling key state = game-cheat hotkeys AND keyloggers both do this — weaker signal on its own.
  { cap:"Keyboard input read", sev:"low", apis:["GetAsyncKeyState","GetKeyState","GetKeyboardState","RegisterHotKey"], net:["GetAsyncKeyState"] },
  { cap:"Clipboard access", sev:"med", apis:["OpenClipboard","GetClipboardData","SetClipboardData"], net:["Clipboard.Get","Clipboard.Set","Forms.Clipboard"] },
  // Real injection needs alloc + remote-thread/context, not just a memory write.
  { cap:"Code injection", sev:"high", apis:["CreateRemoteThread","VirtualAllocEx","NtUnmapViewOfSection","ZwUnmapViewOfSection","QueueUserAPC","SetThreadContext","NtCreateThreadEx","RtlCreateUserThread","NtMapViewOfSection"], net:["CreateRemoteThread"] },
  // Memory write alone = trainers/cheats edit game memory; also a building block of injection.
  { cap:"Process memory write", sev:"med", apis:["WriteProcessMemory","NtWriteVirtualMemory"], net:["WriteProcessMemory"] },
  { cap:"Process memory read", sev:"med", apis:["ReadProcessMemory","NtReadVirtualMemory","OpenProcess"], net:["ReadProcessMemory","Memory.Read"] },
  { cap:"Network / C2", sev:"med", apis:["InternetOpen","InternetConnect","HttpSendRequest","InternetReadFile","WinHttpConnect","WinHttpOpen","WinHttpSendRequest","URLDownloadToFile","WSAStartup","gethostbyname","getaddrinfo"], net:["WebClient","HttpClient","HttpWebRequest","TcpClient","Sockets.Socket","Dns.Get","DownloadString","DownloadData","DownloadFile","UploadData"] },
  { cap:"Crypto / ransomware", sev:"med", apis:["CryptEncrypt","CryptDecrypt","CryptGenKey","BCryptEncrypt","CryptAcquireContext","CryptDeriveKey"], net:["RijndaelManaged","AesManaged","AesCryptoServiceProvider","CryptoStream","RSACryptoServiceProvider","Security.Cryptography"] },
  { cap:"Persistence", sev:"high", apis:["RegSetValueExA","RegSetValueExW","RegCreateKeyExA","RegCreateKeyExW","CreateServiceA","CreateServiceW","StartServiceA"], net:["CurrentVersion\\\\Run","Registry.SetValue","ScheduledTask","schtasks"] },
  { cap:"Anti-analysis / anti-debug", sev:"med", apis:["IsDebuggerPresent","CheckRemoteDebuggerPresent","NtQueryInformationProcess","OutputDebugString"], net:["CheckRemoteDebugger","IsDebuggerPresent","Debugger.IsAttached"] },
  { cap:"Privilege escalation", sev:"high", apis:["AdjustTokenPrivileges","LookupPrivilegeValue","OpenProcessToken"], net:["AdjustTokenPrivileges","SeDebugPrivilege"] },
  { cap:"Process enumeration", sev:"low", apis:["CreateToolhelp32Snapshot","Process32First","Process32Next","EnumProcesses","Module32First"], net:["Process.GetProcesses","GetProcessesByName"] },
  { cap:"Screen capture", sev:"med", apis:["BitBlt","GetWindowDC","CreateCompatibleBitmap","PrintWindow","GetDIBits"], net:["CopyFromScreen","Graphics.CopyFrom","PrimaryScreen"] },
  // Querying the foreground/active window = cheats check if the game is focused; not screen capture.
  { cap:"Window / focus query", sev:"low", apis:["GetForegroundWindow","GetWindowTextA","GetWindowTextW","EnumWindows","FindWindowA","FindWindowW"], net:["GetForegroundWindow"] },
  { cap:"Shell execution", sev:"med", apis:["ShellExecuteA","ShellExecuteW","WinExec","CreateProcessA","CreateProcessW"], net:["Process.Start","ProcessStartInfo","Diagnostics.Process"] },
  { cap:"Dynamic code loading", sev:"low", apis:["LoadLibraryA","LoadLibraryW","LoadLibraryExW","GetProcAddress"], net:["Assembly.Load","Reflection.Emit","Activator.CreateInstance"] },
  { cap:"File system tampering", sev:"low", apis:["DeleteFileW","DeleteFileA","MoveFileExW","SetFileAttributes"], net:["File.Delete","File.Move","Directory.Delete"] },
];
const SCRIPT_PATTERNS = [
  { cap:"Encoded PowerShell command", sev:"high", re:/-e(?:nc|ncodedcommand)?\s+["']?[A-Za-z0-9+/=]{40,}/i },
  { cap:"In-memory execution (IEX)", sev:"high", re:/\b(?:IEX|Invoke-Expression)\b|FromBase64String|\[Reflection\.Assembly\]::Load/i },
  { cap:"Download & execute", sev:"high", re:/DownloadString|DownloadData|DownloadFile|Invoke-WebRequest|Net\.WebClient|certutil[^\n]*-urlcache|bitsadmin[^\n]*\/transfer/i },
  { cap:"Hidden window", sev:"med", re:/-w(?:indowstyle)?\s+hidden|CreateNoWindow|WindowStyle[^\n]{0,20}Hidden/i },
  { cap:"Execution-policy bypass", sev:"med", re:/-e(?:xecutionpolicy)?\s+bypass|Set-ExecutionPolicy\s+Bypass/i },
  { cap:"AMSI bypass", sev:"high", re:/amsiInitFailed|AmsiScanBuffer|amsiUtils/i },
  { cap:"Persistence", sev:"high", re:/schtasks\s+\/create|reg\s+add[^\n]*\\Run|New-ItemProperty[^\n]*\\Run|New-ScheduledTask/i },
  { cap:"Obfuscation", sev:"med", re:/(?:\[char\]\s*\d+\s*\+\s*){4,}|-join\s*\(\s*\(|\$\{[^}]{1,20}\}\s*\+\s*\$\{/i },
];
function detectPacker(r){
  const names=(r.pe.sections||[]).map(s=>(s.name||"").toLowerCase());
  const known=[["UPX",/upx[012!]/],["ASPack",/aspack|adata/],["Themida",/themida|winlice/],["VMProtect",/vmp[012]/],["MPRESS",/mpress/],["PECompact",/pec[12]/],["NSPack",/nsp[012]/],["Enigma",/enigma/],["Petite",/petite/]];
  for (const [nm,re] of known){ if(names.some(n=>re.test(n))) return nm+" packer"; }
  // High entropy in a CODE section signals packing (resources/.rsrc are normally high — ignore those).
  const hi=(r.pe.sections||[]).find(s=>{ const n=(s.name||"").toLowerCase(); if(n.includes("rsrc")||n.includes("data")||n.includes("reloc")||n.includes("rdata")) return false; return s.entropy>=7.4; });
  return hi ? ("high-entropy "+hi.name+" ("+hi.entropy+")") : null;
}
function detectCapabilities(r, buf){
  const caps=[]; const add=(cap,sev,ev)=>{ const e=caps.find(c=>c.cap===cap); if(e){ if(ev && !e.evidence.includes(ev)) e.evidence=(e.evidence?e.evidence+", ":"")+ev; } else caps.push({cap,sev,evidence:ev||""}); };
  let txt=""; try{ txt=buf.toString("latin1"); }catch{} const txtLow=txt.toLowerCase();
  const type=r.type||"";
  if (r.pe && r.pe.isPE){
    const imps=(r.pe.imports||[]).map(s=>s.toLowerCase());
    const isDotNet = imps.length<=3 && (txt.includes("_CorExeMain")||txtLow.includes("mscoree")||txt.includes("BSJB"));
    const stringMode = isDotNet || imps.length<8;   // packed/.NET → also scan metadata strings
    for (const grp of CAP_APIS){
      const ev=[];
      for (const a of grp.apis){ const al=a.toLowerCase(); if(imps.some(n=>n.startsWith(al))) ev.push(a); else if(stringMode && txtLow.includes(al)) ev.push(a); }
      if (stringMode) for (const a of (grp.net||[])){ if(txt.includes(a)) ev.push(a); }
      if (ev.length) add(grp.cap, grp.sev, ev.slice(0,3).join(", "));
    }
    if (isDotNet) add(".NET managed code","low","");
    const pk=detectPacker(r); if(pk) add("Packed / obfuscated", isDotNet?"low":"med", pk);
  } else if (/script/i.test(type)){
    for (const p of SCRIPT_PATTERNS){ if(p.re.test(txt)) add(p.cap,p.sev,""); }
  } else if (/office|ooxml|ole/i.test(type)){
    const isZip = buf.length>4 && buf[0]===0x50 && buf[1]===0x4b;
    if (isZip){ const ents=zipEntries(buf);
      if (ents.some(e=>/vbaProject\.bin/i.test(e.name))) add("Contains VBA macros","high","vbaProject.bin — macros are the #1 office malware vector");
      if (ents.some(e=>/\.bin$/i.test(e.name) && /ole/i.test(e.name))) add("Embedded OLE object","med","");
      if (ents.some(e=>/externalLink|oleObject/i.test(e.name))) add("External link / remote content","med","");
    } else if (/vbaProject|_VBA_PROJECT|Macros|Attribut/i.test(txt)) add("Contains VBA macros","high","OLE macro stream");
    if (/AutoOpen|Document_Open|Workbook_Open|Auto_Open|AutoExec/i.test(txt)) add("Auto-execute macro","high","");
    if (/WScript\.Shell|powershell|cmd\.exe|CreateObject|Shell\s*\(/i.test(txt)) add("Macro shell execution","high","");
    if (/https?:\/\//i.test(txt)) add("Macro network reference","med","");
  } else if (/lnk|shortcut/i.test(type)){
    let u16=""; try{ u16=buf.toString("utf16le"); }catch{}
    const both=txt+"\n"+u16;
    if (/powershell|pwsh|cmd\.exe|cmd\s*\/c|mshta|wscript|cscript|rundll32|regsvr32|certutil/i.test(both)) add("Shortcut launches a command shell","high","LNK target is a script interpreter");
    if (/-e(?:nc|ncodedcommand)?\s+[A-Za-z0-9+/]{20,}|\bIEX\b|Invoke-Expression|DownloadString|FromBase64String/i.test(both)) add("Shortcut runs an encoded / download command","high","");
    if (/https?:\/\//i.test(both)) add("Shortcut references a URL","med","");
  } else if (/pdf/i.test(type)){
    if (/\/JavaScript|\/JS[\s>\/]/i.test(txt)) add("Embedded JavaScript","high","");
    if (/\/OpenAction|\/AA[\s>\/]/i.test(txt)) add("Auto-action on open","high","");
    if (/\/Launch/i.test(txt)) add("Launch external program","high","");
    if (/\/EmbeddedFile/i.test(txt)) add("Embedded file","med","");
  } else if (/archive|zip/i.test(type)){
    const ents=zipEntries(buf);
    if (ents.length){
      if (ents.some(e=>e.encrypted)) add("Password-protected archive","med","contents can't be inspected");
      const dbl=ents.filter(e=>/\.(?:pdf|docx?|jpe?g|png|txt|mp4)\.(?:exe|scr|bat|cmd|js|vbs|hta|ps1)$/i.test(e.name));
      const exes=ents.filter(e=>/\.(?:exe|scr|bat|cmd|js|vbs|ps1|hta|dll|com|lnk)$/i.test(e.name));
      if (dbl.length) add("Double-extension file inside","high",dbl.slice(0,2).map(e=>e.name).join(", "));
      else if (exes.length) add("Contains executable/script","med",exes.slice(0,3).map(e=>e.name).join(", "));
    } else if (/\.(?:pdf|docx?|jpe?g|png|txt|mp4)\.(?:exe|scr|bat|cmd|js|vbs|hta|ps1)/i.test(txt)) add("Double-extension file inside","high","");
  }
  // Game-cheat/trainer profile: edits/reads another process's memory + enumerates processes to
  // find the game, WITHOUT a keylogging hook or persistence. Same techniques as injectors/RATs,
  // so this is an alert, NOT an all-clear.
  let profile=null;
  if (r.pe && r.pe.isPE){
    const hasC=(n)=>caps.some(c=>c.cap.toLowerCase().includes(n));
    const memAccess = hasC("process memory");
    const enumProc = hasC("process enumeration");
    const realKeylog = hasC("keylogging");
    const persistence = hasC("persistence");
    if (memAccess && enumProc && !realKeylog && !persistence) profile="gamehack";
  }
  return { caps, packed: caps.some(c=>c.cap.startsWith("Packed")), profile };
}
// ── Local threat intelligence — known-bad hashes/imphashes + IOC reputation (offline) ──
// EICAR is the industry-standard AV test file: scan it to verify known-bad matching works.
const DEFAULT_BAD_HASHES = new Set(["275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"]);
const ABUSED_TLDS = ["tk","top","xyz","gq","ml","cf","ga","onion","su","cc","pw","work","fit","loan","click","rest","zip","mov"];
const IOC_BAD_HOSTS = [
  { re:/discord(?:app)?\.com\/api\/webhooks/i, tag:"Discord webhook (data exfil)" },
  { re:/t\.me\/|api\.telegram\.org/i, tag:"Telegram (exfil / C2)" },
  { re:/pastebin\.com|hastebin|paste\.ee|rentry\.co/i, tag:"Paste site (payload host)" },
  { re:/anonfiles|transfer\.sh|gofile\.io|file\.io|tmpfiles/i, tag:"Anonymous file host" },
  { re:/no-ip\.|duckdns\.org|ngrok\.io|\.serveo\.|portmap\.io/i, tag:"Dynamic DNS / tunnel (C2)" },
];
let _intelCache=null, _intelMtime=-1, _intelSets=null, _intelSetsMtime=-1;
function loadIntel(){ try{ const p=path.join(app.getPath("userData"),"intel.json"); const st=fs.statSync(p); if(_intelCache && st.mtimeMs===_intelMtime) return _intelCache; _intelCache=JSON.parse(fs.readFileSync(p,"utf8")); _intelMtime=st.mtimeMs; return _intelCache; }catch{ return {}; } }
// Build the lookup Sets once per intel update (a 700k-hash Set isn't rebuilt on every scan).
function intelSets(){
  loadIntel();
  if (_intelSets && _intelSetsMtime===_intelMtime) return _intelSets;
  const intel=_intelCache||{};
  const hashes=new Set(DEFAULT_BAD_HASHES);
  try { const ht=fs.readFileSync(path.join(app.getPath("userData"),"intel-hashes.txt"),"latin1"); for(let i=0;i<ht.length;){ let e=ht.indexOf("\n",i); if(e<0)e=ht.length; const h=ht.slice(i,e).trim(); if(h) hashes.add(h); i=e+1; } } catch {}
  for (const h of (intel.hashes||[])) hashes.add(String(h).toLowerCase());
  _intelSets={ hashes, domains:new Set((intel.domains||[]).map(d=>String(d).toLowerCase())), ips:new Set(intel.ips||[]), imphashes:new Set(intel.imphashes||[]), families:intel.families||{} };
  _intelSetsMtime=_intelMtime; return _intelSets;
}
function checkIntel(r){
  const out={ hashHit:null, imphashHit:null, iocHits:[] };
  const S=intelSets();
  const badHashes=S.hashes, fam=S.families;
  const sh=r.sha256&&r.sha256.toLowerCase(), md=r.md5&&r.md5.toLowerCase();
  if (sh && badHashes.has(sh)) out.hashHit="Hash matches known malware"+(fam[sh]?" — "+fam[sh]:"");
  else if (md && badHashes.has(md)) out.hashHit="Hash matches known malware"+(fam[md]?" — "+fam[md]:"");
  if (r.pe && r.pe.imphash && S.imphashes.has(r.pe.imphash)) out.imphashHit="Imphash matches a known malware family";
  const urls=[...((r.strings&&r.strings.urls)||[]), ...((r.deobf&&r.deobf.urls)||[])];
  const ips=[...((r.strings&&r.strings.ips)||[]), ...((r.deobf&&r.deobf.ips)||[])];
  const push=(v,tag)=>out.iocHits.push({ v:String(v).slice(0,160), tag });
  const badDomains=S.domains, badIps=S.ips;
  for (const u of urls){
    const host=((String(u).match(/https?:\/\/([^\/:\s]+)/i)||[])[1]||"").toLowerCase();
    if (badDomains.has(host)) push(u,"Known-bad domain (threat feed)");
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) push(u,"IP-literal URL (no domain — raw C2)");
    const tld=host.split(".").pop()||""; if (ABUSED_TLDS.includes(tld)) push(u,"Abused TLD ."+tld);
    for (const h of IOC_BAD_HOSTS){ if(h.re.test(u)) push(u,h.tag); }
  }
  for (const ip of ips){ const bare=String(ip).split(":")[0]; if(badIps.has(bare)) push(ip,"Known-bad IP (threat feed)"); }
  const seen=new Set(); out.iocHits=out.iocHits.filter(x=>{ const k=x.v+"|"+x.tag; if(seen.has(k))return false; seen.add(k); return true; }).slice(0,12);
  return out;
}
// ── PE structural anomalies + dropper detection — catches packed/shellcode that hides imports ──
function peStructure(buf){
  const out={ anomalies:[], embedded:0, overlayKB:0 };
  // Embedded-PE (dropper) scan — runs on ANY file; a dropper's carrier is usually NOT a PE itself.
  try {
    const fileIsPE = buf.length>1 && buf[0]===0x4d && buf[1]===0x5a;
    const MZ=Buffer.from([0x4d,0x5a]); let pos=fileIsPE?1024:1, cnt=0;
    while (cnt<5){ const i=buf.indexOf(MZ,pos); if(i<0||i>buf.length-0x40) break; const po=buf.readUInt32LE(i+0x3c); if(po>0&&po<8192&&i+po+4<buf.length&&buf.readUInt32LE(i+po)===0x00004550) cnt++; pos=i+2; }
    out.embedded=cnt;
    if (cnt>0) out.anomalies.push({label:"Embedded executable",fact:cnt+" PE file"+(cnt>1?"s":"")+" hidden inside (dropper / bundler)",sev:"high"});
  } catch {}
  // PE-specific structural analysis below only applies when the file itself is a PE.
  try {
    if (buf.length<0x40 || buf[0]!==0x4d || buf[1]!==0x5a) return out;
    const peOff=buf.readUInt32LE(0x3c);
    if (peOff+24>buf.length || buf.readUInt32LE(peOff)!==0x00004550) return out;
    const numSec=buf.readUInt16LE(peOff+6);
    const optOff=peOff+24; if(optOff+2>buf.length) return out;
    const pe32plus=buf.readUInt16LE(optOff)===0x20b;
    const entry=buf.readUInt32LE(optOff+16);
    const optSize=buf.readUInt16LE(peOff+20);
    const ddOff=optOff+(pe32plus?112:96); const numDD=buf.readUInt32LE(optOff+(pe32plus?108:92));
    if (9<numDD && ddOff+9*8+4<=buf.length && buf.readUInt32LE(ddOff+9*8)) out.anomalies.push({label:"TLS callback present",fact:"Runs code before the main entry point (early-exec / anti-debug)",sev:"med"});
    let secOff=peOff+24+optSize, maxRawEnd=0, entrySec="";
    for (let i=0;i<numSec && secOff+40<=buf.length;i++,secOff+=40){
      const name=buf.slice(secOff,secOff+8).toString("latin1").replace(/\0+$/,"");
      const vsize=buf.readUInt32LE(secOff+8), va=buf.readUInt32LE(secOff+12);
      const rawSize=buf.readUInt32LE(secOff+16), rawPtr=buf.readUInt32LE(secOff+20);
      const chars=buf.readUInt32LE(secOff+36);
      if ((chars&0x80000000) && (chars&0x20000000)) out.anomalies.push({label:"Writable+executable section",fact:"'"+(name||"?")+"' is both writable and executable (shellcode / self-modifying)",sev:"high"});
      if (rawPtr+rawSize>maxRawEnd) maxRawEnd=rawPtr+rawSize;
      if (entry>=va && entry<va+Math.max(vsize,rawSize)) entrySec=name;
    }
    if (entrySec && !/text|code|^\.?$/i.test(entrySec)) out.anomalies.push({label:"Entry-point anomaly",fact:"Execution starts in '"+entrySec+"', not a code section (packed/injected)",sev:"med"});
    if (maxRawEnd>0 && buf.length>maxRawEnd+4096){ out.overlayKB=Math.round((buf.length-maxRawEnd)/1024); out.anomalies.push({label:"Overlay data",fact:out.overlayKB+" KB appended after the PE (bundled payload / installer)",sev:"low"}); }
  } catch {}
  return out;
}
// ── Pure-JS ZIP central-directory parser (docx/xlsx/zip are all ZIP) — real filenames, no deps ──
function zipEntries(buf){
  const out=[];
  try {
    if (buf.length<22 || buf[0]!==0x50 || buf[1]!==0x4b) return out;
    let eocd=-1; for (let i=buf.length-22; i>=0 && i>buf.length-65557; i--){ if(buf.readUInt32LE(i)===0x06054b50){ eocd=i; break; } }
    if (eocd<0) return out;
    const count=buf.readUInt16LE(eocd+10); let off=buf.readUInt32LE(eocd+16);
    for (let n=0; n<count && off+46<=buf.length; n++){
      if (buf.readUInt32LE(off)!==0x02014b50) break;
      const flags=buf.readUInt16LE(off+8), compSize=buf.readUInt32LE(off+20);
      const nameLen=buf.readUInt16LE(off+28), extraLen=buf.readUInt16LE(off+30), commentLen=buf.readUInt16LE(off+32);
      out.push({ name: buf.slice(off+46, off+46+nameLen).toString("utf8"), encrypted: !!(flags&0x1), compSize });
      off += 46+nameLen+extraLen+commentLen;
    }
  } catch {}
  return out;
}
// ── Threat-intel feed update (abuse.ch — free, no key) → cached offline in intel.json ──
async function updateIntel(force){
  const intel = loadIntel();
  // Freshness guard — don't re-pull ~40MB if the DB was refreshed in the last 12h (unless forced).
  if (!force && intel.updated && (Date.now()-intel.updated) < 12*3600*1000){
    return { ok:true, skipped:true, ageHours: Math.max(1,Math.round((Date.now()-intel.updated)/3600000)), hashes: intel.hashCount||0, domains:(intel.domains||[]).length, ips:(intel.ips||[]).length };
  }
  const ips=new Set(intel.ips||[]), domains=new Set((intel.domains||[]).map(d=>String(d).toLowerCase()));
  const hashes=new Set((intel.hashes||[]).map(h=>String(h).toLowerCase())); const families=intel.families||{};
  const addHost=(v)=>{ const host=(String(v).match(/^https?:\/\/([^\/:\s]+)/i)||[])[1]; if(host){ if(/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) ips.add(host); else domains.add(host.toLowerCase()); } };
  // Feodo C2 IPs (small, high-signal)
  for (const url of ["https://feodotracker.abuse.ch/downloads/ipblocklist_aggressive.json","https://feodotracker.abuse.ch/downloads/ipblocklist.json"]){
    try { const feodo=await httpsGetJson(url); if(Array.isArray(feodo)) for(const e of feodo){ if(e&&e.ip_address) ips.add(e.ip_address); } } catch {}
  }
  // MalwareBazaar FULL sha256 list — a 41 MB ZIP of ~700k malware hashes (the big one).
  try { const zip=await httpsGetBuffer("https://bazaar.abuse.ch/export/txt/sha256/full/", 240000);
    for (const ent of unzipEntries(zip)){ const txt=ent.data.toString("latin1"); for (const line of txt.split(/\r?\n/)){ const h=line.trim().toLowerCase(); if(h.length===64 && /^[0-9a-f]+$/.test(h)) hashes.add(h); } } } catch {}
  // URLhaus FULL text dump (~60k URLs) → hosts
  try { const t=await httpsGetBuffer("https://urlhaus.abuse.ch/downloads/text/", 120000);
    for (const line of t.toString("latin1").split(/\r?\n/)){ if(line && line[0]!=="#") addHost(line.trim()); } } catch {}
  // ThreatFox — domains, ip:port, urls AND recent malware hashes with family names.
  try { const tf=await httpsGetJson("https://threatfox.abuse.ch/export/json/recent/");
    if(tf&&typeof tf==="object") for(const k of Object.keys(tf)){ for(const e of (tf[k]||[])){
      const v=String(e.ioc_value||""), t=e.ioc_type||"", fam=e.malware_printable||e.malware||"";
      if(t==="domain") domains.add(v.toLowerCase());
      else if(t==="ip:port"){ const ip=v.split(":")[0]; if(ip) ips.add(ip); }
      else if(t==="url"){ addHost(v); }
      else if(/sha256_hash|md5_hash/.test(t)){ const h=v.toLowerCase(); hashes.add(h); if(fam) families[h]=fam; }
    } } } catch {}
  // ~1M hashes go in a newline file (far lighter than a JSON array); json keeps the rest.
  const hashArr=[...hashes];
  try { fs.writeFileSync(path.join(app.getPath("userData"),"intel-hashes.txt"), hashArr.join("\n")); } catch {}
  const merged={ imphashes:intel.imphashes||[], families, ips:[...ips].slice(0,300000), domains:[...domains].slice(0,300000), hashCount:hashArr.length, updated:Date.now() };
  try { fs.writeFileSync(path.join(app.getPath("userData"),"intel.json"), JSON.stringify(merged)); } catch(e){ return { ok:false, msg:String(e.message||e) }; }
  return { ok:true, ips:merged.ips.length, domains:merged.domains.length, hashes:hashArr.length };
}
// ── Scan history + clustering (uses the SSDEEP / imphash we already compute) ──
function historyPath(){ return path.join(app.getPath("userData"),"scan-history.json"); }
function loadHistory(){ try{ return JSON.parse(fs.readFileSync(historyPath(),"utf8")); }catch{ return []; } }
function saveHistory(e){ try{ const h=loadHistory().filter(x=>x.sha256!==e.sha256); h.unshift(e); fs.writeFileSync(historyPath(), JSON.stringify(h.slice(0,500))); }catch{} }
function clusterLookup(r){
  const hits=[];
  try { for (const e of loadHistory()){
    if (e.sha256===r.sha256) continue;
    if (r.fuzzy && e.fuzzy){ const sim=fuzzyCompare(r.fuzzy,e.fuzzy); if(sim>=55){ hits.push({ file:e.file, band:e.band, sim, by:"ssdeep" }); continue; } }
    if (r.pe && r.pe.imphash && e.imphash && r.pe.imphash===e.imphash) hits.push({ file:e.file, band:e.band, by:"imphash" });
  } } catch {}
  return hits.sort((a,b)=>(b.sim||60)-(a.sim||60)).slice(0,5);
}
// ── YARA-lite: curated pure-JS named detections (no external tool) — high-value malware markers ──
const SIGNATURES = [
  { name:"Reflective DLL loader", sev:"high", re:/ReflectiveLoader|_ReflectiveLoader@?/ },
  { name:"Cobalt Strike beacon", sev:"high", re:/beacon\.(x64\.)?dll|%s as %s\\%s|ReflectiveLoader.*beacon/i },
  { name:"Meterpreter payload", sev:"high", re:/metsrv|meterpreter|stdapi_|ext_server_/i },
  { name:"Mimikatz / LSASS credential dump", sev:"high", re:/sekurlsa|mimikatz|lsadump|gentilkiwi|kuhl_m_/i },
  { name:"Ransomware note", sev:"high", re:/your files (have been|are) encrypted|all your files .{0,30}encrypted|how to decrypt|readme.*decrypt|\.onion.{0,40}(decrypt|bitcoin|pay)/i },
  { name:"Shadow-copy / backup deletion", sev:"high", re:/vssadmin.{0,30}delete.{0,30}shadows|wmic.{0,30}shadowcopy.{0,30}delete|bcdedit.{0,40}recoveryenabled\s+no|wbadmin\s+delete/i },
  { name:"AMSI bypass", sev:"high", re:/amsiInitFailed|AmsiScanBuffer|AmsiUtils/i },
  { name:"Windows Defender disable", sev:"high", re:/Set-MpPreference.{0,40}Disable|DisableRealtimeMonitoring|Add-MpPreference.{0,30}ExclusionPath/i },
  { name:"Browser credential theft", sev:"med", re:/\\Chrome\\User Data|Login Data|\\Mozilla\\Firefox\\Profiles|cookies\.sqlite|wallet\.dat/i },
  { name:"WMI event-consumer persistence", sev:"med", re:/__EventFilter|CommandLineEventConsumer|ActiveScriptEventConsumer/i },
  { name:"ETW patching (evasion)", sev:"med", re:/EtwEventWrite|NtTraceEvent/ },
  { name:"ConfuserEx (.NET obfuscator)", sev:"med", re:/ConfusedByAttribute|ConfuserEx/ },
  { name:".NET Reactor / SmartAssembly", sev:"med", re:/NETReactor|\.NET Reactor|SmartAssembly\.Attributes/ },
  { name:"Themida / WinLicense protector", sev:"med", re:/Themida|WinLicense|\.winlice/ },
  { name:"Process hollowing sequence", sev:"high", re:/NtUnmapViewOfSection.{0,200}WriteProcessMemory.{0,200}(SetThreadContext|ResumeThread)/is },
];
function matchSignatures(buf){
  const hits=[]; let t=""; try{ t=buf.toString("latin1"); }catch{}
  for (const s of SIGNATURES){ try{ if(s.re.test(t)) hits.push({ name:s.name, sev:s.sev }); }catch{} }
  return hits;
}
function scoreReport(r){
  let s=0;
  const caps=r.caps||[];
  for (const sg of (r.signatures||[])) s += sg.sev==="high"?20:10;
  if (r.intel && (r.intel.hashHit || r.intel.imphashHit)) s+=100;   // known-bad = definitive
  for (const h of (r.intel?r.intel.iocHits:[])||[]) s+=8;
  if (r.signature && r.signature.tampered) s+=35;                   // modified after signing
  for (const c of caps) s += c.sev==="high"?14:c.sev==="med"?7:2;
  for (const i of (r.indicators||[])) s += i.severity==="high"?12:i.severity==="med"?6:2;
  if (r.pesieve && r.pesieve.suspicious) s+=30;
  // Behavior PATTERNS — combinations are the real signal, not any single capability.
  const has=(n)=>caps.some(c=>c.cap.toLowerCase().includes(n));
  const patterns=[];
  if (has("keylog") && (has("network")||has("clipboard"))) patterns.push("Spyware / infostealer (capture + exfil)");
  if (has("injection")) patterns.push("Code injection");
  if (has("crypto") && (has("file system")||has("enumeration"))) patterns.push("Possible ransomware");
  if (has("screen capture") && has("network")) patterns.push("Surveillance (screen + network)");
  if (has("process memory") && has("injection")) patterns.push("Process manipulation");
  s += 12*patterns.length;
  const unsigned = !(r.signature && r.signature.status==="Valid");
  // Validly signed = vendor accountability — powerful APIs in signed software are usually legit,
  // so discount heavily. A behavior PATTERN still flags it regardless.
  if (!unsigned) s = Math.round(s*0.45);
  s=Math.max(0,Math.min(100,Math.round(s)));
  const intelHit = !!(r.intel && (r.intel.hashHit || r.intel.imphashHit));
  const hardHit = (r.pesieve && r.pesieve.suspicious) || intelHit;   // real detection → claim "malicious"
  // Concrete bad signals — these flag a file regardless of who signed it (deception, real named
  // detection, known-bad C2). Import-based capabilities ALONE never flag a validly-signed binary:
  // browsers/AV/installers legitimately inject, read memory, elevate, load code. The signature is the
  // trust anchor; signed malware is rare and caught by the hash/imphash intel + cert revocation.
  const deception = (r.indicators||[]).some(i => i.id==="dblext" || i.id==="mismatch" || i.id==="sig-tamper" || /Embedded executable|Writable\+executable section/.test(i.label||""));
  const strongIoc = ((r.intel&&r.intel.iocHits)||[]).some(h => /raw C2|known-bad|webhook|tunnel|exfil|telegram|discord|dynamic dns/i.test(h.tag||""));
  const strongSig = (r.signatures||[]).some(sg => sg.sev==="high");
  let band;
  if (hardHit) band = "malicious";
  else if (unsigned){
    band = patterns.length>0 ? "suspicious"
      : caps.some(c=>c.sev==="high") ? "suspicious"
      : s>=30 ? "suspicious"
      : "none";
  } else band = "none";   // validly signed → only the concrete bad signals below can lift it
  if ((deception || strongIoc || strongSig) && band==="none") band = "suspicious";
  return { score:s, band, patterns };
}
// SHA-256 + MD5 over a read stream — covers the whole file at any size, low memory.
function hashFile(filePath){
  return new Promise((resolve, reject) => {
    const s = crypto.createHash("sha256"), m = crypto.createHash("md5");
    const rs = fs.createReadStream(filePath);
    rs.on("data", c => { s.update(c); m.update(c); });
    rs.on("end", () => resolve({ sha256: s.digest("hex"), md5: m.digest("hex") }));
    rs.on("error", reject);
  });
}
async function runFileScan(filePath, pid, procName){
  const send=(stage,status,badge)=>{ try{ if (win && !win.isDestroyed()) win.webContents.send("file-scan-progress", { stage, status, badge:(badge==null?null:String(badge)) }); }catch{} };
  // Memory-only mode: a running process was forwarded with no readable file on disk (protected/system
  // process, or its path couldn't be resolved). Skip static file analysis; do the live PE-sieve memory scan.
  let fileOk=false; try { fileOk = !!filePath && fs.existsSync(filePath) && fs.statSync(filePath).isFile(); } catch {}
  if (!fileOk && pid){
    const eng = enginesStatus();
    send("hash","Live process — no file on disk to hash");
    send("behavior","Scanning process memory (PE-sieve)…");
    const r = { path:filePath||"", file: procName||("PID "+pid), pid, memoryOnly:true, type:"Running process (memory only)",
      caps:[], indicators:[], signatures:[], patterns:[], strings:{urls:[],ips:[],commands:[],registry:[],wallets:[]}, intel:{hashHit:null,imphashHit:null,iocHits:[]} };
    if (eng.pesieve){ r.pesieve = await runPeSieveScan(eng._pesieve, pid); }
    else r.pesieve = { scanned:false, suspicious:false, findings:[] };
    const susp = !!(r.pesieve && r.pesieve.suspicious);
    send("behavior","done", susp?"!":"0");
    if (susp) r.indicators.push({ id:"pesieve", label:"Injected / hollowed memory", fact:(r.pesieve.findings[0]||"Suspicious memory regions in this process"), severity:"high" });
    else if (!r.pesieve.scanned) r.indicators.push({ id:"nopesieve", label:"Memory not inspectable", fact:"Protected/system process, or the memory scanner is unavailable — its memory can't be read, and there's no file on disk to analyze.", severity:"low" });
    r.band = susp ? "malicious" : "none";
    r.score = susp ? 85 : 0;
    send("done","Report ready");
    return r;
  }
  let st; try { st = fs.statSync(filePath); } catch(e){ return { error:"Cannot read file: "+String(e.message||e) }; }
  const eng = enginesStatus();
  const r = { path:filePath, file:path.basename(filePath), size:st.size, pid: pid||null };

  // Hash streams the FULL file regardless of size, so the digest always covers everything.
  send("hash","Hashing file…");
  try { const h = await hashFile(filePath); r.sha256 = h.sha256; r.md5 = h.md5; }
  catch(e){ return { error:"Cannot read file: "+String(e.message||e) }; }

  // Heuristics run on a bounded prefix (PE header/sections live at the start, IOC strings are
  // sampled). This removes the old 200 MB hard cap while keeping memory and the ~512 MB
  // JS-string limit safe on very large files.
  const ANALYZE_CAP = 100*1024*1024;
  const readLen = Math.min(st.size, ANALYZE_CAP);
  let buf;
  try { buf = Buffer.alloc(readLen); const fd = fs.openSync(filePath, "r"); try { fs.readSync(fd, buf, 0, readLen, 0); } finally { fs.closeSync(fd); } }
  catch(e){ return { error:"Cannot read file: "+String(e.message||e) }; }

  send("heur","Measuring entropy & parsing PE…");
  r.type = detectFileType(buf, filePath).type;
  r.entropy = Math.round(shannonEntropy(buf)*100)/100;
  r.pe = parsePE(buf);
  r.strings = extractIocs(buf);
  // Heuristic extras must never crash a scan — degrade gracefully on any failure.
  try { r.deobf = deobfStrings(buf); } catch { r.deobf = { urls:[], ips:[], commands:[], found:0 }; }
  try { r.fuzzy = fuzzyHash(buf.length > 1048576 ? buf.slice(0, 1048576) : buf); } catch { r.fuzzy = ""; }
  r.signature = await fileSignature(filePath);
  // Behavior/capability engine — instant, in-process, type-routed (replaces YARA/CAPA).
  send("behavior","Mapping capabilities & behavior…");
  let beh; try { beh = detectCapabilities(r, buf); } catch { beh = { caps:[], packed:false, profile:null }; }
  r.caps = beh.caps; r.packed = beh.packed; r.profile = beh.profile;
  try { r.peStruct = peStructure(buf); } catch { r.peStruct = { anomalies:[], embedded:0, overlayKB:0 }; }
  try { r.signatures = matchSignatures(buf); } catch { r.signatures = []; }
  try { r.intel = checkIntel(r); } catch { r.intel = { hashHit:null, imphashHit:null, iocHits:[] }; }
  r.indicators = buildIndicators(r, filePath);
  for (const sg of (r.signatures||[])) r.indicators.push({ id:"sig", label:"Signature: "+sg.name, fact:"Matches a known malware / attack-technique pattern", severity:sg.sev });
  if (r.strings && (r.strings.wallets||[]).length) r.indicators.push({ id:"wallet", label:"Hardcoded crypto wallet", fact:r.strings.wallets.slice(0,2).join(", ")+" — common in stealers / clippers / ransomware", severity:"med" });
  if (r.signature){
    if (r.signature.tampered) r.indicators.push({ id:"sig-tamper", label:"Signature broken — file modified after signing", fact:"Authenticode HashMismatch — the file was altered after it was signed (trojanized installer pattern)", severity:"high" });
    else if (r.signature.untrusted || r.signature.selfSigned) r.indicators.push({ id:"sig-untrusted", label:"Signed but not trusted", fact:(r.signature.selfSigned?"Self-signed certificate":"Untrusted certificate chain")+(r.signature.issuer?" · issuer "+r.signature.issuer:""), severity:"med" });
    else if (r.signature.expired && r.signature.status!=="Valid") r.indicators.push({ id:"sig-expired", label:"Expired signing certificate", fact:"Cert is past its validity period", severity:"low" });
  }
  for (const a of (r.peStruct.anomalies||[])) r.indicators.push({ id:"pe-"+a.label, label:a.label, fact:a.fact, severity:a.sev });
  for (const h of (r.intel.iocHits||[])) r.indicators.push({ id:"ioc", label:"Suspicious indicator (IOC)", fact:h.tag+" — "+h.v, severity:"med" });
  if (r.packed) r.indicators.push({ id:"packed", label:"Packed / obfuscated", fact:((r.caps.find(c=>c.cap.startsWith("Packed"))||{}).evidence)||"imports hidden", severity:"med" });
  if (r.deobf && r.deobf.found) r.indicators.push({ id:"deobf", label:"Obfuscated content decoded", fact:`${r.deobf.found} hidden IOC(s) recovered from base64/hex/XOR-encoded data`, severity:"med" });
  if (st.size > ANALYZE_CAP) r.indicators.push({ id:"truncated", label:"Large file — partial static analysis", fact:`Heuristics scanned the first ${Math.round(ANALYZE_CAP/1048576)} MB of ${(st.size/1048576).toFixed(0)} MB; the hash covers the entire file`, severity:"low" });
  send("behavior","done", r.caps.length);

  if (pid && eng.pesieve){ send("pesieve","Scanning process memory (PE-sieve)…"); r.pesieve = await runPeSieveScan(eng._pesieve, pid); send("pesieve","done", r.pesieve.suspicious?"!":"0"); }
  else { r.pesieve = null; if (pid) send("pesieve","not installed","—"); }

  r.defender = null;   // Defender signature-scan feature removed — behavior engine + intel is the detection story
  const sc = scoreReport(r); r.score = sc.score; r.band = sc.band; r.patterns = sc.patterns;
  r.cluster = clusterLookup(r);                                  // similar files scanned before
  saveHistory({ sha256:r.sha256, file:r.file, band:r.band, fuzzy:r.fuzzy||"", imphash:(r.pe&&r.pe.imphash)||"", ts:Date.now() });
  send("done","Report ready");
  return r;
}

// ═══════════════════════════════════════════════════════════════
// DEEP SCAN — opt-in: deep-static extraction (no deps) + emulation (Speakeasy, never executes
// on the real machine — runs the sample in an emulated CPU). Consent-gated in the UI.
// ═══════════════════════════════════════════════════════════════
let _pyCache;
function pyCmd(){
  if (_pyCache !== undefined) return _pyCache;
  const cands=["py -3","python","python3"];
  // Direct install paths — PATH isn't refreshed in a running process after a fresh Python install,
  // so the python.org/winget per-user install location is checked explicitly (quoted for spaces).
  const la=process.env.LOCALAPPDATA||"";
  if (la) for (const v of ["Python313","Python312","Python311"]) cands.push(`"${path.join(la,"Programs","Python",v,"python.exe")}"`);
  cands.push(`"C:\\Python312\\python.exe"`,`"C:\\Python311\\python.exe"`);
  for (const c of cands){
    try { execSync(`${c} --version`, { stdio:"pipe", timeout:6000 }); _pyCache=c; return c; } catch {}
  }
  _pyCache=null; return null;
}
function checkDeepDeps(){
  const py = pyCmd();
  let pyVer=""; if(py){ try{ pyVer=String(execSync(`${py} --version`,{stdio:"pipe",timeout:6000})).trim(); }catch{} }
  let emulator=false; if(py){ try{ execSync(`${py} -c "import speakeasy"`,{stdio:"pipe",timeout:15000}); emulator=true; }catch{} }
  return { python: !!py, pythonVersion: pyVer, emulator };
}
// Install Python (winget) then the emulator (pip). Long-running; non-blocking to app boot.
async function installDeepDeps(){
  const results={};
  let py=pyCmd();
  if (!py){
    // 1) winget (present on Win11 / updated Win10)
    try { await new Promise(res=>exec(`winget install Python.Python.3.12 --accept-package-agreements --accept-source-agreements --silent`,{timeout:600000},()=>res())); } catch {}
    _pyCache=undefined; py=pyCmd();
    // 2) Fallback for boxes without winget (common on Win10): download the official python.org installer + silent per-user install.
    if (!py){
      try {
        const inst=path.join(app.getPath("temp"),"python-3.12.7-amd64.exe");
        await httpsGetFile("https://www.python.org/ftp/python/3.12.7/python-3.12.7-amd64.exe", inst);
        await new Promise(res=>exec(`"${inst}" /quiet InstallAllUsers=0 PrependPath=1 Include_pip=1 Include_test=0`,{timeout:600000},()=>res()));
        _pyCache=undefined; py=pyCmd();
      } catch {}
    }
    results.python = py ? "installed" : "failed — install Python 3 from python.org manually, then retry";
  } else results.python = "already present";
  if (py){
    // setuptools<81 ships pkg_resources, which the unicorn engine (Speakeasy's CPU) imports.
    // Python 3.12 + setuptools>=81 dropped pkg_resources, so install the compatible one too.
    try { await new Promise((res,rej)=>exec(`${py} -m pip install --upgrade "setuptools<81" speakeasy-emulator`,{timeout:600000,maxBuffer:1024*1024*32},(e)=>e?rej(e):res())); results.emulator="installed"; }
    catch { results.emulator="failed (run: pip install \"setuptools<81\" speakeasy-emulator)"; }
  } else results.emulator="skipped (no Python)";
  return { ok: checkDeepDeps().emulator, results };
}
// Run the sample in Speakeasy's emulated CPU. Never executes on the host.
async function runEmulation(filePath){
  const py = pyCmd(); if(!py) return { ran:false, reason:"Python not installed" };
  const out = path.join(app.getPath("temp"), "bcr-emu-"+crypto.randomBytes(4).toString("hex")+".json");
  try {
    await new Promise((res)=>exec(`${py} -m speakeasy -t "${filePath}" --no-mp -o "${out}"`, { timeout:180000, maxBuffer:1024*1024*64 }, ()=>res()));
    let j=null; try { j=JSON.parse(fs.readFileSync(out,"utf8")); } catch {}
    try { fs.unlinkSync(out); } catch {}
    if(!j) return { ran:false, reason:"Emulator produced no report (sample may not be an emulatable PE)" };
    // Real speakeasy shape: entry_points[].apis[]={pc,api_name:"DLL.Func",args,ret_val};
    // top-level j.strings (decoded); entry_points[].dynamic_code_segments (unpacked).
    const eps = Array.isArray(j.entry_points)?j.entry_points:[];
    const apiFull=new Set(), apiFn=new Set(); const dropped=[]; let unpacked=0;
    for (const ep of eps){
      for (const a of (ep.apis||[])){ if(a && a.api_name){ apiFull.add(a.api_name); apiFn.add(String(a.api_name).split(".").pop()); } }
      for (const d of (ep.dropped_files||[])) dropped.push({ path:d.path||"", size:d.size||0, sha256:d.sha256||"" });
      unpacked += (ep.dynamic_code_segments||[]).length;
    }
    // decoded strings → network IOCs
    let strs=[]; if (Array.isArray(j.strings)) strs=j.strings; else if (j.strings && typeof j.strings==="object") for (const v of Object.values(j.strings)) if (Array.isArray(v)) strs=strs.concat(v);
    const text=strs.join("\n"); const net=[]; let m;
    const urlRe=/https?:\/\/[^\s"'<>]{6,160}/gi; while((m=urlRe.exec(text))) net.push(m[0]);
    const ipRe=/\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g; while((m=ipRe.exec(text))){ if(!/^(0|127|10|169\.254|192\.168)\./.test(m[0])) net.push(m[0]); }
    const netApis=[...apiFn].filter(f=>/connect|^send$|recv|HttpSendRequest|HttpOpen|InternetOpen|InternetConnect|WinHttp|socket|URLDownload|getaddrinfo|gethostbyname|WSAStartup/i.test(f));
    return { ran:true, apis:[...apiFull].slice(0,200), apiFn:[...apiFn], network:[...new Set(net)].slice(0,30), netApis, dropped:dropped.slice(0,20), unpacked, apihash:(eps[0]&&eps[0].apihash)||"" };
  } catch(e){ try{ fs.unlinkSync(out); }catch{} return { ran:false, reason:String(e.message||e) }; }
}
// Map emulated API names through the same capability engine — behavior the static pass may have missed.
function capsFromApis(apiNames){
  const caps=[]; const low=apiNames.map(a=>a.toLowerCase());
  for (const grp of CAP_APIS){
    const ev=grp.apis.filter(a=>low.some(n=>n.startsWith(a.toLowerCase())));
    if (ev.length) caps.push({ cap:grp.cap, sev:grp.sev, evidence:ev.slice(0,3).join(", ") });
  }
  return caps;
}
// A1 — deep static: recursive deobfuscation + extract & re-analyze embedded PEs/overlay.
function runDeepStatic(buf){
  const out = { layers:[], embedded:[] };
  try {
    // recursive deobfuscation: decode, then decode the decoded (up to 4 layers)
    let layer=buf, depth=0; const seenIocs=new Set();
    while (depth<4){
      const d = deobfStrings(layer);
      if (!d.found) break;
      const iocs=[...d.urls,...d.ips,...d.commands].filter(x=>!seenIocs.has(x));
      iocs.forEach(x=>seenIocs.add(x));
      if (iocs.length) out.layers.push({ depth:depth+1, iocs:iocs.slice(0,12) });
      // attempt to surface a decoded blob to peel another layer (best-effort)
      const m = layer.toString("latin1").match(/[A-Za-z0-9+/]{40,4096}={0,2}/);
      if (!m) break;
      let next; try { next = Buffer.from(m[0],"base64"); } catch { break; }
      if (!next || next.length<16) break;
      layer = next; depth++;
    }
    // extract embedded PEs and run the capability engine on each
    const MZ=Buffer.from([0x4d,0x5a]); let pos=1024, n=0;
    while (n<3){
      const i=buf.indexOf(MZ,pos); if(i<0||i>buf.length-0x40) break;
      const po=buf.readUInt32LE(i+0x3c);
      if (po>0&&po<8192&&i+po+4<buf.length&&buf.readUInt32LE(i+po)===0x00004550){
        n++; const sub=buf.slice(i, Math.min(buf.length, i+4*1024*1024));
        const sr={ type:"PE32 EXE" }; sr.pe=parsePE(sub); sr.strings=extractIocs(sub); sr.signature={status:"NotSigned"};
        const beh=detectCapabilities(sr, sub);
        out.embedded.push({ offset:i, caps:beh.caps.map(c=>c.cap), imphash:sr.pe.imphash||"" });
      }
      pos=i+2;
    }
  } catch {}
  return out;
}
async function runDeepScan(filePath){
  let st; try { st=fs.statSync(filePath); } catch(e){ return { error:"Cannot read file: "+String(e.message||e) }; }
  const readLen=Math.min(st.size, 100*1024*1024);
  let buf; try { buf=Buffer.alloc(readLen); const fd=fs.openSync(filePath,"r"); try{ fs.readSync(fd,buf,0,readLen,0); } finally{ fs.closeSync(fd); } }
  catch(e){ return { error:"Cannot read file: "+String(e.message||e) }; }
  const send=(stage,status)=>{ try{ if(win&&!win.isDestroyed()) win.webContents.send("deep-progress",{stage,status}); }catch{} };
  const res = { static:null, emulation:null };
  send("static","Full static analysis + recursive deobfuscation + embedded-payload extraction…");
  // Self-contained full static pass — the deep view never depends on the earlier quick scan, and it
  // dumps far more than the summary (every import, every section, all IOCs). This is the real "deep".
  const ft = detectFileType(buf, filePath);
  const r = { type: ft.type };
  if (ft.isPE) r.pe = parsePE(buf);
  r.strings = extractIocs(buf);
  r.deobf = deobfStrings(buf);
  const beh = detectCapabilities(r, buf);
  const ds = runDeepStatic(buf);
  res.static = {
    type: ft.type,
    caps: beh.caps, profile: beh.profile, packed: beh.packed,
    imports: (r.pe&&r.pe.imports)||[], suspiciousImports: (r.pe&&r.pe.suspiciousImports)||[],
    sections: (r.pe&&r.pe.sections)||[], imphash: (r.pe&&r.pe.imphash)||"", timestamp: (r.pe&&r.pe.timestamp)||"",
    iocs: r.strings, signatures: matchSignatures(buf), structure: peStructure(buf),
    deobfLayers: ds.layers, embedded: ds.embedded,
  };
  const deps = checkDeepDeps();
  if (deps.emulator){
    send("emulation","Emulating in a virtual CPU (Speakeasy) — never runs on your system…");
    const emu = await runEmulation(filePath);
    if (emu.ran){ emu.caps = capsFromApis(emu.apiFn || emu.apis || []); emu.newCaps = emu.caps.filter(c=>!beh.caps.some(b=>b.cap===c.cap)); }
    res.emulation = emu;
  } else {
    res.emulation = { ran:false, reason: deps.python ? "Emulator (Speakeasy) not installed" : "Python + emulator not installed" };
  }
  send("done","Deep scan complete");
  return res;
}

ipcMain.handle("intel-status", () => { const i=loadIntel(); return { loaded: !!(i.updated && ((i.hashCount||0)>0 || (i.domains||[]).length>0)), hashes:i.hashCount||0, domains:(i.domains||[]).length, ips:(i.ips||[]).length, updated:i.updated||0 }; });
ipcMain.handle("is-elevated", () => isElevated());
ipcMain.handle("relaunch-elevated", () => {
  try {
    if (!app.isPackaged) return { ok:false, msg:"In dev mode: close the app, open your terminal as Administrator, and run npm start again." };
    const exe = process.execPath.replace(/'/g,"''");
    // Launch a new elevated instance (UAC prompt), then exit this one.
    exec(`powershell -NoProfile -Command "Start-Process -FilePath '${exe}' -Verb RunAs"`, (e)=>{ if(!e) setTimeout(()=>app.quit(), 400); });
    return { ok:true };
  } catch(e){ return { ok:false, msg:String(e.message||e) }; }
});
ipcMain.handle("import-folder", async () => {
  try {
    const r=await dialog.showOpenDialog(win,{ title:"Select a folder to scan (files are read, never run)", properties:["openDirectory"] });
    if (r.canceled || !r.filePaths.length) return null;
    const out=[]; const walk=(d,depth)=>{ if(depth>4||out.length>=500) return; let ents=[]; try{ ents=fs.readdirSync(d,{withFileTypes:true}); }catch{ return; } for(const e of ents){ if(out.length>=500) break; const p=path.join(d,e.name); if(e.isDirectory()){ if(!/^(node_modules|\$recycle|System Volume Information|\.git)$/i.test(e.name)) walk(p,depth+1); } else out.push(p); } };
    walk(r.filePaths[0],0); return out;
  } catch { return null; }
});
ipcMain.handle("update-intel", (_e, force) => updateIntel(force));
ipcMain.handle("scan-history", () => loadHistory().slice(0,200));
ipcMain.handle("quarantine-list", () => { try{ const d=path.join(app.getPath("userData"),"quarantine"); if(!fs.existsSync(d)) return []; return fs.readdirSync(d).map(f=>{ try{ const st=fs.statSync(path.join(d,f)); return { name:f.replace(/\.quarantine$/,""), file:f, size:st.size, ts:st.mtimeMs }; }catch{ return null; } }).filter(Boolean); }catch{ return []; } });
ipcMain.handle("quarantine-restore", (_e, file, destDir) => { try{ const src=path.join(app.getPath("userData"),"quarantine",file); if(!fs.existsSync(src)) return { ok:false, msg:"not found" }; const dest=path.join(destDir||app.getPath("downloads"), file.replace(/\.quarantine$/,"")); try{ fs.chmodSync(src,0o600); }catch{} fs.renameSync(src,dest); return { ok:true, dest }; }catch(e){ return { ok:false, msg:String(e.message||e) }; } });
ipcMain.handle("export-report", async (_e, report) => { try{ const r=await dialog.showSaveDialog(win,{ title:"Export report", defaultPath:((report&&report.file)||"report")+".json", filters:[{name:"JSON",extensions:["json"]}] }); if(r.canceled||!r.filePath) return { ok:false }; fs.writeFileSync(r.filePath, JSON.stringify(report,null,2)); return { ok:true, path:r.filePath }; }catch(e){ return { ok:false, msg:String(e.message||e) }; } });
ipcMain.handle("deep-deps-status", () => checkDeepDeps());
ipcMain.handle("install-deep-deps", () => installDeepDeps());
ipcMain.handle("deep-scan", (_e, filePath) => runDeepScan(filePath));
ipcMain.handle("engines-status", () => { const e=enginesStatus(); return { yara:e.yara, capa:e.capa, pesieve:e.pesieve, rules:e.rules }; });
ipcMain.handle("scan-file", (_e, filePath) => runFileScan(filePath, null));
ipcMain.handle("scan-process", (_e, pid, filePath, procName) => runFileScan(filePath, pid, procName));
ipcMain.handle("import-file", async () => {
  try { const r = await dialog.showOpenDialog(win, { title:"Select file(s) to analyze (they will NOT be run)", properties:["openFile","multiSelections"] }); return (r.canceled || !r.filePaths.length) ? null : r.filePaths; } catch { return null; }
});
ipcMain.handle("reveal-in-folder", (_e, filePath) => { try { shell.showItemInFolder(filePath); return { ok:true }; } catch(e){ return { ok:false, msg:String(e) }; } });
ipcMain.handle("quarantine-file", (_e, filePath) => {
  try {
    const qDir = path.join(app.getPath("userData"), "quarantine"); fs.mkdirSync(qDir, { recursive:true });
    const dest = path.join(qDir, path.basename(filePath) + ".quarantine"); // append .quarantine = strip runnable extension
    fs.renameSync(filePath, dest); try { fs.chmodSync(dest, 0o400); } catch {}
    return { ok:true, dest };
  } catch(e){ return { ok:false, msg:String(e.message||e) }; }
});
ipcMain.handle("process-path", async (_e, pid) => {
  const id=parseInt(pid,10); if(!id) return null;
  try { const p=(await psAsync(`(Get-Process -Id ${id} -EA SilentlyContinue).Path`)||"").trim(); if(p) return p; } catch {}
  // WMI fallback — resolves ExecutablePath for many processes Get-Process.Path can't (esp. when elevated).
  try { const p=(await psAsync(`(Get-CimInstance Win32_Process -Filter "ProcessId=${id}" -EA SilentlyContinue).ExecutablePath`)||"").trim(); if(p && p!=="") return p; } catch {}
  return null;
});
ipcMain.handle("update-rules", async () => {
  try {
    const eng = enginesStatus();
    const dir = eng._userRules; fs.mkdirSync(dir, { recursive:true });
    // skip filenames already bundled (avoid duplicate rule identifiers across rule dirs)
    let bundled = new Set(); try { bundled = new Set(fs.readdirSync(path.join(enginesDir(),"yara-rules"))); } catch {}
    const list = await httpsGetJson("https://api.github.com/repos/elastic/protections-artifacts/contents/yara/rules");
    const cand = (Array.isArray(list)?list:[]).filter(x=>x && x.name && x.name.endsWith(".yar") && x.name.startsWith("Windows_") && !bundled.has(x.name));
    const tmpDir = path.join(app.getPath("temp"), "bcr-rules"); fs.mkdirSync(tmpDir,{recursive:true});
    let added=0;
    for (const c of cand){
      if (added>=120) break; // bound so the YARA command line stays under Windows limits
      const tmp = path.join(tmpDir, c.name);
      try { await httpsGetFile(c.download_url, tmp); } catch { continue; }
      // verify each compiles before trusting it — rules:true never lies, a bad file can't break scans
      let ok = !eng._yarac;
      if (eng._yarac){ ok = await new Promise(r=>exec(`"${eng._yarac}" -w "${tmp}" "${tmp}.c"`,{timeout:15000},(e)=>r(!e))); }
      if (ok){ try { fs.copyFileSync(tmp, path.join(dir, c.name)); added++; } catch {} }
    }
    let total=0; try { total = fs.readdirSync(dir).filter(f=>/\.ya?ra?$/i.test(f)).length; } catch {}
    return { ok:true, added, total };
  } catch(e){ return { ok:false, msg:String(e.message||e) }; }
});
ipcMain.handle("get-settings", () => readSettings());
ipcMain.handle("set-setting", (_e,k,v)=>{ const s=readSettings(); s[k]=v; writeSettings(s); return s; });
ipcMain.handle("install-engines", async () => {
  const results={};
  for (const [k,id] of [["yara","VirusTotal.YARA"],["pesieve","hasherezade.pe-sieve"]]){
    try { await psAsync(`winget install --id ${id} -e --accept-source-agreements --accept-package-agreements`); results[k]="attempted"; } catch { results[k]="failed"; }
  }
  return { ok:true, results, note:"CAPA: grab capa.exe from github.com/mandiant/capa/releases and put it on PATH." };
});

// ═══════════════════════════════════════════════════════════════
// NETWORK DEVICES — deep scan with nmap if available
// ═══════════════════════════════════════════════════════════════

const OUI_QUICK = {
  "50:40:74":"Wyze","b8:3a:9d":"Wyze","3c:f0:83":"T-Mobile/Arcadyan","d4:05:de":"Arris/CommScope",
  "a4:2a:95":"Motorola","cc:6a:10":"Chamberlain","98:ed:5c":"Tesla","b0:78:39":"Midea/GE",
  "10:97:bd":"Panda Wireless","18:a5:ff":"T-Mobile","0e:83:be":"Spectrum","2e:a5:be":"Spectrum",
  "12:94:be":"Spectrum","14:0a:c5":"Apple","88:57:1d":"Samsung","d0:ef:76":"Google",
  "50:c7:bf":"TP-Link","14:cc:20":"TP-Link","fc:ec:da":"Ubiquiti","44:d9:e7":"Ubiquiti",
  "dc:a6:32":"Raspberry Pi","b8:27:eb":"Raspberry Pi","00:50:56":"VMware","00:0c:29":"VMware",
  "5c:47:5e":"Ring","34:3e:a4":"Ring","18:b4:30":"Google Nest","54:60:09":"Google Nest",
  "f4:f5:d8":"Google Nest","9c:d3:6d":"Arlo","20:02:af":"Arlo","2c:aa:8e":"Wyze",
  "d0:3f:27":"Wyze","64:9a:63":"Vizio","4c:fc:aa":"Sonos","d8:be:65":"Dell",
  "74:29:59":"HP","f8:e5:ce":"Lenovo","a4:14:37":"Hikvision","c0:56:e3":"Hikvision",
  "3c:ef:8c":"Dahua","00:40:8c":"Axis","ac:84:c6":"TP-Link","60:32:b1":"TP-Link",
  "ec:71:db":"Reolink","d8:07:b6":"TP-Link","b4:b0:24":"TP-Link","78:8a:20":"Ubiquiti",
  "a8:42:a1":"TP-Link","30:de:4b":"TP-Link","f4:f2:6d":"TP-Link",
  "dc:d4:34":"Roku","b0:a7:37":"Roku","d4:3a:2e":"Amazon/Echo","fc:65:de":"Amazon/Echo",
  "44:07:0b":"Google/Chromecast","f4:f5:e8":"Google/Chromecast","48:d6:d5":"Google",
  "cc:50:e3":"Amazon/Ring","38:f7:3d":"Amazon/Alexa","74:c2:46":"Amazon/Kindle",
  "9c:76:13":"Ring","f0:f0:a4":"Samsung SmartThings","68:54:fd":"Amazon/Fire TV",
  "b0:fc:36":"LG","a8:23:fe":"Samsung TV","40:b8:9a":"HP Printer",
  // ── Expanded set (researched + source-verified, add-only; collisions with the
  //    curated prefixes above were intentionally dropped so known-good labels win) ──
  // Smart home / lighting
  "c4:29:96":"Philips Hue","fc:26:8c":"Philips Hue","00:17:88":"Philips Hue","00:05:4e":"Philips","e8:c1:d7":"Philips",
  "68:ec:8a":"IKEA Tradfri",
  "00:17:3f":"Belkin Wemo","08:86:3b":"Belkin Wemo","14:91:82":"Belkin Wemo","60:38:e0":"Belkin Wemo","94:10:3e":"Belkin Wemo",
  "44:61:32":"Ecobee","00:40:84":"Honeywell","00:22:6a":"Honeywell","c4:ef:da":"Honeywell","58:fc:c8":"Honeywell",
  // Networking
  "00:09:5b":"Netgear","00:14:6c":"Netgear","00:1b:2f":"Netgear","00:24:b2":"Netgear","20:0c:c8":"Netgear",
  "00:0c:41":"Linksys","00:0e:08":"Linksys","00:14:bf":"Linksys","00:18:39":"Linksys","00:1a:70":"Linksys",
  "00:0d:88":"D-Link","00:11:95":"D-Link","00:15:e9":"D-Link","00:1b:11":"D-Link","00:24:01":"D-Link",
  "00:0c:42":"MikroTik","4c:5e:0c":"MikroTik","6c:3b:6b":"MikroTik","cc:2d:e0":"MikroTik","74:4d:28":"MikroTik",
  "00:18:0a":"Cisco Meraki","00:84:1e":"Cisco Meraki","0c:8d:db":"Cisco Meraki","88:15:44":"Cisco Meraki","e0:55:3d":"Cisco Meraki",
  "ec:67:94":"Aruba","ec:02:73":"Aruba","9c:1c:12":"Aruba","88:3a:30":"Aruba","d0:d3:e0":"Aruba",
  "00:15:6d":"Ubiquiti","00:27:22":"Ubiquiti","04:18:d6":"Ubiquiti","24:a4:3c":"Ubiquiti",
  // Phones / mobile
  "ac:5f:ea":"OnePlus","64:a2:f9":"OnePlus","48:01:c5":"OnePlus","ac:d6:18":"OnePlus","e4:41:22":"OnePlus",
  "f8:a4:5f":"Xiaomi","fc:64:ba":"Xiaomi","64:cc:2e":"Xiaomi","28:e3:1f":"Xiaomi","8c:be:be":"Xiaomi",
  "00:e0:fc":"Huawei","00:18:82":"Huawei","00:25:68":"Huawei","04:02:1f":"Huawei","00:25:9e":"Huawei",
  "3c:5a:b4":"Google Pixel","94:eb:2c":"Google Pixel","d8:6c:63":"Google Pixel",
  "cc:0d:f2":"Motorola","f8:e0:79":"Motorola","e0:75:7d":"Motorola","40:78:6a":"Motorola","cc:c3:ea":"Motorola",
  "fc:f1:52":"Sony","00:01:4a":"Sony","00:0a:d9":"Sony","08:00:46":"Sony","f0:bf:97":"Sony",
  // IoT / smart-home control
  "10:5a:17":"Tuya","18:69:d8":"Tuya","50:8a:06":"Tuya","a0:92:08":"Tuya","7c:f6:66":"Tuya",
  "98:de:d0":"TP-Link Kasa/Tapo","d8:0d:17":"TP-Link Kasa/Tapo","80:ea:07":"TP-Link Kasa/Tapo","60:83:e7":"TP-Link Kasa/Tapo",
  "f8:51:28":"SimpliSafe","18:c1:e2":"Qolsys","3c:31:78":"Qolsys","00:1c:fa":"Alarm.com",
  // Appliances
  "00:a1:59":"LG Electronics","00:e0:91":"LG Electronics","04:6f:00":"LG Electronics","14:c9:13":"LG Electronics","20:17:42":"LG Electronics",
  "00:00:f0":"Samsung","00:07:ab":"Samsung","00:12:47":"Samsung","00:12:fb":"Samsung","00:13:77":"Samsung",
  "88:e7:12":"Whirlpool","cc:ea:27":"GE Appliances","fc:b9:7e":"GE Appliances",
  "00:60:34":"Bosch","44:36:59":"Bosch","44:d7:7e":"Bosch","bc:90:3a":"Bosch","cc:dd:58":"Bosch",
  "00:1d:63":"Miele","40:b0:2f":"Miele",
  // Computers
  "00:0c:6e":"ASUSTek","00:0e:a6":"ASUSTek","00:11:2f":"ASUSTek","00:1a:92":"ASUSTek","00:e0:18":"ASUSTek",
  "00:d8:61":"MSI","04:7c:16":"MSI","2c:f0:5d":"MSI","30:9c:23":"MSI","d8:43:ae":"MSI",
  "00:20:ed":"Gigabyte","00:1a:4d":"Gigabyte","18:c0:4d":"Gigabyte","1c:6f:65":"Gigabyte","fc:aa:14":"Gigabyte",
  "00:12:f0":"Intel","00:13:02":"Intel","00:13:20":"Intel","00:15:00":"Intel","00:16:6f":"Intel",
  "00:15:5d":"Microsoft","00:03:ff":"Microsoft","00:12:5a":"Microsoft","00:17:fa":"Microsoft","00:25:ae":"Microsoft",
  // Cameras
  "00:65:1e":"Amcrest","9c:8e:cd":"Amcrest","a0:60:32":"Amcrest","00:1f:54":"Lorex","bc:51:fe":"Swann",
  "3c:a0:70":"Blink","70:ad:43":"Blink","74:13:48":"Blink","74:ab:93":"Blink","f0:74:c1":"Blink",
  "00:bc:99":"Hikvision","04:03:12":"Hikvision","08:54:11":"Hikvision","0c:75:d2":"Hikvision","18:68:cb":"Hikvision",
  "08:ed:ed":"Dahua","14:a7:8b":"Dahua","3c:e3:6b":"Dahua","4c:11:bf":"Dahua","6c:1c:71":"Dahua",
  // ── Added 2026-06-19: high-confidence well-known prefixes. Espressif covers most DIY /
  //    Tuya / Sonoff / Shelly / ESPHome IoT (ESP8266/ESP32), which otherwise show as Unknown. ──
  "5c:cf:7f":"Espressif","18:fe:34":"Espressif","24:0a:c4":"Espressif","30:ae:a4":"Espressif",
  "3c:71:bf":"Espressif","7c:9e:bd":"Espressif","84:cc:a8":"Espressif","8c:aa:b5":"Espressif",
  "a4:cf:12":"Espressif","b4:e6:2d":"Espressif","bc:dd:c2":"Espressif","c4:4f:33":"Espressif",
  "d8:a0:1d":"Espressif","ec:fa:bc":"Espressif","f4:cf:a2":"Espressif","a0:20:a6":"Espressif",
  "5c:aa:fd":"Sonos","94:9f:3e":"Sonos","b8:e9:37":"Sonos","78:28:ca":"Sonos","48:a6:b8":"Sonos",
};

// Device type guessing based on open ports + manufacturer
function guessDeviceType(d) {
  const m = (d.manufacturer || "").toLowerCase();
  const h = (d.hostname || "").toLowerCase();
  const ports = d.openPorts || [];
  if (d.isGateway) return { type: "Router/Gateway", icon: "🌐", detail: "Network gateway — routes all your traffic to the internet" };
  if (d.isSelf) return { type: "This Computer", icon: "💻", detail: "Your machine running Black Crow Recon" };

  // Hostname patterns — often the strongest signal. Many IoT devices broadcast an
  // identifiable hostname (e.g. "Ring-1A2B", "MyQ-123", "Sengled-Bulb", "deako-xx").
  // Ordered specific → generic; first match wins.
  if (h) {
    const HN = [
      [/ring[-_]|ringcam|ring-?doorbell/, { type: "Doorbell Camera", icon: "🔔", detail: "Ring doorbell — owned by Amazon, shares footage with police via Neighbors program" }],
      [/myq|chamberlain/, { type: "Garage Opener", icon: "🚪", detail: "MyQ smart garage — Chamberlain cloud connected, tracks open/close times" }],
      [/sengled/, { type: "Smart Bulb", icon: "💡", detail: "Sengled smart bulb — cloud-connected lighting" }],
      [/deako/, { type: "Smart Switch", icon: "🔆", detail: "Deako smart light switch — cloud-connected" }],
      [/wyze/, { type: "Smart Camera", icon: "📷", detail: "Wyze camera — cloud-connected, sends video to Wyze servers" }],
      [/fire-?tv|kindle|(^|[-_])(echo|alexa|amazon)([-_]|$)/, { type: "Smart Speaker", icon: "🔊", detail: "Amazon device — records voice clips / sends telemetry to Amazon" }],
      [/chromecast|google-?home|google-?nest|nest-?(cam|hub|mini|audio|thermostat)|^nest[-_]/, { type: "Smart Home Device", icon: "🏠", detail: "Google/Nest device — always connected to Google cloud" }],
      [/eufy/, { type: "Security Camera", icon: "📹", detail: "Eufy camera — Anker-owned smart camera" }],
      [/blink/, { type: "Security Camera", icon: "📹", detail: "Blink camera — Amazon-owned" }],
      [/reolink|amcrest|lorex|swann|hikvision|dahua|ipcam|ipc[-_]|[-_]cam([-_0-9]|$)|^cam[-_]/, { type: "Security Camera", icon: "📹", detail: "IP security camera — may expose ONVIF/RTSP video" }],
      [/shelly|tasmota|sonoff|esp-?[0-9a-f]{2}|tuya|smartlife/, { type: "Smart Plug/IoT", icon: "🔌", detail: "Smart-home IoT device (ESP/Shelly/Tuya class)" }],
      [/govee/, { type: "Smart Light", icon: "💡", detail: "Govee smart lighting — cloud-connected" }],
      [/roku|vizio/, { type: "Streaming Device", icon: "📺", detail: "Streaming device/Smart TV — tracks viewing habits" }],
      [/sonos/, { type: "Smart Speaker", icon: "🔊", detail: "Sonos speaker — network-connected audio" }],
      [/philips-?hue|^hue[-_]/, { type: "Smart Light", icon: "💡", detail: "Philips Hue lighting bridge/bulb" }],
      [/ecobee|honeywell|thermostat/, { type: "Smart Thermostat", icon: "🌡️", detail: "Smart thermostat — cloud-connected climate control" }],
      [/qolsys|simplisafe|alarm/, { type: "Security System", icon: "🛡️", detail: "Home security panel/system — monitors entry sensors" }],
      [/printer|officejet|deskjet|laserjet|canon|epson|brother|[-_]hp[-_]/, { type: "Printer", icon: "🖨️", detail: "Network printer — some models phone home with usage data" }],
      [/iphone/, { type: "Apple Device", icon: "🍎", detail: "iPhone — iCloud sync, location services" }],
      [/ipad/, { type: "Apple Device", icon: "🍎", detail: "iPad — iCloud sync" }],
      [/macbook|imac|mac-?mini|[-_]mac([-_]|$)/, { type: "Computer", icon: "💻", detail: "Mac computer" }],
      [/android|pixel|galaxy|oneplus|xiaomi|redmi|huawei|oppo/, { type: "Phone/Tablet", icon: "📱", detail: "Android phone/tablet" }],
      [/raspberrypi|raspberry|octopi|pi-?hole|^pi[-_]/, { type: "Single-Board Computer", icon: "🔧", detail: "Raspberry Pi — could be Pi-hole, media server, home automation" }],
      [/tesla|wall-?connector|powerwall/, { type: "Tesla Device", icon: "🚗", detail: "Tesla Wall Connector or Powerwall — reports to Tesla cloud" }],
      [/desktop[-_]|laptop[-_]|workstation|win-?[0-9a-z]{2}/, { type: "Computer", icon: "💻", detail: "Windows desktop/laptop" }],
    ];
    for (const [re, res] of HN) if (re.test(h)) return res;
  }

  // Service-banner signals (HTTP Server header / RTSP OPTIONS) — what the device actually
  // reports about itself. Dynamic identity for devices with no useful hostname/vendor.
  // Conservative: only distinctive vendor/RTSP/printer/router/NAS strings; generic embedded
  // servers (boa/goahead/lighttpd) deliberately fall through to the port-based default.
  const b = (d.banner || "").toLowerCase();
  if (b) {
    const BN = [
      [/hikvision|dvrdvs|dnvrs/, { type: "Security Camera", icon: "📹", detail: "Hikvision IP camera/DVR (service banner) — RTSP/ONVIF; check internet exposure" }],
      [/dahua|dhrtsp|dh-?ipc/, { type: "Security Camera", icon: "📹", detail: "Dahua IP camera/DVR (service banner) — RTSP/ONVIF" }],
      [/reolink/, { type: "Security Camera", icon: "📹", detail: "Reolink IP camera (service banner)" }],
      [/amcrest/, { type: "Security Camera", icon: "📹", detail: "Amcrest IP camera (service banner)" }],
      [/\baxis\b/, { type: "Security Camera", icon: "📹", detail: "Axis IP camera (service banner)" }],
      [/h264dvr|hipcam|netwave|ipcamera|rtsp server|onvif/, { type: "Security Camera", icon: "📹", detail: "IP camera/DVR (RTSP/ONVIF banner) — streams video; check exposure" }],
      [/jetdirect|ews-?nic|hp-?chai|hp http|pwgxhttp/, { type: "Printer", icon: "🖨️", detail: "HP network printer (service banner)" }],
      [/ks_http|\bcanon\b/, { type: "Printer", icon: "🖨️", detail: "Canon network printer (service banner)" }],
      [/epson|brother|\bcups\b|\bipp\b/, { type: "Printer", icon: "🖨️", detail: "Network printer (service banner)" }],
      [/synology|diskstation|qnap|truenas|freenas/, { type: "NAS / Storage", icon: "🗄️", detail: "Network-attached storage (service banner) — often holds backups; secure it" }],
      [/rompager|openwrt|dd-wrt|asuswrt|merlin|tomato|mikrotik|routeros|uhttpd/, { type: "Network Equipment", icon: "📡", detail: "Router/access point (service banner)" }],
      [/\broku\b/, { type: "Streaming Device", icon: "📺", detail: "Roku (service banner) — tracks viewing habits" }],
      [/\bsonos\b/, { type: "Smart Speaker", icon: "🔊", detail: "Sonos (service banner)" }],
      [/philips|\bhue\b/, { type: "Smart Light", icon: "💡", detail: "Philips Hue (service banner)" }],
      [/\bprinter\b/, { type: "Printer", icon: "🖨️", detail: "Network printer (service banner)" }],
    ];
    for (const [re, res] of BN) if (re.test(b)) return res;
  }

  if (m.includes("wyze")) return { type: "Smart Camera", icon: "📷", detail: "Wyze camera — cloud-connected, sends video to Wyze servers" };
  if (m.includes("ring")) return { type: "Doorbell Camera", icon: "🔔", detail: "Ring doorbell — owned by Amazon, shares footage with police via Neighbors program" };
  if (m.includes("nest") || m.includes("google")) return { type: "Smart Home Device", icon: "🏠", detail: "Google/Nest device — always listening, always connected to Google cloud" };
  if (m.includes("echo") || m.includes("alexa") || m.includes("amazon")) return { type: "Smart Speaker", icon: "🔊", detail: "Amazon Echo/Alexa — records voice clips, sends to Amazon for processing" };
  if (m.includes("fire tv") || m.includes("roku") || m.includes("vizio")) return { type: "Streaming Device", icon: "📺", detail: "Streaming device/Smart TV — tracks viewing habits, serves targeted ads" };
  if (m.includes("sonos")) return { type: "Smart Speaker", icon: "🔊", detail: "Sonos speaker — network-connected audio" };
  if (m.includes("samsung tv") || m.includes("lg")) return { type: "Smart TV", icon: "📺", detail: "Smart TV — ACR (Automatic Content Recognition) tracks everything you watch" };
  if (m.includes("hp printer") || m.includes("printer")) return { type: "Printer", icon: "🖨️", detail: "Network printer — some models phone home with usage data" };
  if (m.includes("apple")) return { type: "Apple Device", icon: "🍎", detail: "Apple device (iPhone/iPad/Mac) — iCloud sync, location services" };
  if (m.includes("samsung")) return { type: "Samsung Device", icon: "📱", detail: "Samsung device — Knox telemetry, Samsung account sync" };
  if (m.includes("tp-link") || m.includes("ubiquiti")) return { type: "Network Equipment", icon: "📡", detail: "Network hardware — router, access point, or switch" };
  if (m.includes("tesla")) return { type: "Tesla Device", icon: "🚗", detail: "Tesla Wall Connector or Powerwall — reports to Tesla cloud" };
  if (m.includes("chamberlain")) return { type: "Garage Opener", icon: "🚪", detail: "MyQ smart garage — Chamberlain cloud connected, tracks open/close times" };
  if (m.includes("hikvision") || m.includes("dahua") || m.includes("reolink") || m.includes("axis")) return { type: "Security Camera", icon: "📹", detail: "IP security camera — may have ONVIF/RTSP access" };
  if (m.includes("raspberry")) return { type: "Single-Board Computer", icon: "🔧", detail: "Raspberry Pi — could be anything: Pi-hole, media server, home automation" };
  if (m.includes("vmware")) return { type: "Virtual Machine", icon: "🖥️", detail: "VMware virtual machine running on your network" };
  if (m.includes("dell") || m.includes("hp") || m.includes("lenovo")) return { type: "Computer", icon: "💻", detail: "Desktop/laptop computer" };
  if (m.includes("motorola") || m.includes("t-mobile") || m.includes("arris") || m.includes("spectrum") || m.includes("arcadyan")) return { type: "ISP Equipment", icon: "🌐", detail: "ISP-provided equipment — modem, router, or gateway" };
  if (m.includes("midea") || /\bge\b/.test(m)) return { type: "Smart Appliance", icon: "🏠", detail: "Smart home appliance — connected to manufacturer cloud" };
  if (m.includes("sengled")) return { type: "Smart Bulb", icon: "💡", detail: "Sengled smart bulb — cloud-connected lighting" };
  if (m.includes("deako")) return { type: "Smart Switch", icon: "🔆", detail: "Deako smart light switch — cloud-connected" };
  if (m.includes("govee")) return { type: "Smart Light", icon: "💡", detail: "Govee smart lighting — cloud-connected" };
  if (m.includes("belkin") || m.includes("wemo")) return { type: "Smart Plug/IoT", icon: "🔌", detail: "Belkin Wemo — smart plug/switch, cloud-connected" };
  if (m.includes("ikea")) return { type: "Smart Light", icon: "💡", detail: "IKEA Tradfri smart lighting" };
  if (m.includes("philips") || m.includes("signify")) return { type: "Smart Light", icon: "💡", detail: "Philips Hue lighting — Signify cloud-connected" };
  if (m.includes("ecobee")) return { type: "Smart Thermostat", icon: "🌡️", detail: "Ecobee thermostat — cloud-connected climate control" };
  if (m.includes("honeywell")) return { type: "Smart Thermostat", icon: "🌡️", detail: "Honeywell connected device — climate/security" };
  if (m.includes("qolsys")) return { type: "Security Panel", icon: "🛡️", detail: "Qolsys security panel — monitors entry sensors" };
  if (m.includes("alarm.com") || m.includes("alarm")) return { type: "Security System", icon: "🛡️", detail: "Alarm.com system — professionally monitored security" };
  if (m.includes("simplisafe")) return { type: "Security System", icon: "🛡️", detail: "SimpliSafe — self-monitored home security" };
  if (m.includes("eufy")) return { type: "Security Camera", icon: "📹", detail: "Eufy camera — Anker-owned smart camera" };
  if (m.includes("amcrest") || m.includes("lorex") || m.includes("swann")) return { type: "Security Camera", icon: "📹", detail: "IP security camera — may expose ONVIF/RTSP video" };
  if (m.includes("blink")) return { type: "Security Camera", icon: "📹", detail: "Blink camera — Amazon-owned" };
  if (m.includes("shelly") || m.includes("allterco") || m.includes("tuya") || m.includes("sonoff") || m.includes("espressif")) return { type: "Smart Plug/IoT", icon: "🔌", detail: "Smart-home IoT device (ESP/Shelly/Tuya class)" };
  if (m.includes("netgear") || m.includes("linksys") || m.includes("d-link") || m.includes("mikrotik") || m.includes("meraki") || m.includes("aruba")) return { type: "Network Equipment", icon: "📡", detail: "Network hardware — router, access point, or switch" };
  if (m.includes("xiaomi") || m.includes("huawei") || m.includes("oneplus") || m.includes("oppo") || m.includes("sony")) return { type: "Phone/IoT Device", icon: "📱", detail: "Mobile or IoT device — manufacturer cloud sync" };
  if (m.includes("asus") || m.includes("msi") || m.includes("micro-star") || m.includes("gigabyte") || m.includes("intel") || m.includes("microsoft")) return { type: "Computer", icon: "💻", detail: "Desktop/laptop computer" };
  if (m.includes("whirlpool") || m.includes("bosch") || m.includes("miele")) return { type: "Smart Appliance", icon: "🏠", detail: "Smart home appliance — connected to manufacturer cloud" };
  if (ports.includes(80) || ports.includes(443)) return { type: "Web Device", icon: "🌐", detail: "Device with a web interface" };
  if (ports.includes(554)) return { type: "Camera/Streamer", icon: "📷", detail: "Device with RTSP streaming capability" };
  return { type: "Unknown Device", icon: "❓", detail: "Unidentified device on your network. If you don't recognize it, consider blocking it." };
}

function calcDeviceRisk(d) {
  let score = 0;
  const ports = d.openPorts || [];
  if (d.isGateway || d.isSelf) return { score: 0, level: "safe", flags: [] };
  const flags = [];
  if (ports.includes(23)) { score += 30; flags.push("Telnet open — unencrypted remote access"); }
  if (ports.includes(21)) { score += 20; flags.push("FTP open — credentials sent in plaintext"); }
  if (ports.includes(80) && !ports.includes(443)) { score += 10; flags.push("HTTP only — no encryption"); }
  if (ports.includes(3389)) { score += 25; flags.push("RDP open — brute-force target"); }
  if (ports.includes(5900) || ports.includes(5901)) { score += 25; flags.push("VNC open — often unencrypted"); }
  if (ports.includes(445)) { score += 15; flags.push("SMB open — file sharing exposed"); }
  if (ports.includes(1433) || ports.includes(3306) || ports.includes(5432)) { score += 25; flags.push("Database port open"); }
  if (ports.includes(8080) || ports.includes(8443)) { score += 5; flags.push("Alt HTTP/HTTPS port"); }
  if (!d.manufacturer) { score += 10; flags.push("Unknown manufacturer"); }
  if (d.deviceInfo && d.deviceInfo.type === "Unknown Device") { score += 15; flags.push("Unidentified device"); }
  if (d.hostname && /cam|camera|ipc/i.test(d.hostname)) { score += 5; flags.push("Camera device — potential video exposure"); }
  const level = score >= 30 ? "high" : score >= 15 ? "medium" : score > 0 ? "low" : "safe";
  return { score, level, flags };
}

async function scanNetworkDevices() {
  const devices = [];
  const gwRaw = await psAsync(`(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -EA SilentlyContinue | Select-Object -First 1).NextHop`);
  const gateway = gwRaw.trim();
  const net = await getLocalNet();
  const myIp = net.myIp;
  const subnet = net.subnet || "";
  if (!net.valid) {
    return { devices: [], gateway, myIp, subnet, usedNmap: false, newCount: 0, changedCount: 0, isFirstRun: false, error: "Could not determine your local IPv4 address / subnet — check that your Wi-Fi or Ethernet adapter is connected." };
  }

  // Incremental rescan: with a saved baseline this is a rescan — discovery uses the fast
  // ARP-only sweep and we port-scan ONLY new/uncached MACs, reusing cached ports/hostname/
  // banner/manufacturer for devices we already know. First run stays thorough.
  const baselineEarly = loadBaseline();
  const isRescan = Object.keys(baselineEarly).length > 0;

  // Find nmap binary
  let nmapBin = null;
  for (const p of ["nmap", "C:\\Program Files (x86)\\Nmap\\nmap.exe", "C:\\Program Files\\Nmap\\nmap.exe"]) {
    try { execSync(`"${p}" --version`, { stdio: "pipe", timeout: 3000 }); nmapBin = p; break; } catch {}
  }

  const arpMap = {};
  const parseSweep = (raw) => {
    for (const block of raw.split(/Nmap scan report for /)) {
      if (!block.trim()) continue;
      const ipM = block.match(/(?:\S+\s+\()?(\d+\.\d+\.\d+\.\d+)\)?/);
      if (!ipM) continue;
      const macM = block.match(/MAC Address:\s*([0-9A-Fa-f:]+)/i);
      if (macM) arpMap[ipM[1]] = macM[1].toLowerCase();
      else if (ipM[1] === myIp) arpMap[ipM[1]] = "local";
    }
  };

  if (nmapBin) {
    // Step 0: Pre-populate the Windows ARP table. Many IoT devices ignore nmap's
    // ICMP ping sweep but still answer ARP at layer 2 — firing a concurrent ICMP
    // ping at every host (plus one subnet-broadcast ping) forces an ARP entry for
    // anything physically present, which Get-NetNeighbor reads back below.
    if (win && !win.isDestroyed()) win.webContents.send("dev-progress", { phase: "Waking devices (ARP populate)..." });
    await psAsync(pingBurstPs(net)).catch(() => {});

    // Step 1: host-discovery sweep with richer probes than the default — FIRST RUN ONLY.
    // -PR = ARP ping (most reliable on a local subnet); -PE/-PP/-PM = ICMP echo/timestamp/
    // netmask; -PS/-PA = TCP SYN/ACK ping (catches devices that drop ICMP but expose a port).
    // A rescan skips this thorough pass and relies on the fast ARP-only sweep below.
    if (!isRescan) {
      if (win && !win.isDestroyed()) win.webContents.send("dev-progress", { phase: "Discovering devices..." });
      const sweepRaw = await new Promise(resolve => {
        exec(`"${nmapBin}" -sn -PR -PE -PP -PM -PS80,443,22,8080 -PA80,443 -T4 --min-rate 300 ${net.cidr}`, { timeout: 60000, encoding: "utf8", maxBuffer: 1024*1024*5 }, (err, stdout) => {
          resolve(err ? "" : (stdout || "").trim());
        });
      });
      parseSweep(sweepRaw);
    }

    // Step 2: fast ARP-only sweep — ALWAYS on a rescan (quick + reliable on a LAN), or as a
    // fallback on first run if the multi-probe sweep came back thin (Npcap rejecting probes).
    if (isRescan || Object.keys(arpMap).length < 8) {
      if (win && !win.isDestroyed()) win.webContents.send("dev-progress", { phase: isRescan ? "Discovering devices..." : "ARP sweep (finding quiet devices)..." });
      const arpSweepRaw = await new Promise(resolve => {
        exec(`"${nmapBin}" -sn -PR -T4 ${net.cidr}`, { timeout: 45000, encoding: "utf8", maxBuffer: 1024*1024*5 }, (err, stdout) => {
          resolve(err ? "" : (stdout || "").trim());
        });
      });
      parseSweep(arpSweepRaw);
    }

    // Step 3: merge the Windows ARP table to catch anything nmap still missed.
    const arpRaw = await psAsync(`Get-NetNeighbor -AddressFamily IPv4 -EA SilentlyContinue | Where-Object { $_.State -ne 'Unreachable' -and $_.State -ne 'Incomplete' -and $_.LinkLayerAddress -and $_.LinkLayerAddress -ne '00-00-00-00-00-00' -and $_.LinkLayerAddress -ne 'FF-FF-FF-FF-FF-FF' } | Select-Object IPAddress,LinkLayerAddress | ConvertTo-Json`);
    try { const p = JSON.parse(arpRaw); (Array.isArray(p)?p:[p]).forEach(e => { if(!e.IPAddress || !e.LinkLayerAddress || isNonHostIp(e.IPAddress) || arpMap[e.IPAddress]) return; const em = e.LinkLayerAddress.replace(/-/g,":").toLowerCase(); if(!isMulticastMac(em)) arpMap[e.IPAddress] = em; }); } catch {}

    // Step 4: split alive hosts — port-scan only NEW/uncached MACs; reuse cached ports,
    // hostname, banner and manufacturer for devices we already know (the rescan speedup).
    const aliveIps = Object.keys(arpMap).filter(ip => {
      const mac = arpMap[ip];
      return mac && mac !== "ff:ff:ff:ff:ff:ff" && mac !== "00:00:00:00:00:00" && !isMulticastMac(mac) && !isNonHostIp(ip);
    });
    const toScan = [], cachedHosts = [];
    for (const ip of aliveIps) {
      const prev = baselineEarly[arpMap[ip]];
      if (prev && Array.isArray(prev.ports)) cachedHosts.push({ ip, mac: arpMap[ip], prev });
      else toScan.push(ip);
    }

    if (win && !win.isDestroyed()) win.webContents.send("dev-progress", { phase: `Scanning ${toScan.length} new device${toScan.length === 1 ? "" : "s"} for open ports...` });

    let fullScan = "";
    if (toScan.length > 0) {
      fullScan = await new Promise(resolve => {
        exec(`"${nmapBin}" -T4 -F --open ${toScan.join(" ")}`, { timeout: 120000, encoding: "utf8", maxBuffer: 1024*1024*5 }, (err, stdout) => {
          resolve(err ? "" : (stdout || "").trim());
        });
      });
    }

    // Parse nmap output for the freshly-scanned (new) hosts.
    const scannedIps = new Set();
    for (const block of fullScan.split(/Nmap scan report for /)) {
      if (!block.trim()) continue;
      const ipMatch = block.match(/(?:(\S+)\s+\()?(\d+\.\d+\.\d+\.\d+)\)?/);
      if (!ipMatch) continue;
      const ip = ipMatch[2];
      const nmapHostname = ipMatch[1] || "";

      let mac = arpMap[ip] || "";
      const macMatch = block.match(/MAC Address:\s*([0-9A-Fa-f:]+)\s*\(([^)]*)\)/);
      if (macMatch) { mac = macMatch[1].toLowerCase(); }
      if (!mac || mac === "ff:ff:ff:ff:ff:ff" || mac === "00:00:00:00:00:00") {
        if (ip === myIp) { mac = "local"; } else continue;
      }

      const openPorts = [];
      const serviceMap = {};
      for (const line of block.split("\n")) {
        const pm = /^(\d+)\/tcp\s+open\s+(\S+)/.exec(line.trim());
        if (pm) { openPorts.push(parseInt(pm[1])); serviceMap[parseInt(pm[1])] = pm[2]; }
      }

      let osGuess = "";
      const osMatch = block.match(/OS details?:\s*(.+)/i) || block.match(/Running:\s*(.+)/i);
      if (osMatch) osGuess = osMatch[1].trim();

      let hostname = nmapHostname && nmapHostname !== ip ? nmapHostname : "";
      if (!hostname) hostname = await resolveHostname(ip);

      const oui = mac.slice(0, 8);
      const manufacturer = OUI_QUICK[oui] || (macMatch ? macMatch[2] : "");

      const d = { ip, mac, hostname, manufacturer, openPorts, serviceMap, osGuess, state: "Active", isGateway: ip === gateway, isSelf: ip === myIp };
      d.deviceInfo = guessDeviceType(d);
      d.riskScore = calcDeviceRisk(d);
      devices.push(d);
      scannedIps.add(ip);
    }

    // New hosts nmap didn't return a block for (down mid-scan) — add minimal entries.
    for (const ip of toScan) {
      if (scannedIps.has(ip) || devices.some(d => d.ip === ip)) continue;
      const mac = arpMap[ip];
      const hostname = await resolveHostname(ip);
      const manufacturer = OUI_QUICK[mac.slice(0, 8)] || "";
      const d = { ip, mac, hostname, manufacturer, openPorts: [], serviceMap: {}, osGuess: "", state: "Active", isGateway: ip === gateway, isSelf: ip === myIp };
      d.deviceInfo = guessDeviceType(d);
      d.riskScore = calcDeviceRisk(d);
      devices.push(d);
    }

    // Known hosts — rebuild from cache (no port scan, no DNS, no banner grab).
    for (const { ip, mac, prev } of cachedHosts) {
      if (devices.some(d => d.ip === ip)) continue;
      const manufacturer = prev.manufacturer || OUI_QUICK[mac.slice(0, 8)] || "";
      const d = { ip, mac, hostname: prev.hostname || "", manufacturer,
        openPorts: prev.ports || [], serviceMap: prev.serviceMap || {}, osGuess: prev.osGuess || "",
        banner: prev.banner || "", state: "Active", cached: true,
        isGateway: ip === gateway, isSelf: ip === myIp };
      d.deviceInfo = guessDeviceType(d);
      d.riskScore = calcDeviceRisk(d);
      devices.push(d);
    }
  } else {
    // Fallback: ARP + quick PS port check
    await psAsync(pingBurstPs(net)).catch(() => {});
    const arpRaw = await psAsync(`Get-NetNeighbor -AddressFamily IPv4 -State Reachable,Stale,Permanent -EA SilentlyContinue | Select-Object IPAddress,LinkLayerAddress,State | ConvertTo-Json`);
    let arpEntries = [];
    try { const p = JSON.parse(arpRaw); arpEntries = Array.isArray(p)?p:[p]; } catch {}

    for (const entry of arpEntries) {
      if (!entry.IPAddress || !entry.LinkLayerAddress) continue;
      const mac = entry.LinkLayerAddress.replace(/-/g, ":").toLowerCase();
      if (mac === "ff:ff:ff:ff:ff:ff" || mac === "00:00:00:00:00:00" || isMulticastMac(mac)) continue;
      if (isNonHostIp(entry.IPAddress)) continue;

      let hostname = await resolveHostname(entry.IPAddress);

      // Quick port check on common ports
      const openPorts = [];
      if (!isIpish(entry.IPAddress)) continue;
      const portCheck = await psAsync(`@(80,443,554,8080,22,21,23,53,5000,8443,9100) | ForEach-Object { $p=$_; try { $c=New-Object Net.Sockets.TcpClient; $r=$c.BeginConnect('${psq(entry.IPAddress)}',$p,$null,$null); $w=$r.AsyncWaitHandle.WaitOne(300,$false); if($w -and $c.Connected){$p}; $c.Close() } catch {} } | ConvertTo-Json`);
      try { const pp = JSON.parse(portCheck); (Array.isArray(pp)?pp:[pp]).forEach(p => { if(p) openPorts.push(p); }); } catch {}

      const oui = mac.slice(0, 8);
      const manufacturer = OUI_QUICK[oui] || "";

      const d = { ip: entry.IPAddress, mac, hostname, manufacturer, openPorts, serviceMap: {}, osGuess: "", state: entry.State || "Unknown", isGateway: entry.IPAddress === gateway, isSelf: entry.IPAddress === myIp };
      d.deviceInfo = guessDeviceType(d);
      d.riskScore = calcDeviceRisk(d);
      devices.push(d);
    }
  }

  // ── Service-banner pass: for devices exposing a web/RTSP port, read what they report
  // about themselves and refine the type. Capped + tight timeouts so big networks stay fast. ──
  try {
    const HTTP_PORTS = [80, 8080, 8000, 81, 8888, 8081, 8000];
    const bTargets = [];
    for (const d of devices) {
      if (d.isSelf || d.cached) continue;   // known devices keep their cached banner/type
      const hp = (d.openPorts || []).find(p => HTTP_PORTS.includes(p));
      if (hp) bTargets.push(`${d.ip}|${hp}|http`);
      else if ((d.openPorts || []).includes(554)) bTargets.push(`${d.ip}|554|rtsp`);
      if (bTargets.length >= 30) break;
    }
    if (bTargets.length) {
      if (win && !win.isDestroyed()) win.webContents.send("dev-progress", { phase: "Reading service banners..." });
      let bmap = {};
      try { bmap = JSON.parse(await psAsync(bannerGrabPs(bTargets))) || {}; } catch {}
      for (const d of devices) {
        const txt = String(bmap[d.ip] || "");
        if (!txt) continue;
        const srv = (txt.match(/^server:\s*(.+)$/im) || [])[1]
                 || (txt.match(/realm="?([^"\r\n,]+)/i) || [])[1]
                 || txt;
        d.banner = srv.replace(/[\r\n]+/g, " ").trim().slice(0, 120);
        if (d.banner) d.deviceInfo = guessDeviceType(d);   // re-type with the banner signal
      }
    }
  } catch {}

  devices.sort((a, b) => {
    if (a.isGateway) return -1; if (b.isGateway) return 1;
    if (a.isSelf) return -1; if (b.isSelf) return 1;
    return a.ip.split(".").pop() - b.ip.split(".").pop();
  });

  // ── New-device detection: compare this scan against the saved baseline ──
  // Baseline is keyed by MAC (the stable identity) and accumulates across scans, so a
  // sleepy IoT device that was offline last time does NOT re-flag as new — only a MAC
  // we have never recorded counts as NEW. A known MAC on a different IP = IP changed
  // (usually DHCP, occasionally something worth a second look).
  const baseline = baselineEarly;
  const isFirstRun = !isRescan;
  const now = new Date().toISOString();
  const nextBaseline = Object.assign({}, baseline);
  let newCount = 0, changedCount = 0;
  for (const d of devices) {
    if (!d.mac || d.mac === "local") continue;
    const prev = baseline[d.mac];
    if (!isFirstRun && !prev) { d.isNew = true; newCount++; }
    else if (prev && prev.ip && prev.ip !== d.ip) { d.ipChanged = true; d.prevIp = prev.ip; changedCount++; }
    d.name = (prev && prev.name) || "";
    d.trusted = !!(prev && prev.trusted);
    // Cache per-MAC so the next rescan can skip port-scan/DNS/banner for this device.
    nextBaseline[d.mac] = Object.assign({}, prev, {
      ip: d.ip,
      hostname: d.hostname || (prev && prev.hostname) || "",
      ports: Array.isArray(d.openPorts) ? d.openPorts : ((prev && prev.ports) || []),
      serviceMap: d.serviceMap || (prev && prev.serviceMap) || {},
      banner: d.banner || (prev && prev.banner) || "",
      osGuess: d.osGuess || (prev && prev.osGuess) || "",
      manufacturer: d.manufacturer || (prev && prev.manufacturer) || "",
      firstSeen: (prev && prev.firstSeen) || now, lastSeen: now
    });
  }
  saveBaseline(nextBaseline);

  return { devices, gateway, myIp, subnet, usedNmap: !!nmapBin, newCount, changedCount, isFirstRun };
}

// ── Baseline persistence (shared by manual scan + background watch) ──
function baselinePath() { return path.join(app.getPath("userData"), "device-baseline.json"); }

// ── Tier-2 passphrase vault (optional). scrypt(N=2^15) derives a key from the passphrase;
// data is sealed with AES-256-GCM and the key replaces DPAPI as the at-rest anchor. The key
// lives in memory for the session ONLY (vaultKey) — never written to disk. device-vault.json
// holds just a salt + a GCM-sealed canary, so a wrong passphrase fails GCM auth on unlock. ──
const SCRYPT_PARAMS = { N: 32768, r: 8, p: 1, maxmem: 96 * 1024 * 1024 };
const VAULT_CANARY = "BCR-TIER2-VAULT-OK";
let vaultKey = null; // Buffer(32) when Tier-2 is enabled AND unlocked this session
function vaultPath() { return path.join(app.getPath("userData"), "device-vault.json"); }
function vaultEnabled() { try { return fs.existsSync(vaultPath()); } catch { return false; } }
function deriveVaultKey(passphrase, salt) {
  return crypto.scryptSync(Buffer.from(String(passphrase), "utf8"), salt, 32, SCRYPT_PARAMS);
}
function gcmSeal(key, str) {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv("aes-256-gcm", key, iv);
  const ct = Buffer.concat([c.update(Buffer.from(str, "utf8")), c.final()]);
  return { __bcrv: 2, iv: iv.toString("base64"), ct: ct.toString("base64"), tag: c.getAuthTag().toString("base64") };
}
function gcmOpen(key, sealed) { // throws on auth failure (wrong key / tampered)
  const d = crypto.createDecipheriv("aes-256-gcm", key, Buffer.from(sealed.iv, "base64"));
  d.setAuthTag(Buffer.from(sealed.tag, "base64"));
  return Buffer.concat([d.update(Buffer.from(sealed.ct, "base64")), d.final()]).toString("utf8");
}

// At-rest encryption. Tier-2 (passphrase, vaultKey set) seals with AES-256-GCM; otherwise
// Tier-1 DPAPI via safeStorage; otherwise plaintext fallback so the app never fails.
function encWrite(str) {
  if (vaultKey) return Buffer.from(JSON.stringify(gcmSeal(vaultKey, str)), "utf8");
  try { if (safeStorage.isEncryptionAvailable()) return safeStorage.encryptString(str); } catch {}
  return Buffer.from(str, "utf8");
}
function decRead(file) {
  const buf = fs.readFileSync(file);
  // Tier-2 sealed blob = UTF-8 JSON beginning with '{' and carrying __bcrv:2.
  if (buf.length && buf[0] === 0x7b) {
    let obj = null;
    try { obj = JSON.parse(buf.toString("utf8")); } catch {}
    if (obj && obj.__bcrv === 2) {
      if (!vaultKey) throw new Error("VAULT_LOCKED");
      return gcmOpen(vaultKey, obj);
    }
  }
  try { if (safeStorage.isEncryptionAvailable()) return safeStorage.decryptString(buf); } catch {}
  return buf.toString("utf8");
}
function loadBaseline() {
  try { const parsed = JSON.parse(decRead(baselinePath())); if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) return parsed; } catch {}
  return {};
}
function saveBaseline(obj) {
  try { const tmp = baselinePath() + ".tmp"; fs.writeFileSync(tmp, encWrite(JSON.stringify(obj, null, 2))); fs.renameSync(tmp, baselinePath()); return true; } catch { return false; }
}

// Persisted set of user-trusted MACs — kept in its own file so trust survives a
// baseline reset/corruption and is authoritative for the watch's alert decision.
function trustedPath() { return path.join(app.getPath("userData"), "device-trusted.json"); }
function loadTrusted() {
  try { const a = JSON.parse(decRead(trustedPath())); if (Array.isArray(a)) return new Set(a.map(x => String(x).toLowerCase())); } catch {}
  return new Set();
}
function saveTrusted(set) {
  try { const tmp = trustedPath() + ".tmp"; fs.writeFileSync(tmp, encWrite(JSON.stringify([...set], null, 2))); fs.renameSync(tmp, trustedPath()); return true; } catch { return false; }
}

// Local IPv4 of the active adapter. Prefer the Wi-Fi/Ethernet alias, but fall back to
// whichever interface owns the default route (handles renamed/tethered/VPN adapters).
async function getLocalIpv4() {
  let myIp = (await psAsync(`(Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.InterfaceAlias -match 'Wi-Fi|Ethernet' -and $_.PrefixOrigin -ne 'WellKnown' } | Select-Object -First 1).IPAddress`)).trim();
  if (!/^\d+\.\d+\.\d+\.\d+$/.test(myIp)) {
    myIp = (await psAsync(`$idx=(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -EA SilentlyContinue | Sort-Object RouteMetric | Select-Object -First 1).InterfaceIndex; (Get-NetIPAddress -AddressFamily IPv4 -InterfaceIndex $idx -EA SilentlyContinue | Where-Object { $_.PrefixOrigin -ne 'WellKnown' } | Select-Object -First 1).IPAddress`)).trim();
  }
  return myIp;
}

// ── IPv4 math + subnet-aware discovery range. Works on ANY prefix (/30 … /16), not just /24:
// reads the adapter's real PrefixLength and computes the network/broadcast. Very large subnets
// (prefix < 22) are capped to the host's /24 for the ACTIVE sweep so we never ping thousands of
// addresses — the Windows neighbor (ARP) table merge still catches anything outside that /24. ──
function ipToInt(ip){ const p=String(ip||"").split(".").map(Number); if(p.length!==4||p.some(n=>!Number.isInteger(n)||n<0||n>255)) return null; return ((p[0]<<24)|(p[1]<<16)|(p[2]<<8)|p[3])>>>0; }
function intToIp(n){ n=n>>>0; return [(n>>>24)&255,(n>>>16)&255,(n>>>8)&255,n&255].join("."); }
function maskFor(prefix){ return prefix<=0?0:(prefix>=32?0xFFFFFFFF:((0xFFFFFFFF<<(32-prefix))>>>0)); }
async function getLocalNet(){
  const tail = `Select-Object -First 1 IPAddress,PrefixLength | ConvertTo-Json`;
  let info=null;
  try{ info=JSON.parse(await psAsync(`Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.InterfaceAlias -match 'Wi-Fi|Ethernet' -and $_.PrefixOrigin -ne 'WellKnown' } | ${tail}`)); }catch{}
  if(!info || !info.IPAddress){
    try{ info=JSON.parse(await psAsync(`$idx=(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -EA SilentlyContinue | Sort-Object RouteMetric | Select-Object -First 1).InterfaceIndex; Get-NetIPAddress -AddressFamily IPv4 -InterfaceIndex $idx -EA SilentlyContinue | Where-Object { $_.PrefixOrigin -ne 'WellKnown' } | ${tail}`)); }catch{}
  }
  const myIp = info && info.IPAddress ? String(info.IPAddress).trim() : "";
  let prefix = (info && info.PrefixLength!=null) ? parseInt(info.PrefixLength,10) : NaN;
  const ipInt = ipToInt(myIp);
  if(ipInt===null) return { myIp, valid:false };
  if(!(prefix>=1 && prefix<=32)) prefix=24;                   // sane default if the adapter didn't report a mask
  const effPrefix = prefix>=22 ? prefix : 24;                // cap very large subnets to the host's /24 for the sweep
  const mask = maskFor(effPrefix);
  const networkInt = (ipInt & mask)>>>0;
  const broadcastInt = (networkInt | (~mask>>>0))>>>0;
  const hostCount = Math.max(0, broadcastInt - networkInt - 1);
  const cidr = `${intToIp(networkInt)}/${effPrefix}`;
  return { myIp, prefix, effPrefix, valid:true, networkInt, broadcastInt, hostCount,
    cidr, broadcast: intToIp(broadcastInt), capped: prefix<22, subnet: cidr };
}
// Concurrent ICMP ping-burst (+ one broadcast ping) to populate the Windows ARP table.
// IPs are enumerated in PowerShell from the network int, so the command stays tiny for any size.
function pingBurstPs(net){
  if(!net || !net.valid || net.hostCount<=0) return `Out-Null`;
  return `ping -n 1 -w 500 ${net.broadcast} | Out-Null; try { $b=${net.networkInt}; $t = 1..${net.hostCount} | ForEach-Object { $i=$b+$_; $ip=('{0}.{1}.{2}.{3}' -f (($i -shr 24) -band 255),(($i -shr 16) -band 255),(($i -shr 8) -band 255),($i -band 255)); (New-Object System.Net.NetworkInformation.Ping).SendPingAsync($ip,400) }; [System.Threading.Tasks.Task]::WaitAll([System.Threading.Tasks.Task[]]@($t)) } catch {}`;
}

// Concurrent service-banner grab: HTTP HEAD (Server header) or RTSP OPTIONS per target, with
// tight timeouts. targets = array of 'ip|port|proto' strings. Returns PowerShell that emits a
// JSON map { ip: rawBannerText }. Single-quoted PS only (psAsync escapes double quotes); CRLF
// is built with [char]13/[char]10 per the psAsync convention.
function bannerGrabPs(targets){
  const list = (targets||[]).map(t => `'${String(t).replace(/'/g,"")}'`).join(",");
  return `$crlf=[char]13+[char]10; $targets=@(${list}); $res=@{}; $work=@(); foreach($t in $targets){ $p=$t.Split('|'); $c=New-Object Net.Sockets.TcpClient; try{ $ar=$c.BeginConnect($p[0],[int]$p[1],$null,$null); $work+=[pscustomobject]@{ip=$p[0];port=$p[1];proto=$p[2];client=$c;ar=$ar} }catch{} }; Start-Sleep -Milliseconds 700; foreach($w in $work){ try{ if($w.client.Connected){ $w.client.EndConnect($w.ar); $s=$w.client.GetStream(); $s.ReadTimeout=600; if($w.proto -eq 'rtsp'){ $req='OPTIONS rtsp://'+$w.ip+':'+$w.port+'/ RTSP/1.0'+$crlf+'CSeq: 1'+$crlf+$crlf }else{ $req='HEAD / HTTP/1.0'+$crlf+'Host: '+$w.ip+$crlf+$crlf }; $by=[Text.Encoding]::ASCII.GetBytes($req); $s.Write($by,0,$by.Length); Start-Sleep -Milliseconds 220; $buf=New-Object byte[] 1024; $n=$s.Read($buf,0,1024); if($n -gt 0 -and -not $res.ContainsKey($w.ip)){ $res[$w.ip]=[Text.Encoding]::ASCII.GetString($buf,0,$n) } } }catch{}; try{ $w.client.Close() }catch{} }; $res | ConvertTo-Json`;
}

// Fast discovery only (ARP populate + neighbor read, no port scan) for the watch loop.
async function quickDiscover() {
  const net = await getLocalNet();
  if (!net.valid) return [];
  await psAsync(pingBurstPs(net)).catch(() => {});
  const arpRaw = await psAsync(`Get-NetNeighbor -AddressFamily IPv4 -EA SilentlyContinue | Where-Object { $_.State -ne 'Unreachable' -and $_.State -ne 'Incomplete' -and $_.LinkLayerAddress -and $_.LinkLayerAddress -ne '00-00-00-00-00-00' -and $_.LinkLayerAddress -ne 'FF-FF-FF-FF-FF-FF' } | Select-Object IPAddress,LinkLayerAddress | ConvertTo-Json`);
  const out = [];
  try { const p = JSON.parse(arpRaw); (Array.isArray(p)?p:[p]).forEach(e => { if(!e.IPAddress || !e.LinkLayerAddress || isNonHostIp(e.IPAddress)) return; const mac = e.LinkLayerAddress.replace(/-/g,":").toLowerCase(); if(!isMulticastMac(mac)) out.push({ ip: e.IPAddress, mac }); }); } catch {}
  return out;
}

// ── Continuous watch ──
let watchTimer = null;
let watchIntervalMin = 5;
async function runWatchTick() {
  const found = await quickDiscover();
  if (!found.length) return;
  const baseline = loadBaseline();
  const trusted = loadTrusted();
  const known = Object.keys(baseline).length > 0;
  const now = new Date().toISOString();
  const fresh = [];
  for (const dev of found) {
    const prev = baseline[dev.mac];
    // Alert on a MAC we've never recorded — unless the user explicitly trusted it
    // (trust is persisted separately, so it holds even if the baseline is reset).
    if (known && !prev && !trusted.has(dev.mac)) fresh.push(dev);
    baseline[dev.mac] = Object.assign({}, prev, { ip: dev.ip, hostname: (prev && prev.hostname) || "", firstSeen: (prev && prev.firstSeen) || now, lastSeen: now });
  }
  saveBaseline(baseline);
  if (fresh.length) {
    const body = fresh.map(d => `${d.ip}  ${d.mac}`).join("\n");
    try { if (Notification.isSupported()) new Notification({ title: `Black Crow: ${fresh.length} new device${fresh.length > 1 ? "s" : ""} on your network`, body }).show(); } catch {}
    if (win && !win.isDestroyed()) win.webContents.send("watch-alert", { devices: fresh, at: now });
  }
}
function startWatch(min) {
  watchIntervalMin = Math.max(1, Math.min(60, parseInt(min, 10) || 5));
  if (watchTimer) clearInterval(watchTimer);
  watchTimer = setInterval(() => { runWatchTick().catch(() => {}); }, watchIntervalMin * 60 * 1000);
  runWatchTick().catch(() => {});
  return { running: true, intervalMin: watchIntervalMin };
}
function stopWatch() {
  if (watchTimer) { clearInterval(watchTimer); watchTimer = null; }
  return { running: false, intervalMin: watchIntervalMin };
}

// ═══════════════════════════════════════════════════════════════
// DETECTION & ACTION
// ═══════════════════════════════════════════════════════════════

async function detectItem(item) {
  switch (item.type) {
    case "service": { const o = await psAsync(`Get-Service '${item.target}' -EA SilentlyContinue | Select-Object Status,StartType | ConvertTo-Json`); if(!o) return null; try { const s=JSON.parse(o); const isDis=s.StartType===4||s.StartType==="Disabled"; return {status:`${s.Status}/${s.StartType}`,active:!isDis,disabled:isDis}; } catch { return null; } }
    case "task": { const o = await psAsync(`Get-ScheduledTask -TaskName '*${item.target}*' -EA SilentlyContinue | Select-Object -First 1 State | ConvertTo-Json`); if(!o) return null; try { const t=JSON.parse(o); const st=typeof t.State==="number"?(t.State===1?"Disabled":"Ready"):String(t.State); return {status:st,active:st!=="Disabled",disabled:st==="Disabled"}; } catch { return null; } }
    case "appx": { const o = await psAsync(`Get-AppxPackage -Name '*${item.target}*' -EA SilentlyContinue | Select-Object -First 1 Name,Version | ConvertTo-Json`); if(!o) return null; try { const a=JSON.parse(o); if(!a.Name) return null; return {status:`v${a.Version}`,active:true,disabled:false}; } catch { return null; } }
    case "registry": {
      const regPath = item.target.replace(/^HKLM\\/, "HKLM:\\").replace(/^HKCU\\/, "HKCU:\\");
      const o = await psAsync(`try { (Get-ItemProperty -Path '${regPath}' -Name '${item.key}' -EA Stop).'${item.key}' } catch { 'NOTSET' }`);
      if (!o || o === "NOTSET") return { status: "Not configured", active: true, disabled: false };
      const isString = typeof item.onValue === "string";
      const val = isString ? o.trim() : parseInt(o, 10);
      const isDisabled = val === item.onValue;
      return { status: isDisabled ? "Protected" : "Tracking", active: !isDisabled, disabled: isDisabled };
    }
  }
  return null;
}

async function disableItem(item) {
  try {
    switch (item.type) {
      case "service": await psAsync(`Stop-Service '${item.target}' -Force -EA Stop; Set-Service '${item.target}' -StartupType Disabled -EA Stop`); return {ok:true,msg:"Disabled"};
      case "task": await psAsync(`Get-ScheduledTask -TaskName '*${item.target}*' -EA Stop | Disable-ScheduledTask -EA Stop | Out-Null`); return {ok:true,msg:"Disabled"};
      case "appx": await psAsync(`Get-AppxPackage -Name '*${item.target}*' | Remove-AppxPackage -EA Stop`); return {ok:true,msg:"Removed"};
      case "registry": {
        const regPath = item.target.replace(/^HKLM\\/, "HKLM:\\").replace(/^HKCU\\/, "HKCU:\\");
        const isString = typeof item.onValue === "string";
        const valArg = isString ? `'${item.onValue}'` : item.onValue;
        const typeArg = isString ? "String" : "DWord";
        await psAsync(`if(!(Test-Path '${regPath}')){New-Item -Path '${regPath}' -Force | Out-Null}; Set-ItemProperty -Path '${regPath}' -Name '${item.key}' -Value ${valArg} -Type ${typeArg} -Force -EA Stop`);
        return {ok:true,msg:"Protected"};
      }
      case "startup": {
        const regPath = item.target.replace(/^HKLM\\/, "HKLM:\\").replace(/^HKCU\\/, "HKCU:\\");
        const backup = await psAsync(`(Get-ItemProperty -Path '${regPath}' -Name '${item.key}' -EA SilentlyContinue).'${item.key}'`);
        if (backup) await psAsync(`Set-ItemProperty -Path '${regPath}' -Name '${item.key}_BCR_BACKUP' -Value '${backup.replace(/'/g,"''")}' -Force -EA SilentlyContinue`);
        await psAsync(`Remove-ItemProperty -Path '${regPath}' -Name '${item.key}' -Force -EA Stop`);
        return {ok:true,msg:"Removed from startup"};
      }
      case "hosts": {
        const hostsPath = "C:\\Windows\\System32\\drivers\\etc\\hosts";
        await psAsync(`Add-Content -Path '${hostsPath}' -Value '0.0.0.0 ${psq(item.target)} # BCR Block' -EA Stop`);
        return {ok:true,msg:"Blocked"};
      }
      case "cert": {
        await psAsync(`Get-ChildItem Cert:\\CurrentUser\\Root | Where-Object { $_.Thumbprint -eq '${item.target}' } | Remove-Item -Force -EA Stop`);
        return {ok:true,msg:"Removed"};
      }
      case "firewall": {
        await psAsync(`Disable-NetFirewallRule -Name '${item.target}' -EA Stop`);
        return {ok:true,msg:"Rule disabled — traffic blocked"};
      }
      case "wmi": {
        await psAsync(`Get-WmiObject -Namespace root\\subscription -Class ${item.wmiClass} -EA Stop | Where-Object { $_.Name -eq '${item.wmiName}' } | Remove-WmiObject -EA Stop`);
        return {ok:true,msg:"WMI subscription removed"};
      }
      case "dns-info": return {ok:false,msg:"Info only — block this domain via the Telemetry Domain Blocking section or add to hosts file manually"};
      case "custom-action": {
        if (item.customDisable) { await psAsync(item.customDisable); return {ok:true,msg:"Disabled"}; }
        return {ok:false,msg:"No disable action available"};
      }
      case "program-info": return {ok:false,msg:"Uninstall through Settings → Apps → Installed Apps"};
      case "extension-info": return {ok:false,msg:"Remove from browser: Settings → Extensions → Remove"};
      case "startup-folder": {
        const bkDir = path.join(path.dirname(item.target), "_BCR_Disabled");
        if (!fs.existsSync(bkDir)) fs.mkdirSync(bkDir, {recursive:true});
        const dest = path.join(bkDir, path.basename(item.target));
        fs.renameSync(item.target, dest);
        return {ok:true,msg:"Moved out of Startup folder"};
      }
      case "cookie-info": return {ok:false,msg:"Clear cookies in browser Settings → Privacy → Clear Browsing Data"};
      case "audit-info": return {ok:false,msg:"Enable auditing via secpol.msc → Local Policies → Audit Policy"};
      case "defender-excl": {
        await psAsync(`Remove-MpPreference -Exclusion${item.exclType} '${item.target}' -EA Stop`);
        return {ok:true,msg:"Exclusion removed — Defender will scan this location"};
      }
      case "usb-info": return {ok:false,msg:"USB history is a registry artifact — clearing requires manual registry editing"};
      case "share-info": return {ok:false,msg:"Remove share via: net share SHARENAME /delete"};
      case "account-info": return {ok:false,msg:"Manage via Computer Management → Local Users → Administrators group"};
      case "port-info": return {ok:false,msg:"Close port by stopping the service or adding an inbound block firewall rule"};
      case "proxy-info": return {ok:false,msg:"Disable in Settings → Network & Internet → Proxy"};
    }
  } catch (e) { return {ok:false,msg:String(e)}; }
  return {ok:false,msg:"Unknown"};
}

async function reEnableItem(item) {
  try {
    switch (item.type) {
      case "service": await psAsync(`Set-Service '${item.target}' -StartupType Manual -EA Stop; Start-Service '${item.target}' -EA SilentlyContinue`); return {ok:true,msg:"Re-enabled"};
      case "task": await psAsync(`Get-ScheduledTask -TaskName '*${item.target}*' -EA Stop | Enable-ScheduledTask -EA Stop | Out-Null`); return {ok:true,msg:"Re-enabled"};
      case "appx": return {ok:false,msg:"Reinstall from Store"};
      case "registry": {
        const regPath = item.target.replace(/^HKLM\\/, "HKLM:\\").replace(/^HKCU\\/, "HKCU:\\");
        const isString = typeof item.offValue === "string";
        const valArg = isString ? `'${item.offValue}'` : item.offValue;
        const typeArg = isString ? "String" : "DWord";
        await psAsync(`Set-ItemProperty -Path '${regPath}' -Name '${item.key}' -Value ${valArg} -Type ${typeArg} -Force -EA Stop`);
        return {ok:true,msg:"Restored"};
      }
      case "startup": {
        const regPath = item.target.replace(/^HKLM\\/, "HKLM:\\").replace(/^HKCU\\/, "HKCU:\\");
        const backup = await psAsync(`(Get-ItemProperty -Path '${regPath}' -Name '${item.key}_BCR_BACKUP' -EA SilentlyContinue).'${item.key}_BCR_BACKUP'`);
        if (backup) {
          await psAsync(`Set-ItemProperty -Path '${regPath}' -Name '${item.key}' -Value '${backup.replace(/'/g,"''")}' -Force -EA Stop`);
          await psAsync(`Remove-ItemProperty -Path '${regPath}' -Name '${item.key}_BCR_BACKUP' -Force -EA SilentlyContinue`);
          return {ok:true,msg:"Restored to startup"};
        }
        return {ok:false,msg:"No backup found — re-add manually"};
      }
      case "hosts": {
        const hostsPath = "C:\\Windows\\System32\\drivers\\etc\\hosts";
        await psAsync(`(Get-Content '${hostsPath}') | Where-Object { $_ -notmatch '${item.target.replace(/\./g,"\\.")}' } | Set-Content '${hostsPath}' -EA Stop`);
        return {ok:true,msg:"Unblocked"};
      }
      case "cert": return {ok:false,msg:"Re-import certificate manually via certmgr.msc"};
      case "firewall": {
        await psAsync(`Enable-NetFirewallRule -Name '${item.target}' -EA Stop`);
        return {ok:true,msg:"Rule re-enabled"};
      }
      case "wmi": return {ok:false,msg:"WMI subscriptions must be recreated manually"};
      case "dns-info": return {ok:false,msg:"Info only — no action to reverse"};
      case "custom-action": {
        if (item.customEnable) { await psAsync(item.customEnable); return {ok:true,msg:"Re-enabled"}; }
        return {ok:false,msg:"No re-enable action available"};
      }
      case "program-info": return {ok:false,msg:"Reinstall the program if needed"};
      case "extension-info": return {ok:false,msg:"Reinstall from browser web store"};
      case "startup-folder": {
        const bkDir = path.join(path.dirname(item.target), "_BCR_Disabled");
        const src = path.join(bkDir, path.basename(item.target));
        if (fs.existsSync(src)) { fs.renameSync(src, item.target); return {ok:true,msg:"Restored to Startup folder"}; }
        return {ok:false,msg:"Backup not found — re-add manually"};
      }
      case "cookie-info": return {ok:false,msg:"Cookies accumulate as you browse"};
      case "audit-info": return {ok:false,msg:"Configure via secpol.msc"};
      case "defender-excl": return {ok:false,msg:"Re-add exclusion via Windows Security → Virus Protection → Exclusions"};
      case "usb-info": return {ok:false,msg:"USB history is an informational artifact"};
      case "share-info": return {ok:false,msg:"Re-share folder if needed"};
      case "account-info": return {ok:false,msg:"Re-add to Administrators group if needed"};
      case "port-info": return {ok:false,msg:"Restart the service to reopen the port"};
      case "proxy-info": return {ok:false,msg:"Re-enable proxy in Settings → Network → Proxy"};
    }
  } catch (e) { return {ok:false,msg:String(e)}; }
  return {ok:false,msg:"Unknown"};
}

// ═══════════════════════════════════════════════════════════════
// IPC
// ═══════════════════════════════════════════════════════════════

ipcMain.handle("check-deps", () => checkDeps());
ipcMain.handle("install-dep", async (_, cmd) => {
  try { await runCmd(cmd); return { ok: true }; } catch { return { ok: false }; }
});

// Known bloatware AppX package patterns (for dynamic detection beyond hardcoded DB)
const BLOATWARE_PATTERNS = [
  { match:"SpotifyAB", name:"Spotify (Pre-installed)", risk:"low", desc:"Pre-installed Spotify with background telemetry." },
  { match:"Disney", name:"Disney+ (Pre-installed)", risk:"low", desc:"Pre-installed Disney+ bloatware." },
  { match:"BytedancePte", name:"TikTok (Pre-installed)", risk:"high", desc:"Pre-installed TikTok — Chinese-owned app with extensive data collection." },
  { match:"king.com", name:"Candy Crush (Pre-installed)", risk:"low", desc:"Pre-installed game with ad tracking." },
  { match:"Facebook", name:"Facebook (Pre-installed)", risk:"high", desc:"Pre-installed Facebook app with extensive tracking." },
  { match:"Instagram", name:"Instagram (Pre-installed)", risk:"high", desc:"Pre-installed Instagram with in-app browser tracking." },
  { match:"Amazon.com", name:"Amazon App (Pre-installed)", risk:"medium", desc:"Pre-installed Amazon shopping app." },
  { match:"LinkedInforWindows", name:"LinkedIn (Pre-installed)", risk:"medium", desc:"Pre-installed LinkedIn with Microsoft data sharing." },
  { match:"BingFinance", name:"MSN Money", risk:"low", desc:"Bing finance with ad tracking and location data." },
  { match:"BingSports", name:"MSN Sports", risk:"low", desc:"Bing sports with ad tracking." },
  { match:"BingTravel", name:"MSN Travel", risk:"low", desc:"Bing travel with location tracking." },
  { match:"BingHealthAndFitness", name:"MSN Health", risk:"low", desc:"Bing health with personal data collection." },
  { match:"BingFoodAndDrink", name:"MSN Food & Drink", risk:"low", desc:"Bing food app with usage tracking." },
  { match:"MicrosoftCorporationII.QuickAssist", name:"Quick Assist", risk:"medium", desc:"Remote access tool — could be used for unauthorized remote control." },
  { match:"Microsoft.Todos", name:"Microsoft To Do", risk:"low", desc:"Task list synced to Microsoft cloud." },
  { match:"Microsoft.PowerAutomateDesktop", name:"Power Automate", risk:"low", desc:"Automation tool with cloud telemetry." },
  { match:"MicrosoftCorporationII.MicrosoftFamily", name:"Microsoft Family Safety", risk:"high", desc:"Family surveillance app — location tracking, app usage, screen time monitoring." },
  { match:"Microsoft.549981C3F5F10", skip:true },
  { match:"Microsoft.WindowsFeedbackHub", skip:true },
  { match:"Microsoft.Getstarted", skip:true },
  { match:"Microsoft.BingWeather", skip:true },
  { match:"Microsoft.BingNews", skip:true },
  { match:"Microsoft.People", skip:true },
  { match:"Microsoft.WindowsMaps", skip:true },
  { match:"Microsoft.GamingApp", skip:true },
  { match:"Microsoft.XboxGamingOverlay", skip:true },
  { match:"Microsoft.MicrosoftSolitaireCollection", skip:true },
  { match:"Microsoft.Microsoft3DViewer", skip:true },
  { match:"Microsoft.MixedReality.Portal", skip:true },
  { match:"Microsoft.Office.OneNote", skip:true },
  { match:"Microsoft.SkypeApp", skip:true },
  { match:"Microsoft.ZuneMusic", skip:true },
  { match:"Microsoft.ZuneVideo", skip:true },
  { match:"Microsoft.YourPhone", skip:true },
  { match:"Clipchamp.Clipchamp", skip:true },
  { match:"MSTeams", skip:true },
];

// Dynamic startup item detection
async function scanStartupItems() {
  const items = [];
  const paths = [
    { path: "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", hive: "HKCU" },
    { path: "HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", hive: "HKLM" },
    { path: "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce", hive: "HKCU" },
    { path: "HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce", hive: "HKLM" },
  ];
  for (const p of paths) {
    const raw = await psAsync(`try { Get-ItemProperty -Path '${p.path}' -EA Stop | ConvertTo-Json -Depth 1 } catch { '{}' }`);
    if (!raw || raw === "{}") continue;
    try {
      const obj = JSON.parse(raw);
      for (const [key, val] of Object.entries(obj)) {
        if (key.startsWith("PS") || key === "(default)") continue;
        const valStr = String(val);
        if (!valStr || valStr === "System.Object[]") continue;
        const isKnownSafe = /SecurityHealth|Windows Defender|ctfmon|msiexec/i.test(key);
        if (isKnownSafe) continue;
        items.push({
          id: `startup-${p.hive.toLowerCase()}-${key.replace(/[^a-zA-Z0-9]/g,"_")}`,
          name: key,
          cat: "Startup Items",
          risk: /OneDrive|Teams|Edge|Cortana|Discord|Spotify|Adobe|Zoom/i.test(key) ? "medium" : "low",
          type: "startup",
          target: p.path.replace(/:/,""),
          key: key,
          value: valStr.length > 100 ? valStr.substring(0, 100) + "..." : valStr,
          desc: `Runs at login: ${valStr.length > 80 ? valStr.substring(0, 80) + "..." : valStr}`,
          impact: "Stops this program from launching at startup.",
          reEnable: "Restores auto-start at login.",
          active: true,
          disabled: false,
          status: "Auto-start",
        });
      }
    } catch {}
  }
  return items;
}

// Dynamic telemetry service detection — finds services matching known telemetry patterns
async function scanDynamicServices() {
  const items = [];
  const staticTargets = new Set(DB.filter(d => d.type === "service").map(d => d.target.toLowerCase()));
  const raw = await psAsync(`Get-Service | Where-Object { $_.Status -eq 'Running' -or $_.StartType -ne 'Disabled' } | Select-Object Name,DisplayName,Status,StartType | ConvertTo-Json`);
  if (!raw) return items;
  try {
    let svcs = JSON.parse(raw);
    if (!Array.isArray(svcs)) svcs = [svcs];
    const patterns = [
      { re: /telemetry|telem/i, cat: "Telemetry Services (Detected)", risk: "high", reason: "Telemetry keyword in service name" },
      { re: /^(Adobe|Acrobat).*update/i, cat: "Third-Party Telemetry (Detected)", risk: "medium", reason: "Adobe background updater" },
      { re: /^(Dropbox|Box|iCloud).*update/i, cat: "Third-Party Telemetry (Detected)", risk: "low", reason: "Cloud sync updater" },
      { re: /CCleaner|Avast|AVG|Norton.*update|McAfee/i, cat: "Third-Party Telemetry (Detected)", risk: "medium", reason: "AV/utility with telemetry" },
      { re: /Razer.*Service|Razer.*Central/i, cat: "Third-Party Telemetry (Detected)", risk: "low", reason: "Razer peripheral telemetry" },
      { re: /Corsair.*Service|iCUE/i, cat: "Third-Party Telemetry (Detected)", risk: "low", reason: "Corsair peripheral telemetry" },
      { re: /HP.*Telemetry|HPAppHelperCap|HpTouchpoint/i, cat: "OEM Telemetry (Detected)", risk: "high", reason: "HP telemetry/analytics" },
      { re: /Dell.*Update|Dell.*Telemetry|DellData/i, cat: "OEM Telemetry (Detected)", risk: "high", reason: "Dell telemetry/analytics" },
      { re: /Lenovo.*Service|Lenovo.*analytics|ImController/i, cat: "OEM Telemetry (Detected)", risk: "high", reason: "Lenovo telemetry/analytics" },
      { re: /Asus.*Service|ASUSOptimization/i, cat: "OEM Telemetry (Detected)", risk: "medium", reason: "ASUS telemetry" },
      { re: /Samsung.*Update|SamsungSystemReg/i, cat: "OEM Telemetry (Detected)", risk: "medium", reason: "Samsung telemetry" },
      { re: /Realtek.*Telem|Realtek.*Telemetry/i, cat: "Hardware Telemetry (Detected)", risk: "medium", reason: "Realtek driver telemetry" },
      { re: /AMDRyzenMaster|AMDCrashDefender/i, cat: "Hardware Telemetry (Detected)", risk: "low", reason: "AMD utility with reporting" },
      { re: /CyberLink|Corel|WildTangent/i, cat: "OEM Bloatware (Detected)", risk: "low", reason: "Pre-installed OEM software" },
      { re: /^(Bonjour|mDNSResponder)/i, cat: "Third-Party Telemetry (Detected)", risk: "low", reason: "Apple Bonjour network discovery" },
      { re: /Dolby.*Service|DolbyDAX/i, cat: "OEM Telemetry (Detected)", risk: "low", reason: "Dolby audio processing with telemetry" },
      { re: /WMIApSrv|Wecsvc/i, cat: "Telemetry Services (Detected)", risk: "medium", reason: "WMI/event collection service" },
      { re: /LogiOptions|Logi.*Service/i, cat: "Third-Party Telemetry (Detected)", risk: "low", reason: "Logitech Options telemetry" },
      { re: /Creative.*Service|CTAudio/i, cat: "Third-Party Telemetry (Detected)", risk: "low", reason: "Creative audio telemetry" },
      { re: /SteelSeries|GGService/i, cat: "Third-Party Telemetry (Detected)", risk: "low", reason: "SteelSeries GG telemetry" },
      { re: /Riot.*Vanguard|vgc/i, cat: "Third-Party Telemetry (Detected)", risk: "high", reason: "Riot Vanguard anti-cheat — kernel-level driver, always running" },
      { re: /EasyAntiCheat|BEService|BattleEye/i, cat: "Third-Party Telemetry (Detected)", risk: "medium", reason: "Game anti-cheat with kernel access" },
      { re: /Wondershare|EaseUS|MiniTool/i, cat: "Third-Party Telemetry (Detected)", risk: "medium", reason: "Freeware utility with bundled telemetry" },
      { re: /OneDrive.*Update|FileSyncHelper/i, cat: "Microsoft Tracking (Detected)", risk: "medium", reason: "OneDrive background sync/update" },
    ];
    for (const svc of svcs) {
      if (!svc.Name || staticTargets.has(svc.Name.toLowerCase())) continue;
      const combined = `${svc.Name} ${svc.DisplayName || ""}`;
      for (const pat of patterns) {
        if (pat.re.test(combined)) {
          const isDis = svc.StartType === 4 || svc.StartType === "Disabled";
          items.push({
            id: `dyn-svc-${svc.Name.replace(/[^a-zA-Z0-9]/g,"_")}`,
            name: svc.DisplayName || svc.Name,
            cat: pat.cat,
            risk: pat.risk,
            type: "service",
            target: svc.Name,
            desc: `${pat.reason}. Service: ${svc.Name}`,
            impact: "Stops this service. Core system unaffected.",
            reEnable: "Restarts the service.",
            active: !isDis,
            disabled: isDis,
            status: `${svc.Status}/${svc.StartType}`,
          });
          break;
        }
      }
    }
  } catch {}
  return items;
}

// Dynamic scheduled task detection — finds telemetry-related tasks
async function scanDynamicTasks() {
  const items = [];
  const staticTargets = new Set(DB.filter(d => d.type === "task").map(d => d.target.toLowerCase()));
  const raw = await psAsync(`Get-ScheduledTask -TaskPath '\\Microsoft\\Windows\\*' -EA SilentlyContinue | Where-Object { $_.State -ne 'Disabled' } | Select-Object TaskName,TaskPath,State | ConvertTo-Json`);
  if (!raw) return items;
  try {
    let tasks = JSON.parse(raw);
    if (!Array.isArray(tasks)) tasks = [tasks];
    const patterns = [
      { re: /Telemetry|CEIP|ProgramData.*Update|CloudExperienceHost/i, risk: "high", reason: "Telemetry/data collection task" },
      { re: /Feedback|SmartScreen|Sqm|CustomerExperience/i, risk: "medium", reason: "User tracking/feedback task" },
      { re: /^(MapsToastTask|MapsUpdateTask)/i, risk: "low", reason: "Maps data sync" },
      { re: /^(Proxy|Upnp|FamilySafety)/i, risk: "medium", reason: "Network/monitoring task" },
      { re: /BrokerInfrastructure|CloudContent|ContentDelivery/i, risk: "medium", reason: "Content delivery/ad task" },
      { re: /Flighting|WaaSMedic/i, risk: "low", reason: "Windows update/insider task" },
      { re: /XblGame|Xbox/i, risk: "low", reason: "Xbox telemetry task" },
      { re: /Speech.*Data|HandwritingData|InputSampling/i, risk: "medium", reason: "Input data collection task" },
      { re: /Diagnostics.*Collection|DiagTrack/i, risk: "high", reason: "Diagnostic data upload" },
      { re: /Maintenance|Idle|Appraiser/i, risk: "low", reason: "Background maintenance/assessment task" },
      { re: /Office.*Subscription|OfficeTelemetry/i, risk: "medium", reason: "Office subscription/telemetry task" },
      { re: /MicrosoftEdge/i, risk: "medium", reason: "Edge browser background task" },
      { re: /Defender|MpTask|ExploitGuard/i, risk: "low", reason: "Windows Defender maintenance — review before disabling" },
      { re: /WindowsUpdate|UpdateOrchestrator|Remediation/i, risk: "low", reason: "Windows Update task — review before disabling" },
      { re: /ReconcileFeatures|UsageDataReporting|PushLaunch/i, risk: "medium", reason: "Feature usage reporting task" },
      { re: /BackgroundUpload|LoginCheck|Notifications/i, risk: "low", reason: "Background notification/upload task" },
    ];
    for (const task of tasks) {
      if (!task.TaskName) continue;
      if (staticTargets.has(task.TaskName.toLowerCase())) continue;
      if ([...staticTargets].some(t => task.TaskName.toLowerCase().includes(t))) continue;
      for (const pat of patterns) {
        if (pat.re.test(task.TaskName)) {
          items.push({
            id: `dyn-task-${task.TaskName.replace(/[^a-zA-Z0-9]/g,"_").substring(0,40)}`,
            name: task.TaskName,
            cat: "Scheduled Tasks (Detected)",
            risk: pat.risk,
            type: "task",
            target: task.TaskName,
            desc: `${pat.reason}. Path: ${task.TaskPath || "\\Microsoft\\Windows\\"}`,
            impact: "Disables this scheduled task.",
            reEnable: "Re-enables the task.",
            active: true,
            disabled: false,
            status: String(task.State),
          });
          break;
        }
      }
    }
  } catch {}
  return items;
}

// Dynamic browser telemetry detection
async function scanBrowserTelemetry() {
  const items = [];
  const browsers = [
    { name: "Chrome", path: "HKCU:\\Software\\Policies\\Google\\Chrome", keys: [
      { key: "MetricsReportingEnabled", label: "Chrome Metrics Reporting", desc: "Chrome sends usage statistics and crash reports to Google.", onVal: 0 },
      { key: "SpellCheckServiceEnabled", label: "Chrome Spell Check Cloud", desc: "Chrome sends everything you type to Google for cloud spell checking.", onVal: 0 },
      { key: "SearchSuggestEnabled", label: "Chrome Search Suggestions", desc: "Chrome sends every keystroke in the address bar to Google as you type.", onVal: 0 },
      { key: "AlternateErrorPagesEnabled", label: "Chrome Error Page Suggestions", desc: "Chrome sends failed URLs to Google for 'suggestions.'", onVal: 0 },
      { key: "UrlKeyedAnonymizedDataCollectionEnabled", label: "Chrome URL Data Collection", desc: "Chrome sends URLs you visit to Google for 'service improvement.'", onVal: 0 },
    ]},
    { name: "Edge", path: "HKCU:\\Software\\Policies\\Microsoft\\Edge", keys: [
      { key: "MetricsReportingEnabled", label: "Edge Metrics Reporting", desc: "Edge sends usage statistics to Microsoft.", onVal: 0 },
      { key: "SpellCheckServiceEnabled", label: "Edge Spell Check Cloud", desc: "Edge sends typed text to Microsoft for cloud spell checking.", onVal: 0 },
      { key: "SearchSuggestEnabled", label: "Edge Search Suggestions", desc: "Edge sends address bar keystrokes to Bing as you type.", onVal: 0 },
      { key: "PersonalizationReportingEnabled", label: "Edge Personalization", desc: "Edge sends browsing history for personalized ads.", onVal: 0 },
      { key: "DiagnosticData", label: "Edge Diagnostic Data", desc: "Edge sends diagnostic and browsing data to Microsoft.", onVal: 0 },
      { key: "ConfigureDoNotTrack", label: "Edge Do Not Track", desc: "Edge DNT header — tells sites not to track (most ignore it, but it's worth setting).", onVal: 1 },
    ]},
    { name: "Office", path: "HKCU:\\Software\\Policies\\Microsoft\\Office\\Common\\ClientTelemetry", keys: [
      { key: "DisableTelemetry", label: "Office Telemetry", desc: "Word, Excel, PowerPoint, Outlook send document metadata, usage patterns, and feature interaction data to Microsoft.", onVal: 1 },
    ]},
    { name: "Office", path: "HKCU:\\Software\\Policies\\Microsoft\\Office\\16.0\\Common", keys: [
      { key: "sendcustomerdata", label: "Office Customer Data", desc: "Office sends customer experience data including file names and metadata.", onVal: 0 },
      { key: "updatereliabilitydata", label: "Office Reliability Data", desc: "Office sends reliability data including crash information.", onVal: 0 },
    ]},
    { name: "Office", path: "HKCU:\\Software\\Policies\\Microsoft\\Office\\16.0\\Common\\Feedback", keys: [
      { key: "enabled", label: "Office Feedback", desc: "Office feedback collection and survey prompts.", onVal: 0 },
    ]},
    { name: "Windows Defender", path: "HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Reporting", keys: [
      { key: "DisableGenericReports", label: "Defender Generic Reports", desc: "Windows Defender sends generic telemetry reports to Microsoft beyond what's needed for protection.", onVal: 1 },
    ]},
    { name: "Windows Defender", path: "HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\SpyNet", keys: [
      { key: "SpynetReporting", label: "Defender Cloud Reporting Level", desc: "Controls how much data Defender sends to Microsoft's cloud. 0=None, 1=Basic, 2=Advanced (sends file samples).", onVal: 0 },
      { key: "SubmitSamplesConsent", label: "Defender Sample Submission", desc: "Defender automatically uploads suspicious files to Microsoft for analysis — your files on their servers.", onVal: 2 },
    ]},
  ];
  for (const browser of browsers) {
    for (const k of browser.keys) {
      const o = await psAsync(`try { (Get-ItemProperty -Path '${browser.path}' -Name '${k.key}' -EA Stop).'${k.key}' } catch { 'NOTSET' }`);
      const isSet = o && o !== "NOTSET";
      const val = isSet ? parseInt(o, 10) : -1;
      const isProtected = isSet && val === k.onVal;
      items.push({
        id: `dyn-browser-${browser.name.toLowerCase()}-${k.key}`,
        name: k.label,
        cat: `${browser.name} Telemetry`,
        risk: "medium",
        type: "registry",
        target: browser.path.replace(/:/g, "").replace(/\\\\/g, "\\"),
        key: k.key,
        onValue: k.onVal,
        offValue: k.onVal === 0 ? 1 : 0,
        desc: k.desc,
        impact: `Stops ${browser.name} from sending this data.`,
        reEnable: `Restores ${browser.name} default behavior.`,
        active: !isProtected,
        disabled: isProtected,
        status: isProtected ? "Protected" : isSet ? "Tracking" : "Not configured",
      });
    }
  }
  return items;
}

// Telemetry domain blocking via hosts file
const TELEMETRY_DOMAINS = [
  { domain: "vortex.data.microsoft.com", owner: "Microsoft", desc: "Primary Windows telemetry endpoint" },
  { domain: "vortex-win.data.microsoft.com", owner: "Microsoft", desc: "Windows telemetry (alternate)" },
  { domain: "settings-win.data.microsoft.com", owner: "Microsoft", desc: "Windows settings sync telemetry" },
  { domain: "watson.telemetry.microsoft.com", owner: "Microsoft", desc: "Watson crash reporting" },
  { domain: "watson.microsoft.com", owner: "Microsoft", desc: "Watson error reporting" },
  { domain: "telemetry.microsoft.com", owner: "Microsoft", desc: "General Microsoft telemetry" },
  { domain: "oca.telemetry.microsoft.com", owner: "Microsoft", desc: "Online Crash Analysis" },
  { domain: "sqm.telemetry.microsoft.com", owner: "Microsoft", desc: "Software Quality Metrics" },
  { domain: "telemetry.appex.bing.net", owner: "Microsoft", desc: "Bing app telemetry" },
  { domain: "survey.watson.microsoft.com", owner: "Microsoft", desc: "Watson survey data" },
  { domain: "redir.metaservices.microsoft.com", owner: "Microsoft", desc: "Microsoft ad redirection" },
  { domain: "choice.microsoft.com", owner: "Microsoft", desc: "Microsoft ad choice tracking" },
  { domain: "df.telemetry.microsoft.com", owner: "Microsoft", desc: "Diagnostic feedback telemetry" },
  { domain: "reports.wes.df.telemetry.microsoft.com", owner: "Microsoft", desc: "WES diagnostic reports" },
  { domain: "cs1.wpc.v0cdn.net", owner: "Microsoft", desc: "Microsoft content delivery tracking" },
  { domain: "statsfe2.update.microsoft.com.akadns.net", owner: "Microsoft", desc: "Update statistics" },
  { domain: "sls.update.microsoft.com.akadns.net", owner: "Microsoft", desc: "Update service locator" },
  { domain: "fe2cr.update.microsoft.com", owner: "Microsoft", desc: "Update telemetry" },
  { domain: "diagnostics.support.microsoft.com", owner: "Microsoft", desc: "Diagnostic support data" },
  { domain: "feedback.microsoft-hohm.com", owner: "Microsoft", desc: "Microsoft feedback collection" },
  { domain: "corpext.msitadfs.glbdns2.microsoft.com", owner: "Microsoft", desc: "Microsoft corporate telemetry relay" },
  { domain: "compatexchange.cloudapp.net", owner: "Microsoft", desc: "Compatibility data exchange" },
  { domain: "a-0001.a-msedge.net", owner: "Microsoft", desc: "Edge telemetry endpoint" },
  { domain: "statsfe2.ws.microsoft.com", owner: "Microsoft", desc: "Windows statistics" },
  { domain: "pre.footprintpredict.com", owner: "Microsoft", desc: "Predictive telemetry" },
  { domain: "i1.services.social.microsoft.com", owner: "Microsoft", desc: "Microsoft social services tracking" },
  { domain: "bingapis.com", owner: "Microsoft", desc: "Bing API telemetry" },
  { domain: "msedge.net", owner: "Microsoft", desc: "Edge network telemetry" },
  { domain: "activity.windows.com", owner: "Microsoft", desc: "Windows Activity History sync" },
  { domain: "ntp.msn.com", owner: "Microsoft", desc: "MSN new tab page tracking" },
  { domain: "edge.activity.windows.com", owner: "Microsoft", desc: "Edge activity tracking" },
  { domain: "data.microsoft.com", owner: "Microsoft", desc: "General Microsoft data collection" },
  { domain: "self.events.data.microsoft.com", owner: "Microsoft", desc: "Self-service telemetry events" },
  { domain: "v10.events.data.microsoft.com", owner: "Microsoft", desc: "V10 telemetry pipeline" },
  { domain: "v20.events.data.microsoft.com", owner: "Microsoft", desc: "V20 telemetry pipeline" },
  { domain: "us-v20.events.data.microsoft.com", owner: "Microsoft", desc: "US telemetry pipeline" },
  { domain: "eu-v20.events.data.microsoft.com", owner: "Microsoft", desc: "EU telemetry pipeline" },
  { domain: "umwatsonc.events.data.microsoft.com", owner: "Microsoft", desc: "Watson crash telemetry pipeline" },
  { domain: "ceuswatcab01.blob.core.windows.net", owner: "Microsoft", desc: "Watson cabinet upload" },
  { domain: "ceuswatcab02.blob.core.windows.net", owner: "Microsoft", desc: "Watson cabinet upload (backup)" },
  { domain: "eaus2watcab01.blob.core.windows.net", owner: "Microsoft", desc: "Watson US East upload" },
  { domain: "eaus2watcab02.blob.core.windows.net", owner: "Microsoft", desc: "Watson US East upload (backup)" },
  { domain: "weus2watcab01.blob.core.windows.net", owner: "Microsoft", desc: "Watson US West upload" },
  { domain: "weus2watcab02.blob.core.windows.net", owner: "Microsoft", desc: "Watson US West upload (backup)" },
];

async function scanHostsBlocking() {
  const items = [];
  let hostsContent = "";
  try { hostsContent = await psAsync(`Get-Content 'C:\\Windows\\System32\\drivers\\etc\\hosts' -Raw -EA SilentlyContinue`); } catch {}
  const hostsLower = hostsContent.toLowerCase();
  for (const d of TELEMETRY_DOMAINS) {
    const isBlocked = hostsLower.includes(d.domain);
    items.push({
      id: `dyn-hosts-${d.domain.replace(/[^a-zA-Z0-9]/g,"_").substring(0,40)}`,
      name: `Block ${d.domain}`,
      cat: "Telemetry Domain Blocking",
      risk: "high",
      type: "hosts",
      target: d.domain,
      owner: d.owner,
      desc: `${d.desc} (${d.owner}). Blocks at DNS level via hosts file.`,
      impact: `Blocks ${d.domain} — telemetry cannot reach this endpoint.`,
      reEnable: `Unblocks ${d.domain}.`,
      active: !isBlocked,
      disabled: isBlocked,
      status: isBlocked ? "Blocked" : "Unblocked",
    });
  }
  return items;
}

// Dynamic firewall telemetry rules — detect outbound rules that allow telemetry
async function scanFirewallTelemetryRules() {
  const items = [];
  const raw = await psAsync(`Get-NetFirewallRule -Direction Outbound -Action Allow -Enabled True -EA SilentlyContinue | Where-Object { $_.DisplayName -match 'telemetry|DiagTrack|Cortana|Connected User|Feedback|OneSync|SmartScreen' } | Select-Object DisplayName,Name,Enabled | ConvertTo-Json`);
  if (!raw) return items;
  try {
    let rules = JSON.parse(raw);
    if (!Array.isArray(rules)) rules = [rules];
    for (const rule of rules) {
      if (!rule.Name) continue;
      items.push({
        id: `dyn-fw-${rule.Name.replace(/[^a-zA-Z0-9]/g,"_").substring(0,40)}`,
        name: `FW Allow: ${rule.DisplayName || rule.Name}`,
        cat: "Firewall Telemetry Rules",
        risk: "medium",
        type: "firewall",
        target: rule.Name,
        displayName: rule.DisplayName,
        desc: `Windows Firewall explicitly allows outbound traffic for "${rule.DisplayName}". Blocking this rule prevents the service from phoning home.`,
        impact: "Blocks outbound traffic for this rule. The service can't reach Microsoft.",
        reEnable: "Re-enables the firewall rule.",
        active: true,
        disabled: false,
        status: "Allowing",
      });
    }
  } catch {}
  return items;
}

// Dynamic root certificate scan — detect unknown/suspicious CA certificates (potential MITM)
async function scanRootCerts() {
  const items = [];
  const knownSafe = /Microsoft|DigiCert|Comodo|Sectigo|GlobalSign|GoDaddy|Entrust|VeriSign|thawte|GeoTrust|USERTrust|Baltimore|Starfield|Amazon|Google|Apple|IdenTrust|ISRG|Let's Encrypt|QuoVadis|Certum|Buypass|SwissSign|T-Systems|AffirmTrust|Actalis|Certigna|TWCA|SECOM|GDCA|SSL\.com|WISeKey|Hongkong Post|CFCA|ePKI|AC RAIZ|NetLock|ANF|Atos|HARICA|Dhimyotis/i;
  const raw = await psAsync(`Get-ChildItem Cert:\\CurrentUser\\Root | Select-Object Subject,Issuer,NotAfter,Thumbprint | ConvertTo-Json`);
  if (!raw) return items;
  try {
    let certs = JSON.parse(raw);
    if (!Array.isArray(certs)) certs = [certs];
    for (const cert of certs) {
      if (!cert.Subject) continue;
      const subj = cert.Subject;
      if (knownSafe.test(subj)) continue;
      const name = (subj.match(/CN=([^,]+)/)||[,"Unknown"])[1].trim();
      items.push({
        id: `dyn-cert-${(cert.Thumbprint||"").substring(0,16)}`,
        name: `Unknown Root CA: ${name}`,
        cat: "Suspicious Certificates",
        risk: "high",
        type: "cert",
        target: cert.Thumbprint,
        desc: `Root certificate "${name}" is not from a known CA. Unknown root certs can intercept ALL your HTTPS traffic (corporate MITM proxies, adware, or spyware install these). Subject: ${subj.substring(0,100)}`,
        impact: "Removes this root certificate — HTTPS interception by this CA stops.",
        reEnable: "Re-import the certificate if needed.",
        active: true,
        disabled: false,
        status: "Installed",
      });
    }
  } catch {}
  return items;
}

// Dynamic bloatware scan beyond hardcoded DB
async function scanDynamicBloatware() {
  const items = [];
  const raw = await psAsync(`Get-AppxPackage | Select-Object Name,PackageFullName,Version | ConvertTo-Json`);
  if (!raw) return items;
  try {
    let pkgs = JSON.parse(raw);
    if (!Array.isArray(pkgs)) pkgs = [pkgs];
    for (const pkg of pkgs) {
      if (!pkg.Name) continue;
      const pat = BLOATWARE_PATTERNS.find(p => pkg.Name.includes(p.match));
      if (!pat || pat.skip) continue;
      const alreadyInDB = DB.some(d => d.type === "appx" && pkg.Name.includes(d.target));
      if (alreadyInDB) continue;
      items.push({
        id: `dyn-appx-${pkg.Name.replace(/[^a-zA-Z0-9]/g,"_").substring(0,40)}`,
        name: pat.name,
        cat: "Bloatware (Detected)",
        risk: pat.risk,
        type: "appx",
        target: pkg.Name,
        desc: pat.desc,
        impact: "Removes the app. Reinstall from Store if needed.",
        reEnable: "Reinstall from Store.",
        active: true,
        disabled: false,
        status: `v${pkg.Version}`,
      });
    }
  } catch {}
  return items;
}

// Scan ALL scheduled task paths (not just \Microsoft\Windows\)
async function scanAllTaskPaths() {
  const items = [];
  const alreadyFound = new Set();
  const raw = await psAsync(`Get-ScheduledTask -EA SilentlyContinue | Where-Object { $_.TaskPath -notlike '\\Microsoft\\Windows\\*' -and $_.State -ne 'Disabled' } | Select-Object TaskName,TaskPath,State | ConvertTo-Json`);
  if (!raw) return items;
  try {
    let tasks = JSON.parse(raw);
    if (!Array.isArray(tasks)) tasks = [tasks];
    const patterns = [
      { re: /Google.*Update|GoogleUpdate/i, risk: "medium", cat: "Google Tasks", reason: "Google background update and telemetry" },
      { re: /MicrosoftEdge|Edge/i, risk: "medium", cat: "Microsoft Tasks", reason: "Edge browser scheduled task" },
      { re: /Office|OneNote|Outlook|Teams/i, risk: "medium", cat: "Office Tasks", reason: "Microsoft Office scheduled task" },
      { re: /Adobe|Acrobat/i, risk: "medium", cat: "Adobe Tasks", reason: "Adobe scheduled task" },
      { re: /Brave|Firefox|Chrome|Opera/i, risk: "low", cat: "Browser Tasks", reason: "Browser update/maintenance task" },
      { re: /CCleaner|Avast|Norton|McAfee|AVG|Malwarebytes/i, risk: "medium", cat: "Security Software Tasks", reason: "AV/utility background task" },
      { re: /OneDrive|Dropbox|iCloud/i, risk: "medium", cat: "Cloud Sync Tasks", reason: "Cloud storage sync task" },
      { re: /NVIDIA|AMD|Intel|Realtek/i, risk: "low", cat: "Hardware Tasks", reason: "Hardware vendor scheduled task" },
      { re: /Telemetry|Analytics|Report|Crash|Feedback|CEIP|Improve/i, risk: "high", cat: "Telemetry Tasks (Detected)", reason: "Telemetry/analytics task" },
      { re: /Update|Updater/i, risk: "low", cat: "Update Tasks", reason: "Software update task" },
    ];
    for (const task of tasks) {
      if (!task.TaskName || alreadyFound.has(task.TaskName)) continue;
      for (const pat of patterns) {
        if (pat.re.test(task.TaskName) || pat.re.test(task.TaskPath || "")) {
          alreadyFound.add(task.TaskName);
          items.push({
            id: `dyn-alltask-${task.TaskName.replace(/[^a-zA-Z0-9]/g,"_").substring(0,40)}`,
            name: task.TaskName,
            cat: pat.cat,
            risk: pat.risk,
            type: "task",
            target: task.TaskName,
            desc: `${pat.reason}. Path: ${task.TaskPath || "\\"}${task.TaskName}`,
            impact: "Disables this scheduled task.",
            reEnable: "Re-enables the task.",
            active: true,
            disabled: false,
            status: String(task.State),
          });
          break;
        }
      }
    }
  } catch {}
  return items;
}

// WMI event subscription detection — persistent telemetry/malware mechanism
async function scanWMIPersistence() {
  const items = [];
  const types = [
    { cls: "__EventFilter", label: "WMI Event Filter", field: "Name" },
    { cls: "CommandLineEventConsumer", label: "WMI Command Consumer", field: "Name" },
    { cls: "ActiveScriptEventConsumer", label: "WMI Script Consumer", field: "Name" },
  ];
  for (const t of types) {
    const raw = await psAsync(`Get-WmiObject -Namespace root\\subscription -Class ${t.cls} -EA SilentlyContinue | Select-Object ${t.field} | ConvertTo-Json`);
    if (!raw) continue;
    try {
      let objs = JSON.parse(raw);
      if (!Array.isArray(objs)) objs = [objs];
      for (const obj of objs) {
        const name = obj[t.field];
        if (!name) continue;
        const isKnown = /BVTFilter|SCM Event|TSLogonFilter|Dell|HP|Lenovo|Intel/i.test(name);
        items.push({
          id: `dyn-wmi-${name.replace(/[^a-zA-Z0-9]/g,"_").substring(0,40)}`,
          name: `${t.label}: ${name}`,
          cat: "WMI Persistence",
          risk: isKnown ? "low" : "high",
          type: "wmi",
          target: `${t.cls}:${name}`,
          wmiClass: t.cls,
          wmiName: name,
          desc: isKnown
            ? `Known WMI subscription "${name}" — manufacturer persistence, usually telemetry related.`
            : `Unknown WMI event subscription "${name}" — WMI persistence is used by advanced malware and telemetry to survive reboots. If you didn't create this, investigate.`,
          impact: "Removes this WMI subscription.",
          reEnable: "Must be recreated manually — this is an advanced operation.",
          active: true,
          disabled: false,
          status: "Persistent",
        });
      }
    } catch {}
  }
  return items;
}

// DNS cache analysis — show what domains your system has recently talked to
async function scanDNSCache() {
  const items = [];
  const telemetryDomains = /telemetry|watson|vortex|data\.microsoft|msedge\.net|bing|cortana|activity\.windows|events\.data|footprint|statsfe|diagtrack|smartscreen|ntp\.msn|scorecardresearch|doubleclick|googlesyndication|facebook.*pixel|analytics|tracking|adservice|advertising/i;
  const raw = await psAsync(`Get-DnsClientCache -EA SilentlyContinue | Select-Object Entry,Data -Unique | ConvertTo-Json`);
  if (!raw) return items;
  try {
    let entries = JSON.parse(raw);
    if (!Array.isArray(entries)) entries = [entries];
    const seen = new Set();
    for (const e of entries) {
      if (!e.Entry || seen.has(e.Entry)) continue;
      if (!telemetryDomains.test(e.Entry)) continue;
      seen.add(e.Entry);
      const isMicrosoft = /microsoft|msedge|bing|windows|msn|office|live\.com|msft/i.test(e.Entry);
      const isGoogle = /google|goog|doubleclick|youtube|android/i.test(e.Entry);
      const isFacebook = /facebook|fbcdn|instagram|whatsapp|meta/i.test(e.Entry);
      const owner = isMicrosoft ? "Microsoft" : isGoogle ? "Google" : isFacebook ? "Meta" : "Unknown";
      items.push({
        id: `dyn-dns-${e.Entry.replace(/[^a-zA-Z0-9]/g,"_").substring(0,40)}`,
        name: `Active: ${e.Entry}`,
        cat: "Live Telemetry (DNS Cache)",
        risk: /telemetry|watson|vortex|diagtrack|tracking/i.test(e.Entry) ? "high" : "medium",
        type: "dns-info",
        target: e.Entry,
        owner: owner,
        desc: `Your system recently contacted "${e.Entry}" (${owner}). This domain was resolved in your DNS cache — meaning something on your system actively reached out to it.`,
        impact: "Info only — block via hosts file or firewall.",
        reEnable: "N/A — informational detection.",
        active: true,
        disabled: false,
        status: `Resolved → ${e.Data || "cached"}`,
      });
    }
  } catch {}
  return items;
}

// Sync settings and hidden Windows features
async function scanSyncSettings() {
  const items = [];
  const checks = [
    { path: "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\SettingSync\\Groups\\Accessibility", key: "Enabled", label: "Accessibility Settings Sync", desc: "Syncs accessibility settings to Microsoft cloud.", onVal: 0 },
    { path: "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\SettingSync\\Groups\\AppSync", key: "Enabled", label: "App Settings Sync", desc: "Syncs app settings and preferences to Microsoft cloud.", onVal: 0 },
    { path: "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\SettingSync\\Groups\\BrowserSettings", key: "Enabled", label: "Browser Settings Sync", desc: "Syncs browser favorites, history, and settings to Microsoft cloud.", onVal: 0 },
    { path: "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\SettingSync\\Groups\\Credentials", key: "Enabled", label: "Password Sync to Cloud", desc: "Syncs your saved passwords to Microsoft cloud — your credentials on Microsoft servers.", onVal: 0 },
    { path: "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\SettingSync\\Groups\\Language", key: "Enabled", label: "Language Settings Sync", desc: "Syncs language and keyboard settings — reveals your language preferences.", onVal: 0 },
    { path: "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\SettingSync\\Groups\\Personalization", key: "Enabled", label: "Theme/Personalization Sync", desc: "Syncs wallpaper, colors, and theme to Microsoft cloud.", onVal: 0 },
    { path: "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\SettingSync\\Groups\\Windows", key: "Enabled", label: "Windows Settings Sync", desc: "Syncs general Windows settings to Microsoft cloud.", onVal: 0 },
    { path: "HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\CloudContent", key: "DisableWindowsConsumerFeatures", label: "Consumer Experience Features", desc: "Microsoft pushes 'consumer experiences' — app suggestions, Start menu ads, and tips based on your usage data.", onVal: 1 },
    { path: "HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\DataCollection", key: "AllowTelemetry", label: "Telemetry Policy Override", desc: "Secondary telemetry policy key — some Windows versions check this path instead of the Policies path.", onVal: 0 },
    { path: "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\ContentDeliveryManager", key: "ContentDeliveryAllowed", label: "Content Delivery System", desc: "The system that delivers ads, suggested apps, and 'tips' throughout Windows — the master switch.", onVal: 0 },
    { path: "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\ContentDeliveryManager", key: "SoftLandingEnabled", label: "App 'Soft Landing' Promotions", desc: "Promotional content that appears when you first use certain Windows features — tracking which promos you interact with.", onVal: 0 },
    { path: "HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\AdvertisingInfo", key: "DisabledByGroupPolicy", label: "Advertising ID (Policy)", desc: "Secondary advertising ID control via Group Policy path.", onVal: 1 },
    { path: "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced", key: "ShowSyncProviderNotifications", label: "File Explorer Ads", desc: "Microsoft shows OneDrive and other ads inside File Explorer — in your file manager.", onVal: 0 },
    { path: "HKLM:\\SOFTWARE\\Policies\\Microsoft\\SQMClient\\Windows", key: "CEIPEnable", label: "Customer Experience (CEIP) Master", desc: "Master switch for the Customer Experience Improvement Program data collection.", onVal: 0 },
    { path: "HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\AppCompat", key: "AITEnable", label: "Application Impact Telemetry", desc: "Tracks application startup performance and sends the data to Microsoft.", onVal: 0 },
    { path: "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Privacy", key: "LetAppsAccessAccountInfo", label: "App Account Info Access", desc: "Lets apps access your Microsoft account name, picture, and other account info.", onVal: 0 },
    { path: "HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Power\\PowerSettings\\238C9FA8-0AAD-41ED-83F4-97BE242C8F20\\BD3B718A-0680-4D9D-8AB2-E1D2B4AC806D", key: "Attributes", label: "Wake Timers", desc: "Allows Windows to wake your PC from sleep to run scheduled tasks — including telemetry uploads. Your 'sleeping' PC wakes up to phone home.", onVal: 0 },
  ];
  for (const c of checks) {
    const o = await psAsync(`try { (Get-ItemProperty -Path '${c.path}' -Name '${c.key}' -EA Stop).'${c.key}' } catch { 'NOTSET' }`);
    const isSet = o && o !== "NOTSET";
    const val = isSet ? parseInt(o, 10) : -1;
    const isProtected = isSet && val === c.onVal;
    items.push({
      id: `dyn-sync-${c.label.replace(/[^a-zA-Z0-9]/g,"_").substring(0,40)}`,
      name: c.label,
      cat: /Sync/.test(c.label) ? "Windows Sync Settings" : "Hidden Windows Settings",
      risk: /Password|Credential|Advertising|Telemetry|Wake|Content Delivery/i.test(c.label) ? "high" : "medium",
      type: "registry",
      target: c.path.replace(/:/g,""),
      key: c.key,
      onValue: c.onVal,
      offValue: c.onVal === 0 ? 1 : 0,
      desc: c.desc,
      impact: "Privacy setting — no system features break.",
      reEnable: "Restores this setting to default.",
      active: !isProtected,
      disabled: isProtected,
      status: isProtected ? "Protected" : isSet ? "Tracking" : "Not configured",
    });
  }
  return items;
}

// Network protocol leak detection — broadcasts that expose your system
async function scanNetworkProtocols() {
  const items = [];
  const checks = [
    {
      name: "LLMNR (Link-Local Multicast Name Resolution)",
      check: `try { (Get-ItemProperty -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient' -Name 'EnableMulticast' -EA Stop).EnableMulticast } catch { 'NOTSET' }`,
      protectedVal: "0",
      risk: "high",
      cat: "Network Protocol Leaks",
      desc: "LLMNR broadcasts your hostname to the entire local network. Attackers use LLMNR poisoning (Responder tool) to intercept Windows authentication hashes — then crack your password offline. Enabled by default on every Windows machine.",
      regPath: "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient",
      regKey: "EnableMulticast",
      onVal: 0, offVal: 1,
    },
    {
      name: "NetBIOS over TCP/IP",
      check: `$a=Get-WmiObject Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=true' -EA SilentlyContinue | Select-Object -First 1 TcpipNetbiosOptions; if($a){$a.TcpipNetbiosOptions}else{'NOTSET'}`,
      protectedVal: "2",
      risk: "medium",
      cat: "Network Protocol Leaks",
      desc: "NetBIOS broadcasts your computer name, workgroup, and logged-in username to the local network. Anyone on the same WiFi sees your machine name. Used for NBNS poisoning attacks.",
      regPath: null, regKey: null, onVal: null, offVal: null,
      customDisable: `$adapters=Get-WmiObject Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=true'; foreach($a in $adapters){$a.SetTcpipNetbios(2)}`,
      customEnable: `$adapters=Get-WmiObject Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=true'; foreach($a in $adapters){$a.SetTcpipNetbios(0)}`,
    },
    {
      name: "mDNS (Multicast DNS)",
      check: `try { (Get-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\Dnscache\\Parameters' -Name 'EnableMDNS' -EA Stop).EnableMDNS } catch { 'NOTSET' }`,
      protectedVal: "0",
      risk: "medium",
      cat: "Network Protocol Leaks",
      desc: "mDNS broadcasts device discovery requests on the local network — similar to Apple's Bonjour. Leaks your hostname and can be poisoned to redirect traffic.",
      regPath: "HKLM\\SYSTEM\\CurrentControlSet\\Services\\Dnscache\\Parameters",
      regKey: "EnableMDNS",
      onVal: 0, offVal: 1,
    },
    {
      name: "WPAD (Web Proxy Auto-Discovery)",
      check: `try { (Get-ItemProperty -Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\Wpad' -Name 'WpadOverride' -EA Stop).WpadOverride } catch { 'NOTSET' }`,
      protectedVal: "1",
      risk: "high",
      cat: "Network Protocol Leaks",
      desc: "WPAD automatically discovers and uses proxy servers on the network. An attacker on your WiFi can announce a malicious proxy — routing ALL your web traffic through their machine. Enabled by default.",
      regPath: "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\Wpad",
      regKey: "WpadOverride",
      onVal: 1, offVal: 0,
    },
    {
      name: "LLTD (Link-Layer Topology Discovery)",
      check: `(Get-Service lltdsvc -EA SilentlyContinue).StartType`,
      protectedVal: "Disabled",
      risk: "low",
      cat: "Network Protocol Leaks",
      desc: "LLTD maps your network topology and broadcasts device information. Used by Network Map in Windows — leaks device details to other machines on the network.",
      regPath: null, regKey: null, onVal: null, offVal: null,
      customDisable: `Stop-Service lltdsvc -Force -EA SilentlyContinue; Set-Service lltdsvc -StartupType Disabled -EA Stop`,
      customEnable: `Set-Service lltdsvc -StartupType Manual -EA Stop`,
    },
    {
      name: "SMBv1 (EternalBlue Vector)",
      check: `try { (Get-SmbServerConfiguration -EA Stop).EnableSMB1Protocol } catch { 'NOTSET' }`,
      protectedVal: "False",
      risk: "high",
      cat: "Dangerous Features",
      desc: "SMBv1 is the protocol exploited by EternalBlue (WannaCry, NotPetya). There is zero reason to have it enabled in 2024+. It's a remote code execution vector that destroyed hospitals and governments.",
      regPath: null, regKey: null, onVal: null, offVal: null,
      customDisable: `Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force -EA Stop`,
      customEnable: `Set-SmbServerConfiguration -EnableSMB1Protocol $true -Force -EA Stop`,
    },
    {
      name: "PowerShell v2 (AMSI Bypass)",
      check: `(Get-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2 -EA SilentlyContinue).State`,
      protectedVal: "Disabled",
      risk: "high",
      cat: "Dangerous Features",
      desc: "PowerShell v2 runs without AMSI (Antimalware Scan Interface) — attackers launch powershell -version 2 to bypass all script scanning. No legitimate software needs PowerShell v2.",
      regPath: null, regKey: null, onVal: null, offVal: null,
      customDisable: `Disable-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2 -NoRestart -EA Stop`,
      customEnable: `Enable-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2 -NoRestart -EA Stop`,
    },
    {
      name: "Remote Desktop",
      check: `try { (Get-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server' -Name 'fDenyTSConnections' -EA Stop).fDenyTSConnections } catch { 'NOTSET' }`,
      protectedVal: "1",
      risk: "high",
      cat: "Dangerous Features",
      desc: "Remote Desktop allows anyone on the network (or internet if port-forwarded) to log into your PC remotely. RDP brute-force is one of the top ransomware entry points.",
      regPath: "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server",
      regKey: "fDenyTSConnections",
      onVal: 1, offVal: 0,
    },
    {
      name: "Remote Assistance",
      check: `try { (Get-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Remote Assistance' -Name 'fAllowToGetHelp' -EA Stop).fAllowToGetHelp } catch { 'NOTSET' }`,
      protectedVal: "0",
      risk: "medium",
      cat: "Dangerous Features",
      desc: "Remote Assistance lets someone remotely view and control your screen. If enabled, a social engineering attack could trick you into giving access.",
      regPath: "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Remote Assistance",
      regKey: "fAllowToGetHelp",
      onVal: 0, offVal: 1,
    },
  ];
  for (const c of checks) {
    const o = (await psAsync(c.check)).trim();
    const isProtected = o === c.protectedVal;
    const isNotSet = o === "NOTSET" || o === "";
    items.push({
      id: `dyn-proto-${c.name.replace(/[^a-zA-Z0-9]/g,"_").substring(0,40)}`,
      name: c.name,
      cat: c.cat,
      risk: c.risk,
      type: c.regPath ? "registry" : "custom-action",
      target: c.regPath || c.name,
      key: c.regKey || "",
      onValue: c.onVal,
      offValue: c.offVal,
      customDisable: c.customDisable || null,
      customEnable: c.customEnable || null,
      desc: c.desc,
      impact: "Disables this protocol/feature. Normal internet and apps unaffected.",
      reEnable: "Re-enables this protocol/feature.",
      active: !isProtected,
      disabled: isProtected,
      status: isProtected ? "Protected" : isNotSet ? "Default (vulnerable)" : "Enabled",
    });
  }
  return items;
}

// Scan for known privacy-hostile installed programs
async function scanInstalledPrograms() {
  const items = [];
  const patterns = [
    { re: /Avast/i, name: "Avast Antivirus", risk: "high", desc: "Avast was caught selling detailed browsing data of 100 million users through subsidiary Jumpshot. Every URL, every search, every click — sold to companies including Google, Microsoft, Pepsi, and McKinsey. Avast was fined $16.5 million by the FTC in 2024." },
    { re: /AVG/i, name: "AVG Antivirus", risk: "high", desc: "AVG is owned by Avast (now NortonLifeLock). Same data selling practices. Your 'antivirus' was the spyware." },
    { re: /CCleaner/i, name: "CCleaner", risk: "high", desc: "CCleaner was compromised in a supply chain attack in 2017 — 2.27 million users received a backdoored update. Now owned by Avast/NortonLifeLock. Collects usage data." },
    { re: /McAfee/i, name: "McAfee", risk: "medium", desc: "McAfee bundled with most new PCs. Aggressive pop-ups, telemetry collection, and browser extensions that track browsing. Uses scare tactics to sell subscriptions." },
    { re: /Norton/i, name: "Norton/NortonLifeLock", risk: "medium", desc: "Norton (owns Avast, AVG, CCleaner) collects telemetry, bundles a crypto miner (Norton Crypto), and tracks browsing through its browser extension." },
    { re: /Kaspersky/i, name: "Kaspersky", risk: "high", desc: "US government banned Kaspersky from federal systems over concerns about Russian government access. Kaspersky has full access to every file on your system. The US Commerce Department banned all Kaspersky sales in the US effective July 2024." },
    { re: /WinRAR/i, name: "WinRAR", risk: "low", desc: "WinRAR had a 19-year-old vulnerability (CVE-2023-38831) actively exploited in the wild. Update immediately if installed. Use 7-Zip instead (free, open source, no vulnerabilities of this scale)." },
    { re: /uTorrent|BitTorrent/i, name: "uTorrent/BitTorrent", risk: "medium", desc: "uTorrent bundles adware, cryptocurrency miners, and sends usage telemetry. Use qBittorrent instead (open source, no ads, no miners)." },
    { re: /Zoom/i, name: "Zoom", risk: "medium", desc: "Zoom lied about E2E encryption, routed calls through China, and collects meeting metadata. Use with caution for sensitive discussions." },
    { re: /TeamViewer/i, name: "TeamViewer", risk: "medium", desc: "Remote access tool — legitimate but a target for attackers. TeamViewer was breached in 2024 by Russian intelligence (APT29). Disable when not actively using." },
    { re: /AnyDesk/i, name: "AnyDesk", risk: "medium", desc: "Remote access tool breached in 2024 — source code and code signing keys stolen. Attackers used stolen certificates to sign malware. Update and change passwords." },
    { re: /Honey.*extension|Honey.*PayPal/i, name: "Honey (PayPal)", risk: "medium", desc: "Honey browser extension (owned by PayPal) tracks every online purchase, every product page, and every price comparison. PayPal bought this data pipeline for $4 billion." },
    { re: /Temu/i, name: "Temu", risk: "high", desc: "Temu app requests excessive permissions and has been flagged as potential spyware by security researchers. Owned by PDD Holdings (Chinese company). Collects device data aggressively." },
    { re: /TikTok/i, name: "TikTok (Desktop)", risk: "high", desc: "TikTok desktop app collects device identifiers, clipboard data, and keystroke patterns. ByteDance (Chinese owner) employees accessed US user data." },
  ];
  const raw = await psAsync(`Get-ItemProperty HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*,HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\* -EA SilentlyContinue | Select-Object DisplayName,Publisher,InstallDate | ConvertTo-Json`);
  if (!raw) return items;
  try {
    let progs = JSON.parse(raw);
    if (!Array.isArray(progs)) progs = [progs];
    const found = new Set();
    for (const prog of progs) {
      if (!prog.DisplayName) continue;
      for (const pat of patterns) {
        if (pat.re.test(prog.DisplayName) && !found.has(pat.name)) {
          found.add(pat.name);
          items.push({
            id: `dyn-prog-${pat.name.replace(/[^a-zA-Z0-9]/g,"_").substring(0,40)}`,
            name: `Installed: ${pat.name}`,
            cat: "Privacy-Hostile Programs",
            risk: pat.risk,
            type: "program-info",
            target: prog.DisplayName,
            publisher: prog.Publisher || "Unknown",
            desc: pat.desc,
            impact: "Info — uninstall through Settings → Apps if desired.",
            reEnable: "Reinstall the program.",
            active: true,
            disabled: false,
            status: `Installed${prog.InstallDate ? " ("+prog.InstallDate+")" : ""}`,
          });
          break;
        }
      }
    }
  } catch {}
  return items;
}

// Scan browser extension directories for known tracking extensions
async function scanBrowserExtensions() {
  const items = [];
  const userProfile = process.env.USERPROFILE || "";
  if (!userProfile) return items;
  const browsers = [
    { name: "Chrome", path: `${userProfile}\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Extensions` },
    { name: "Edge", path: `${userProfile}\\AppData\\Local\\Microsoft\\Edge\\User Data\\Default\\Extensions` },
    { name: "Brave", path: `${userProfile}\\AppData\\Local\\BraveSoftware\\Brave-Browser\\User Data\\Default\\Extensions` },
  ];
  const suspiciousExtensions = [
    { re: /Grammarly/i, name: "Grammarly", risk: "high", desc: "Reads every keystroke in every text field on every website — sends to Grammarly servers." },
    { re: /Honey/i, name: "Honey (PayPal)", risk: "medium", desc: "Tracks all shopping activity and product views — owned by PayPal." },
    { re: /Avast Online Security/i, name: "Avast Browser Extension", risk: "high", desc: "Sends every URL you visit to Avast servers — the same company fined for selling browsing data." },
    { re: /McAfee WebAdvisor/i, name: "McAfee WebAdvisor", risk: "medium", desc: "Tracks browsing for McAfee's telemetry." },
    { re: /Hola/i, name: "Hola VPN", risk: "high", desc: "Hola turns your browser into an exit node for other users — your IP is used for other people's traffic, including potentially illegal activity." },
    { re: /Web of Trust|WOT/i, name: "Web of Trust (WOT)", risk: "high", desc: "WOT was caught selling 'anonymized' browsing history that was trivially re-identifiable — every URL you visit, sold to data brokers." },
    { re: /Stylish/i, name: "Stylish", risk: "high", desc: "Stylish was caught collecting complete browsing history from 2 million users and sending it to a remote server. Use Stylus instead." },
    { re: /SimilarWeb/i, name: "SimilarWeb", risk: "high", desc: "SimilarWeb extensions collect complete browsing data for their web analytics platform — you're the product." },
  ];
  for (const browser of browsers) {
    try {
      if (!fs.existsSync(browser.path)) continue;
      const extDirs = fs.readdirSync(browser.path);
      for (const extId of extDirs) {
        const extPath = path.join(browser.path, extId);
        const versions = fs.readdirSync(extPath).filter(v => !v.startsWith("."));
        if (!versions.length) continue;
        const manifestPath = path.join(extPath, versions[versions.length - 1], "manifest.json");
        if (!fs.existsSync(manifestPath)) continue;
        try {
          const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
          const extName = manifest.name || extId;
          for (const sus of suspiciousExtensions) {
            if (sus.re.test(extName)) {
              items.push({
                id: `dyn-ext-${browser.name.toLowerCase()}-${extId.substring(0,20)}`,
                name: `${browser.name}: ${sus.name}`,
                cat: "Browser Extensions (Tracking)",
                risk: sus.risk,
                type: "extension-info",
                target: `${browser.name} → ${extName}`,
                desc: sus.desc,
                impact: `Remove from ${browser.name}: Settings → Extensions → Remove.`,
                reEnable: "Reinstall from web store.",
                active: true,
                disabled: false,
                status: `v${manifest.version || "?"}`,
              });
              break;
            }
          }
        } catch {}
      }
    } catch {}
  }
  return items;
}

// Windows services running as SYSTEM that aren't core OS — potential persistence/telemetry
async function scanSuspiciousSystemServices() {
  const items = [];
  const coreSystem = /^(wuauserv|WinDefend|mpssvc|BFE|EventLog|Dhcp|Dnscache|nsi|Power|ProfSvc|Schedule|SENS|Themes|AudioSrv|Audiosrv|CryptSvc|DcomLaunch|RpcSs|RpcEptMapper|SamSs|LSM|gpsvc|WlanSvc|dot3svc|Netman|LanmanServer|LanmanWorkstation|Browser|iphlpsvc|Winmgmt|W32Time|FontCache|StateRepository|StorSvc|cbdhsvc|CDPUserSvc|UserDataSvc|UnistoreSvc|WpnService|WpnUserService|CoreMessagingRegistrar|SecurityHealthService|wscsvc|TrustedInstaller|msiserver|sppsvc|LicenseManager|ClipSVC|TokenBroker|TimeBrokerSvc|SystemEventsBroker|AppXSvc|UsoSvc|WaaSMedicSvc|InstallService|SgrmBroker|DeviceAssociationService)$/i;
  const alreadyScanned = new Set(DB.filter(d => d.type === "service").map(d => d.target.toLowerCase()));
  const raw = await psAsync(`Get-WmiObject Win32_Service -Filter "StartMode='Auto' AND State='Running'" -EA SilentlyContinue | Select-Object Name,DisplayName,PathName,StartName | ConvertTo-Json`);
  if (!raw) return items;
  try {
    let svcs = JSON.parse(raw);
    if (!Array.isArray(svcs)) svcs = [svcs];
    for (const svc of svcs) {
      if (!svc.Name || coreSystem.test(svc.Name) || alreadyScanned.has(svc.Name.toLowerCase())) continue;
      if (!svc.StartName || !svc.StartName.includes("LocalSystem")) continue;
      const pathLower = (svc.PathName || "").toLowerCase();
      if (pathLower.includes("\\windows\\system32\\svchost") || pathLower.includes("\\windows\\servicing")) continue;
      const isThirdParty = !pathLower.includes("\\windows\\") && !pathLower.includes("\\microsoft");
      if (!isThirdParty) continue;
      items.push({
        id: `dyn-syssvc-${svc.Name.replace(/[^a-zA-Z0-9]/g,"_").substring(0,40)}`,
        name: `SYSTEM: ${svc.DisplayName || svc.Name}`,
        cat: "Services Running as SYSTEM",
        risk: "medium",
        type: "service",
        target: svc.Name,
        desc: `Third-party service "${svc.DisplayName}" runs as LocalSystem (highest privilege). Path: ${(svc.PathName||"").substring(0,120)}. Any vulnerability in this service = full system access for an attacker.`,
        impact: "Stops this service. The associated program may lose background features.",
        reEnable: "Restarts the service.",
        active: true,
        disabled: false,
        status: "Running/SYSTEM",
      });
    }
  } catch {}
  return items;
}

// Scan for tracking cookies domains in browser profiles
async function scanTrackingCookies() {
  const items = [];
  const userProfile = process.env.USERPROFILE || "";
  if (!userProfile) return items;
  const trackers = [
    { domain: "doubleclick.net", owner: "Google", risk: "high" },
    { domain: "facebook.com", owner: "Meta", risk: "high" },
    { domain: "scorecardresearch.com", owner: "Comscore", risk: "high" },
    { domain: "quantserve.com", owner: "Quantcast", risk: "high" },
    { domain: "adnxs.com", owner: "Microsoft/Xandr", risk: "high" },
    { domain: "criteo.com", owner: "Criteo", risk: "high" },
    { domain: "taboola.com", owner: "Taboola", risk: "medium" },
    { domain: "outbrain.com", owner: "Outbrain", risk: "medium" },
    { domain: "amazon-adsystem.com", owner: "Amazon", risk: "high" },
    { domain: "demdex.net", owner: "Adobe", risk: "high" },
    { domain: "bluekai.com", owner: "Oracle", risk: "high" },
    { domain: "rubiconproject.com", owner: "Magnite", risk: "medium" },
    { domain: "pubmatic.com", owner: "PubMatic", risk: "medium" },
    { domain: "casalemedia.com", owner: "Index Exchange", risk: "medium" },
    { domain: "adsrvr.org", owner: "The Trade Desk", risk: "high" },
  ];
  const cookiePaths = [
    { name: "Chrome", path: `${userProfile}\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Network\\Cookies` },
    { name: "Edge", path: `${userProfile}\\AppData\\Local\\Microsoft\\Edge\\User Data\\Default\\Network\\Cookies` },
    { name: "Brave", path: `${userProfile}\\AppData\\Local\\BraveSoftware\\Brave-Browser\\User Data\\Default\\Network\\Cookies` },
  ];
  for (const browser of cookiePaths) {
    if (!fs.existsSync(browser.path)) continue;
    const size = fs.statSync(browser.path).size;
    const sizeKB = Math.round(size / 1024);
    if (sizeKB > 100) {
      items.push({
        id: `dyn-cookies-${browser.name.toLowerCase()}`,
        name: `${browser.name} Cookie Database (${sizeKB}KB)`,
        cat: "Tracking Cookies",
        risk: sizeKB > 5000 ? "high" : sizeKB > 1000 ? "medium" : "low",
        type: "cookie-info",
        target: browser.path,
        desc: `${browser.name} has ${sizeKB}KB of cookies stored. Large cookie databases indicate extensive tracking by advertising networks across websites you visit. Major trackers (DoubleClick, Facebook Pixel, Amazon, Oracle BlueKai) plant cookies that follow you across the web.`,
        impact: `Info — clear cookies in ${browser.name} Settings → Privacy → Clear Data.`,
        reEnable: "Cookies accumulate again as you browse.",
        active: sizeKB > 500,
        disabled: false,
        status: `${sizeKB}KB stored`,
      });
    }
  }
  return items;
}

// Windows security audit policy — check if security logging is minimal (attacker-friendly)
async function scanAuditPolicy() {
  const items = [];
  const raw = await psAsync(`auditpol /get /category:* 2>$null | Select-String 'No Auditing' | Measure-Object | Select-Object Count | ConvertTo-Json`);
  if (!raw) return items;
  try {
    const obj = JSON.parse(raw);
    const noAuditCount = obj.Count || 0;
    if (noAuditCount > 20) {
      items.push({
        id: "dyn-audit-policy",
        name: `Weak Audit Policy (${noAuditCount} categories unmonitored)`,
        cat: "Security Gaps",
        risk: "medium",
        type: "audit-info",
        target: "Windows Audit Policy",
        desc: `${noAuditCount} Windows audit categories have 'No Auditing' set. This means failed logins, privilege escalation, process creation, and other security events are NOT logged. If someone compromises your system, there's no evidence trail.`,
        impact: "Info — enable auditing via secpol.msc or Group Policy for forensic readiness.",
        reEnable: "N/A — informational.",
        active: true,
        disabled: false,
        status: `${noAuditCount} gaps`,
      });
    }
  } catch {}
  return items;
}

// AutoRun locations beyond Run keys — deeper persistence check
async function scanDeepAutoRuns() {
  const items = [];
  const locations = [
    { path: "HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce", label: "System RunOnce" },
    { path: "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\Run", label: "Startup Approved (User)" },
    { path: "HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\Run32", label: "Startup Approved (System 32-bit)" },
    { path: "HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\SharedTaskScheduler", label: "Shared Task Scheduler" },
    { path: "HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\ShellServiceObjectDelayLoad", label: "Shell Service Object Delay Load" },
    { path: "HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon", label: "Winlogon", checkKeys: ["Userinit","Shell"] },
  ];
  const startupFolder = `${process.env.APPDATA}\\Microsoft\\Windows\\Start Menu\\Programs\\Startup`;
  if (fs.existsSync(startupFolder)) {
    try {
      const files = fs.readdirSync(startupFolder).filter(f => !f.startsWith("desktop.ini"));
      for (const file of files) {
        items.push({
          id: `dyn-startfolder-${file.replace(/[^a-zA-Z0-9]/g,"_").substring(0,30)}`,
          name: `Startup Folder: ${file}`,
          cat: "Startup Folder Items",
          risk: /\.lnk$/i.test(file) ? "low" : "medium",
          type: "startup-folder",
          target: path.join(startupFolder, file),
          desc: `"${file}" runs every time you log in. Located in your Startup folder. Malware commonly drops shortcuts here.`,
          impact: "Removes from Startup folder (file is moved, not deleted).",
          reEnable: "Move the file back to the Startup folder.",
          active: true,
          disabled: false,
          status: "Auto-start",
        });
      }
    } catch {}
  }
  return items;
}

// Windows Defender exclusions — malware adds these so Defender ignores them
async function scanDefenderExclusions() {
  const items = [];
  const types = [
    { cmd: `(Get-MpPreference -EA SilentlyContinue).ExclusionPath`, label: "Path", prefix: "path" },
    { cmd: `(Get-MpPreference -EA SilentlyContinue).ExclusionProcess`, label: "Process", prefix: "proc" },
    { cmd: `(Get-MpPreference -EA SilentlyContinue).ExclusionExtension`, label: "Extension", prefix: "ext" },
  ];
  for (const t of types) {
    const raw = await psAsync(t.cmd);
    if (!raw) continue;
    const exclusions = raw.split("\n").map(e => e.trim()).filter(e => e && e !== "");
    for (const exc of exclusions) {
      const isSuspicious = /temp|appdata|downloads|desktop|public|programdata|recycle/i.test(exc) || /\.exe$|\.dll$|\.bat$|\.ps1$|\.vbs$/i.test(exc);
      items.push({
        id: `dyn-defexcl-${t.prefix}-${exc.replace(/[^a-zA-Z0-9]/g,"_").substring(0,30)}`,
        name: `Defender Exclusion (${t.label}): ${exc.length > 60 ? exc.substring(0,60)+"..." : exc}`,
        cat: "Defender Exclusions",
        risk: isSuspicious ? "high" : "medium",
        type: "defender-excl",
        target: exc,
        exclType: t.label,
        desc: isSuspicious
          ? `Suspicious Defender exclusion: "${exc}". Malware commonly adds exclusions for Temp, AppData, Downloads, and executable extensions so Defender ignores malicious files. If you didn't add this yourself, investigate immediately.`
          : `Defender exclusion: "${exc}". Windows Defender will not scan files matching this exclusion. Verify this is intentional — legitimate software sometimes requests exclusions, but so does malware.`,
        impact: "Removes this exclusion — Defender will scan these files again.",
        reEnable: "Re-add the exclusion if needed.",
        active: true,
        disabled: false,
        status: "Excluded from scanning",
      });
    }
  }
  return items;
}

// USB device history — every USB device ever plugged in is logged
async function scanUSBHistory() {
  const items = [];
  const raw = await psAsync(`Get-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Enum\\USB\\*\\*' -EA SilentlyContinue | Select-Object FriendlyName,DeviceDesc,Mfg,Service | Where-Object { $_.FriendlyName -or $_.DeviceDesc } | ConvertTo-Json`);
  if (!raw) return items;
  try {
    let devs = JSON.parse(raw);
    if (!Array.isArray(devs)) devs = [devs];
    const seen = new Set();
    let storageCount = 0;
    for (const dev of devs) {
      const name = dev.FriendlyName || dev.DeviceDesc || "";
      if (!name || seen.has(name)) continue;
      seen.add(name);
      const isStorage = /mass storage|usb drive|flash|thumb|disk|storage/i.test(name) || (dev.Service && /USBSTOR|disk/i.test(dev.Service));
      if (isStorage) storageCount++;
    }
    if (storageCount > 0) {
      items.push({
        id: "dyn-usb-history",
        name: `USB Storage History (${storageCount} devices logged)`,
        cat: "Device History",
        risk: "medium",
        type: "usb-info",
        target: "HKLM\\SYSTEM\\CurrentControlSet\\Enum\\USB",
        desc: `Windows has logged ${storageCount} USB storage devices that have been connected to this machine. Each entry records: device serial number, manufacturer, first/last connection time. This history is forensically recoverable even after the device is removed. Law enforcement uses USB history to prove which devices were connected to which computers.`,
        impact: "Info — USB history is baked into the registry. Clearing requires manual registry editing.",
        reEnable: "N/A — informational.",
        active: true,
        disabled: false,
        status: `${storageCount} storage devices logged`,
      });
    }
    if (seen.size > 0) {
      items.push({
        id: "dyn-usb-total",
        name: `Total USB Device History (${seen.size} devices)`,
        cat: "Device History",
        risk: "low",
        type: "usb-info",
        target: "HKLM\\SYSTEM\\CurrentControlSet\\Enum\\USB",
        desc: `Windows has recorded ${seen.size} total USB devices ever connected: keyboards, mice, cameras, phones, storage, printers, and more. Every USB connection is permanently logged in the registry with serial numbers and timestamps.`,
        impact: "Info — USB device history is a forensic artifact.",
        reEnable: "N/A — informational.",
        active: false,
        disabled: false,
        status: `${seen.size} devices recorded`,
      });
    }
  } catch {}
  return items;
}

// Shared folders — what's exposed on the network
async function scanNetworkShares() {
  const items = [];
  const raw = await psAsync(`Get-SmbShare -EA SilentlyContinue | Where-Object { $_.Name -notmatch '^(ADMIN|IPC|C|D|E|F)\\$' -and $_.Name -ne 'print$' } | Select-Object Name,Path,Description | ConvertTo-Json`);
  if (!raw) return items;
  try {
    let shares = JSON.parse(raw);
    if (!Array.isArray(shares)) shares = [shares];
    for (const share of shares) {
      if (!share.Name) continue;
      items.push({
        id: `dyn-share-${share.Name.replace(/[^a-zA-Z0-9]/g,"_")}`,
        name: `Network Share: ${share.Name}`,
        cat: "Network Exposure",
        risk: "medium",
        type: "share-info",
        target: share.Path || share.Name,
        desc: `Folder "${share.Path || share.Name}" is shared on your network as "\\\\${require("os").hostname()}\\${share.Name}". Anyone on your local network can potentially access this. ${share.Description || ""}`,
        impact: "Info — remove share via Computer Management → Shared Folders or 'net share NAME /delete'.",
        reEnable: "Re-share the folder.",
        active: true,
        disabled: false,
        status: "Shared",
      });
    }
  } catch {}
  return items;
}

// Hidden/unknown admin accounts
async function scanAdminAccounts() {
  const items = [];
  const raw = await psAsync(`Get-LocalGroupMember -Group 'Administrators' -EA SilentlyContinue | Select-Object Name,PrincipalSource,ObjectClass | ConvertTo-Json`);
  if (!raw) return items;
  try {
    let members = JSON.parse(raw);
    if (!Array.isArray(members)) members = [members];
    const currentUser = (process.env.USERNAME || "").toLowerCase();
    for (const m of members) {
      if (!m.Name) continue;
      const shortName = m.Name.split("\\").pop().toLowerCase();
      if (shortName === "administrator" || shortName === currentUser) continue;
      items.push({
        id: `dyn-admin-${shortName.replace(/[^a-zA-Z0-9]/g,"_")}`,
        name: `Admin Account: ${m.Name}`,
        cat: "Account Security",
        risk: m.PrincipalSource === "Local" ? "high" : "medium",
        type: "account-info",
        target: m.Name,
        desc: `"${m.Name}" has administrator privileges on this machine. Admin accounts can: install software, modify system settings, access all files, and disable security features. If you didn't create this account, investigate — backdoor accounts are a common persistence mechanism.`,
        impact: "Info — remove admin privileges via Computer Management → Users → Groups.",
        reEnable: "Re-add to Administrators group.",
        active: true,
        disabled: false,
        status: `${m.ObjectClass || "User"} / ${m.PrincipalSource || "Local"}`,
      });
    }
  } catch {}
  return items;
}

// Open listening ports — what's exposed
async function scanOpenPorts() {
  const items = [];
  const raw = await psAsync(`Get-NetTCPConnection -State Listen -EA SilentlyContinue | Select-Object LocalPort,OwningProcess | ConvertTo-Json`);
  if (!raw) return items;
  try {
    let conns = JSON.parse(raw);
    if (!Array.isArray(conns)) conns = [conns];
    const procMap = {};
    try { const p = JSON.parse(await psAsync(`Get-Process -EA SilentlyContinue | Select-Object Id,ProcessName | ConvertTo-Json`)); (Array.isArray(p)?p:[p]).forEach(x => { procMap[x.Id] = x.ProcessName; }); } catch {}
    const suspicious = [
      { port: 3389, name: "RDP", risk: "high", desc: "Remote Desktop open — brute-force target #1 for ransomware" },
      { port: 5900, name: "VNC", risk: "high", desc: "VNC remote access open — unencrypted by default" },
      { port: 5901, name: "VNC Alt", risk: "high", desc: "VNC alternate port open" },
      { port: 23, name: "Telnet", risk: "high", desc: "Telnet open — completely unencrypted remote access" },
      { port: 21, name: "FTP", risk: "medium", desc: "FTP open — credentials sent in plaintext" },
      { port: 445, name: "SMB", risk: "medium", desc: "SMB file sharing open — ensure only trusted networks" },
      { port: 139, name: "NetBIOS", risk: "medium", desc: "NetBIOS session service open — legacy, usually unnecessary" },
      { port: 1433, name: "SQL Server", risk: "high", desc: "SQL Server open — database exposed to network" },
      { port: 3306, name: "MySQL", risk: "high", desc: "MySQL open — database exposed to network" },
      { port: 8080, name: "HTTP Alt", risk: "low", desc: "Alternate HTTP port open" },
      { port: 4444, name: "Meterpreter Default", risk: "high", desc: "Port 4444 open — default Meterpreter/reverse shell port" },
      { port: 5555, name: "ADB/Backdoor", risk: "high", desc: "Port 5555 open — Android Debug Bridge or common backdoor" },
    ];
    const seen = new Set();
    for (const c of conns) {
      const match = suspicious.find(s => s.port === c.LocalPort);
      if (!match || seen.has(c.LocalPort)) continue;
      seen.add(c.LocalPort);
      const proc = procMap[c.OwningProcess] || "unknown";
      items.push({
        id: `dyn-port-${c.LocalPort}`,
        name: `Open Port ${c.LocalPort} (${match.name})`,
        cat: "Open Ports",
        risk: match.risk,
        type: "port-info",
        target: `Port ${c.LocalPort} — ${proc} (PID ${c.OwningProcess})`,
        desc: `${match.desc}. Process: ${proc} (PID ${c.OwningProcess}). This port is listening for incoming connections on your machine.`,
        impact: "Info — close by stopping the service or adding a firewall rule.",
        reEnable: "Restart the service.",
        active: true,
        disabled: false,
        status: `Listening (${proc})`,
      });
    }
  } catch {}
  return items;
}

// Proxy settings — check if traffic is being routed through an unexpected proxy
async function scanProxySettings() {
  const items = [];
  const raw = await psAsync(`(Get-ItemProperty -Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings' -EA SilentlyContinue) | Select-Object ProxyEnable,ProxyServer,AutoConfigURL | ConvertTo-Json`);
  if (!raw) return items;
  try {
    const proxy = JSON.parse(raw);
    if (proxy.ProxyEnable === 1 && proxy.ProxyServer) {
      items.push({
        id: "dyn-proxy-manual",
        name: `Proxy Configured: ${proxy.ProxyServer}`,
        cat: "Network Exposure",
        risk: "high",
        type: "proxy-info",
        target: proxy.ProxyServer,
        desc: `ALL your web traffic is routed through proxy "${proxy.ProxyServer}". If you didn't set this, malware or a corporate policy may be intercepting your traffic. Every HTTP/HTTPS request goes through this server — they see everything.`,
        impact: "Info — disable proxy in Settings → Network → Proxy if unintended.",
        reEnable: "Re-enable proxy if needed.",
        active: true,
        disabled: false,
        status: "Active",
      });
    }
    if (proxy.AutoConfigURL) {
      items.push({
        id: "dyn-proxy-pac",
        name: `Auto-Proxy (PAC): ${proxy.AutoConfigURL}`,
        cat: "Network Exposure",
        risk: "high",
        type: "proxy-info",
        target: proxy.AutoConfigURL,
        desc: `Your system downloads proxy configuration from "${proxy.AutoConfigURL}". This PAC file can selectively route specific traffic through a proxy — potentially intercepting sensitive sites while leaving others alone. If you didn't configure this, investigate.`,
        impact: "Info — disable auto-proxy in Settings → Network → Proxy.",
        reEnable: "Re-enable if needed.",
        active: true,
        disabled: false,
        status: "PAC configured",
      });
    }
  } catch {}
  return items;
}

ipcMain.handle("scan", async () => {
  const results = [];
  const totalSteps = DB.length + 25;
  const prog = (done, phase) => { if (win && !win.isDestroyed()) win.webContents.send("scan-progress", { done, total: totalSteps, phase }); };

  // Up-front category breakdown so the renderer can build per-category progress bars.
  const catTotals = {};
  DB.forEach(d => { catTotals[d.cat] = (catTotals[d.cat] || 0) + 1; });
  if (win && !win.isDestroyed()) win.webContents.send("scan-progress", { phase: "__start__", done: 0, total: totalSteps, cats: catTotals });

  for (let i = 0; i < DB.length; i += 5) {
    const batch = DB.slice(i, i + 5);
    const dets = await Promise.all(batch.map(detectItem));
    for (let j = 0; j < batch.length; j++) {
      const it = batch[j], det = dets[j];
      if (det) results.push({ ...it, ...det });
      // Per-probe event for the live feed + category bars (detection unchanged — reporting only).
      if (win && !win.isDestroyed()) win.webContents.send("scan-progress", { done: Math.min(i + j + 1, DB.length), total: totalSteps, cat: it.cat, name: it.name, flagged: !!(det && det.active) });
    }
  }

  prog(DB.length, "Scanning startup items...");
  const startupItems = await scanStartupItems();
  results.push(...startupItems);

  prog(DB.length + 1, "Scanning for bloatware...");
  const dynBloat = await scanDynamicBloatware();
  results.push(...dynBloat);

  prog(DB.length + 2, "Detecting telemetry services...");
  const dynSvcs = await scanDynamicServices();
  results.push(...dynSvcs);

  prog(DB.length + 3, "Scanning scheduled tasks...");
  const dynTasks = await scanDynamicTasks();
  results.push(...dynTasks);

  prog(DB.length + 4, "Checking browser telemetry...");
  const browserTelem = await scanBrowserTelemetry();
  results.push(...browserTelem);

  prog(DB.length + 5, "Checking telemetry domain blocking...");
  const hostsBlocking = await scanHostsBlocking();
  results.push(...hostsBlocking);

  prog(DB.length + 6, "Scanning root certificates...");
  const certItems = await scanRootCerts();
  results.push(...certItems);

  prog(DB.length + 7, "Checking firewall telemetry rules...");
  const fwItems = await scanFirewallTelemetryRules();
  results.push(...fwItems);

  prog(DB.length + 8, "Scanning all scheduled task paths...");
  const extraTasks = await scanAllTaskPaths();
  results.push(...extraTasks);

  prog(DB.length + 9, "Checking WMI persistence...");
  const wmiItems = await scanWMIPersistence();
  results.push(...wmiItems);

  prog(DB.length + 10, "Analyzing DNS cache...");
  const dnsItems = await scanDNSCache();
  results.push(...dnsItems);

  prog(DB.length + 11, "Checking sync and hidden settings...");
  const syncItems = await scanSyncSettings();
  results.push(...syncItems);

  prog(DB.length + 12, "Scanning network protocols...");
  const protoItems = await scanNetworkProtocols();
  results.push(...protoItems);

  prog(DB.length + 13, "Checking installed programs...");
  const progItems = await scanInstalledPrograms();
  results.push(...progItems);

  prog(DB.length + 14, "Scanning browser extensions...");
  const extItems = await scanBrowserExtensions();
  results.push(...extItems);

  prog(DB.length + 15, "Checking SYSTEM-level services...");
  const sysSvcItems = await scanSuspiciousSystemServices();
  results.push(...sysSvcItems);

  prog(DB.length + 16, "Analyzing tracking cookies...");
  const cookieItems = await scanTrackingCookies();
  results.push(...cookieItems);

  prog(DB.length + 17, "Checking security audit policy...");
  const auditItems = await scanAuditPolicy();
  results.push(...auditItems);

  prog(DB.length + 18, "Scanning auto-run locations...");
  const autoRunItems = await scanDeepAutoRuns();
  results.push(...autoRunItems);

  prog(DB.length + 19, "Checking Defender exclusions...");
  const defExclItems = await scanDefenderExclusions();
  results.push(...defExclItems);

  prog(DB.length + 20, "Scanning USB device history...");
  const usbItems = await scanUSBHistory();
  results.push(...usbItems);

  prog(DB.length + 21, "Checking network shares...");
  const shareItems = await scanNetworkShares();
  results.push(...shareItems);

  prog(DB.length + 22, "Checking admin accounts...");
  const adminItems = await scanAdminAccounts();
  results.push(...adminItems);

  prog(DB.length + 23, "Scanning open ports...");
  const portItems = await scanOpenPorts();
  results.push(...portItems);

  prog(DB.length + 24, "Checking proxy settings...");
  const proxyItems = await scanProxySettings();
  results.push(...proxyItems);

  prog(totalSteps);
  lastScanResults = results;
  return results;
});

ipcMain.handle("network-sniff", () => sniffNetwork());
ipcMain.handle("scan-devices", async () => {
  try { return await scanNetworkDevices(); }
  catch (e) { return { devices: [], gateway: "", myIp: "", subnet: "", usedNmap: false, newCount: 0, changedCount: 0, isFirstRun: false, error: String((e && e.message) || e) }; }
});
ipcMain.handle("start-watch", (_, min) => startWatch(min));
ipcMain.handle("stop-watch", () => stopWatch());
ipcMain.handle("watch-status", () => ({ running: !!watchTimer, intervalMin: watchIntervalMin }));
ipcMain.handle("set-device-meta", (_, mac, meta) => {
  if (!mac) return { ok: false };
  const key = String(mac).toLowerCase();
  const b = loadBaseline();
  const prev = b[key] || {};
  if (meta && typeof meta.name === "string") prev.name = meta.name.slice(0, 60);
  if (meta && typeof meta.trusted === "boolean") {
    prev.trusted = meta.trusted;
    const t = loadTrusted();
    if (meta.trusted) t.add(key); else t.delete(key);
    saveTrusted(t);
  }
  b[key] = prev;
  return { ok: saveBaseline(b), name: prev.name || "", trusted: !!prev.trusted };
});
// Wipe the in-app browser's isolated session (history/cache/cookies/storage) — leaves
// no trace of which privacy tools the user looked at. The partition is also non-persistent.
ipcMain.handle("clear-browse", async () => {
  try { const s = session.fromPartition("bcrbrowse"); await s.clearStorageData(); await s.clearCache(); return { ok: true }; }
  catch (e) { return { ok: false, msg: String(e) }; }
});
// Panic wipe — return Black Crow to a fresh-install state. Deletes the device baseline +
// trusted list, the in-app browser partition, and the app's own Electron cache/storage,
// and stops the watch so it can't re-seed the baseline a moment later. Deliberately does
// NOT undo the user's PROTECTIVE changes (firewall blocks / disabled services are
// reversible-by-design protection, not traces) — those stay in force.
ipcMain.handle("clear-data", async () => {
  const result = { baseline: false, trusted: false, vault: false, history: false, settings: false, intel: false, quarantine: false, browse: false, cache: false };
  try { stopWatch(); } catch {}
  vaultKey = null; // drop any in-memory Tier-2 key; deleting the vault disables Tier-2
  const ud = app.getPath("userData");
  // History records every file scanned (name/hash/verdict) — the most privacy-sensitive trace, now wiped too.
  for (const [k, p] of [["baseline", baselinePath()], ["trusted", trustedPath()], ["vault", vaultPath()], ["history", historyPath()], ["settings", settingsPath()], ["intel", path.join(ud,"intel.json")]]) {
    try { fs.rmSync(p, { force: true }); fs.rmSync(p + ".tmp", { force: true }); result[k] = true; } catch {}
  }
  try { fs.rmSync(path.join(ud,"intel-hashes.txt"), { force: true }); } catch {}
  try { fs.rmSync(path.join(ud,"quarantine"), { recursive: true, force: true }); result.quarantine = true; } catch {}
  _intelCache=null; _intelMtime=-1; _intelSets=null; _intelSetsMtime=-1;   // invalidate in-memory intel cache
  try { const s = session.fromPartition("bcrbrowse"); await s.clearStorageData(); await s.clearCache(); result.browse = true; } catch {}
  try { await session.defaultSession.clearCache(); await session.defaultSession.clearStorageData(); result.cache = true; } catch {}
  return { ok: true, result };
});

// ── Tier-2 vault IPC ──
ipcMain.handle("vault-status", () => ({ enabled: vaultEnabled(), unlocked: !!vaultKey }));
ipcMain.handle("vault-lock", () => { vaultKey = null; return { ok: true }; }); // drop in-memory key (re-lock)

ipcMain.handle("vault-enable", async (_e, passphrase) => {
  try {
    if (!passphrase || String(passphrase).length < 8) return { ok: false, msg: "Passphrase must be at least 8 characters" };
    if (vaultEnabled()) return { ok: false, msg: "Tier-2 is already enabled" };
    const b = loadBaseline(); const t = loadTrusted();        // read with current anchor (DPAPI) first
    const salt = crypto.randomBytes(16);
    const key = deriveVaultKey(passphrase, salt);
    const vault = { v: 2, kdf: "scrypt", N: SCRYPT_PARAMS.N, r: SCRYPT_PARAMS.r, p: SCRYPT_PARAMS.p,
                    salt: salt.toString("base64"), canary: gcmSeal(key, VAULT_CANARY) };
    fs.writeFileSync(vaultPath(), JSON.stringify(vault, null, 2));
    vaultKey = key;                                            // anchor now = passphrase key
    saveBaseline(b); saveTrusted(t);                           // re-seal data with AES-GCM
    return { ok: true };
  } catch (e) { return { ok: false, msg: String((e && e.message) || e) }; }
});

ipcMain.handle("vault-unlock", async (_e, passphrase) => {
  try {
    if (!vaultEnabled()) return { ok: false, msg: "No vault" };
    const vault = JSON.parse(fs.readFileSync(vaultPath(), "utf8"));
    const key = deriveVaultKey(passphrase, Buffer.from(vault.salt, "base64"));
    let plain;
    try { plain = gcmOpen(key, vault.canary); } catch { return { ok: false }; }  // wrong passphrase = GCM auth fail
    if (plain !== VAULT_CANARY) return { ok: false };
    vaultKey = key;
    return { ok: true };
  } catch (e) { return { ok: false, msg: String((e && e.message) || e) }; }
});

ipcMain.handle("vault-change", async (_e, newPassphrase) => {
  try {
    if (!vaultKey) return { ok: false, msg: "Vault is locked" };
    if (!newPassphrase || String(newPassphrase).length < 8) return { ok: false, msg: "Passphrase must be at least 8 characters" };
    const b = loadBaseline(); const t = loadTrusted();        // decrypt with current key
    const salt = crypto.randomBytes(16);
    const key = deriveVaultKey(newPassphrase, salt);
    const vault = { v: 2, kdf: "scrypt", N: SCRYPT_PARAMS.N, r: SCRYPT_PARAMS.r, p: SCRYPT_PARAMS.p,
                    salt: salt.toString("base64"), canary: gcmSeal(key, VAULT_CANARY) };
    fs.writeFileSync(vaultPath(), JSON.stringify(vault, null, 2));
    vaultKey = key;
    saveBaseline(b); saveTrusted(t);                           // re-seal with the new key
    return { ok: true };
  } catch (e) { return { ok: false, msg: String((e && e.message) || e) }; }
});

ipcMain.handle("vault-disable", async () => {
  try {
    if (!vaultKey) return { ok: false, msg: "Vault is locked" };
    const b = loadBaseline(); const t = loadTrusted();        // decrypt with key
    try { fs.rmSync(vaultPath(), { force: true }); } catch {}
    vaultKey = null;                                          // anchor back to DPAPI
    saveBaseline(b); saveTrusted(t);                          // re-encrypt under DPAPI
    return { ok: true };
  } catch (e) { return { ok: false, msg: String((e && e.message) || e) }; }
});
ipcMain.handle("open-external", (_, url) => {
  try { if (/^https?:\/\//i.test(url)) { shell.openExternal(url); return { ok: true }; } } catch {}
  return { ok: false };
});
ipcMain.handle("list-trusted", () => {
  const t = loadTrusted(); const b = loadBaseline();
  return [...t].map(mac => { const e = b[mac] || {}; return { mac, name: e.name || "", ip: e.ip || "", hostname: e.hostname || "", lastSeen: e.lastSeen || "" }; });
});

// Probe a camera's RTSP service (port 554): OPTIONS confirms it's alive, DESCRIBE checks
// whether the live stream is served WITHOUT credentials (200 = open/exposed, 401 = protected).
async function rtspProbe(ip) {
  const ps = `$ip='${ip}'; $port=554; $nl=[char]13+[char]10; function probe($v,$cseq){ try { $c=New-Object Net.Sockets.TcpClient; $r=$c.BeginConnect($ip,$port,$null,$null); if(!$r.AsyncWaitHandle.WaitOne(2000,$false)){ $c.Close(); return '' }; $c.EndConnect($r); $s=$c.GetStream(); $s.ReadTimeout=2500; $req=$v+' rtsp://'+$ip+':'+$port+'/ RTSP/1.0'+$nl+'CSeq: '+$cseq+$nl+'User-Agent: BCR'+$nl; if($v -eq 'DESCRIBE'){ $req=$req+'Accept: application/sdp'+$nl }; $req=$req+$nl; $b=[Text.Encoding]::ASCII.GetBytes($req); $s.Write($b,0,$b.Length); $buf=New-Object byte[] 1024; $n=$s.Read($buf,0,1024); $c.Close(); return [Text.Encoding]::ASCII.GetString($buf,0,$n) } catch { return '' } }; $o=probe 'OPTIONS' 1; $d=probe 'DESCRIBE' 2; 'OPT:::'+$o+'###DESC:::'+$d`;
  const raw = await psAsync(ps);
  const parts = String(raw).split("###DESC:::");
  const optResp = (parts[0] || "").replace(/^OPT:::/, "");
  const descResp = parts[1] || "";
  const statusOf = s => { const m = String(s).match(/RTSP\/1\.\d\s+(\d{3})/i); return m ? parseInt(m[1], 10) : 0; };
  return { optStatus: statusOf(optResp), descStatus: statusOf(descResp) };
}
ipcMain.handle("check-camera", async (_, ip, ports) => {
  ports = Array.isArray(ports) ? ports : [];
  const webPorts = ports.filter(p => [80, 443, 8000, 8080, 8443, 8899, 34567, 37777].includes(p));
  const hasRtsp = ports.includes(554);
  let rtsp = null, level = "unknown", summary = "", detail = "";
  if (hasRtsp) {
    const r = await rtspProbe(ip);
    if (r.descStatus === 200) { level = "high"; summary = "RTSP video stream is OPEN — no password"; detail = `Anyone on this network can pull the live feed from rtsp://${ip}:554 with no credentials. Set a strong camera password and disable RTSP if you don't use it.`; rtsp = { status: 200, exposed: true }; }
    else if (r.descStatus === 401 || r.optStatus === 401) { level = "safe"; summary = "RTSP stream requires a password"; detail = "The stream is authentication-protected (401). Keep the password strong and the firmware updated."; rtsp = { status: 401, exposed: false }; }
    else if (r.optStatus === 200) { level = "medium"; summary = "RTSP responds — stream auth unclear"; detail = "The camera's RTSP service answered but the stream check was inconclusive (it may use a vendor-specific path). Verify a password is set on the camera."; rtsp = { status: r.descStatus || r.optStatus, exposed: null }; }
    else { level = "medium"; summary = "Port 554 open, no clear RTSP response"; detail = "RTSP port is open but the camera didn't answer the probe — it may use a non-standard path or block probes. Treat as a potential exposure and confirm a password is set."; rtsp = { status: 0, exposed: null }; }
  } else if (webPorts.length) {
    level = "medium"; summary = "Management / web interface reachable"; detail = `No RTSP (554) detected, but a web/management interface is reachable on port ${webPorts.join(", ")}. Make sure it has a strong password and is NOT forwarded to the internet by your router.`;
  } else {
    level = "safe"; summary = "No exposed stream or web interface on the LAN"; detail = "No RTSP or common camera web ports are reachable. Lowest local exposure (note: cloud cameras still send video to their vendor's servers).";
  }
  return { ip, hasRtsp, webPorts, rtsp, level, summary, detail };
});

// Read the router's UPnP port-forward table (ports IoT devices/games auto-opened to the
// internet) via the built-in Windows NAT-UPnP COM API. No mappings / no UPnP = safer.
ipcMain.handle("upnp-audit", async () => {
  const ps = `try { $nat=New-Object -ComObject HNetCfg.NATUPnP; $col=$nat.StaticPortMappingCollection; if($col -eq $null){ 'NOUPNP' } else { $out=@(); foreach($m in $col){ $out += [PSCustomObject]@{ ext=$m.ExternalPort; int=$m.InternalPort; proto=$m.Protocol; client=$m.InternalClient; enabled=$m.Enabled; desc=$m.Description } }; if($out.Count -eq 0){ 'EMPTY' } else { $out | ConvertTo-Json -Compress } } } catch { 'ERR:'+$_.Exception.Message }`;
  const raw = String(await psAsync(ps)).trim();
  if (raw === "NOUPNP") return { status: "noupnp", mappings: [] };
  if (raw === "EMPTY") return { status: "empty", mappings: [] };
  if (raw.startsWith("ERR:")) return { status: "error", msg: raw.slice(4), mappings: [] };
  let arr = []; try { const p = JSON.parse(raw); arr = Array.isArray(p) ? p : [p]; } catch { return { status: "error", msg: "Could not parse UPnP response", mappings: [] }; }
  const b = loadBaseline(); const ipName = {};
  for (const mac in b) { const e = b[mac]; if (e && e.ip) ipName[e.ip] = e.name || ""; }
  const mappings = arr.filter(Boolean).map(m => ({ ext: m.ext, int: m.int, proto: m.proto, client: m.client, enabled: m.enabled, desc: m.desc || "", device: ipName[m.client] || "" }));
  return { status: "ok", mappings };
});
ipcMain.handle("kill-process", async (_, pid) => { const id=parseInt(pid,10); if(!id) return {ok:false,msg:"invalid pid"}; try { await psAsync(`Stop-Process -Id ${id} -Force -EA Stop`); return {ok:true}; } catch(e) { return {ok:false,msg:String(e)}; } });
ipcMain.handle("block-ip", async (_, ip, proc) => { if(!isIpish(ip)) return {ok:false,msg:"invalid IP"}; try { const n=`BCR_Block_${proc}_${ip}`.replace(/[^a-zA-Z0-9_.]/g,"_"); await psAsync(`New-NetFirewallRule -DisplayName '${psq(n)}' -Direction Outbound -RemoteAddress '${psq(ip)}' -Action Block -EA Stop`); return {ok:true}; } catch(e) { return {ok:false,msg:String(e)}; } });
ipcMain.handle("unblock-ip", async (_, ip) => { if(!isIpish(ip)) return {ok:false,msg:"invalid IP"}; try { await psAsync(`Get-NetFirewallRule -DisplayName 'BCR_Block_*${ip.replace(/[^a-zA-Z0-9_.]/g,"_")}*' -EA SilentlyContinue | Remove-NetFirewallRule -EA Stop`); return {ok:true,msg:"Unblocked"}; } catch(e) { return {ok:false,msg:String(e)}; } });
ipcMain.handle("block-device", async (_, mac, ip) => { if(!isIpish(ip)) return {ok:false,msg:"invalid IP"}; try { const n=`BCR_BlockDevice_${String(mac).replace(/[^0-9a-fA-F]/g,"")}`; await psAsync(`New-NetFirewallRule -DisplayName '${psq(n)}' -Direction Inbound -RemoteAddress '${psq(ip)}' -Action Block -EA Stop; New-NetFirewallRule -DisplayName '${psq(n)}_Out' -Direction Outbound -RemoteAddress '${psq(ip)}' -Action Block -EA Stop`); return {ok:true,msg:"Blocked"}; } catch(e) { return {ok:false,msg:String(e)}; } });
ipcMain.handle("unblock-device", async (_, mac) => { try { const n=`BCR_BlockDevice_${String(mac).replace(/[^0-9a-fA-F]/g,"")}`; await psAsync(`Remove-NetFirewallRule -DisplayName '${psq(n)}' -EA SilentlyContinue; Remove-NetFirewallRule -DisplayName '${psq(n)}_Out' -EA SilentlyContinue`); return {ok:true,msg:"Unblocked"}; } catch(e) { return {ok:false,msg:String(e)}; } });
ipcMain.handle("block-device-dns", async (_, ip, domains) => { if(!isIpish(ip)) return {ok:false,msg:"invalid IP"}; try { const h="C:\\Windows\\System32\\drivers\\etc\\hosts"; const valid=(Array.isArray(domains)?domains:[]).filter(d=>/^[a-z0-9][a-z0-9.-]{1,253}$/i.test(String(d))).slice(0,300); if(!valid.length) return {ok:false,msg:"no valid domains"}; const arr=['# BCR Block for '+ip, ...valid.map(d=>'0.0.0.0 '+d)].map(v=>`'${psq(v)}'`).join(","); await psAsync(`Add-Content -Path '${h}' -Value @(${arr}) -EA Stop`); return {ok:true,msg:`Blocked ${valid.length} domain(s)`}; } catch(e) { return {ok:false,msg:String(e)}; } });
let lastScanResults = [];
ipcMain.handle("disable", async (_, id) => { const i = DB.find(d=>d.id===id) || lastScanResults.find(d=>d.id===id); return i ? disableItem(i) : {ok:false,msg:"Item not found"}; });
ipcMain.handle("re-enable", async (_, id) => { const i = DB.find(d=>d.id===id) || lastScanResults.find(d=>d.id===id); return i ? reEnableItem(i) : {ok:false,msg:"Item not found"}; });
ipcMain.handle("disable-all", async () => { let c=0; const all = lastScanResults.length ? lastScanResults : DB; for(const item of all){if(item.active){const r=await disableItem(item);if(r.ok)c++;}} return {count:c}; });

ipcMain.handle("get-details", async (_, id) => {
  const item = DB.find(d=>d.id===id) || lastScanResults.find(d=>d.id===id);
  if (!item) return { details: null };
  try {
    switch (item.type) {
      case "usb-info": {
        const raw = await psAsync(`Get-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Enum\\USBSTOR\\*\\*' -EA SilentlyContinue | Select-Object FriendlyName,Mfg,Service | Where-Object { $_.FriendlyName } | ConvertTo-Json`);
        if (!raw) return { details: "No USB storage devices found." };
        let devs = JSON.parse(raw); if (!Array.isArray(devs)) devs = [devs];
        const lines = devs.map(d => `• ${d.FriendlyName || "Unknown"} (${d.Mfg || "Unknown manufacturer"})`);
        return { details: `USB Storage Devices Connected (ever):\n\n${lines.join("\n")}` };
      }
      case "port-info": {
        const port = item.target.match(/Port (\d+)/);
        if (!port) return { details: item.desc };
        const raw = await psAsync(`Get-NetTCPConnection -LocalPort ${port[1]} -State Listen -EA SilentlyContinue | Select-Object LocalAddress,LocalPort,OwningProcess | ConvertTo-Json`);
        if (!raw) return { details: "Port no longer listening." };
        let conns = JSON.parse(raw); if (!Array.isArray(conns)) conns = [conns];
        const procMap = {};
        try { const p = JSON.parse(await psAsync(`Get-Process -EA SilentlyContinue | Select-Object Id,ProcessName,Path | ConvertTo-Json`)); (Array.isArray(p)?p:[p]).forEach(x => { procMap[x.Id] = x; }); } catch {}
        const lines = conns.map(c => {
          const proc = procMap[c.OwningProcess];
          return `• ${c.LocalAddress}:${c.LocalPort} — ${proc ? proc.ProcessName : "unknown"} (PID ${c.OwningProcess})${proc && proc.Path ? "\n  Path: "+proc.Path : ""}`;
        });
        return { details: `Listening on port ${port[1]}:\n\n${lines.join("\n\n")}`, portNum: parseInt(port[1]) };
      }
      case "defender-excl": {
        return { details: `Exclusion type: ${item.exclType}\nExcluded: ${item.target}\n\nWindows Defender completely ignores files matching this exclusion. If malware added this, it can operate freely in this location without detection.` };
      }
      case "share-info": {
        const raw = await psAsync(`Get-SmbShareAccess -Name '${item.target.split("\\").pop()}' -EA SilentlyContinue | Select-Object AccountName,AccessControlType,AccessRight | ConvertTo-Json`);
        if (!raw) return { details: `Share: ${item.target}` };
        let perms = JSON.parse(raw); if (!Array.isArray(perms)) perms = [perms];
        const lines = perms.map(p => `• ${p.AccountName}: ${p.AccessRight} (${p.AccessControlType})`);
        return { details: `Share: ${item.target}\n\nPermissions:\n${lines.join("\n")}`, shareName: item.target.split("\\").pop() };
      }
      case "account-info": {
        return { details: `Account: ${item.target}\n\nThis account has full administrator privileges. Admin accounts can:\n• Install/remove any software\n• Modify system settings\n• Access all user files\n• Disable security features\n• Create/delete other accounts\n\nIf you didn't create this account, it may be:\n• A backdoor from malware\n• Left over from a previous user\n• Created by IT/manufacturer` };
      }
      case "program-info": {
        return { details: `Program: ${item.target}\nPublisher: ${item.publisher || "Unknown"}\n\n${item.desc}` };
      }
      case "cookie-info": {
        return { details: `Cookie database: ${item.target}\n\nMajor tracking networks in cookies:\n• DoubleClick (Google) — cross-site ad tracking\n• Facebook Pixel — tracks you across sites with FB buttons\n• Amazon — purchase behavior tracking\n• Oracle BlueKai — data broker cookie\n• Criteo — retargeting ads\n• Scorecardresearch (Comscore) — web analytics\n• The Trade Desk — programmatic ad tracking\n\nClear cookies: browser Settings → Privacy → Clear Browsing Data → Cookies` };
      }
      default: return { details: null };
    }
  } catch (e) { return { details: `Error fetching details: ${e.message}` }; }
});

ipcMain.handle("block-port", async (_, port) => {
  try {
    await psAsync(`New-NetFirewallRule -DisplayName 'BCR_Block_Port_${port}' -Direction Inbound -LocalPort ${port} -Protocol TCP -Action Block -EA Stop`);
    return { ok: true, msg: `Blocked inbound TCP port ${port}` };
  } catch (e) { return { ok: false, msg: String(e) }; }
});
ipcMain.handle("unblock-port", async (_, port) => {
  try {
    await psAsync(`Remove-NetFirewallRule -DisplayName 'BCR_Block_Port_${port}' -EA Stop`);
    return { ok: true, msg: `Unblocked port ${port}` };
  } catch (e) { return { ok: false, msg: String(e) }; }
});

ipcMain.handle("remove-share", async (_, shareName) => {
  try {
    await psAsync(`Remove-SmbShare -Name '${shareName}' -Force -EA Stop`);
    return { ok: true, msg: `Share "${shareName}" removed` };
  } catch (e) { return { ok: false, msg: String(e) }; }
});

ipcMain.handle("clear-dns-cache", async () => {
  try { await psAsync(`Clear-DnsClientCache -EA Stop`); return { ok: true, msg: "DNS cache flushed" }; } catch (e) { return { ok: false, msg: String(e) }; }
});

ipcMain.handle("clear-usb-history", async () => {
  try {
    await psAsync(`Remove-Item -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Enum\\USBSTOR\\*' -Recurse -Force -EA SilentlyContinue`);
    await psAsync(`Remove-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows Portable Devices\\Devices\\*' -Name 'FriendlyName' -Force -EA SilentlyContinue`);
    return { ok: true, msg: "USB storage history cleared (takes effect after reboot)" };
  } catch (e) { return { ok: false, msg: String(e) }; }
});

ipcMain.handle("clear-recent-files", async () => {
  try {
    const recentPath = `${process.env.APPDATA}\\Microsoft\\Windows\\Recent`;
    await psAsync(`Remove-Item -Path '${recentPath}\\*' -Force -Recurse -EA SilentlyContinue`);
    await psAsync(`Remove-Item -Path '${recentPath}\\AutomaticDestinations\\*' -Force -EA SilentlyContinue`);
    await psAsync(`Remove-Item -Path '${recentPath}\\CustomDestinations\\*' -Force -EA SilentlyContinue`);
    return { ok: true, msg: "Recent files history cleared" };
  } catch (e) { return { ok: false, msg: String(e) }; }
});

ipcMain.handle("clear-prefetch", async () => {
  try {
    await psAsync(`Remove-Item -Path 'C:\\Windows\\Prefetch\\*' -Force -EA SilentlyContinue`);
    return { ok: true, msg: "Prefetch cache cleared — program launch history removed" };
  } catch (e) { return { ok: false, msg: String(e) }; }
});

ipcMain.handle("clear-temp", async () => {
  try {
    const userTemp = process.env.TEMP || `${process.env.USERPROFILE}\\AppData\\Local\\Temp`;
    await psAsync(`Remove-Item -Path '${userTemp}\\*' -Force -Recurse -EA SilentlyContinue`);
    await psAsync(`Remove-Item -Path 'C:\\Windows\\Temp\\*' -Force -Recurse -EA SilentlyContinue`);
    return { ok: true, msg: "Temp files cleared" };
  } catch (e) { return { ok: false, msg: String(e) }; }
});

ipcMain.handle("clear-thumbnails", async () => {
  try {
    const thumbPath = `${process.env.LOCALAPPDATA}\\Microsoft\\Windows\\Explorer`;
    await psAsync(`Stop-Process -Name explorer -Force -EA SilentlyContinue`);
    await psAsync(`Remove-Item -Path '${thumbPath}\\thumbcache_*.db' -Force -EA SilentlyContinue`);
    await runCmd(`start explorer.exe`);
    return { ok: true, msg: "Thumbnail cache cleared — Explorer restarted" };
  } catch (e) { return { ok: false, msg: String(e) }; }
});

ipcMain.handle("clear-activity-history", async () => {
  try {
    const actPath = `${process.env.LOCALAPPDATA}\\ConnectedDevicesPlatform`;
    await psAsync(`Remove-Item -Path '${actPath}\\*' -Force -Recurse -EA SilentlyContinue`);
    await psAsync(`Remove-ItemProperty -Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Search\\JumplistData' -Name '*' -Force -EA SilentlyContinue`);
    return { ok: true, msg: "Activity history and jump lists cleared" };
  } catch (e) { return { ok: false, msg: String(e) }; }
});

ipcMain.handle("open-settings", async (_, page) => {
  try {
    await runCmd(`start ms-settings:${page}`);
    return { ok: true };
  } catch { return { ok: false }; }
});

app.whenReady().then(() => { createSplash(); createWindow(); });
app.on("window-all-closed", () => app.quit());
app.on("will-quit", () => { if (watchTimer) clearInterval(watchTimer); });
