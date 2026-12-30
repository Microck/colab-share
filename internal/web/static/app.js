import { Terminal } from "./xterm.mjs";
import { FitAddon } from "./addon-fit.mjs";

const $ = (id) => document.getElementById(id);
const tokenKey = "colab-share-invite";
const chunkSize = 1 << 20;

const messages = {
  loading: ["Connecting", "The first visit takes a few seconds."],
  reconnecting: ["Reconnecting", "The connection dropped. Your terminal is still running."],
  closed: ["This share has closed", "Ask the person who sent it for a new link."],
  incomplete: ["This link is incomplete", "Copy the whole link, including everything after the #."],
  rejected: ["This link was replaced", "Ask the person who sent it for the new one."],
  mismatch: ["This isn't the right machine", "The link leads somewhere else, so nothing was sent. Ask for a new link."],
  unsupported: ["This browser can't open the terminal", "Update it, or try Chrome, Edge, Firefox or Safari."],
  crashed: ["The page stopped working", "Reload it. Your terminal is still running."],
};

let late;
function show(name) {
  clearTimeout(late);
  const box = $("message");
  box.hidden = !name;
  if (!name) return;
  [box.querySelector("h2").textContent, box.querySelector("p").textContent] = messages[name];
}

// The key arrives after the # and is taken out of the address bar. This tab
// keeps it, so a reload still works.
function takeInvite() {
  let token = location.hash.slice(1);
  try {
    if (token) sessionStorage.setItem(tokenKey, token);
    else token = sessionStorage.getItem(tokenKey) ?? "";
    if (location.hash) history.replaceState(null, "", location.pathname);
  } catch {
    // Without storage the link stays in the address bar so a reload works.
  }
  return token.startsWith("cs1_") ? token : "";
}
addEventListener("hashchange", () => location.hash && location.reload());

const term = new Terminal({
  cursorBlink: false,
  fontFamily: "ui-monospace, 'Cascadia Mono', Menlo, Consolas, monospace",
  fontSize: 14,
  scrollback: 0, // tmux keeps the history, so it survives a reload
  theme: { background: "#15131a", foreground: "#ece9f2", selectionBackground: "#4b4560" },
});
const fit = new FitAddon();
term.loadAddon(fit);
term.open($("terminal"));
fit.fit();
async function copy(text) {
  try {
    await navigator.clipboard.writeText(text);
  } catch (error) {
    console.warn(error);
    note("The browser blocked copying. Select with Shift held, then use its own Copy menu.");
    return false;
  }
  note("copied");
  return true;
}
// tmux sends selected text this way, encoded as base64 UTF-8. Reading the
// clipboard is part of the same sequence, and the page never answers that.
term.parser.registerOscHandler(52, (data) => {
  const text = data.slice(data.indexOf(";") + 1);
  if (text === "?") return true;
  const bytes = Uint8Array.from(atob(text), (c) => c.charCodeAt(0));
  copy(new TextDecoder().decode(bytes));
  return true;
});
// Ctrl+C copies a Shift selection and Ctrl+V pastes, as in other apps.
term.attachCustomKeyEventHandler((event) => {
  if (!event.ctrlKey || event.shiftKey || event.altKey) return true;
  if (event.key === "v") return false;
  if (event.key === "c" && term.hasSelection()) {
    if (event.type === "keydown") {
      event.preventDefault();
      copy(term.getSelection()).then((copied) => copied && term.clearSelection());
    }
    return false;
  }
  return true;
});

let connection = null;
let shell = null;
let share = {};
let activity = "";

term.onData((text) => shell?.write(text));
term.onResize(({ cols, rows }) => shell?.resize(cols, rows));
new ResizeObserver(() => fit.fit()).observe($("terminal"));

function showInfo() {
  const parts = [];
  if (activity) {
    parts.push(activity);
  } else {
    if (share.paused) parts.push("paused by the host");
    if (share.units_left !== undefined) parts.push(`${share.units_left.toFixed(1)} units left`);
    if (share.closes_at) {
      const end = new Date(share.closes_at);
      const today = end.toDateString() === new Date().toDateString();
      const format = { hour: "2-digit", minute: "2-digit", ...(today ? {} : { weekday: "short" }) };
      parts.push(`closes ${today ? "at " : ""}${end.toLocaleString([], format)}`);
    }
  }
  $("info").textContent = parts.join(", ");
}

// Returns false only when the gateway says the share is over.
async function checkShare() {
  try {
    const reply = await fetch("status", { cache: "no-store", signal: AbortSignal.timeout(10000) });
    if (!reply.ok) return true;
    share = await reply.json();
  } catch {
    return true;
  }
  $("name").textContent = share.name;
  document.title = `${share.name} - Colab`;
  showInfo();
  return !share.closed;
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function loadClient() {
  const ready = new Promise((resolve) => (window.clientReady = resolve));
  const go = new Go();
  const { instance } = await WebAssembly.instantiateStreaming(fetch("client.wasm"), go.importObject);
  go.run(instance).then(() => show("crashed"));
  await ready;
}

async function run() {
  const token = takeInvite();
  if (!token) return show("incomplete");
  show("loading");
  const loading = loadClient();
  loading.catch(() => {});
  if (!(await checkShare())) return show("closed");
  try {
    await loading;
  } catch (error) {
    console.error(error);
    return show("unsupported");
  }
  setInterval(checkShare, 10000);

  const url = `${location.protocol === "https:" ? "wss" : "ws"}://${location.host}/ssh`;
  for (let failures = 0; ; failures++) {
    try {
      connection = await colabShare.connect(url, token);
      const write = (data) => new Promise((resolve) => term.write(data, resolve));
      term.reset();
      shell = await connection.shell(term.cols, term.rows, write);
      failures = 0;
      show(null);
      setReady(true);
      term.focus();
      await connection.wait();
    } catch (error) {
      if (messages[error.message]) return show(error.message);
      console.warn(error);
    }
    connection?.close();
    connection = shell = null;
    setReady(false);
    // On a dead network the checks below can hang, so don't wait for them. Most
    // reconnects are quicker than this and need no message.
    if ($("message").hidden) late = setTimeout(() => show("reconnecting"), 1500);
    if (!(await checkShare())) return show("closed");
    if (failures > 0) show("reconnecting");
    await sleep(Math.min(500 * 2 ** failures, 10000));
  }
}

function setReady(ready) {
  $("upload").disabled = $("files").disabled = !ready;
}

async function upload(files) {
  for (const file of files) {
    let offset = 0;
    const next = async () => {
      if (offset >= file.size) return null;
      const chunk = await file.slice(offset, offset + chunkSize).arrayBuffer();
      activity = `uploading ${file.name}, ${Math.floor((offset / file.size) * 100)}%`;
      showInfo();
      offset += chunk.byteLength;
      return new Uint8Array(chunk);
    };
    try {
      await connection.upload(file.name, next);
      activity = `${file.name} uploaded`;
    } catch (error) {
      console.error(error);
      activity = `${file.name} didn't upload. Try again.`;
    }
    showInfo();
  }
  settle();
}

function note(text) {
  activity = text;
  showInfo();
  settle();
}

let settling;
function settle() {
  clearTimeout(settling);
  settling = setTimeout(() => {
    activity = "";
    showInfo();
  }, 6000);
}

$("upload").onclick = () => $("picker").click();
$("picker").onchange = async (event) => {
  const files = [...event.target.files];
  event.target.value = "";
  term.focus();
  await upload(files);
};
addEventListener("dragover", (event) => {
  event.preventDefault();
  $("terminal").classList.add("dropping");
});
addEventListener("dragleave", (event) => {
  if (!event.relatedTarget) $("terminal").classList.remove("dropping");
});
addEventListener("drop", (event) => {
  event.preventDefault();
  $("terminal").classList.remove("dropping");
  if (connection) upload([...event.dataTransfer.files]);
});

function size(bytes) {
  const units = ["B", "KB", "MB", "GB"];
  let i = 0;
  for (; bytes >= 1000 && i < units.length - 1; i++) bytes /= 1000;
  return `${i ? bytes.toFixed(1) : bytes} ${units[i]}`;
}

// Counts folder requests, so an answer that arrives late is ignored.
let browsing = 0;
async function browse(folder) {
  const request = ++browsing;
  const list = $("browser").querySelector("ul");
  const add = (label, detail, onclick) => {
    const button = document.createElement("button");
    const info = document.createElement("span");
    button.type = "button";
    button.append(label, info);
    info.textContent = detail;
    button.onclick = onclick;
    const item = document.createElement("li");
    item.append(button);
    list.append(item);
  };
  let entries;
  try {
    entries = await connection.list(folder);
  } catch (error) {
    console.error(error);
    if (request !== browsing) return;
    return note("Couldn't list the files. Try again.");
  }
  if (request !== browsing) return;
  entries.sort((a, b) => b.dir - a.dir || a.name.localeCompare(b.name));
  $("folder").textContent = `work${folder}`;
  list.replaceChildren();
  if (folder) add("Back", "", () => browse(folder.slice(0, folder.lastIndexOf("/"))));
  for (const entry of entries) {
    const path = `${folder}/${entry.name}`;
    if (entry.dir) add(`${entry.name}/`, "", () => browse(path));
    else add(entry.name, size(entry.size), () => download(path, entry));
  }
  if (!entries.length) {
    const empty = document.createElement("li");
    empty.textContent = "Nothing here yet.";
    list.append(empty);
  }
  if (!$("browser").open) $("browser").showModal();
}
$("files").onclick = () => browse("");
$("browser").onclose = () => {
  browsing++;
  term.focus();
};

async function download(path, entry) {
  $("browser").close();
  const chunks = [];
  let received = 0;
  try {
    await connection.download(path, async (chunk) => {
      chunks.push(chunk);
      received += chunk.length;
      activity = `downloading ${entry.name}, ${Math.floor((received / entry.size) * 100)}%`;
      showInfo();
    });
    const link = document.createElement("a");
    link.href = URL.createObjectURL(new Blob(chunks));
    link.download = entry.name;
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 60000);
    note(`${entry.name} downloaded`);
  } catch (error) {
    console.error(error);
    note(`${entry.name} didn't download. Try again.`);
  }
}

run();
