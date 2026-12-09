const $ = (id) => document.getElementById(id);

function escapeHtml(s) {
  return s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
}

function splitHex(hex) {
  return hex.match(/../g) || [];
}

function toHex(n) {
  return n.toString(16).padStart(2, "0");
}

function printable(byte) {
  const n = parseInt(byte, 16);
  return n >= 32 && n < 127 ? String.fromCharCode(n) : "·";
}

function bytesHtml(hex, classFor = () => "") {
  const cells = splitHex(hex).map((b, i) => {
    const ch = escapeHtml(printable(b));
    return `<span class="byte ${classFor(i, b)}" title="'${ch}' = ${parseInt(b, 16)}">${b}</span>`;
  });
  return `<div class="bytes">${cells.join("")}</div>`;
}

function textHtml(hex, markWhere = () => false) {
  return splitHex(hex)
    .map((b, i) => (markWhere(i, b) ? `<mark>${escapeHtml(printable(b))}</mark>` : escapeHtml(printable(b))))
    .join("");
}

function row(label, content) {
  const nice = label.replace(/\u2295/g, '<span class="xor">\u2295</span>');
  return `<div class="row"><div class="label">${nice}</div><div>${content}</div></div>`;
}

function check(ok, name) {
  return ok ? `<span class="ok">✓ matches ${name}</span>` : `<span class="fail">✗ mismatch</span>`;
}

function cellsHtml(id, count, classFor = () => "empty", values = null) {
  let html = "";
  for (let i = 0; i < count; i++) {
    const value = values ? values[i] : "\u00a0\u00a0";
    html += `<span class="byte ${classFor(i)}" id="${id}-${i}">${value}</span>`;
  }
  return `<div class="bytes">${html}</div>`;
}

function setCell(id, i, value, cls = "") {
  const cell = $(`${id}-${i}`);
  if (!cell) return;
  if (value !== null) cell.textContent = value;
  cell.className = `byte ${cls}`;
}

class Player {
  constructor(onState = () => {}) {
    this.steps = [];
    this.index = 0;
    this.timer = null;
    this.onState = onState;
  }

  get playing() {
    return this.timer !== null;
  }

  get done() {
    return this.index >= this.steps.length;
  }

  load(steps) {
    this.pause();
    this.steps = steps;
    this.index = 0;
    this.onState(this);
  }

  tick() {
    if (this.done) return this.pause();
    const [run, delay] = this.steps[this.index++];
    run();
    this.timer = setTimeout(() => this.tick(), delay);
  }

  play() {
    if (this.playing || this.done) return;
    this.timer = 0;
    this.onState(this);
    this.tick();
  }

  pause() {
    clearTimeout(this.timer);
    this.timer = null;
    this.onState(this);
  }

  step() {
    this.pause();
    if (!this.done) this.steps[this.index++][0]();
    this.onState(this);
  }

  finish() {
    this.pause();
    while (!this.done) this.steps[this.index++][0]();
    this.onState(this);
  }
}

function showDialog(text) {
  $("dialog-text").textContent = text;
  $("dialog").classList.remove("hidden");
}

document.querySelectorAll("[data-close-dialog]").forEach((b) =>
  b.addEventListener("click", () => $("dialog").classList.add("hidden"))
);

async function post(url, body) {
  const response = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  const data = await response.json();
  if (!response.ok) {
    showDialog(data.error || "Something went wrong");
    throw new Error(data.error);
  }
  return data;
}

function onClick(id, handler) {
  $(id).addEventListener("click", () => handler().catch(() => {}));
}

function switchTab(name) {
  document.querySelectorAll("[role=tab]").forEach((li) => {
    li.setAttribute("aria-selected", li.querySelector("a").dataset.tab === name ? "true" : "false");
  });
  document.querySelectorAll(".tab-panel").forEach((p) => p.classList.toggle("hidden", p.id !== `tab-${name}`));
}

document.querySelectorAll("[role=tab] a").forEach((a) =>
  a.addEventListener("click", (e) => {
    e.preventDefault();
    switchTab(a.dataset.tab);
  })
);

document.querySelectorAll("[data-random]").forEach((button) =>
  button.addEventListener("click", () =>
    post("/api/random", { size: Number(button.dataset.size) })
      .then((data) => ($(button.dataset.random).value = data.value))
      .catch(() => {})
  )
);

document.querySelectorAll("[data-window]").forEach((button) =>
  button.addEventListener("click", () => {
    if (window.pywebview && window.pywebview.api) window.pywebview.api[button.dataset.window]();
  })
);

window.addEventListener("pywebviewready", () => document.body.classList.add("app"));


const aes = { steps: [], index: 0, timer: null, ciphertext: "", matches: false };

function gridHtml(hex, compareTo) {
  const bytes = splitHex(hex);
  const before = compareTo ? splitHex(compareTo) : null;
  let cells = "";
  for (let r = 0; r < 4; r++) {
    for (let c = 0; c < 4; c++) {
      const i = r + 4 * c;
      const changed = before && before[i] !== bytes[i] ? "changed" : "";
      cells += `<span class="byte ${changed}">${bytes[i]}</span>`;
    }
  }
  return cells;
}

function showAesStep() {
  const step = aes.steps[aes.index];
  const previous = aes.steps[Math.max(0, aes.index - 1)];
  $("aes-step-title").textContent = step.name === "Input" ? "Input" : `Round ${step.round} · ${step.name}`;
  $("aes-before").innerHTML = gridHtml(previous.state);
  $("aes-after").innerHTML = gridHtml(step.state, aes.index > 0 ? previous.state : null);
  $("aes-key-box").classList.toggle("hidden", !step.key);
  if (step.key) $("aes-roundkey").innerHTML = gridHtml(step.key);
  $("aes-counter").textContent = `${aes.index + 1} / ${aes.steps.length}`;
  $("aes-progress").style.width = `${((aes.index + 1) / aes.steps.length) * 100}%`;
  const last = aes.index === aes.steps.length - 1;
  $("aes-final").innerHTML = last ? `<span class="text">${aes.ciphertext}</span> ${check(aes.matches, "encrypt_block")}` : "";
}

function stopAes() {
  clearInterval(aes.timer);
  aes.timer = null;
  $("aes-play").textContent = "Play";
}

function moveAes(to) {
  aes.index = Math.min(Math.max(to, 0), aes.steps.length - 1);
  showAesStep();
}

async function runAes(blockHex) {
  stopAes();
  const body = { key: $("aes-key").value };
  if (blockHex) body.block_hex = blockHex;
  else body.block = $("aes-block").value;
  const data = await post("/api/aes", body);
  Object.assign(aes, { steps: data.steps, index: 0, ciphertext: data.ciphertext, matches: data.matches });
  $("aes-out").classList.remove("hidden");
  showAesStep();
}

onClick("aes-run", () => runAes());
$("aes-first").addEventListener("click", () => { stopAes(); moveAes(0); });
$("aes-prev").addEventListener("click", () => { stopAes(); moveAes(aes.index - 1); });
$("aes-next").addEventListener("click", () => { stopAes(); moveAes(aes.index + 1); });
$("aes-last").addEventListener("click", () => { stopAes(); moveAes(aes.steps.length - 1); });
$("aes-play").addEventListener("click", () => {
  if (aes.timer) return stopAes();
  if (aes.index === aes.steps.length - 1) moveAes(0);
  $("aes-play").textContent = "Pause";
  aes.timer = setInterval(() => {
    if (aes.index >= aes.steps.length - 1) return stopAes();
    moveAes(aes.index + 1);
  }, 700);
});


let lastCbc = null;
let cbcData = null;
let cbcCurrent = 0;

const cbcPlayer = new Player((p) => {
  if (!$("cbc-play")) return;
  $("cbc-play").textContent = p.playing ? "Pause" : "Play";
  $("cbc-play").disabled = p.done;
  $("cbc-step").disabled = p.done;
  $("cbc-end").disabled = p.done;
});

function cbcSteps(data, oldCipher) {
  const messageLength = data.plaintext.length / 2;
  const padded = splitHex(data.padded);
  const cipher = splitHex(data.ciphertext);
  const steps = [];

  data.blocks.forEach((b, n) => {
    const plain = splitHex(b.plain);
    const previous = splitHex(b.previous);
    const mixed = splitHex(b.mixed);
    const out = splitHex(b.cipher);
    const padStart = messageLength - n * 16;
    const prevClass = n === 0 ? "" : "good";
    const plainClass = (i) => (i >= padStart ? "pad" : "");

    steps.push([() => {
      cbcCurrent = n;
      $("cbc-title").textContent = `Block ${n + 1} / ${data.blocks.length}`;
      $("cbc-prev-label").textContent = n === 0 ? "IV" : `C${n}`;
      $("cbc-plain-label").textContent = `P${n + 1}`;
      $("cbc-out-label").textContent = `C${n + 1}`;
      padded.forEach((_, i) => {
        const base = i >= messageLength ? "pad" : "";
        const state = i >= n * 16 && i < n * 16 + 16 ? "current" : i < n * 16 ? "used" : "";
        setCell("cp", i, null, `${base} ${state}`);
      });
      for (let i = 0; i < 16; i++) {
        setCell("cprev", i, previous[i], `${prevClass} new`);
        setCell("cplain", i, plain[i], `${plainClass(i)} new`);
        setCell("cmix", i, "\u00a0\u00a0", "empty");
        setCell("cout", i, "\u00a0\u00a0", "empty");
      }
      $("cbc-aes").classList.remove("active");
      $("cbc-aes-fill").style.width = "0";
    }, 600]);

    for (let i = 0; i < 16; i++) {
      steps.push([() => {
        if (i > 0) {
          setCell("cprev", i - 1, null, prevClass);
          setCell("cplain", i - 1, null, plainClass(i - 1));
        }
        setCell("cprev", i, null, "hl");
        setCell("cplain", i, null, "hl");
        setCell("cmix", i, mixed[i], "new");
      }, 70]);
    }

    steps.push([() => {
      setCell("cprev", 15, null, prevClass);
      setCell("cplain", 15, null, plainClass(15));
      $("cbc-aes").classList.add("active");
      $("cbc-aes-fill").style.width = "100%";
    }, 800]);

    steps.push([() => {
      $("cbc-aes").classList.remove("active");
      $("cbc-aes-fill").style.width = "0";
      for (let i = 0; i < 16; i++) setCell("cout", i, out[i], "good new");
    }, 600]);

    steps.push([() => {
      for (let i = 0; i < 16; i++) {
        const k = n * 16 + i;
        const changed = oldCipher && oldCipher[k] !== cipher[k];
        setCell("cfinal", k, cipher[k], `${changed ? "changed" : ""} new`);
      }
    }, 700]);
  });

  steps.push([() => {
    $("cbc-title").textContent = "Done";
    padded.forEach((_, i) => setCell("cp", i, null, `${i >= messageLength ? "pad" : ""} used`));
    $("cbc-result").classList.remove("hidden");
  }, 0]);

  return steps;
}

async function runCbc() {
  const key = $("cbc-key").value;
  const iv = $("cbc-iv").value;
  const data = await post("/api/cbc", { key, iv, message: $("cbc-message").value });

  const oldCipher = lastCbc && lastCbc.key === key && lastCbc.iv === iv ? splitHex(lastCbc.ciphertext) : null;
  lastCbc = { key, iv, ciphertext: data.ciphertext };
  cbcData = { key, blocks: data.blocks };
  const messageLength = data.plaintext.length / 2;
  const padded = splitHex(data.padded);

  $("cbc-out").innerHTML = `
    <fieldset><legend>Padded</legend>
      ${cellsHtml("cp", padded.length, (i) => (i >= messageLength ? "pad" : ""), padded)}
    </fieldset>
    <fieldset><legend id="cbc-title">Block 1</legend>
      ${row(`<span id="cbc-prev-label">IV</span>`, cellsHtml("cprev", 16))}
      ${row(`<span id="cbc-plain-label">P1</span>`, cellsHtml("cplain", 16))}
      ${row("⊕", cellsHtml("cmix", 16))}
      ${row("", `<div class="aes-box" id="cbc-aes"><span>AES</span><div class="aes-fill" id="cbc-aes-fill"></div></div>`)}
      ${row(`<span class="op" id="cbc-out-label">C1</span>`, cellsHtml("cout", 16))}
    </fieldset>
    <div class="stepper">
      <button id="cbc-play">Play</button>
      <button id="cbc-step">Step</button>
      <button id="cbc-end">&gt;|</button>
      <button id="cbc-inside">AES ▸</button>
    </div>
    <fieldset><legend>Ciphertext</legend>
      ${row("IV", bytesHtml(data.iv))}
      ${row("C", cellsHtml("cfinal", data.ciphertext.length / 2))}
      <div id="cbc-result" class="hidden">
        ${row("Decrypted", `<span class="text">${escapeHtml(data.decrypted)}</span>`)}
        ${row("", check(data.matches, "cbc_encrypt"))}
      </div>
    </fieldset>`;

  $("cbc-play").addEventListener("click", () => (cbcPlayer.playing ? cbcPlayer.pause() : cbcPlayer.play()));
  $("cbc-step").addEventListener("click", () => cbcPlayer.step());
  $("cbc-end").addEventListener("click", () => cbcPlayer.finish());
  $("cbc-inside").addEventListener("click", () => {
    cbcPlayer.pause();
    $("aes-key").value = cbcData.key;
    $("aes-block").value = "";
    switchTab("aes");
    runAes(cbcData.blocks[cbcCurrent].mixed).catch(() => {});
  });

  cbcPlayer.load(cbcSteps(data, oldCipher));
  cbcPlayer.play();
}

onClick("cbc-run", runCbc);


async function runGcm() {
  const data = await post("/api/gcm", {
    key: $("gcm-key").value,
    iv: $("gcm-iv").value,
    message: $("gcm-message").value,
    aad: $("gcm-aad").value,
  });
  const counterPart = (i) => (i >= 12 ? "pad" : "");

  let html = `<fieldset><legend>Setup</legend>
    ${row("H", bytesHtml(data.h))}
    ${row("J0", bytesHtml(data.j0, counterPart))}
  </fieldset><fieldset><legend>CTR</legend><div class="blocks">`;

  data.chunks.forEach((c, n) => {
    html += `<div class="card">
      <div class="card-head"><b>Block ${n + 1}</b></div>
      ${row("Ctr", bytesHtml(c.counter, counterPart))}
      ${row("KS", bytesHtml(c.keystream))}
      ${row("P", bytesHtml(c.plain))}
      ${row(`<span class="op">C</span>`, bytesHtml(c.cipher))}
    </div>`;
  });

  html += `</div></fieldset><fieldset><legend>GHASH</legend>`;
  data.ghash.forEach((g) => {
    html += row(g.label === "Ciphertext" ? "CT" : g.label === "Lengths" ? "Len" : g.label, bytesHtml(g.block));
    html += row("Y", bytesHtml(g.y, () => "changed"));
  });

  html += `</fieldset><fieldset><legend>Tag</legend>
    ${row("AES(J0)", bytesHtml(data.mask))}
    ${row(`<span class="op">⊕</span> Y`, bytesHtml(data.ghash[data.ghash.length - 1].y))}
    ${row(`<span class="op">Tag</span>`, bytesHtml(data.tag, () => "good"))}
  </fieldset><fieldset><legend>Output</legend>
    ${row("Sent", bytesHtml(data.ciphertext + data.tag, (i) => (i >= data.ciphertext.length / 2 ? "good" : "")))}
    ${row("Decrypted", `<span class="text">${escapeHtml(data.decrypted)}</span>`)}
    ${row("", check(data.matches, "gcm_encrypt"))}
  </fieldset>`;

  $("gcm-out").innerHTML = html;
}

onClick("gcm-run", runGcm);


const tamperPlayer = new Player();

function messageWindow(title, kind, message) {
  const icon = kind === "error" ? `<div class="icon-error">&times;</div>` : `<div class="icon-info">i</div>`;
  return `<div class="window mini-error new-window">
    <div class="title-bar"><div class="title-bar-text">${escapeHtml(title)}</div></div>
    <div class="window-body"><div class="inline-error">${icon}<b>${escapeHtml(message)}</b></div></div>
  </div>`;
}

async function runTamper() {
  const data = await post("/api/tamper", {
    message: $("tamper-message").value,
    position: Number($("tamper-position").value),
    new_char: $("tamper-char").value,
  });

  const position = data.position;
  const cbcSent = splitHex(data.cbc_sent);
  const cbcTampered = splitHex(data.cbc_tampered);
  const gcmSent = splitHex(data.gcm_sent);
  const gcmTampered = splitHex(data.gcm_tampered);
  const tagStart = gcmSent.length - 16;
  const original = splitHex(data.original);
  const result = splitHex(data.cbc_result);
  const received = splitHex(data.received_tag);
  const expected = splitHex(data.expected_tag);
  const tagClass = (i) => (i >= tagStart ? "good" : "");

  $("tamper-out").innerHTML = `
    <fieldset><legend>Intercepted</legend>
      ${row("CBC", cellsHtml("tc", cbcSent.length, () => "", cbcSent))}
      ${row("GCM", cellsHtml("tg", gcmSent.length, tagClass, gcmSent))}
    </fieldset>
    <div class="versus">
      <fieldset><legend>CBC decrypt</legend>
        <div class="big-text" id="t-cbc-text">&nbsp;</div>
        <div id="t-cbc-verdict"></div>
      </fieldset>
      <fieldset><legend>GCM decrypt</legend>
        ${row("Received", cellsHtml("tr", 16))}
        ${row("Expected", cellsHtml("te", 16))}
        <div id="t-gcm-verdict"></div>
      </fieldset>
    </div>`;

  const steps = [[() => {}, 700]];

  steps.push([() => {
    setCell("tc", position, cbcTampered[position], "bad new");
    setCell("tg", position, gcmTampered[position], "bad new");
  }, 1000]);

  let typed = "";
  result.forEach((b, i) => {
    steps.push([() => {
      const ch = escapeHtml(printable(b));
      typed += b !== original[i] ? `<mark>${ch}</mark>` : ch;
      $("t-cbc-text").innerHTML = typed;
    }, 45]);
  });

  steps.push([() => {
       $("t-cbc-verdict").innerHTML = `<span class="ok">Decryption successful</span>`;
  }, 900]);

  received.forEach((b, i) => {
    steps.push([() => setCell("tr", i, b, "good new"), 25]);
  });
  expected.forEach((b, i) => {
    steps.push([() => setCell("te", i, b, "new"), 45]);
  });

  const mismatch = expected.findIndex((b, i) => b !== received[i]);
  const compareUpTo = mismatch === -1 ? 16 : mismatch + 1;
  for (let i = 0; i < compareUpTo; i++) {
    steps.push([() => {
      const same = expected[i] === received[i];
      setCell("tr", i, null, same ? "good" : "bad");
      setCell("te", i, null, same ? "good" : "bad");
    }, 250]);
  }

  steps.push([() => {
    $("t-gcm-verdict").innerHTML = data.gcm_error
           ? `<span class="fail">${escapeHtml(data.gcm_error)}</span>`
      : `<span class="ok">accepted</span>`;
  }, 0]);

  tamperPlayer.load(steps);
  tamperPlayer.play();
}

onClick("tamper-run", runTamper);


const noncePlayer = new Player();

async function runNonce() {
  const data = await post("/api/nonce", { first: $("nonce-first").value, second: $("nonce-second").value });
  const c1 = splitHex(data.c1);
  const c2 = splitHex(data.c2);
  const leaked = splitHex(data.leaked);
  const known = splitHex(data.first);
  const recovered = splitHex(data.recovered);
  const n = c1.length;

  $("nonce-out").innerHTML = `
    <fieldset><legend>Same key, same IV</legend>
      ${row("C1", cellsHtml("nc1", n, () => "", c1))}
      ${row("C2", cellsHtml("nc2", n, () => "", c2))}
      ${row("C1 ⊕ C2", cellsHtml("nx", n))}
      ${row("⊕ P1", cellsHtml("np1", n))}
      ${row(`<span class="op">P2</span>`, cellsHtml("np2", n))}
    </fieldset>
    <fieldset><legend>Recovered</legend><div class="big-text" id="n-text">&nbsp;</div></fieldset>`;

  const steps = [[() => {}, 600]];

  for (let i = 0; i < n; i++) {
    steps.push([() => {
      if (i > 0) {
        setCell("nc1", i - 1, null, "");
        setCell("nc2", i - 1, null, "");
      }
      setCell("nc1", i, null, "hl");
      setCell("nc2", i, null, "hl");
      setCell("nx", i, leaked[i], "new");
    }, 45]);
  }

  steps.push([() => {
    setCell("nc1", n - 1, null, "");
    setCell("nc2", n - 1, null, "");
    for (let i = 0; i < n; i++) setCell("np1", i, known[i], "pad new");
  }, 900]);

  let text = "";
  for (let i = 0; i < n; i++) {
    steps.push([() => {
      if (i > 0) {
        setCell("nx", i - 1, null, "");
        setCell("np1", i - 1, null, "pad");
      }
      setCell("nx", i, null, "hl");
      setCell("np1", i, null, "hl");
      setCell("np2", i, recovered[i], "good new");
      text += escapeHtml(printable(recovered[i]));
      $("n-text").innerHTML = text;
    }, 70]);
  }

  steps.push([() => {
    setCell("nx", n - 1, null, "");
    setCell("np1", n - 1, null, "pad");
  }, 0]);

  noncePlayer.load(steps);
  noncePlayer.play();
}

onClick("nonce-run", runNonce);


let oracleTimer = null;

async function runOracle() {
  clearInterval(oracleTimer);
  $("oracle-run").disabled = true;
  let data;
  try {
    data = await post("/api/oracle", { secret: $("oracle-secret").value });
  } finally {
    $("oracle-run").disabled = false;
  }

  const total = (data.ciphertext.length / 32 - 1) * 16;
  const cells = Array.from({ length: total }, (_, i) => `<span class="byte empty" id="o-${i}">??</span>`).join("");

  $("oracle-out").innerHTML = `
    <fieldset><legend>Intercepted</legend>${bytesHtml(data.ciphertext)}</fieldset>
    <div class="oracle-stats">
      <span>Questions: <b id="o-questions">0</b></span>
      <span>Recovered: <b id="o-count">0</b> / ${total}</span>
    </div>
    <div class="progress-indicator segmented"><span id="o-progress" class="progress-indicator-bar" style="width:0"></span></div>
    <fieldset><legend>Recovered</legend>
      <div class="bytes">${cells}</div>
      <div class="big-text" id="o-text">&nbsp;</div>
    </fieldset>`;

  const recovered = new Array(total).fill(null);
  const asText = (bytes) => bytes.map((b) => (b === null ? "_" : escapeHtml(printable(toHex(b))))).join("");
  let n = 0;

  oracleTimer = setInterval(() => {
    const f = data.found[n];
    recovered[f.index] = f.byte;
    const cell = $(`o-${f.index}`);
    cell.textContent = toHex(f.byte);
    cell.className = "byte good new";
    $("o-questions").textContent = f.questions.toLocaleString();
    $("o-count").textContent = n + 1;
    $("o-progress").style.width = `${((n + 1) / data.found.length) * 100}%`;
    $("o-text").innerHTML = asText(recovered);

    n++;
    if (n === data.found.length) {
      clearInterval(oracleTimer);
      const padding = recovered[recovered.length - 1];
      $("o-text").innerHTML = asText(recovered.slice(0, recovered.length - padding));
    }
  }, Math.max(15, Math.floor(6000 / data.found.length)));
}

onClick("oracle-run", runOracle);