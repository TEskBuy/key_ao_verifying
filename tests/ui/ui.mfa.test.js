const { JSDOM } = require("jsdom");
const crypto = require("crypto");
const BASE = "http://localhost:8765";
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const results = []; const ok = (n, c) => results.push([c ? "OK  " : "FALHA", n]);

function b32(s) { const A = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"; let bits = ""; for (const c of s.replace(/=+$/, "")) bits += A.indexOf(c).toString(2).padStart(5, "0");
  const out = []; for (let i = 0; i + 8 <= bits.length; i += 8) out.push(parseInt(bits.slice(i, i + 8), 2)); return Buffer.from(out); }
function totp(secret, step) { const buf = Buffer.alloc(8); buf.writeBigUInt64BE(BigInt(step));
  const h = crypto.createHmac("sha1", b32(secret)).update(buf).digest(); const o = h[19] & 15;
  return String((h.readUInt32BE(o) & 0x7fffffff) % 1e6).padStart(6, "0"); }
const nowStep = () => Math.floor(Date.now() / 30000);

async function open() {
  const dom = await JSDOM.fromURL(BASE + "/panel/ui", { runScripts: "dangerously", resources: "usable", pretendToBeVisual: true,
    beforeParse(w) { w.fetch = (u, o) => fetch(new URL(u, BASE), o); } });
  await sleep(400);
  const w = dom.window, d = w.document;
  const $ = (s, r = d) => r.querySelector(s), $$ = (s, r = d) => [...r.querySelectorAll(s)];
  const byText = (s, t, r = d) => $$(s, r).find((e) => e.textContent.trim().startsWith(t));
  const submit = (f) => f.dispatchEvent(new w.Event("submit", { bubbles: true, cancelable: true }));
  return { w, d, $, $$, byText, submit };
}
async function passwordLogin(p, email) {
  p.$("input[type=email]").value = email; p.$("input[type=password]").value = "correct-horse-battery";
  p.submit(p.$("form.login")); await sleep(700);
}

(async () => {
  const p = await open();
  await passwordLogin(p, "operator@vpaykyc.ao");
  const tabs = p.$$(".topbar nav button").map((b) => b.textContent);
  ok("com 2FA obrigatório só aparece o separador Conta", tabs.length === 1 && tabs[0] === "Conta");
  ok("explica porque tem de activar", p.d.body.textContent.includes("exige verificação em dois passos"));
  p.byText("button", "Activar verificação em dois passos").click(); await sleep(600);
  const secret = p.$(".secret").textContent.trim();
  ok("mostra a chave para a app de autenticação", /^[A-Z2-7]{32}$/.test(secret));
  const code = p.$("input[aria-label='Código de 6 dígitos']");
  code.value = "000000"; p.byText("button", "Confirmar e activar").click(); await sleep(500);
  ok("código errado é recusado com mensagem", p.$("#status").textContent.includes("Código incorrecto"));
  code.value = totp(secret, nowStep()); p.byText("button", "Confirmar e activar").click(); await sleep(700);
  const rec = p.$$(".codes li").map((l) => l.textContent);
  ok("mostra 8 códigos de recuperação", rec.length === 8 && /^[0-9a-f]{4}-[0-9a-f]{4}$/.test(rec[0]));
  p.byText("button", "Já guardei os códigos").click(); await sleep(900);
  ok("depois de activar já vê os casos", p.$$(".row").length >= 1 && p.$$(".topbar nav button").length >= 3);

  // novo login: dois passos
  const q = await open();
  await passwordLogin(q, "operator@vpaykyc.ao");
  ok("password certa pede o segundo passo (sem sessão ainda)", q.d.body.textContent.includes("Verificação em dois passos") && !q.$(".topbar"));
  q.$("input[autocomplete=one-time-code]").value = "111111"; q.submit(q.$("form.login")); await sleep(600);
  ok("código errado não abre sessão", !q.$(".topbar") && q.$("#status").textContent.length > 0);
  q.$("input[autocomplete=one-time-code]").value = totp(secret, nowStep() + 1); q.submit(q.$("form.login")); await sleep(900);
  ok("código certo abre sessão e mostra casos", !!q.$(".topbar") && q.$$(".row").length >= 1);

  // recuperação
  const r = await open();
  await passwordLogin(r, "operator@vpaykyc.ao");
  r.$("input[autocomplete=one-time-code]").value = rec[0]; r.submit(r.$("form.login")); await sleep(900);
  ok("código de recuperação abre sessão", !!r.$(".topbar"));

  // administrador repõe o 2FA
  const a = await open();
  await passwordLogin(a, "admin@vpaykyc.ao");
  a.byText("button", "Activar verificação em dois passos").click(); await sleep(500);
  const asecret = a.$(".secret").textContent.trim();
  a.$("input[aria-label='Código de 6 dígitos']").value = totp(asecret, nowStep()); a.byText("button", "Confirmar e activar").click(); await sleep(600);
  a.byText("button", "Já guardei os códigos").click(); await sleep(800);
  a.byText(".topbar nav button", "Equipa").click(); await sleep(700);
  const resetBtns = a.$$("button").filter((b) => b.textContent === "Repor dois passos");
  ok("admin vê 'Repor dois passos' só de quem o tem activo", resetBtns.length === 1);
  resetBtns[0].click(); await sleep(700);
  ok("depois de repor já não há botão", !a.byText("button", "Repor dois passos"));

  results.forEach((x) => console.log(x.join("  ")));
  const bad = results.filter((x) => x[0] === "FALHA").length;
  console.log(bad ? `\n${bad} falhas` : `\nTodas as ${results.length} verificações de 2FA passaram`);
  process.exit(bad ? 1 : 0);
})().catch((e) => { console.error("ERRO", e); process.exit(2); });
