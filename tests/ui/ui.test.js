const { JSDOM } = require("jsdom");
const BASE = "http://localhost:8765";
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const results = []; const ok = (name, cond) => { results.push([cond ? "OK  " : "FALHA", name]); };

async function session(email) {
  const dom = await JSDOM.fromURL(BASE + "/panel/ui", { runScripts: "dangerously", resources: "usable", pretendToBeVisual: true,
    beforeParse(w) { w.fetch = (u, o) => fetch(new URL(u, BASE), o); w.URL.createObjectURL = () => "blob:x"; } });
  const w = dom.window, d = w.document;
  await sleep(500);
  const $ = (s, r = d) => r.querySelector(s);
  const $$ = (s, r = d) => [...r.querySelectorAll(s)];
  const byText = (s, t, r = d) => $$(s, r).find((e) => e.textContent.trim().startsWith(t));
  const type = (el, v) => { el.value = v; el.dispatchEvent(new w.Event("input", { bubbles: true })); };
  // login
  type($("input[type=email]"), email); type($("input[type=password]"), "correct-horse-battery");
  $("form.login").dispatchEvent(new w.Event("submit", { bubbles: true, cancelable: true }));
  await sleep(700);
  return { w, d, $, $$, byText, type, sleep };
}

(async () => {
  // --- operador propõe ---
  const op = await session("operator@vpaykyc.ao");
  ok("login mostra a barra com o nome", op.d.body.textContent.includes("Olga Operadora"));
  ok("operador não vê Auditoria nem Equipa", !op.byText(".topbar nav button", "Auditoria") && !op.byText(".topbar nav button", "Equipa"));
  const rows = op.$$(".row");
  ok("lista mostra 3 casos em revisão", rows.length === 3 && rows[0].textContent.includes("Revisão necessária"));
  ok("referência maliciosa aparece como texto", rows[0].textContent.includes("<img src=x onerror") && !op.$(".row img, .row script"));
  rows[0].click(); await op.sleep(700);
  const dos = op.$("#dossier");
  ok("dossiê com conferência de dados", dos.textContent.includes("Utilizador Teste Um") && dos.textContent.includes("000000001LA001"));
  ok("conferência mostra Coincide e fonte fictícia", dos.textContent.includes("Coincide") && dos.textContent.includes("dados fictícios de teste"));
  ok("alerta da decisão automática traduzido", dos.textContent.includes("A comparação facial ficou abaixo do limiar."));
  ok("aviso de ambiente de teste", dos.textContent.includes("Ambiente de teste"));
  const showBtns = op.$$("button", dos).filter((b) => b.textContent === "Mostrar");
  ok("3 imagens com botão Mostrar", showBtns.length === 3);
  showBtns[0].click(); await op.sleep(500);
  ok("imagem carregada a pedido", !!op.$("#dossier .img-row img"));
  // propor aprovação
  results.forEach((r) => console.log(r.join("  ")));
  const form = op.$("#dossier form");
  op.type(op.$("textarea", form), "Rosto coincide ao ver as imagens lado a lado.");
  form.dispatchEvent(new op.w.Event("submit", { bubbles: true, cancelable: true })); await op.sleep(900);
  ok("proposta aparece pendente", op.$("#dossier .pending") && op.$("#dossier .pending").textContent.includes("proposto por Olga Operadora"));
  ok("operador vê aviso de quatro olhos", op.$("#dossier").textContent.includes("quatro olhos"));
  ok("operador não tem botão Confirmar", !op.byText("#dossier button", "Confirmar decisão"));
  ok("contador de revisões na barra", !!op.$(".count"));
  ok("cada acção do histórico aparece", op.$("#dossier").textContent.includes("Decisão proposta") && op.$("#dossier").textContent.includes("Imagem consultada"));

  // --- supervisor confirma ---
  const sup = await session("supervisor@vpaykyc.ao");
  sup.byText(".topbar nav button", "Revisões pendentes").click(); await sup.sleep(600);
  ok("fila de revisões lista a proposta", sup.$(".page table") && sup.$(".page").textContent.includes("Olga Operadora"));
  sup.$(".page table .btn").click(); await sup.sleep(900);
  const confirm = sup.byText("#dossier button", "Confirmar decisão");
  ok("supervisor vê Confirmar decisão", !!confirm);
  confirm.click(); await sup.sleep(1000);
  ok("caso passa a Verificado após confirmar", sup.$("#dossier").textContent.includes("Verificado") && sup.$("#dossier").textContent.includes("revisão humana"));
  ok("histórico mostra quem confirmou", sup.$("#dossier").textContent.includes("Decisão confirmada") && sup.$("#dossier").textContent.includes("Sérgio Supervisor"));

  // --- auditor ---
  const au = await session("auditor@vpaykyc.ao");
  au.byText(".topbar nav button", "Auditoria").click(); await au.sleep(800);
  ok("auditor vê registos de auditoria", au.$$(".page table tbody tr").length > 5);
  au.byText(".page button", "Verificar integridade").click(); await au.sleep(600);
  ok("integridade da cadeia confirmada", au.$(".page").textContent.includes("Cadeia íntegra"));
  au.byText(".topbar nav button", "Casos").click(); await au.sleep(700);
  au.$$(".row")[1].click(); await au.sleep(800);
  ok("auditor não vê botões Mostrar", !au.byText("#dossier button", "Mostrar") && au.$("#dossier").textContent.includes("O perfil de auditor não vê imagens"));

  // --- admin: equipa ---
  const ad = await session("admin@vpaykyc.ao");
  ad.byText(".topbar nav button", "Equipa").click(); await ad.sleep(700);
  ok("admin vê a equipa (4 pessoas)", ad.$$(".page table tbody tr").length === 4);

  // --- XSS: nomes com HTML não são interpretados ---
  ok("nenhum script injectado foi executado", op.w.__xss === undefined && !op.d.querySelector("img[onerror]") && !op.d.querySelector("#app script"));

  results.forEach((r) => console.log(r.join("  ")));
  const bad = results.filter((r) => r[0] === "FALHA").length;
  console.log(bad ? `\n${bad} falhas` : `\nTodas as ${results.length} verificações passaram`);
  process.exit(bad ? 1 : 0);
})().catch((e) => { console.error("ERRO", e); process.exit(2); });
