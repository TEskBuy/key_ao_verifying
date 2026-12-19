"use strict";
/* Painel VPay KYC. Todo o texto vindo da API entra no DOM por textContent (nunca innerHTML).
   O token de sessão fica só em memória: recarregar a página termina a sessão. */

const STATES = {
  CREATED: ["Criada", "idle"], DOCUMENTS: ["Captura de documentos", "progress"], BIOMETRICS: ["Biometria", "progress"],
  IN_VERIFICATION: ["Em verificação", "progress"], VERIFIED: ["Verificado", "ok"], REJECTED: ["Rejeitado", "bad"],
  REVIEW_REQUIRED: ["Revisão necessária", "warn"],
};
const ROLES = { operator: "Operador", supervisor: "Supervisor", auditor: "Auditor", admin: "Administrador" };
const REASONS = {
  FACE_SCORE_LOW: "A comparação facial ficou abaixo do limiar.", LIVENESS_FAILED: "A prova de vida falhou.",
  FACE_NOT_DETECTED: "Rosto não detectado.", MULTIPLE_FACES: "Mais de um rosto na selfie.",
  OCR_LOW_CONFIDENCE: "Leitura do documento pouco fiável.", OCR_MISSING: "Não foi possível ler o documento.",
  OCR_UNAVAILABLE: "Serviço de leitura (OCR) indisponível.", DOCUMENT_NUMBER_INVALID: "Número do BI com formato inválido.",
  DOCUMENT_EXPIRED: "Documento caducado.", REGISTRY_UNAVAILABLE: "Consulta ao registo indisponível.",
  REGISTRY_ERROR: "Erro técnico na consulta ao registo.", REGISTRY_NOT_FOUND: "Registo não encontrado na fonte.",
  REGISTRY_MISMATCH: "Dados do documento divergem do registo.", FACE_UNAVAILABLE: "Serviço facial indisponível.",
  LIVENESS_UNAVAILABLE: "Serviço de prova de vida indisponível.", FACE_ERROR: "Erro técnico na comparação facial.",
  LIVENESS_ERROR: "Erro técnico na prova de vida.", PIPELINE_ERROR: "Erro técnico no processamento.",
  MANUAL_REJECTED: "Rejeitado por revisão humana.",
};
const ACTIONS = {
  verification_created: "Verificação criada", state_changed: "Estado alterado", document_uploaded: "Documento enviado",
  document_rejected_quality: "Imagem recusada por qualidade", ocr_completed: "Leitura do documento concluída",
  ocr_failed: "Leitura do documento falhou", data_confirmed: "Utilizador confirmou os dados", face_uploaded: "Captura facial enviada",
  liveness_challenge_issued: "Desafio de prova de vida emitido", face_compared: "Comparação facial feita",
  case_viewed: "Dossiê consultado", asset_viewed: "Imagem consultada", review_proposed: "Decisão proposta",
  review_confirmed: "Decisão confirmada", review_declined: "Proposta recusada", review_cancelled: "Proposta cancelada",
  webhook_delivered: "Notificação entregue", webhook_failed: "Notificação falhou", asset_purged: "Imagem eliminada (retenção)",
  staff_login: "Sessão iniciada", staff_login_failed: "Tentativa de sessão falhada", staff_logout: "Sessão terminada",
  staff_created: "Utilizador criado", staff_deactivated: "Utilizador desactivado", staff_password_changed: "Palavra-passe alterada",
  tenant_created: "Instituição criada", staff_mfa_enabled: "Dois passos activado", staff_mfa_disabled: "Dois passos desactivado",
  staff_mfa_failed: "Código de dois passos falhado", staff_mfa_reset: "Dois passos reposto", staff_recovery_code_used: "Código de recuperação usado",
  tenant_key_rotated: "Chave da instituição rodada", tenant_deactivated: "Instituição suspensa", tenant_activated: "Instituição reactivada",
  data_erased: "Dados eliminados a pedido",
};
const REVIEW_ACTIONS = { approve: "Aprovar identidade", reject: "Rejeitar", request_recapture: "Pedir nova captura" };
const ASSET_KINDS = { id_front: "BI, frente", id_back: "BI, verso", selfie: "Selfie" };

const S = { session: null, view: "cases", caseId: null, filters: { state: "", tenant: "", q: "" }, tenants: [], stats: null, pending: 0 };

/* ---------- utilidades ---------- */
function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === false || v == null) continue;
    if (k === "class") el.className = v;
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "text") el.textContent = v;
    else el.setAttribute(k, v === true ? "" : v);
  }
  for (const kid of kids.flat(Infinity)) if (kid != null && kid !== false) el.append(kid.nodeType ? kid : document.createTextNode(String(kid)));
  return el;
}
const fmt = (iso) => iso ? new Date(/[zZ]|[+-]\d\d:?\d\d$/.test(iso) ? iso : iso + "Z").toLocaleString("pt-PT", { dateStyle: "short", timeStyle: "short" }) : "";
const pct = (x) => x == null ? "n/d" : Math.round(x * 100) + "%";
const can = (...roles) => S.session && roles.includes(S.session.user.role);
function say(msg, err) {
  const box = document.getElementById("status");
  const n = h("div", { class: err ? "err" : "", role: err ? "alert" : null, text: msg });
  box.replaceChildren(n);
  setTimeout(() => n.remove(), err ? 7000 : 3500);
}
function badge(state) {
  const [label, tone] = STATES[state] || [state, "idle"];
  return h("span", { class: "badge b-" + tone, text: label });
}
function actorLabel(e) {
  if (e.actor_name) return e.actor_name;
  if (e.actor === "system") return "Sistema";
  if (e.actor.startsWith("tenant:")) return "Cliente (API)";
  return e.actor;
}

async function api(path, opts = {}) {
  const headers = { ...(opts.headers || {}) };
  if (S.session) headers.Authorization = "Bearer " + S.session.token;
  if (opts.body && !(opts.body instanceof FormData)) { headers["Content-Type"] = "application/json"; opts.body = JSON.stringify(opts.body); }
  const res = await fetch(path, { ...opts, headers });
  if (res.status === 401 && S.session) { S.session = null; render(); say("A sessão terminou. Inicie sessão novamente.", true); throw new Error("sessão terminada"); }
  if (!res.ok) {
    let msg = "Erro " + res.status;
    try { const j = await res.json(); msg = j.error ? j.error.message : msg; } catch (_) { /* sem corpo */ }
    throw new Error(msg);
  }
  return opts.blob ? res.blob() : res.json();
}
const guard = (fn) => async (...a) => { try { await fn(...a); } catch (e) { if (e.message !== "sessão terminada") say(e.message, true); } };

/* ---------- ecrã de entrada ---------- */
function loginView() {
  const email = h("input", { type: "email", autocomplete: "username", required: true });
  const pw = h("input", { type: "password", autocomplete: "current-password", required: true });
  const submit = guard(async (ev) => {
    ev.preventDefault();
    const r = await api("/panel/login", { method: "POST", body: { email: email.value, password: pw.value } });
    if (r.mfa_required) { document.getElementById("app").replaceChildren(mfaStep(r.mfa_token)); return; }
    startSession(r);
  });
  return h("form", { class: "login", onsubmit: submit },
    h("h1", { text: "Painel VPay KYC" }),
    h("p", { class: "muted", text: "Acesso reservado a operadores autorizados. Todas as acções ficam registadas." }),
    h("label", {}, "Email", email), h("label", {}, "Palavra-passe", pw),
    h("button", { class: "btn primary", type: "submit", text: "Iniciar sessão" }));
}

function startSession(r) {
  S.session = { token: r.token, user: r.user }; S.view = "cases"; S.caseId = null; S.tenants = [];
  render();
}

function mfaStep(mfaToken) {
  const code = h("input", { inputmode: "text", autocomplete: "one-time-code", required: true, "aria-describedby": "mfa-help" });
  return h("form", { class: "login", onsubmit: guard(async (ev) => {
    ev.preventDefault();
    startSession(await api("/panel/login/mfa", { method: "POST", body: { mfa_token: mfaToken, code: code.value } }));
  }) }, h("h1", { text: "Verificação em dois passos" }),
    h("p", { id: "mfa-help", class: "muted", text: "Introduza o código de 6 dígitos da sua app de autenticação, ou um código de recuperação." }),
    h("label", {}, "Código", code), h("button", { class: "btn primary", type: "submit", text: "Continuar" }),
    h("button", { class: "btn", type: "button", text: "Voltar", onclick: () => render() }));
}

const needsMfa = () => S.session.user.mfa_required && !S.session.user.mfa_enabled;

/* ---------- estrutura ---------- */
function shell() {
  let tabs = [["cases", "Casos"], ["reviews", "Revisões pendentes"]];
  if (can("auditor", "supervisor", "admin")) tabs.push(["audit", "Auditoria"]);
  if (can("admin")) tabs.push(["team", "Equipa"]);
  tabs.push(["account", "Conta"]);
  if (needsMfa()) tabs = [["account", "Conta"]];
  const nav = h("nav", { "aria-label": "Secções" }, tabs.map(([id, label]) =>
    h("button", { type: "button", "aria-current": S.view === id ? "page" : null, onclick: () => { S.view = id; render(); } },
      label, id === "reviews" && S.pending > 0 ? h("span", { class: "count", text: S.pending }) : null)));
  const u = S.session.user;
  const body = h("main", { id: "main" });
  const el = h("div", { class: "shell" },
    h("header", { class: "topbar" }, h("span", { class: "brand", text: "VPay KYC" }), nav,
      h("div", { class: "who" }, h("span", { text: u.name + ", " + ROLES[u.role].toLowerCase() }),
        h("button", { type: "button", text: "Terminar sessão", onclick: guard(async () => { await api("/panel/logout", { method: "POST" }); S.session = null; render(); }) }))),
    body);
  return [el, body];
}

async function render() {
  const app = document.getElementById("app");
  if (!S.session) { app.replaceChildren(loginView()); return; }
  const [el, body] = shell();
  app.replaceChildren(el);
  try {
    if (needsMfa()) { S.view = "account"; await accountView(body); return; }
    S.stats = await api("/panel/stats"); S.pending = S.stats.pending_reviews;
    const badgeHost = el.querySelector(".topbar nav button:nth-child(2)");
    if (badgeHost && S.pending > 0 && !badgeHost.querySelector(".count")) badgeHost.append(h("span", { class: "count", text: S.pending }));
    if (!S.tenants.length) S.tenants = await api("/panel/tenants");
    if (S.view === "cases") await casesView(body);
    else if (S.view === "reviews") await reviewsView(body);
    else if (S.view === "audit") await auditView(body);
    else if (S.view === "team") await teamView(body);
    else if (S.view === "account") await accountView(body);
  } catch (e) { if (e.message !== "sessão terminada") say(e.message, true); }
}

/* ---------- casos ---------- */
async function casesView(body) {
  const f = S.filters;
  const stateSel = h("select", { "aria-label": "Estado" }, h("option", { value: "", text: "Todos os estados" }),
    Object.entries(STATES).map(([k, [label]]) => h("option", { value: k, text: label, selected: f.state === k })));
  const tenantSel = h("select", { "aria-label": "Instituição" }, h("option", { value: "", text: "Todas as instituições" }),
    S.tenants.map((t) => h("option", { value: t.id, text: t.name, selected: f.tenant === t.id })));
  const q = h("input", { type: "search", placeholder: "Pesquisar por referência ou identificador", "aria-label": "Pesquisar", value: f.q });
  const apply = () => { f.state = stateSel.value; f.tenant = tenantSel.value; f.q = q.value.trim(); render(); };
  const chips = h("div", { class: "chips", role: "group", "aria-label": "Filtrar por estado" },
    Object.entries(STATES).map(([k, [label]]) => h("button", { type: "button", class: "chip", "aria-pressed": String(f.state === k),
      onclick: () => { f.state = f.state === k ? "" : k; render(); }, text: `${label} ${S.stats.by_state[k] ?? 0}` })));
  const list = h("div", { class: "list" });
  const params = new URLSearchParams({ limit: "100" });
  if (f.state) params.set("state", f.state);
  if (f.tenant) params.set("tenant_id", f.tenant);
  if (f.q) params.set("q", f.q);
  const data = await api("/panel/verifications?" + params);
  if (!data.items.length) list.append(h("p", { class: "empty", text: "Nenhum caso com estes filtros. Altere o estado ou limpe a pesquisa." }));
  for (const c of data.items) {
    const tone = (STATES[c.state] || [0, "idle"])[1];
    list.append(h("button", { type: "button", class: "row s-" + tone, "aria-current": String(S.caseId === c.id),
      onclick: () => { S.caseId = c.id; render(); } },
      h("span", { class: "l1" }, h("span", { text: c.external_ref || c.id }), badge(c.state)),
      h("span", { class: "l2" }, h("span", { text: c.tenant_name + (c.environment === "sandbox" ? " (teste)" : "") }), h("span", { text: fmt(c.created_at) })),
      c.pending_review ? h("span", { class: "l2" }, h("strong", { text: "Decisão a aguardar confirmação" })) : null));
  }
  const queue = h("div", { class: "queue" },
    h("div", { class: "filters" }, q, h("div", { class: "pair" }, stateSel, tenantSel),
      h("button", { type: "button", class: "btn", text: "Filtrar", onclick: apply })), chips, list);
  q.addEventListener("keydown", (e) => { if (e.key === "Enter") apply(); });
  const dossier = h("div", { class: "dossier", id: "dossier" });
  body.replaceChildren(h("div", { class: "split" + (S.caseId ? " has-case" : "") }, queue, dossier));
  if (S.caseId) await dossierView(dossier, S.caseId);
  else dossier.append(h("p", { class: "empty", text: "Escolha um caso na lista. Os casos com revisão necessária mostram o que falhou e quem pode decidir." }));
}

const REG_FIELDS = [
  ["Nome completo", "full_name", (m) => m.name_score == null ? null : [m.name_score >= 0.85, `semelhança ${pct(m.name_score)}`]],
  ["Número do BI", "bi_number", (m) => m.number_match == null ? null : [m.number_match, ""]],
  ["Data de nascimento", "birth_date", (m) => m.dob_match == null ? null : [m.dob_match, ""]],
  ["Filiação", "father_name", (m) => m.filiation_score == null ? null : [m.filiation_score >= 0.7, `semelhança ${pct(m.filiation_score)}`]],
  ["Naturalidade", "birthplace", () => null], ["Data de emissão", "issue_date", () => null], ["Data de validade", "expiry_date", () => null],
];

function ledger(d) {
  const x = d.extracted_data, reg = d.registry_check;
  if (!x) return h("p", { class: "muted", text: "Não há dados lidos do documento (leitura indisponível ou captura em curso)." });
  const rows = REG_FIELDS.map(([label, key, cmp]) => {
    let value = x[key] || "não lido";
    if (key === "father_name") value = [x.father_name, x.mother_name].filter(Boolean).join(" e ") || "não lido";
    let verdict = "Não comparado", cls = "";
    if (!reg) verdict = "Não consultado";
    else if (!reg.found) { verdict = "Sem registo na fonte"; cls = "diverge"; }
    else { const r = reg.match ? cmp(reg.match) : null; if (r) { verdict = (r[0] ? "Coincide" : "Diverge") + (r[1] ? ", " + r[1] : ""); cls = r[0] ? "match" : "diverge"; } }
    return h("tr", { class: cls }, h("td", { text: label }), h("td", { class: "val", text: value }), h("td", { text: verdict }));
  });
  const source = !reg ? "A consulta ao registo ainda não foi concluída."
    : reg.official ? "Fonte: registo oficial." : "Fonte: dados fictícios de teste. Não é uma verificação oficial.";
  return h("div", {}, h("table", { class: "ledger" }, h("thead", {}, h("tr", {}, h("th", { text: "Campo" }), h("th", { text: "Lido no documento" }), h("th", { text: "Registo" }))), h("tbody", {}, rows)),
    h("p", { class: "muted small", text: `${source} Confiança da leitura: ${pct(d.extraction_confidence)}. O utilizador ${d.data_confirmed_by_user ? "confirmou" : "não confirmou"} os dados (sem valor probatório).` }));
}

function section(title, ...kids) { return h("section", { class: "block" }, h("h3", { text: title }), kids); }

async function dossierView(host, id) {
  const d = await api("/panel/verifications/" + id);
  const reviews = d.reviews, pending = reviews.find((r) => r.status === "pending");
  const reasons = (d.decision && (d.decision.automated_reason_codes || d.decision.reason_codes)) || [];
  const back = h("button", { type: "button", class: "btn back", text: "Voltar à lista", onclick: () => { S.caseId = null; render(); } });

  const bio = h("dl", { class: "kv" },
    h("dt", { text: "Comparação facial" }), h("dd", { text: d.face_score == null ? "Não realizada" : pct(d.face_score) + " de semelhança" }),
    h("dt", { text: "Prova de vida" }), h("dd", { text: !d.liveness ? "Não realizada" : (d.liveness.passed ? "Aprovada" : "Falhou") + ", pontuação " + pct(d.liveness.score) +
      (d.liveness.signals && d.liveness.signals.length ? ". Sinais: " + d.liveness.signals.join(", ") : "") }),
    h("dt", { text: "Consentimento biométrico" }), h("dd", { text: d.consent_biometric ? "Dado em " + fmt(d.consent_at) : "Não dado" }));

  const decision = !d.decision ? h("p", { class: "muted", text: "Ainda sem decisão automática." }) : h("div", {},
    reasons.length ? h("ul", {}, reasons.map((c) => h("li", { text: REASONS[c] || c }))) : h("p", { text: "Sem alertas." }),
    h("p", { class: "muted small", text: "Política " + d.decision.policy_version + (d.decision.manual_review ? ". Decisão final tomada por revisão humana." : "") }));

  // imagens: só se mostram a pedido, e cada visualização fica registada
  const imgHost = h("div", { class: "images" });
  const canSee = can("operator", "supervisor", "admin") && !(can("operator") && d.state !== "REVIEW_REQUIRED");
  for (const a of d.assets) {
    const out = h("div");
    const label = ASSET_KINDS[a.kind] || "Fotograma de prova de vida " + (parseInt(a.kind.split("_").pop(), 10) + 1);
    const btn = h("button", { type: "button", class: "btn", text: "Mostrar", onclick: guard(async () => {
      const blob = await api(`/panel/verifications/${id}/assets/${a.id}`, { blob: true });
      out.replaceChildren(h("img", { src: URL.createObjectURL(blob), alt: label }));
      btn.remove(); say("Visualização registada na auditoria.");
    }) });
    imgHost.append(h("div", { class: "img-row" }, h("span", { text: label + " (" + Math.round(a.size / 1024) + " KB)" }), canSee ? btn : null, out));
  }
  const imagesNote = !d.assets.length ? "Não há imagens guardadas (eliminadas por retenção ou nova captura pedida)."
    : !canSee ? (can("auditor") ? "O perfil de auditor não vê imagens." : "Operadores só vêem imagens de casos em revisão.")
    : "Cada visualização fica registada com o seu nome.";

  const humanKids = [];
  if (pending) humanKids.push(pendingBox(pending, d));
  else if (d.state === "REVIEW_REQUIRED" && can("operator", "supervisor", "admin")) humanKids.push(reviewForm(d));
  else if (d.state === "REVIEW_REQUIRED") humanKids.push(h("p", { class: "muted", text: "O seu perfil não decide casos." }));
  else humanKids.push(h("p", { class: "muted", text: "Este caso não está em revisão." }));
  for (const r of reviews.filter((r) => r.status !== "pending")) {
    humanKids.push(h("p", { class: "small muted", text: `${fmt(r.created_at)}: ${REVIEW_ACTIONS[r.action]} proposto por ${r.proposed_by_name}, ${({ confirmed: "confirmado", declined: "recusado", cancelled: "cancelado" })[r.status]}` +
      (r.resolved_by_name ? " por " + r.resolved_by_name : "") + ". Motivo: " + (r.resolve_reason || r.reason) }));
  }

  const timeline = h("ol", { class: "timeline" }, d.history.map((e) => {
    let extra = "";
    if (e.action === "state_changed") extra = `${(STATES[e.details.from] || [e.details.from])[0]} para ${(STATES[e.details.to] || [e.details.to])[0]}`;
    else if (e.details && e.details.reason) extra = e.details.reason;
    else if (e.details && e.details.kind) extra = ASSET_KINDS[e.details.kind] || e.details.kind;
    return h("li", {}, h("span", { class: "muted", text: fmt(e.at) }), h("span", { text: actorLabel(e) }),
      h("span", {}, ACTIONS[e.action] || e.action, extra ? h("span", { class: "muted", text: ": " + extra }) : null));
  }));

  host.replaceChildren(back,
    h("header", {}, h("h2", { text: d.external_ref || d.id }), badge(d.state), h("span", { class: "muted small", text: d.id })),
    h("p", { class: "muted", text: `${d.tenant_name}. Criado em ${fmt(d.created_at)}.` }),
    d.environment === "sandbox" ? h("p", { class: "note", text: "Ambiente de teste: o registo consultado é fictício e o resultado nunca é uma verificação oficial." }) : null,
    section("Conferência de dados", ledger(d)), section("Biometria", bio), section("Decisão automática", decision),
    section("Imagens", h("p", { class: "muted small", text: imagesNote }), imgHost),
    section("Decisão humana", humanKids), section("Histórico", timeline));
  document.querySelector(".split")?.classList.add("has-case");
}

function pendingBox(r, d) {
  const mine = r.proposed_by === S.session.user.id, approver = can("supervisor", "admin");
  const reason = h("textarea", { "aria-label": "Motivo da recusa", placeholder: "Motivo da recusa (mínimo 10 caracteres)" });
  const run = (action) => guard(async () => {
    await api(`/panel/reviews/${r.id}/${action}`, { method: "POST", body: { reason: reason.value || null } });
    say({ confirm: "Decisão confirmada.", decline: "Proposta recusada.", cancel: "Proposta cancelada." }[action]); render();
  });
  return h("div", { class: "pending" },
    h("p", {}, h("strong", { text: REVIEW_ACTIONS[r.action] }), ` proposto por ${r.proposed_by_name} em ${fmt(r.created_at)}.`),
    h("p", { text: "Motivo: " + r.reason }),
    !mine && approver ? h("div", {}, reason, h("div", { class: "actions" },
      h("button", { type: "button", class: "btn primary", text: "Confirmar decisão", onclick: run("confirm") }),
      h("button", { type: "button", class: "btn danger", text: "Recusar proposta", onclick: run("decline") }))) : null,
    mine ? h("p", { class: "muted", text: "Regra dos quatro olhos: outra pessoa, supervisor ou administrador, tem de confirmar." }) : null,
    !mine && !approver ? h("p", { class: "muted", text: "Aguarda confirmação de um supervisor." }) : null,
    (mine || approver) ? h("div", { class: "actions" }, h("button", { type: "button", class: "btn", text: "Cancelar proposta", onclick: run("cancel") })) : null);
}

function reviewForm(d) {
  let action = "approve";
  const reason = h("textarea", { "aria-label": "Justificação", placeholder: "Justifique a decisão (mínimo 10 caracteres)" });
  const hint = h("p", { class: "muted small" });
  const update = () => { hint.textContent = action === "request_recapture" ? "O utilizador será notificado, as imagens actuais são apagadas e ele repete a captura."
    : "Esta decisão só produz efeito depois de outra pessoa a confirmar."; };
  update();
  const fs = h("fieldset", {}, h("legend", { class: "small muted", text: "Decisão" }),
    Object.entries(REVIEW_ACTIONS).map(([v, label]) => h("label", {}, h("input", { type: "radio", name: "act", value: v, checked: v === action,
      onchange: () => { action = v; update(); } }), label)));
  return h("form", { onsubmit: guard(async (ev) => {
    ev.preventDefault();
    await api(`/panel/verifications/${d.id}/reviews`, { method: "POST", body: { action, reason: reason.value } });
    say(action === "request_recapture" ? "Nova captura pedida." : "Proposta registada. Aguarda confirmação."); render();
  }) }, fs, reason, hint, h("div", { class: "actions" }, h("button", { type: "submit", class: "btn primary", text: "Registar" })));
}

/* ---------- revisões, auditoria, equipa ---------- */
async function reviewsView(body) {
  const rows = await api("/panel/reviews?status=pending");
  const page = h("div", { class: "page" }, h("h2", { text: "Revisões pendentes" }),
    h("p", { class: "muted", text: "Propostas de aprovação ou rejeição à espera de uma segunda pessoa." }));
  if (!rows.length) page.append(h("p", { class: "empty", text: "Não há propostas pendentes." }));
  else page.append(h("table", {}, h("thead", {}, h("tr", {}, ["Caso", "Proposta", "Proposta por", "Quando", "Motivo"].map((t) => h("th", { text: t })))),
    h("tbody", {}, rows.map((r) => h("tr", {}, h("td", {}, h("button", { type: "button", class: "btn", text: r.verification_id.slice(0, 14), onclick: () => { S.view = "cases"; S.caseId = r.verification_id; render(); } })),
      h("td", { text: REVIEW_ACTIONS[r.action] }), h("td", { text: r.proposed_by_name }), h("td", { text: fmt(r.created_at) }), h("td", { text: r.reason }))))));
  body.replaceChildren(page);
}

async function auditView(body) {
  const vid = h("input", { placeholder: "Identificador do caso", "aria-label": "Identificador do caso" });
  const action = h("select", { "aria-label": "Acção" }, h("option", { value: "", text: "Todas as acções" }), Object.entries(ACTIONS).map(([k, v]) => h("option", { value: k, text: v })));
  const tenant = h("select", { "aria-label": "Instituição" }, h("option", { value: "", text: "Todas as instituições" }), S.tenants.map((t) => h("option", { value: t.id, text: t.name })));
  const out = h("div"), verdict = h("p", { class: "muted" });
  const load = guard(async () => {
    const p = new URLSearchParams({ limit: "200" });
    if (vid.value.trim()) p.set("verification_id", vid.value.trim());
    if (action.value) p.set("action", action.value);
    if (tenant.value) p.set("tenant_id", tenant.value);
    const rows = await api("/panel/audit?" + p);
    out.replaceChildren(rows.length ? h("table", {}, h("thead", {}, h("tr", {}, ["Quando", "Quem", "Acção", "Caso", "Detalhe"].map((t) => h("th", { text: t })))),
      h("tbody", {}, rows.map((e) => h("tr", {}, h("td", { text: fmt(e.at) }), h("td", { text: actorLabel(e) }), h("td", { text: ACTIONS[e.action] || e.action }),
        h("td", { class: "small", text: e.verification_id || "" }), h("td", { class: "small", text: e.details ? JSON.stringify(e.details) : "" }))))) : h("p", { class: "empty", text: "Sem registos com estes filtros." }));
  });
  const verify = guard(async () => {
    const p = tenant.value ? "?tenant_id=" + tenant.value : "";
    const r = await api("/panel/audit/verify" + p);
    verdict.textContent = r.intact ? "Cadeia íntegra: nenhum registo foi alterado." : "Atenção: a cadeia foi alterada a partir do registo " + r.first_corrupted_event + ".";
  });
  body.replaceChildren(h("div", { class: "page" }, h("h2", { text: "Auditoria" }),
    h("div", { class: "inline-form" }, vid, action, tenant, h("button", { type: "button", class: "btn primary", text: "Filtrar", onclick: load }),
      can("auditor", "admin") ? h("button", { type: "button", class: "btn", text: "Verificar integridade", onclick: verify }) : null), verdict, out));
  await load();
}

async function accountView(body) {
  const u = S.session.user;
  const mfaBox = h("div");
  const showRecovery = (codes) => mfaBox.replaceChildren(
    h("p", {}, h("strong", { text: "Guarde estes códigos de recuperação num sítio seguro." }), " Só aparecem agora; cada um serve uma vez, se perder o telemóvel."),
    h("ul", { class: "codes" }, codes.map((c) => h("li", { text: c }))),
    h("button", { type: "button", class: "btn primary", text: "Já guardei os códigos", onclick: guard(async () => {
      S.session.user = await api("/panel/me"); S.view = "cases"; render(); }) }));
  const startSetup = guard(async () => {
    const r = await api("/panel/me/mfa/setup", { method: "POST" });
    const code = h("input", { inputmode: "numeric", autocomplete: "one-time-code", maxlength: "6", "aria-label": "Código de 6 dígitos" });
    mfaBox.replaceChildren(
      h("p", { text: "Na sua app de autenticação, adicione uma conta manualmente com esta chave (tipo: baseada no tempo, 6 dígitos):" }),
      h("p", { class: "secret", text: r.secret }),
      h("p", { class: "muted small", text: "Alguns telemóveis aceitam o endereço completo: " + r.otpauth_uri }),
      h("label", {}, "Código mostrado pela app", code),
      h("div", { class: "actions" }, h("button", { type: "button", class: "btn primary", text: "Confirmar e activar", onclick: guard(async () => {
        const e = await api("/panel/me/mfa/enable", { method: "POST", body: { code: code.value.trim() } });
        showRecovery(e.recovery_codes);
      }) })));
  });
  mfaBox.append(u.mfa_enabled ? h("p", { text: "Activa. Ao iniciar sessão, é pedido o código da app." })
    : h("div", {}, h("p", { text: u.mfa_required ? "A sua organização exige verificação em dois passos. Active-a para aceder aos casos." : "Recomendado: protege o acesso a documentos de identidade." }),
      h("button", { type: "button", class: "btn primary", text: "Activar verificação em dois passos", onclick: startSetup })));
  const cur = h("input", { type: "password", autocomplete: "current-password", required: true });
  const nw = h("input", { type: "password", autocomplete: "new-password", required: true, minlength: "12" });
  const pwForm = h("form", { class: "inline-form", onsubmit: guard(async (ev) => {
    ev.preventDefault();
    await api("/panel/me/password", { method: "POST", body: { current_password: cur.value, new_password: nw.value } });
    S.session = null; render(); say("Palavra-passe alterada. Inicie sessão novamente.");
  }) }, h("label", {}, "Palavra-passe actual", cur), h("label", {}, "Nova palavra-passe (12 ou mais caracteres)", nw),
    h("button", { type: "submit", class: "btn", text: "Alterar palavra-passe" }));
  body.replaceChildren(h("div", { class: "page" }, h("h2", { text: u.name }), h("p", { class: "muted", text: u.email + ", " + ROLES[u.role].toLowerCase() }),
    section("Verificação em dois passos", mfaBox), needsMfa() ? null : section("Palavra-passe", pwForm)));
}

async function teamView(body) {
  const rows = await api("/panel/staff");
  const f = { email: h("input", { type: "email", required: true }), name: h("input", { required: true }),
    role: h("select", {}, Object.entries(ROLES).map(([k, v]) => h("option", { value: k, text: v }))), pw: h("input", { type: "password", autocomplete: "new-password", required: true, minlength: "12" }) };
  const form = h("form", { class: "inline-form", onsubmit: guard(async (ev) => {
    ev.preventDefault();
    await api("/panel/staff", { method: "POST", body: { email: f.email.value, name: f.name.value, role: f.role.value, password: f.pw.value } });
    say("Utilizador criado."); render();
  }) }, h("label", {}, "Email", f.email), h("label", {}, "Nome", f.name), h("label", {}, "Perfil", f.role),
    h("label", {}, "Palavra-passe inicial (12 ou mais caracteres)", f.pw), h("button", { type: "submit", class: "btn primary", text: "Criar utilizador" }));
  body.replaceChildren(h("div", { class: "page" }, h("h2", { text: "Equipa" }), form,
    h("table", {}, h("thead", {}, h("tr", {}, ["Nome", "Email", "Perfil", "Estado", ""].map((t) => h("th", { text: t })))),
      h("tbody", {}, rows.map((u) => h("tr", {}, h("td", { text: u.name }), h("td", { text: u.email }), h("td", { text: ROLES[u.role] }), h("td", { text: u.active ? "Activo" : "Desactivado" }),
        h("td", {}, u.id !== S.session.user.id && u.mfa_enabled ? h("button", { type: "button", class: "btn", text: "Repor dois passos", onclick: guard(async () => {
          await api(`/panel/staff/${u.id}/reset-mfa`, { method: "POST" }); say("Dois passos repostos. A pessoa terá de os registar de novo."); render(); }) }) : null,
          u.active && u.id !== S.session.user.id ? h("button", { type: "button", class: "btn danger", text: "Desactivar", onclick: guard(async () => {
          await api(`/panel/staff/${u.id}/deactivate`, { method: "POST" }); say("Utilizador desactivado."); render(); }) }) : null)))))));
}

render();
