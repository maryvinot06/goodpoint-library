(async () => {

  const mem = {};
  const store = {
    get: (k, d) => { try { return JSON.parse(localStorage.getItem("gp_" + k)) ?? d; } catch { return k in mem ? mem[k] : d; } },
    set: (k, v) => { mem[k] = v; try { localStorage.setItem("gp_" + k, JSON.stringify(v)); } catch {} },
  };
  const session = {
    get: (k) => { try { return sessionStorage.getItem(k); } catch { return mem["s_" + k] ?? null; } },
    set: (k, v) => { mem["s_" + k] = v; try { sessionStorage.setItem(k, v); } catch {} },
  };

  const $ = (s) => document.querySelector(s);
  const esc = (s = "") => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const img = (path) => "image/" + path.split("/").map(encodeURIComponent).join("/");

  /* ---------- Вход и расшифровка ----------
     Материалы лежат на сайте в зашифрованном виде (AES-GCM, 256 бит). Пароль открывает ключ
     к ним; после входа ключ хранится только в этом браузере, пока человек не нажмёт «Выйти».
     Каждый сезон ключ меняется, и старые пароли перестают подходить. */
  const b64d = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
  let CK = null;
  const decryptBuf = (buf) => { const u = new Uint8Array(buf); return crypto.subtle.decrypt({ name: "AES-GCM", iv: u.subarray(0, 12) }, CK, u.subarray(12)); };
  const normPw = (v) => v.trim().toLowerCase().replace(/ё/g, "е").replace(/[\s_]+/g, "-");
  async function tryPassword(pw, meta) {
    const base = await crypto.subtle.importKey("raw", new TextEncoder().encode(pw), "PBKDF2", false, ["deriveKey"]);
    const kek = await crypto.subtle.deriveKey({ name: "PBKDF2", salt: b64d(meta.salt), iterations: meta.iter, hash: "SHA-256" }, base, { name: "AES-GCM", length: 256 }, false, ["decrypt"]);
    for (const e of meta.keys) {
      try { return { ...JSON.parse(new TextDecoder().decode(await crypto.subtle.decrypt({ name: "AES-GCM", iv: b64d(e.iv) }, kek, b64d(e.ct)))), v: meta.v }; } catch {}
    }
    return null;
  }
  async function loadData(auth) {
    CK = await crypto.subtle.importKey("raw", b64d(auth.k), "AES-GCM", false, ["decrypt"]);
    const r = await fetch("content/data.bin?v=" + encodeURIComponent(auth.v));
    if (!r.ok) throw new Error("data");
    return JSON.parse(new TextDecoder().decode(await decryptBuf(await r.arrayBuffer())));
  }
  function unlock() {
    return new Promise(async (resolve) => {
      const dev = window.GP_DATA; // локальное превью без шифрования
      const saved = store.get("auth", null);
      if (dev && saved && saved.dev) return resolve(dev);
      if (!dev && saved && saved.k) {
        try { return resolve(await loadData(saved)); }
        catch { store.set("auth", null); CK = null; $("#loginNote").hidden = false; }
      }
      $("#login").hidden = false;
      $("#password").focus();
      const btn = $("#loginForm button[type=submit]"), err = $("#loginError");
      $("#loginForm").addEventListener("submit", async (e) => {
        e.preventDefault();
        err.hidden = true; btn.disabled = true; btn.textContent = "Проверяем…";
        const pw = normPw($("#password").value);
        try {
          if (dev) {
            if (pw !== "goodpoint") throw "bad";
            store.set("auth", { dev: true }); return resolve(dev);
          }
          const meta = await (await fetch("content/keys.json", { cache: "no-store" })).json();
          const auth = await tryPassword(pw, meta);
          if (!auth) throw "bad";
          const data = await loadData(auth);
          store.set("auth", auth);
          resolve(data);
        } catch (x) {
          err.textContent = x === "bad" ? "Неверный пароль. Проверьте раскладку и попробуйте ещё раз." : "Не получилось открыть базу. Проверьте интернет и попробуйте ещё раз.";
          err.hidden = false;
        } finally { btn.disabled = false; btn.textContent = "Войти"; }
      });
    });
  }
  const DATA = await unlock();
  const accessGroup = store.get("auth", {})?.g || ""; // группа пароля (партнёры, покупатели) — пригодится для статистики
  const sections = DATA.sections.filter((s) => DATA.items.some((i) => i.section === s.id));
  const secById = Object.fromEntries(sections.map((s) => [s.id, s]));
  const items = DATA.items.map((m, i) => ({ ...m, order: i }));
  const byId = Object.fromEntries(items.map((m) => [m.id, m]));

  const state = { section: "all", query: "", favoritesOnly: false };
  const favorites = new Set(store.get("favorites", []));

  /* ---------- Тексты и ссылки ---------- */
  const domain = (u) => { try { return new URL(u).hostname.replace(/^www\./, ""); } catch { return "ссылка"; } };
  // Ссылки из документа: «Название <https://...>» → ссылка на названии; голые https://... → короткая ссылка
  const A = (url, text) => `<a href="${esc(url)}" target="_blank" rel="noopener">${text}</a>`;
  const bold = (html) => html.replace(/\*\*(.+?)\*\*/g, "<strong>$1</strong>");
  function linkify(text, isItem) {
    let t = String(text);
    const m = t.match(/^(.*?)\s*<(https?:\/\/[^>\s]+)>(.*)$/s);
    if (m) {
      const before = m[1], url = m[2], after = m[3];
      let html;
      const name = before.match(/^(.*?)((?:«[^»]+»)|(?:[А-ЯЁA-Z][а-яёa-z-]+\s[А-ЯЁA-Z][а-яёa-z-]+))([,:.]?)$/s);
      if (isItem && before.length <= 90 && before.trim()) html = A(url, bold(esc(before.replace(/[,:]\s*$/, "")))) + (/[,:]\s*$/.test(before) ? esc(before.match(/[,:]\s*$/)[0].trim()) : "");
      else if (name && name[2]) html = bold(esc(name[1])) + A(url, esc(name[2])) + esc(name[3]);
      else html = bold(esc(before)) + (before ? " " : "") + A(url, "↗ " + esc(domain(url)));
      return html + linkify(after.replace(/^\s*<https?:\/\/[^>\s]+>/, ""), false);
    }
    return bold(esc(t)).replace(/https?:\/\/[^\s<>"]+[^\s<>".,;:)]/g, (u) => A(u.replace(/&amp;/g, "&"), "↗ " + esc(domain(u.replace(/&amp;/g, "&")))));
  }
  // Мини-разметка текстов: "## " подзаголовок, "- " пункт, "1. " нумерованный пункт, "> " цитата, **жирный**
  function rich(lines) {
    const out = [];
    let list = null;
    const close = () => { if (list) { out.push(`</${list}>`); list = null; } };
    for (const raw of lines) {
      const l = raw.trim();
      if (!l) continue;
      let m;
      if ((m = l.match(/^# (.+)$/))) { close(); out.push(`<h3 class="prose__part">${linkify(m[1])}</h3>`); continue; }
      if ((m = l.match(/^## (.+)$/))) { close(); out.push(`<h4>${linkify(m[1])}</h4>`); continue; }
      if ((m = l.match(/^- (.+)$/))) { if (list !== "ul") { close(); out.push("<ul>"); list = "ul"; } out.push(`<li>${linkify(m[1], true)}</li>`); continue; }
      if ((m = l.match(/^(\d+)\. (.+)$/))) { if (list !== "ol") { close(); out.push(`<ol start="${m[1]}">`); list = "ol"; } out.push(`<li>${linkify(m[2], true)}</li>`); continue; }
      if ((m = l.match(/^> (.+)$/))) {
        close();
        const prev = out[out.length - 1];
        if (prev && prev.startsWith("<blockquote>")) out[out.length - 1] = prev.replace("</blockquote>", `<p>${linkify(m[1])}</p></blockquote>`);
        else out.push(`<blockquote><p>${linkify(m[1])}</p></blockquote>`);
        continue;
      }
      close();
      out.push(`<p>${linkify(l)}</p>`);
    }
    close();
    return out.join("");
  }
  // Типографика: короткие предлоги, союзы и частицы не остаются в конце строки
  const SHORT = /(^|[\s(«„"—–-])([а-яёА-ЯЁa-zA-Z]{1,2}|без|для|над|под|про|при|что|как|или|изо|обо|ото|Без|Для|Над|Под|Про|При|Что|Как|Или|\d+)\s+(?=\S)/g;
  function typo(root) {
    const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT, {
      acceptNode: (n) => n.parentElement && /^(SCRIPT|STYLE|INPUT|TEXTAREA)$/.test(n.parentElement.tagName) ? NodeFilter.FILTER_REJECT : NodeFilter.FILTER_ACCEPT,
    });
    const nodes = [];
    while (walker.nextNode()) nodes.push(walker.currentNode);
    for (const n of nodes) {
      let v = n.nodeValue;
      if (!/\s/.test(v)) continue;
      const nv = v.replace(SHORT, "$1$2\u00A0").replace(SHORT, "$1$2\u00A0").replace(/ (—|–) /g, "\u00A0$1 ");
      if (nv !== v) n.nodeValue = nv;
    }
  }
  const RECORDING = /youtu\.?be|disk\.yandex|drive\.google/;
  function action(m) {
    if (m.link && RECORDING.test(m.link)) return { label: "Посмотреть", kind: "watch" };
    if (m.link) return { label: "Открыть", kind: "open" };
    if (m.audio === "soon") return { label: "Аудио скоро", kind: "soon" };
    if (m.audio) {
      const p = store.get("pos", {})[m.id];
      return { label: p ? `Продолжить с ${fmt(p)}` : store.get("done", {})[m.id] ? "Послушать снова" : "Послушать", kind: "listen" };
    }
    return { label: "Читать", kind: "read" };
  }
  const hostNames = (m) => (m.hosts || []).map((h) => h.name).join(", ");
  const titleOf = (m) => m.title;

  /* ---------- Вход ---------- */
  function showApp() { $("#login").hidden = true; $("#app").hidden = false; initVisit(); renderAll(); initConsent(); track("visit"); openFromHash(); }
  $("#logout").addEventListener("click", () => { store.set("auth", null); location.replace(location.pathname); });

  /* ---------- «Новое»: материалы с датой added позже прошлого визита ---------- */
  let newSince = Date.now();
  function initVisit() {
    const saved = session.get("gp_since");
    if (saved) { newSince = Number(saved); return; }
    newSince = store.get("lastVisit", Date.now() - 60 * 864e5);
    session.set("gp_since", String(newSince));
    store.set("lastVisit", Date.now());
  }
  const isNew = (m) => m.added && new Date(m.added).getTime() > newSince;

  /* ---------- Обложка ---------- */
  function coverHTML(m, big) {
    if (m.cover) return `<img class="${big ? "modal__cover" : "card__cover"}" src="${img(m.cover)}" alt="" loading="lazy">`;
    const cream = m.order % 2 === 1;
    const format = [m.format, m.part ? `${m.series ? "Встреча" : ""} ${m.part}`.trim() : ""].filter(Boolean).join(". ");
    const fmt = m.series && m.format === "Подкаст" ? `Подкаст · эпизод ${m.part}` : format;
    return `<div class="gcover ${cream ? "gcover--cream" : ""}">
      <div class="gcover__format">${esc(fmt || secById[m.section]?.title || "")}</div>
      <div class="gcover__title">${esc(m.series ? `«${m.series}». ${m.title}` : m.title)}</div>
      <div class="gcover__bottom"><span class="gcover__host">${esc(hostNames(m))}</span><img src="assets/logo-transparent.png" alt=""></div>
    </div>`;
  }

  const heart = `<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 20.5s-7.5-4.6-9.3-9.3C1.5 8 3.6 4.5 7.2 4.5c2 0 3.4 1.1 4.8 2.8 1.4-1.7 2.8-2.8 4.8-2.8 3.6 0 5.7 3.5 4.5 6.7-1.8 4.7-9.3 9.3-9.3 9.3z"/></svg>`;
  function metaHTML(m) {
    return `<div class="card__meta">
      ${isNew(m) ? '<span class="tag tag--new">Новое</span>' : ""}
      ${m.format ? `<span class="tag">${esc(m.format)}${m.part ? ` · ${m.format === "Подкаст" ? "эпизод" : "встреча"} ${m.part}` : ""}</span>` : ""}
      <span>${esc(secById[m.section]?.title || "")}</span>
    </div>`;
  }
  function cardHTML(m) {
    const fav = favorites.has(m.id), a = action(m);
    const plain = !m.cover;
    return `<article class="card ${plain ? "card--plain" + (m.order % 2 ? " card--cream" : "") : ""}" tabindex="0" data-open="${esc(m.id)}">
      ${plain ? "" : coverHTML(m)}
      <button class="fav ${fav ? "is-on" : ""}" data-fav="${esc(m.id)}" aria-label="${fav ? "Убрать из избранного" : "В избранное"}" aria-pressed="${fav}">${heart}</button>
      <div class="card__body">
        ${metaHTML(m)}
        ${m.series ? `<p class="card__series">«${esc(m.series)}»</p>` : ""}
        <h3 class="card__title">${esc(titleOf(m))}</h3>
        <div class="card__foot"><span class="card__host">${esc(hostNames(m))}</span>
          <span class="card__action ${a.kind === "soon" ? "card__action--muted" : ""}">${a.label}${a.kind === "soon" ? "" : " →"}</span></div>
      </div>
    </article>`;
  }

  /* ---------- Разделы ---------- */
  const count = (sid) => items.filter((m) => m.section === sid).length;
  function plural(n) { const f = ["материал", "материала", "материалов"]; const a = n % 100, b = n % 10; return `${n} ${a > 10 && a < 20 ? f[2] : b === 1 ? f[0] : b >= 2 && b <= 4 ? f[1] : f[2]}`; }
  function renderTiles() {
    $("#tiles").innerHTML = sections.map((s) => `<button class="tile" data-section="${s.id}">
      <span class="tile__title">${esc(s.title)}</span>
      <span class="tile__desc">${esc(s.description || "")}</span>
      <span class="tile__count">${plural(count(s.id))} →</span></button>`).join("");
  }
  function renderChips() {
    const base = items.filter((m) => !state.favoritesOnly || favorites.has(m.id));
    const list = [["all", "Все разделы", base.length], ...sections.map((s) => [s.id, s.title, base.filter((m) => m.section === s.id).length]).filter((x) => x[2] > 0)];
    $("#chips").innerHTML = list.map(([v, label, n]) => `<button class="chip ${state.section === v ? "is-active" : ""}" data-section="${v}">${esc(label)}<small>${n}</small></button>`).join("");
  }

  function matches(m) {
    if (state.favoritesOnly && !favorites.has(m.id)) return false;
    if (state.section !== "all" && m.section !== state.section) return false;
    const q = state.query.toLowerCase();
    if (!q) return true;
    return [m.title, m.series, m.format, m.description, hostNames(m), ...(m.body || []), ...(m.extra || []), secById[m.section]?.title].join(" ").toLowerCase().includes(q);
  }

  function renderResults() { renderResultsInner(); typo($("#results")); typo($("#catalog .catalog__head")); }
  function renderResultsInner() {
    const list = items.filter(matches);
    const sec = secById[state.section];
    $("#catalogTitle").textContent = state.favoritesOnly ? "Избранное" : sec ? sec.title : "Все материалы";
    $("#catalogDesc").textContent = !state.favoritesOnly && sec ? sec.description || "" : "";
    $("#favCount").textContent = favorites.size || "";
    document.querySelector('[data-action="favorites"]').classList.toggle("is-active", state.favoritesOnly);

    if (!list.length) {
      $("#results").innerHTML = `<p class="empty">${state.favoritesOnly && !favorites.size ? "В избранном пока пусто. Нажмите ♡ на карточке, чтобы сохранить материал." : "Ничего не нашлось. Попробуйте другой запрос или раздел."}</p>`;
      return;
    }
    if (state.section !== "all") { $("#results").innerHTML = `<div class="grid">${list.map(cardHTML).join("")}</div>`; return; }
    // «Все разделы»: группируем по разделам
    $("#results").innerHTML = sections.map((s) => {
      const g = list.filter((m) => m.section === s.id);
      if (!g.length) return "";
      return `<div class="group"><div class="group__head"><h3>${esc(s.title)}</h3>
        ${!state.query && !state.favoritesOnly ? `<button data-section="${s.id}">Открыть раздел →</button>` : ""}</div>
        ${s.description ? `<p class="group__desc">${esc(s.description)}</p>` : ""}
        <div class="grid">${(state.query || state.favoritesOnly ? g : g.slice(0, 3)).map(cardHTML).join("")}</div>
        ${!state.query && !state.favoritesOnly && g.length > 3 ? `<button class="btn btn--ghost group__more" data-section="${s.id}">Все материалы раздела · ${g.length} →</button>` : ""}</div>`;
    }).join("");
  }

  function renderRecent() { renderRecentInner(); typo($("#recent")); }
  function renderRecentInner() {
    const ids = store.get("recent", []).filter((id) => byId[id]);
    $("#recentBlock").hidden = !ids.length;
    $("#recent").innerHTML = ids.map((id) => {
      const m = byId[id];
      return `<button class="recent__item" data-open="${esc(id)}"><small>${esc(secById[m.section]?.title || "")}</small><span>${esc(m.series ? `${m.title} — «${m.series}»` : m.title)}</span></button>`;
    }).join("");
  }
  function renderAll() { renderTiles(); renderChips(); renderResults(); renderRecent(); typo(document.body); }

  /* ---------- Карточка ---------- */
  function openItem(id, quiet) {
    const m = byId[id];
    if (!m) return;
    const a = action(m), fav = favorites.has(m.id);
    const siblings = m.series ? items.filter((x) => x.series === m.series).sort((x, y) => (x.part || 0) - (y.part || 0)) : [];
    const mainBtn = a.kind === "watch" || a.kind === "open"
      ? `<a class="btn btn--primary" href="${esc(m.link)}" target="_blank" rel="noopener">${a.label} ↗</a>`
      : a.kind === "soon" ? `<span class="btn" aria-disabled="true">Аудио скоро появится</span>` : "";
    const prose = [...(m.body || []), ...(m.extra || [])].filter(Boolean);

    $("#modalBody").innerHTML = `
      ${m.cover ? coverHTML(m, true) : ""}
      <div class="modal__content ${m.cover ? "" : "modal__content--top"}">
        ${metaHTML(m)}
        ${m.series ? `<p class="card__series">«${esc(m.series)}»</p>` : ""}
        <h2 class="modal__title">${esc(titleOf(m))}</h2>
        ${m.description ? `<div class="modal__desc">${rich(m.description.split("\n"))}</div>` : ""}
        ${a.kind === "listen" ? playerHTML(m) : ""}
        <div class="modal__actions">${mainBtn}
          <button class="btn btn--ghost" data-fav="${esc(m.id)}">${fav ? "♥ В избранном" : "♡ В избранное"}</button></div>
        ${m.hosts?.length ? `<div class="hosts"><small>${esc(m.hostLabel || (m.hosts.length > 1 ? "Ведущие" : "Ведущий"))}</small>
          <div>${m.hosts.map((h) => h.url ? `<a href="${esc(h.url)}" target="_blank" rel="noopener">${esc(h.name)}</a>` : `<b>${esc(h.name)}</b>`).join(", ")}</div>
          ${m.hosts.length === 1 && m.hosts[0].role ? `<small>${esc(m.hosts[0].role)}</small>` : ""}</div>` : ""}
        ${prose.length ? `<div class="prose">${rich(prose)}</div>` : ""}
        ${m.images?.length ? `<div class="gallery">${m.images.map((p) => `<a href="${img(p)}" target="_blank" rel="noopener"><img src="${img(p)}" alt="" loading="lazy"></a>`).join("")}</div>` : ""}
        ${siblings.length > 1 ? `<div class="series"><h3>${m.format === "Подкаст" ? "Все эпизоды" : "Все встречи"}</h3>
          ${siblings.map((s) => `<button data-open="${esc(s.id)}" ${s.id === m.id ? 'aria-current="true"' : ""}>${s.part}. ${esc(s.title)}</button>`).join("")}</div>` : ""}
      </div>`;
    const modal = $("#modal");
    typo($("#modalBody"));
    syncPlayer();
    if (!modal.open) modal.showModal();
    modal.scrollTop = 0;
    try { history.replaceState(null, "", "#m/" + id); } catch {}
    if (ymReady && !quiet) { try { ym(YM, "hit", location.pathname + "#m/" + id, { title: m.title }); } catch {} }
    if (!quiet) track("open_item", { id, format: m.format || "" });
    store.set("recent", [id, ...store.get("recent", []).filter((x) => x !== id)].slice(0, 8));
  }
  const closeModal = () => { if ($("#modal").open) $("#modal").close(); };
  $("#modal").addEventListener("close", () => { const id = $("#modalBody [data-player]")?.dataset.player; $("#modalBody").innerHTML = ""; if (id) refreshCard(id); try { history.replaceState(null, "", location.pathname); } catch {} renderRecent(); });
  $("#modalClose").addEventListener("click", closeModal);
  $("#modal").addEventListener("click", (e) => { if (e.target.id === "modal") closeModal(); });
  function openFromHash() { const m = location.hash.match(/^#m\/(.+)$/); if (m) openItem(decodeURIComponent(m[1])); }

  /* ---------- Аудиоплеер ---------- */
  // Один плеер на всю страницу: запись продолжает играть, если закрыть карточку,
  // а место остановки запоминается в браузере (никуда не отправляется).
  function fmt(s) {
    s = Math.max(0, Math.floor(s || 0));
    const h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60), x = String(s % 60).padStart(2, "0");
    return h ? `${h}:${String(m).padStart(2, "0")}:${x}` : `${m}:${x}`;
  }
  const audio = new Audio();
  audio.preload = "metadata";
  const pl = { id: null, lastSave: 0, marks: new Set(), loading: false, awake: false };
  const SPEEDS = [1, 1.25, 1.5, 2];
  const speedLabel = () => String(store.get("speed", 1)).replace(".", ",") + "×";
  const blobs = {};
  async function audioSrc(m) {
    if (!CK) return (window.__AUD && window.__AUD[m.audio]) || m.audio.split("/").map(encodeURIComponent).join("/");
    if (blobs[m.id]) return blobs[m.id];
    const r = await fetch(m.audio);
    if (!r.ok) throw new Error("audio");
    const url = URL.createObjectURL(new Blob([await decryptBuf(await r.arrayBuffer())], { type: "audio/mpeg" }));
    for (const k in blobs) { URL.revokeObjectURL(blobs[k]); delete blobs[k]; }
    return (blobs[m.id] = url);
  }
  // iOS разрешает запуск звука только прямо по нажатию, а запись сначала нужно скачать и расшифровать.
  // Поэтому при первом нажатии «будим» плеер беззвучным звуком, а потом включаем запись.
  const SILENT = "data:audio/wav;base64,UklGRiYAAABXQVZFZm10IBAAAAABAAEAQB8AAEAfAAABAAgAZGF0YQIAAACAgA==";
  function wakeAudio() {
    if (pl.awake) return;
    pl.awake = true;
    try { audio.src = SILENT; audio.play().catch(() => {}); } catch {}
  }
  const nextOf = (m) => m.series ? items.filter((x) => x.series === m.series && (x.part || 0) > (m.part || 0) && x.audio && x.audio !== "soon").sort((a, b) => a.part - b.part)[0] : null;
  const ICON = {
    play: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M8 5.2v13.6L19 12z"/></svg>',
    pause: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M6.5 5h4v14h-4zM13.5 5h4v14h-4z"/></svg>',
  };
  /* ---------- Статистика (Яндекс Метрика) ---------- */
  // Номер счётчика подставляет сборка (GP_METRIKA). Метрика грузится только после согласия на cookie.
  // Вебвизор выключен: он записывал бы расшифрованные материалы на серверы Яндекса.
  const YM = $('meta[name="gp-metrika"]')?.content.trim() || "";
  let ymReady = false;
  function startMetrika() {
    if (ymReady || !YM) return;
    ymReady = true;
    (function (m, e, t, r, i, k, a) {
      m[i] = m[i] || function () { (m[i].a = m[i].a || []).push(arguments); };
      m[i].l = 1 * new Date();
      k = e.createElement(t); a = e.getElementsByTagName(t)[0]; k.async = 1; k.src = r; a.parentNode.insertBefore(k, a);
    })(window, document, "script", "https://mc.yandex.ru/metrika/tag.js", "ym");
    ym(YM, "init", { clickmap: true, trackLinks: true, accurateTrackBounce: true, webvisor: false, defer: false });
    if (accessGroup) ym(YM, "userParams", { group: accessGroup });
  }
  function track(event, params = {}) {
    if (!ymReady) return;
    const m = params.id && byId[params.id];
    if (m) Object.assign(params, { title: m.title, section: secById[m.section]?.title || m.section });
    try { ym(YM, "reachGoal", event, { ...params, group: accessGroup || "—" }); } catch {}
  }
  function initConsent() {
    if (!YM) { $("#noStats").hidden = true; return; }
    const c = store.get("consent", null);
    if (c === "yes") return startMetrika();
    if (c === "no") { const n = $("#noStats"); n.textContent = "Включить статистику"; n.dataset.action = "stats-on"; return; }
    const bar = $("#cookie");
    bar.hidden = false;
    bar.addEventListener("click", (e) => {
      const b = e.target.closest("[data-consent]");
      if (!b) return;
      store.set("consent", b.dataset.consent);
      bar.hidden = true;
      if (b.dataset.consent === "yes") { startMetrika(); track("visit"); }
    });
  }

  function playerHTML(m) {
    const p = store.get("pos", {})[m.id];
    return `<div class="player" data-player="${esc(m.id)}">
      <button class="player__play" data-pl="toggle" aria-label="Слушать">${ICON.play}</button>
      <div class="player__main">
        <input class="player__range" type="range" min="0" max="1000" value="0" data-pl-seek aria-label="Перемотка">
        <div class="player__row">
          <span class="player__time"><span data-pl-time>${fmt(p)}</span> / <span data-pl-dur>${m.duration ? fmt(m.duration) : "–:––"}</span></span>
          <span class="player__ctrls">
            <button data-pl="back" aria-label="Назад на 15 секунд">−15 с</button>
            <button data-pl="fwd" aria-label="Вперёд на 15 секунд">+15 с</button>
            <button data-pl="speed" aria-label="Скорость">${speedLabel()}</button>
          </span>
        </div>
        <p class="player__note" data-pl-note>${p ? `Вы остановились на ${fmt(p)}. <button data-pl="restart">Начать сначала</button>` : ""}</p>
      </div></div>`;
  }

  const mini = document.createElement("div");
  mini.className = "mini";
  mini.hidden = true;
  mini.innerHTML = `<button class="player__play" data-pl="toggle" aria-label="Слушать">${ICON.play}</button>
    <button class="mini__title" data-open=""><small></small><span></span></button>
    <span class="mini__time"><span data-pl-time>0:00</span> / <span data-pl-dur>–:––</span></span>
    <button class="mini__close" data-pl="close" aria-label="Закрыть плеер">×</button>
    <span class="mini__bar"><i></i></span>`;
  document.body.append(mini);

  function syncPlayer() {
    const d = audio.duration, has = isFinite(d) && d > 0;
    document.querySelectorAll("[data-player]").forEach((el) => {
      const on = !!pl.id && el.dataset.player === pl.id, playing = on && !audio.paused;
      const btn = el.querySelector('[data-pl="toggle"]');
      btn.innerHTML = playing ? ICON.pause : ICON.play;
      btn.setAttribute("aria-label", playing ? "Пауза" : "Слушать");
      el.classList.toggle("is-playing", playing);
      el.classList.toggle("is-loading", on && pl.loading);
      btn.setAttribute("aria-busy", on && pl.loading ? "true" : "false");
      const sp = el.querySelector('[data-pl="speed"]');
      if (sp) sp.textContent = speedLabel();
      if (!on) return;
      el.querySelector("[data-pl-time]").textContent = fmt(audio.currentTime);
      if (has) el.querySelector("[data-pl-dur]").textContent = fmt(d);
      const r = el.querySelector("[data-pl-seek]");
      if (r && has && !r.dragging) { r.value = Math.round((audio.currentTime / d) * 1000); r.style.setProperty("--p", r.value / 10 + "%"); }
      const bar = el.querySelector(".mini__bar i");
      if (bar) bar.style.width = has ? (audio.currentTime / d) * 100 + "%" : "0";
    });
    mini.hidden = !pl.id;
    document.body.classList.toggle("has-mini", !!pl.id);
  }

  function savePos() {
    if (!pl.id || audio.ended || pl.loading || audio.currentTime <= 5) return;
    const p = store.get("pos", {});
    p[pl.id] = Math.floor(audio.currentTime);
    store.set("pos", p);
  }
  async function load(m, at) {
    if (pl.id === m.id) return true;
    savePos();
    pl.id = m.id; pl.marks = new Set(); pl.loading = true;
    syncPlayer();
    let src;
    try { src = await audioSrc(m); }
    catch {
      if (pl.id === m.id) {
        pl.loading = false; syncPlayer();
        const note = document.querySelector(`.player[data-player="${CSS.escape(m.id)}"] [data-pl-note]`);
        if (note) note.textContent = "Не получилось загрузить запись. Проверьте интернет и попробуйте ещё раз.";
        pl.id = null; syncPlayer();
      }
      return false;
    }
    if (pl.id !== m.id) return false;
    pl.loading = false;
    audio.src = src;
    audio.defaultPlaybackRate = audio.playbackRate = store.get("speed", 1);
    const start = at ?? store.get("pos", {})[m.id];
    if (start) audio.addEventListener("loadedmetadata", () => { audio.currentTime = start; }, { once: true });
    mini.dataset.player = m.id;
    mini.querySelector(".mini__title").dataset.open = m.id;
    mini.querySelector(".mini__title small").textContent = m.series ? `«${m.series}»` : secById[m.section]?.title || "";
    mini.querySelector(".mini__title span").textContent = m.title;
    if ("mediaSession" in navigator) {
      try {
        navigator.mediaSession.metadata = new MediaMetadata({
          title: m.title, artist: hostNames(m) || "Good Point", album: m.series || secById[m.section]?.title || "",
          artwork: m.cover ? [{ src: new URL(img(m.cover), location.href).href }] : [],
        });
      } catch {}
    }
    return true;
  }
  async function playItem(id) {
    const m = byId[id];
    if (!m) return;
    wakeAudio();
    if (await load(m)) { audio.play().catch(() => {}); syncPlayer(); }
  }
  function refreshCard(id) {
    const m = byId[id], el = document.querySelector(`.card[data-open="${CSS.escape(id)}"] .card__action`);
    if (m && el) el.textContent = action(m).label + " →";
  }

  document.addEventListener("click", (e) => {
    const b = e.target.closest("[data-pl]");
    if (!b) return;
    e.stopPropagation();
    const id = b.closest("[data-player]")?.dataset.player, cur = id && id === pl.id;
    if (cur && pl.loading && b.dataset.pl !== "close") return;
    switch (b.dataset.pl) {
      case "toggle": cur ? (audio.paused ? audio.play().catch(() => {}) : audio.pause()) : playItem(id); break;
      case "back": if (cur) audio.currentTime = Math.max(0, audio.currentTime - 15); break;
      case "fwd": if (cur) audio.currentTime = Math.min(audio.duration || 0, audio.currentTime + 15); break;
      case "speed": {
        const v = SPEEDS[(SPEEDS.indexOf(store.get("speed", 1)) + 1) % SPEEDS.length];
        store.set("speed", v); audio.playbackRate = v; break;
      }
      case "restart": {
        const p = store.get("pos", {}); delete p[id]; store.set("pos", p);
        b.closest("[data-pl-note]").textContent = "";
        if (cur) { audio.currentTime = 0; audio.play().catch(() => {}); } else playItem(id);
        break;
      }
      case "next": openItem(b.dataset.next); playItem(b.dataset.next); break;
      case "close": audio.pause(); savePos(); refreshCard(pl.id); pl.id = null; audio.removeAttribute("src"); audio.load(); break;
    }
    syncPlayer();
  }, true);
  document.addEventListener("input", (e) => {
    const r = e.target.closest("[data-pl-seek]");
    if (!r) return;
    r.dragging = true;
    r.style.setProperty("--p", r.value / 10 + "%");
    const id = r.closest("[data-player]").dataset.player, d = audio.duration;
    if (id === pl.id && isFinite(d)) r.closest("[data-player]").querySelector("[data-pl-time]").textContent = fmt((r.value / 1000) * d);
  });
  document.addEventListener("change", async (e) => {
    const r = e.target.closest("[data-pl-seek]");
    if (!r) return;
    r.dragging = false;
    const id = r.closest("[data-player]").dataset.player, frac = r.value / 1000;
    if (id === pl.id && pl.loading) return;
    if (id === pl.id && isFinite(audio.duration)) audio.currentTime = frac * audio.duration;
    else {
      wakeAudio();
      audio.addEventListener("loadedmetadata", () => { audio.currentTime = frac * audio.duration; }, { once: true });
      if (!(await load(byId[id], 0))) return;
    }
    if (audio.paused) audio.play().catch(() => {});
  });

  audio.addEventListener("timeupdate", () => {
    syncPlayer();
    if (Date.now() - pl.lastSave > 5000) { pl.lastSave = Date.now(); savePos(); }
    const d = audio.duration;
    if (isFinite(d) && !pl.loading && audio.src !== SILENT) for (const q of [25, 50, 75]) if (audio.currentTime / d * 100 >= q && !pl.marks.has(q)) { pl.marks.add(q); track("audio_progress", { id: pl.id, percent: q }); }
  });
  audio.addEventListener("play", () => { if (audio.src !== SILENT && !pl.loading) track("audio_play", { id: pl.id }); syncPlayer(); });
  audio.addEventListener("pause", () => { savePos(); syncPlayer(); });
  audio.addEventListener("loadedmetadata", syncPlayer);
  audio.addEventListener("ended", () => {
    const id = pl.id, m = byId[id];
    if (!m || pl.loading || audio.src.startsWith("data:audio/wav")) return;
    const p = store.get("pos", {}); delete p[id]; store.set("pos", p);
    store.set("done", { ...store.get("done", {}), [id]: true });
    track("audio_complete", { id });
    refreshCard(id);
    const next = nextOf(m), note = document.querySelector(`.player[data-player="${CSS.escape(id)}"] [data-pl-note]`);
    if (note) note.innerHTML = next ? `Прослушано. <button data-pl="next" data-next="${esc(next.id)}">Следующий эпизод: ${esc(next.title)} →</button>` : "Прослушано ✓";
    syncPlayer();
  });
  audio.addEventListener("error", () => {
    if (!pl.id || pl.loading || !audio.getAttribute("src")) return;
    const note = document.querySelector(`.player[data-player="${CSS.escape(pl.id)}"] [data-pl-note]`);
    if (note) note.textContent = "Не получилось загрузить запись. Проверьте интернет и попробуйте ещё раз.";
  });
  addEventListener("pagehide", savePos);
  document.addEventListener("visibilitychange", () => { if (document.hidden) savePos(); });
  if ("mediaSession" in navigator) {
    const ms = navigator.mediaSession, set = (a, f) => { try { ms.setActionHandler(a, f); } catch {} };
    set("play", () => audio.play()); set("pause", () => audio.pause());
    set("seekbackward", () => { audio.currentTime = Math.max(0, audio.currentTime - 15); });
    set("seekforward", () => { audio.currentTime = Math.min(audio.duration || 0, audio.currentTime + 15); });
  }
  $("#logout").addEventListener("click", () => { audio.pause(); savePos(); pl.id = null; syncPlayer(); });

  /* ---------- События ---------- */
  const goCatalog = () => $("#catalog").scrollIntoView({ behavior: "smooth" });
  document.addEventListener("click", (e) => {
    const favBtn = e.target.closest("[data-fav]");
    if (favBtn) {
      e.stopPropagation();
      const id = favBtn.dataset.fav;
      favorites.has(id) ? favorites.delete(id) : favorites.add(id);
      track(favorites.has(id) ? "favorite_add" : "favorite_remove", { id });
      store.set("favorites", [...favorites]);
      renderChips(); renderResults();
      if ($("#modal").open) openItem(id, true);
      return;
    }
    const link = e.target.closest("a[href]");
    if (link && /^https?:/.test(link.href) && !link.href.startsWith(location.origin)) {
      const host = new URL(link.href).hostname.replace(/^www\./, "");
      const inItem = $("#modal").open && link.closest("#modal") && $("#modalBody [data-fav]")?.dataset.fav;
      if (inItem && link.closest(".modal__actions")) track("material_link", { id: inItem, host });
      else if (host.endsWith("good-point.ru")) track("consult_click", inItem ? { id: inItem } : {});
      else if (host === "t.me") track("telegram_click");
      else if (inItem) track("host_link", { id: inItem, host });
    }
    const open = e.target.closest("[data-open]");
    if (open) { openItem(open.dataset.open); return; }
    const sec = e.target.closest("[data-section]");
    if (sec) {
      state.section = sec.dataset.section;
      if (sec.classList.contains("tile") || sec.closest(".group")) { state.favoritesOnly = false; goCatalog(); }
      renderChips(); renderResults(); return;
    }
    const act = e.target.closest("[data-action]");
    if (act) {
      const a = act.dataset.action;
      if (a === "stats-on") { e.preventDefault(); store.set("consent", null); location.reload(); return; }
      if (a === "no-stats") { e.preventDefault(); store.set("consent", "no"); location.reload(); return; }
      if (a === "top") { e.preventDefault(); scrollTo({ top: 0, behavior: "smooth" }); }
      if (a === "favorites") { e.preventDefault(); state.favoritesOnly = true; state.section = "all"; renderChips(); renderResults(); goCatalog(); }
      if (a === "sections") { e.preventDefault(); state.favoritesOnly = false; renderChips(); renderResults(); $("#sections").scrollIntoView({ behavior: "smooth" }); }
    }
  });
  document.addEventListener("keydown", (e) => { if (e.key === "Enter" && e.target.matches(".card")) openItem(e.target.dataset.open); });
  let searchTimer;
  $("#search").addEventListener("input", (e) => {
    state.query = e.target.value.trim(); renderResults();
    clearTimeout(searchTimer);
    if (state.query.length >= 3) searchTimer = setTimeout(() => track("search", { query: state.query.toLowerCase().slice(0, 60) }), 1500);
  });
  $("#promo").addEventListener("click", async () => {
    track("promo_copy");
    try { await navigator.clipboard.writeText("BAZA"); $("#promoHint").textContent = "скопировано ✓"; }
    catch { $("#promoHint").textContent = "промокод: BAZA"; }
  });
  addEventListener("scroll", () => $(".header").classList.toggle("is-scrolled", scrollY > 8), { passive: true });

  showApp();
})();
