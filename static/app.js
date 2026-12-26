/* NIGHTHAWK-X 3.2.0 dashboard — vanilla JS, 4 languages (en/fa/ru/zh) + FX engine */
"use strict";

const I18N = {
  en: {
    brandSub: "SECURITY ASSESSMENT", navScan: "New Scan", navFindings: "Findings",
    navTech: "Recon", navHistory: "History", navAbout: "About & Safety",
    pageTitle: "Authorized Web Security Assessment", engineReady: "engine ready",
    scanEyebrow: "ASSESS A TARGET", scanTitle: "New Assessment",
    scanSub: "Detection-only review of a public target you are authorized to assess.",
    targetUrl: "Target URL", profile: "Profile",
    passive: "Passive — single page + DNS + TLS",
    safeActive: "Safe Active — + crawl & sensitive paths",
    start: "Start Assessment", scanning: "Assessing…",
    authorization: "I own this target or have explicit written permission to assess it.",
    safetyTitle: "Safety boundary",
    safetyText: "GET/OPTIONS requests only. No exploits, payloads, form submissions, brute force or destructive tests.",
    findingsSub: "Each finding shows the attacker's path and the fix. Content of saved reports.",
    techSub: "Technologies, TLS, DNS records and crawl stats from the last assessment.",
    historySub: "Locally stored assessments (SQLite + JSON files).",
    noFindings: "Run a scan first — findings from saved reports appear here.",
    noData: "No data yet.", thTime: "Time", thRisk: "Risk", thCounts: "Findings",
    thActions: "Report", errAuth: "Confirm the authorization checkbox first.",
    errTarget: "Enter a target URL.", scanFail: "Assessment failed: ",
    aboutH: "What NIGHTHAWK-X does",
    aboutP1: "A low-impact, detection-only web security assessment platform: security headers, CSP audit, TLS & certificate checks, cookie flags, CORS posture, DNS email-security records (SPF/DMARC/CAA), technology fingerprinting, sensitive-path exposure and a limited same-host crawl — each finding explains how an attacker would abuse the weakness and how to fix it.",
    aboutH2: "What it never does", never1: "No exploit payloads, no SQL injection / XSS attack strings.",
    never2: "No form submissions, credential collection or brute force.",
    never3: "No destructive, state-changing or high-volume requests.",
    never4: "Redirects are never followed; private/reserved targets are rejected.",
    faNote: "This tool is for authorized, responsible assessment only; every finding explains the attacker's abuse path and the fix.",
    footer: "authorized low-impact security assessment platform.",
    attack: "Attack scenario — how an attacker uses this",
    evidence: "Evidence observed", fix: "Remediation", refs: "References",
    checksLog: "Check log", categories: "Categories", download: "Download",
    htmlReport: "HTML report", jsonReport: "JSON", mdReport: "Markdown",
    viewFindings: "View findings page", confirmDelete: "Delete this report?",
    target: "Target", profileLbl: "Profile", duration: "Duration",
    technologies: "Technologies", tls: "TLS", dns: "DNS", crawl: "Crawl",
    forms: "Forms inventoried", links: "Links inventoried", pages: "Pages fetched",
    hintNoPayload: "no payloads · no intrusion",
    phaseInit: "Initializing engine…", phaseConn: "Establishing connection…",
    phaseTls: "Inspecting transport & TLS…", phaseHdr: "Auditing headers & CSP…",
    phaseCookie: "Reviewing cookies & CORS…", phaseDns: "Resolving DNS records…",
    phaseFp: "Fingerprinting technologies…", phaseCrawl: "Crawling & probing paths…",
    phaseDone: "Compiling report…", engineBusy: "engine busy",
  },
  fa: {
    brandSub: "ارزیابی امنیتی", navScan: "اسکن جدید", navFindings: "یافته‌ها",
    navTech: "رکن", navHistory: "تاریخچه", navAbout: "درباره و ایمنی",
    pageTitle: "ارزیابی امنیت وبِ مجاز", engineReady: "موتور آماده است",
    scanEyebrow: "ارزیابی یک هدف", scanTitle: "ارزیابی جدید",
    scanSub: "بررسی صرفاً تشخیصیِ یک هدف عمومی که مجاز به ارزیابی آن هستید.",
    targetUrl: "آدرس هدف", profile: "پروفایل",
    passive: "غیرفعال — یک صفحه + DNS + TLS",
    safeActive: "ایمنِ فعال — + کراول و مسیرهای حساس",
    start: "شروع ارزیابی", scanning: "در حال ارزیابی…",
    authorization: "مالک این هدف هستم یا اجازه‌ی کتبی صریح برای ارزیابی دارم.",
    safetyTitle: "مرز ایمنی",
    safetyText: "فقط درخواست‌های GET/OPTIONS. بدون اکسپلویت، payload، ارسال فرم، brute force یا تست مخرب.",
    findingsSub: "هر یافته مسیر مهاجم و راه رفع را نشان می‌دهد؛ محتوای گزارش‌های ذخیره‌شده.",
    techSub: "تکنولوژی‌ها، TLS، رکوردهای DNS و آمار کراولِ آخرین ارزیابی.",
    historySub: "ارزیابی‌های ذخیره‌شده‌ی محلی (SQLite + فایل JSON).",
    noFindings: "اول یک اسکن اجرا کنید — یافته‌های گزارش‌های ذخیره‌شده اینجا نمایش داده می‌شوند.",
    noData: "هنوز داده‌ای نیست.", thTime: "زمان", thRisk: "ریسک", thCounts: "یافته‌ها",
    thActions: "گزارش", errAuth: "ابتدا تأیید مجوز را تیک بزنید.",
    errTarget: "آدرس هدف را وارد کنید.", scanFail: "ارزیابی ناموفق بود: ",
    aboutH: "نایت‌هاوک-ایکس چه می‌کند",
    aboutP1: "پلتفرم ارزیابی امنیت وب با اثر کم و صرفاً تشخیصی: هدرهای امنیتی، تحلیل CSP، بررسی TLS و گواهی، فلگ‌های کوکی، وضعیت CORS، رکوردهای ایمنی ایمیل در DNS (SPF/DMARC/CAA)، انگشت‌نگاری تکنولوژی، افشای مسیرهای حساس و کراول محدود همان هاست — هر یافته توضیح می‌دهد مهاجم چگونه از ضعف سوءاستفاده می‌کند و چگونه رفع شود.",
    aboutH2: "هرگز چه می‌کند", never1: "هیچ payload اکسپلویت یا رشته‌ی حمله‌ی SQLi/XSS ارسال نمی‌شود.",
    never2: "هیچ ارسال فرم، جمع‌آوری credential یا brute force وجود ندارد.",
    never3: "هیچ درخواست مخرب، تغییردهنده‌ی وضعیت یا پرب‌حجم ارسال نمی‌شود.",
    never4: "ریدایرکت‌ها هرگز دنبال نمی‌شوند؛ اهداف خصوصی/رزرو رد می‌شوند.",
    faNote: "این ابزار فقط برای ارزیابی مجاز و مسئولانه است؛ هر یافته مسیر سوءاستفاده مهاجم و راه رفع را توضیح می‌دهد.",
    footer: "پلتفرم ارزیابی امنیتی کم‌اثرِ مجاز.",
    attack: "سناریوی حمله — مهاجم چگونه از این استفاده می‌کند",
    evidence: "شواهد مشاهده‌شده", fix: "راه رفع", refs: "مراجع",
    checksLog: "گزارش چک‌ها", categories: "دسته‌ها", download: "دانلود",
    htmlReport: "گزارش HTML", jsonReport: "JSON", mdReport: "Markdown",
    viewFindings: "نمایش صفحه‌ی یافته‌ها", confirmDelete: "این گزارش حذف شود؟",
    target: "هدف", profileLbl: "پروفایل", duration: "مدت",
    technologies: "تکنولوژی‌ها", tls: "TLS", dns: "DNS", crawl: "کراول",
    forms: "فرم‌های فهرست‌شده", links: "لینک‌های فهرست‌شده", pages: "صفحات دریافت‌شده",
    hintNoPayload: "بدون پیلود · بدون نفوذ",
    phaseInit: "راه‌اندازی موتور…", phaseConn: "برقراری اتصال…",
    phaseTls: "بازرسی انتقال و TLS…", phaseHdr: "تحلیل هدرها و CSP…",
    phaseCookie: "بررسی کوکی‌ها و CORS…", phaseDns: "تفسیر رکوردهای DNS…",
    phaseFp: "انگشت‌نگاری تکنولوژی…", phaseCrawl: "کراول و بررسی مسیرها…",
    phaseDone: "تهیه گزارش…", engineBusy: "موتور مشغول است",
  },
  ru: {
    brandSub: "АУДИТ БЕЗОПАСНОСТИ", navScan: "Новое сканирование", navFindings: "Находки",
    navTech: "Разведка", navHistory: "История", navAbout: "О проекте и безопасности",
    pageTitle: "Авторизованный аудит веб-безопасности", engineReady: "движок готов",
    scanEyebrow: "ОЦЕНИТЬ ЦЕЛЬ", scanTitle: "Новая оценка",
    scanSub: "Детектирующий обзор публичной цели, которую вы вправе оценивать.",
    targetUrl: "URL цели", profile: "Профиль",
    passive: "Пассивный — страница + DNS + TLS",
    safeActive: "Безопасно-активный — + обход и чувствительные пути",
    start: "Начать оценку", scanning: "Оценка…",
    authorization: "Я владею этой целью или имею письменное разрешение на её оценку.",
    safetyTitle: "Граница безопасности",
    safetyText: "Только запросы GET/OPTIONS. Никаких эксплойтов, payload, отправки форм, brute force или деструктивных тестов.",
    findingsSub: "Каждая находка показывает путь атакующего и способ устранения.",
    techSub: "Технологии, TLS, DNS-записи и статистика обхода последней оценки.",
    historySub: "Локально сохранённые оценки (SQLite + JSON).",
    noFindings: "Сначала выполните сканирование.", noData: "Данных пока нет.",
    thTime: "Время", thRisk: "Риск", thCounts: "Находки", thActions: "Отчёт",
    errAuth: "Сначала подтвердите авторизацию.", errTarget: "Введите URL цели.",
    scanFail: "Ошибка оценки: ",
    aboutH: "Что делает NIGHTHAWK-X",
    aboutP1: "Платформа малоинвазивной детектирующей оценки веб-безопасности: security-заголовки, аудит CSP, TLS и сертификаты, флаги cookie, CORS, DNS-записи (SPF/DMARC/CAA), отпечатки технологий, доступность чувствительных путей и ограниченный обход — каждая находка объясняет, как злоумышленник использовал бы уязвимость и как её устранить.",
    aboutH2: "Чего никогда не делает", never1: "Никаких эксплойт-payload или SQLi/XSS строк.",
    never2: "Никакой отправки форм, сбора учетных данных или brute force.",
    never3: "Никаких деструктивных или state-changing запросов.",
    never4: "Редиректы не отслеживаются; приватные цели отклоняются.",
    faNote: "Инструмент только для авторизованной ответственной оценки.",
    footer: "авторизованная платформа аудита безопасности.",
    attack: "Сценарий атаки — как атакующий это использует",
    evidence: "Наблюдаемое доказательство", fix: "Устранение", refs: "Ссылки",
    checksLog: "Журнал проверок", categories: "Категории", download: "Скачать",
    htmlReport: "HTML-отчёт", jsonReport: "JSON", mdReport: "Markdown",
    viewFindings: "Открыть находки", confirmDelete: "Удалить этот отчёт?",
    target: "Цель", profileLbl: "Профиль", duration: "Длительность",
    technologies: "Технологии", tls: "TLS", dns: "DNS", crawl: "Обход",
    forms: "Форм", links: "Ссылок", pages: "Страниц",
    hintNoPayload: "без payload · без вторжений",
    phaseInit: "Инициализация движка…", phaseConn: "Установка соединения…",
    phaseTls: "Проверка транспорта и TLS…", phaseHdr: "Аудит заголовков и CSP…",
    phaseCookie: "Обзор cookie и CORS…", phaseDns: "Разбор DNS-записей…",
    phaseFp: "Снятие отпечатков технологий…", phaseCrawl: "Обход и проверка путей…",
    phaseDone: "Подготовка отчёта…", engineBusy: "движок занят",
  },
  zh: {
    brandSub: "安全评估", navScan: "新建扫描", navFindings: "发现",
    navTech: "侦察", navHistory: "历史", navAbout: "关于与安全",
    pageTitle: "授权的 Web 安全评估", engineReady: "引擎就绪",
    scanEyebrow: "评估目标", scanTitle: "新建评估",
    scanSub: "对您被授权评估的公共目标进行仅检测式审查。",
    targetUrl: "目标 URL", profile: "配置",
    passive: "被动 — 单页 + DNS + TLS",
    safeActive: "安全主动 — + 爬取与敏感路径",
    start: "开始评估", scanning: "评估中…",
    authorization: "我拥有该目标或持有明确的书面评估授权。",
    safetyTitle: "安全边界",
    safetyText: "仅 GET/OPTIONS 请求。无漏洞利用、无 payload、无表单提交、无暴力破解、无破坏性测试。",
    findingsSub: "每个发现都展示攻击者路径与修复方法。",
    techSub: "最近一次评估的技术、TLS、DNS 记录与爬取统计。",
    historySub: "本地保存的评估（SQLite + JSON）。",
    noFindings: "请先运行扫描。", noData: "暂无数据。",
    thTime: "时间", thRisk: "风险", thCounts: "发现", thActions: "报告",
    errAuth: "请先勾选授权确认。", errTarget: "请输入目标 URL。",
    scanFail: "评估失败：",
    aboutH: "NIGHTHAWK-X 做什么",
    aboutP1: "低影响、仅检测的 Web 安全评估平台：安全头、CSP 审计、TLS 与证书检查、Cookie 标志、CORS 姿态、DNS 邮件安全记录（SPF/DMARC/CAA）、技术指纹、敏感路径暴露与有限同站爬取——每个发现都解释攻击者如何滥用该弱点以及如何修复。",
    aboutH2: "绝不做什么", never1: "不发送任何漏洞利用 payload 或 SQLi/XSS 攻击字符串。",
    never2: "不提交表单、不收集凭据、不暴力破解。",
    never3: "不发起破坏性、状态改变或高流量请求。",
    never4: "从不跟随重定向；拒绝私有/保留目标。",
    faNote: "本工具仅用于授权与负责任的评估。",
    footer: "授权的低影响安全评估平台。",
    attack: "攻击场景——攻击者如何利用",
    evidence: "观察到的证据", fix: "修复建议", refs: "参考",
    checksLog: "检查日志", categories: "类别", download: "下载",
    htmlReport: "HTML 报告", jsonReport: "JSON", mdReport: "Markdown",
    viewFindings: "查看发现页", confirmDelete: "删除该报告？",
    target: "目标", profileLbl: "配置", duration: "耗时",
    technologies: "技术栈", tls: "TLS", dns: "DNS", crawl: "爬取",
    forms: "表单", links: "链接", pages: "已抓取页面",
    hintNoPayload: "无载荷 · 无入侵",
    phaseInit: "初始化引擎…", phaseConn: "建立连接…",
    phaseTls: "检查传输层与 TLS…", phaseHdr: "审计安全头与 CSP…",
    phaseCookie: "检查 Cookie 与 CORS…", phaseDns: "解析 DNS 记录…",
    phaseFp: "识别技术指纹…", phaseCrawl: "爬取与探测路径…",
    phaseDone: "生成报告…", engineBusy: "引擎忙碌",
  },
};

const SEV_COLORS = {Critical:"#ff4d4d",High:"#ff8a3d",Medium:"#ffd166",Low:"#74c69d",Info:"#8d99ae"};
const RISK_COLORS = {Critical:"#ff4d4d",High:"#ff8a3d",Medium:"#ffd166",Low:"#74c69d",Informational:"#8d99ae"};
let lang = "en";
let lastReport = null;

const $ = (s) => document.querySelector(s);
const t = (k) => (I18N[lang] && I18N[lang][k]) || I18N.en[k] || k;

function applyLang() {
  document.querySelectorAll("[data-i18n]").forEach((el) => {
    el.textContent = t(el.dataset.i18n);
  });
  document.documentElement.lang = lang;
  document.documentElement.dir = lang === "fa" ? "rtl" : "ltr";
  localStorage.setItem("nighthawk-lang", lang);
}

/* ---------------- navigation (with page transition replay) ---------------- */
document.querySelectorAll(".nav-item").forEach((link) => {
  link.addEventListener("click", (e) => {
    e.preventDefault();
    document.querySelectorAll(".nav-item").forEach((n) => n.classList.remove("active"));
    link.classList.add("active");
    document.querySelectorAll(".content").forEach((p) => p.classList.add("hidden"));
    const page = document.getElementById("page-" + link.dataset.page);
    if (page) {
      page.classList.remove("hidden");
      replayPageIn(page);          /* re-run entrance animation */
      if (link.dataset.page === "findings" && lastReport) fillFindingsPage();
      if (link.dataset.page === "history") loadHistory();
    }
  });
});

function replayPageIn(page) {
  page.style.animation = "none";
  void page.offsetWidth;      /* force reflow */
  page.style.animation = "";
}

$("#language").addEventListener("change", () => {
  lang = $("#language").value;
  applyLang();
  if (lastReport) renderResult(lastReport);
});

/* ---------------- scan (with FX overlay) ---------------- */
const PHASE_KEYS = ["phaseInit", "phaseConn", "phaseTls", "phaseHdr",
  "phaseCookie", "phaseDns", "phaseFp", "phaseCrawl", "phaseDone"];
let phaseTimer = null;

function showScanFx() {
  const ov = document.getElementById("scanOverlay");
  const status = document.querySelector(".status");
  let i = 0;
  document.getElementById("phaseText").textContent = t("phaseInit");
  ov.classList.add("on");
  if (status) { status.classList.add("busy"); status.lastElementChild.textContent = t("engineBusy"); }
  phaseTimer = setInterval(() => {
    i = Math.min(i + 1, PHASE_KEYS.length - 1);
    document.getElementById("phaseText").textContent = t(PHASE_KEYS[i]);
  }, 3000);
}

function hideScanFx() {
  clearInterval(phaseTimer);
  document.getElementById("scanOverlay").classList.remove("on");
  const status = document.querySelector(".status");
  if (status) { status.classList.remove("busy"); status.lastElementChild.textContent = t("engineReady"); }
}

/* ripple on the primary button */
$("#runScan").addEventListener("pointerdown", (e) => {
  const b = e.currentTarget, r = b.getBoundingClientRect();
  const s = document.createElement("span");
  s.className = "ripple";
  const size = Math.max(r.width, r.height);
  s.style.width = s.style.height = size + "px";
  s.style.left = e.clientX - r.left - size / 2 + "px";
  s.style.top = e.clientY - r.top - size / 2 + "px";
  b.appendChild(s);
  setTimeout(() => s.remove(), 600);
});

$("#runScan").addEventListener("click", async () => {
  const target = $("#target").value.trim();
  const msg = $("#scanMessage");
  if (!target) return showMsg(msg, t("errTarget"), "error");
  if (!$("#authorized").checked) return showMsg(msg, t("errAuth"), "error");
  const btn = $("#runScan");
  btn.disabled = true;
  btn.lastElementChild.textContent = t("scanning");
  showMsg(msg, "", null);
  document.getElementById("resultArea").innerHTML = "";
  showScanFx();
  try {
    const res = await fetch("/api/scan", {
      method: "POST", headers: {"Content-Type": "application/json"},
      body: JSON.stringify({target, profile: $("#profile").value, authorized: true}),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "failed");
    lastReport = data;
    renderResult(data);
    loadHistory();
  } catch (err) {
    showMsg(msg, t("scanFail") + err.message, "error");
  } finally {
    hideScanFx();
    btn.disabled = false;
    btn.lastElementChild.textContent = t("start");
  }
});

function showMsg(el, text, kind) {
  el.className = "message" + (kind ? " " + kind : "");
  el.textContent = text || "";
}

/* ---------------- render ---------------- */
function renderResult(r) {
  const color = RISK_COLORS[r.overall_risk] || "#8d99ae";
  const counts = Object.entries(r.counts)
    .map(([sev, n], i) => `<span class="chip" style="--c:${SEV_COLORS[sev]};--d:${(i * 0.07).toFixed(2)}s"><i></i>${sev}: ${n}</span>`)
    .join("");
  const findings = r.findings.length
    ? r.findings.map((f, i) => renderFinding(f, i)).join("")
    : `<div class="empty">${t("noFindings")}</div>`;
  $("#resultArea").innerHTML = `
  <div class="result-sum">
    ${gaugeSvg(r.risk_score, color)}
    <div class="riskline">
      <div class="riskword" style="color:${color}">${r.overall_risk} · ${r.risk_grade}</div>
      <div class="chips">${counts}</div>
      <div class="export-row">
        <a href="/api/report/${r.scan_id}.html" target="_blank"> ⇩ ${t("htmlReport")}</a>
        <a href="/api/report/${r.scan_id}.json"> ⇩ ${t("jsonReport")}</a>
        <a href="/api/report/${r.scan_id}.md"> ⇩ ${t("mdReport")}</a>
      </div>
    </div>
    <div style="min-width:210px;color:var(--mut);font-size:12.5px" dir="ltr">
      <div><bdi><b>${t("target")}</b></bdi>: ${esc(r.target)}</div>
      <div><bdi><b>${t("profileLbl")}</b></bdi>: ${r.profile} · <bdi><b>${t("duration")}</b></bdi>: ${r.duration_seconds}s</div>
    </div>
  </div>
  <div id="findingsArea2">${findings}</div>`;
  bindFindingToggles();
  animateGauge(r.risk_score);
  renderTech(r);
  fillFindingsPage();
}

function renderFinding(f, i) {
  const refs = (f.references || []).map((x) => `<b>${esc(x)}</b>`).join(" · ") || "—";
  return `<article class="finding-card" style="--sev:${SEV_COLORS[f.severity]};--d:${(i * 0.08).toFixed(2)}s">
    <div class="fc-head">
      <span class="sev">${f.severity}</span><h3>${esc(f.title)}</h3>
      <span class="fid">${f.id}</span><span style="color:var(--mut)">▾</span>
    </div>
    <div class="fc-meta">${esc(f.category)} · ${esc(f.confidence)} · <span class="refs">${refs}</span></div>
    <div class="fc-body">
      <div class="block attack"><h4>⚔ ${t("attack")}</h4><p>${esc(f.attack_scenario)}</p></div>
      <div class="block evidence"><h4>🔭 ${t("evidence")}</h4><pre>${esc(f.evidence)}</pre></div>
      <div class="block fix"><h4>✓ ${t("fix")}</h4><p>${esc(f.recommendation)}</p></div>
    </div></article>`;
}

function fillFindingsPage() {
  const area = document.getElementById("findingsArea");
  if (!area) return;
  if (!lastReport || !lastReport.findings.length) {
    area.innerHTML = `<div class="empty">${t("noFindings")}</div>`;
    return;
  }
  area.innerHTML = lastReport.findings
    .map((f, i) => renderFinding(f, i)).join("");
  bindFindingToggles();
}

function bindFindingToggles() {
  document.querySelectorAll(".fc-head").forEach((h) =>
    h.addEventListener("click", () => h.parentElement.classList.toggle("open")));
}

function renderTech(r) {
  const m = r.metadata || {};
  const rows = [];
  if (m.technologies && m.technologies.length)
    rows.push([t("technologies"),
      `<div class="tag-list">${m.technologies.slice(0, 20).map((x, i) => `<i style="--d:${(i * 0.05).toFixed(2)}s">${esc(x)}</i>`).join("")}</div>`]);
  if (m.tls) rows.push([t("tls"), esc(`${m.tls.version || "—"} · ${m.tls.cipher || "—"} · expires ${m.tls.expires || "—"}`)]);
  if (m.dns) {
    const d = m.dns;
    rows.push([t("dns"), esc(`SPF: ${d.spf || "none"} | DMARC: ${d.dmarc || "none"} | CAA: ${(d.caa || []).join(", ") || "none"} | MX: ${(d.mx || []).join(", ") || "—"}`)]);
  }
  if (m.crawl) rows.push([t("crawl"), esc(`${t("pages")}: ${m.crawl.pages_fetched} · ${m.crawl.requests} requests`)]);
  if (m.forms) rows.push([t("forms"), String(m.forms.length)]);
  if (m.links) rows.push([t("links"), String(m.links.length)]);
  $("#techArea").innerHTML = rows.length
    ? `<div class="panel">${rows.map(([k, v], i) => `<div class="meta-item" style="--d:${(i * 0.07).toFixed(2)}s"><span>${k}</span><span>${v}</span></div>`).join("")}</div>`
    : `<div class="empty">${t("noData")}</div>`;
}

function gaugeSvg(score, color) {
  const R = 52, C = 2 * Math.PI * R;
  return `<svg viewBox="0 0 120 120" class="gauge" data-score="${score}" data-color="${color}">
    <circle cx="60" cy="60" r="${R}" fill="none" stroke="#24262b" stroke-width="10"/>
    <circle cx="60" cy="60" r="${R}" fill="none" stroke="${color}" stroke-width="10"
      class="gauge-arc" stroke-linecap="round" stroke-dasharray="0 ${C.toFixed(1)}" transform="rotate(-90 60 60)"/>
    <text x="60" y="58" text-anchor="middle" class="gauge-num">0</text>
    <text x="60" y="78" text-anchor="middle" class="gauge-sub">/ 100</text></svg>`;
}

/* animated fill + count-up */
function animateGauge(score) {
  const svg = document.querySelector("#resultArea .gauge");
  if (!svg) return;
  const arc = svg.querySelector(".gauge-arc");
  const num = svg.querySelector(".gauge-num");
  const C = 2 * Math.PI * 52;
  const reduced = matchMedia("(prefers-reduced-motion: reduce)").matches;
  const target = Math.round((C * score) / 100);
  if (reduced) {
    arc.setAttribute("stroke-dasharray", `${target} ${C.toFixed(1)}`);
    num.textContent = score;
    return;
  }
  requestAnimationFrame(() => requestAnimationFrame(() => {
    arc.setAttribute("stroke-dasharray", `${target} ${C.toFixed(1)}`);
    const t0 = performance.now(), dur = 1200;
    (function tick(now) {
      const p = Math.min((now - t0) / dur, 1);
      num.textContent = Math.round(score * (1 - Math.pow(1 - p, 3)));
      if (p < 1) requestAnimationFrame(tick);
    })(t0);
  }));
}

function esc(v) {
  return String(v == null ? "" : v)
    .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

/* ---------------- history ---------------- */
async function loadHistory() {
  const res = await fetch("/api/history");
  const rows = await res.json();
  const tbody = document.querySelector("#historyTable tbody");
  tbody.innerHTML = rows.length ? rows.map((r, i) => {
    const c = r.counts || {};
    const counts = ["Critical", "High", "Medium", "Low"].filter((k) => c[k]).map((k) => `${k}:${c[k]}`).join(" ") || "0";
    const color = RISK_COLORS[r.overall_risk] || "#8d99ae";
    return `<tr style="--d:${(i * 0.06).toFixed(2)}s">
      <td>${esc(r.created_at.replace("T", " ").slice(0, 19))}</td>
      <td>${esc(r.target)}</td><td>${esc(r.profile)}</td>
      <td class="r" style="color:${color}">${esc(r.overall_risk)}</td>
      <td>${counts}</td>
      <td class="actions-col"><a href="/api/report/${r.scan_id}.html" target="_blank">HTML</a>
        <a href="/api/report/${r.scan_id}.json">JSON</a>
        <a href="#" class="del" data-id="${r.scan_id}">✕</a></td></tr>`;
  }).join("") : `<tr><td colspan="6" class="empty">${t("noData")}</td></tr>`;
  tbody.querySelectorAll("a.del").forEach((a) =>
    a.addEventListener("click", async (e) => {
      e.preventDefault();
      if (!confirm(t("confirmDelete"))) return;
      await fetch("/api/report/" + a.dataset.id, {method: "DELETE"});
      loadHistory();
    }));
}

/* ---------------- particle network background ---------------- */
(function particles() {
  const cv = document.getElementById("bgCanvas");
  if (!cv || matchMedia("(prefers-reduced-motion: reduce)").matches) return;
  const ctx = cv.getContext("2d");
  let W, H, nodes = [], raf = null;
  const LINK = 120, N = Math.min(70, Math.round(innerWidth / 22));

  function resize() {
    W = cv.width = innerWidth; H = cv.height = innerHeight;
  }
  function seed() {
    nodes = Array.from({length: N}, () => ({
      x: Math.random() * W, y: Math.random() * H,
      vx: (Math.random() - 0.5) * 0.35, vy: (Math.random() - 0.5) * 0.35,
      r: Math.random() * 1.6 + 0.7,
    }));
  }
  function step() {
    ctx.clearRect(0, 0, W, H);
    for (const p of nodes) {
      p.x += p.vx; p.y += p.vy;
      if (p.x < 0 || p.x > W) p.vx *= -1;
      if (p.y < 0 || p.y > H) p.vy *= -1;
      ctx.fillStyle = "rgba(255,138,61,.5)";
      ctx.beginPath(); ctx.arc(p.x, p.y, p.r, 0, 6.283); ctx.fill();
    }
    for (let i = 0; i < nodes.length; i++) {
      for (let j = i + 1; j < nodes.length; j++) {
        const dx = nodes[i].x - nodes[j].x, dy = nodes[i].y - nodes[j].y;
        const d2 = dx * dx + dy * dy;
        if (d2 < LINK * LINK) {
          const a = 1 - Math.sqrt(d2) / LINK;
          ctx.strokeStyle = `rgba(255,138,61,${(a * 0.18).toFixed(3)})`;
          ctx.lineWidth = 1;
          ctx.beginPath();
          ctx.moveTo(nodes[i].x, nodes[i].y);
          ctx.lineTo(nodes[j].x, nodes[j].y);
          ctx.stroke();
        }
      }
    }
    raf = requestAnimationFrame(step);
  }
  resize(); seed(); step();
  addEventListener("resize", () => { resize(); seed(); });
  document.addEventListener("visibilitychange", () => {
    if (document.hidden) { cancelAnimationFrame(raf); raf = null; }
    else if (!raf) step();
  });
})();

/* ---------------- boot ---------------- */
lang = localStorage.getItem("nighthawk-lang") || "en";
$("#language").value = lang;
applyLang();
loadHistory();
