// 직영점 월별 정산 API. 인증은 이 함수가 직접 한다(본사: 비밀번호→세션, 직원: 매장 링크 토큰).
import "jsr:@supabase/functions-js/edge-runtime.d.ts";
import { createClient } from "npm:@supabase/supabase-js@2";
import Anthropic from "npm:@anthropic-ai/sdk@1.21.0";
import { encodeBase64 } from "jsr:@std/encoding@1/base64";

const db = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!, {
  auth: { persistSession: false },
});
const BUCKET = "js-invoices";
const SALES = ["hall_card", "hall_cash", "delivery", "etc_sales"];
const COSTS = ["food", "drink", "supplies", "salary", "parttime", "insurance", "rent", "mgmt", "utility",
  "telecom", "cardfee", "deliveryfee", "marketing", "repair", "misc"];
const ITEMS = [...SALES, ...COSTS];
const INV_COLS = "id,store_id,created_at,status,inv_date,supplier,total,category,items,ai_note,image_path,pay_request_id,pay_status";
const REQ_COLS = "id,store_id,supplier,amount,memo,status,created_at,paid_at";

// 허용 출처는 직영점 관리 화면이 서빙되는 GitHub Pages 하나뿐이다.
const ALLOWED_ORIGINS = new Set(["https://gihyoung.github.io"]);
function corsFor(req: Request): Record<string, string> {
  const origin = req.headers.get("origin") ?? "";
  const h: Record<string, string> = {
    "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Vary": "Origin",
  };
  if (ALLOWED_ORIGINS.has(origin)) h["Access-Control-Allow-Origin"] = origin;
  return h;
}
const jsonWith = (cors: Record<string, string>, body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { ...cors, "Content-Type": "application/json" } });

class Fail extends Error {
  constructor(public status: number, message: string, public code = "") { super(message); }
}
// deno-lint-ignore no-explicit-any
type Any = any;
function ok<T>(r: { data: T; error: Any }): T {
  if (r.error) throw new Error(r.error.message);
  return r.data;
}

const enc = new TextEncoder();
const hex = (u: Uint8Array) => [...u].map((x) => x.toString(16).padStart(2, "0")).join("");
const unhex = (s: string) => Uint8Array.from(s.match(/../g) ?? [], (h) => parseInt(h, 16));
const randomHex = (n: number) => hex(crypto.getRandomValues(new Uint8Array(n)));
const sha256 = async (s: string) => hex(new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(s))));
async function pbkdf2(pw: string, saltHex: string) {
  const key = await crypto.subtle.importKey("raw", enc.encode(pw), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt: unhex(saltHex), iterations: 100000 }, key, 256);
  return hex(new Uint8Array(bits));
}
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const todayKst = () => new Date(Date.now() + 9 * 3600e3).toISOString().slice(0, 10);
const str = (v: unknown, max = 100) => String(v ?? "").trim().slice(0, max);
const isDate = (v: unknown) => typeof v === "string" && /^\d{4}-\d{2}-\d{2}$/.test(v) && !isNaN(Date.parse(v));
const isYm = (v: unknown) => typeof v === "string" && /^\d{4}-(0[1-9]|1[0-2])$/.test(v);
const isUuid = (v: unknown) => typeof v === "string" && /^[0-9a-f-]{36}$/i.test(v);
const money = (v: unknown) => Math.max(0, Math.min(1e12, Math.round(Number(v) || 0)));

// ---------- 인증 ----------
async function getAdmin() {
  const row = ok(await db.from("js_config").select("value").eq("key", "admin").maybeSingle());
  return row?.value as { salt: string; hash: string } | undefined;
}
async function setAdminPassword(pw: unknown) {
  if (typeof pw !== "string" || pw.length < 6 || pw.length > 100) throw new Fail(400, "비밀번호는 6자 이상으로 정해 주세요.");
  const salt = randomHex(16);
  ok(await db.from("js_config").upsert({ key: "admin", value: { salt, hash: await pbkdf2(pw, salt) } }));
}
async function checkPassword(pw: unknown) {
  const a = await getAdmin();
  if (!a || typeof pw !== "string" || (await pbkdf2(pw, a.salt)) !== a.hash) {
    await sleep(1000);
    throw new Fail(401, "비밀번호가 맞지 않습니다.");
  }
}
async function newSession() {
  const token = randomHex(32);
  ok(await db.from("js_sessions").insert({
    token_hash: await sha256(token), expires_at: new Date(Date.now() + 30 * 86400e3).toISOString(),
  }));
  await db.from("js_sessions").delete().lt("expires_at", new Date().toISOString());
  return token;
}
async function requireAdmin(b: Any) {
  if (typeof b.session !== "string" || b.session.length !== 64) throw new Fail(401, "로그인이 필요합니다.");
  const row = ok(await db.from("js_sessions").select("expires_at").eq("token_hash", await sha256(b.session)).maybeSingle());
  if (!row || new Date(row.expires_at) < new Date()) throw new Fail(401, "로그인이 필요합니다.");
}
async function requireStore(b: Any) {
  if (typeof b.store !== "string" || b.store.length < 16) throw new Fail(401, "매장 링크가 올바르지 않습니다.");
  const row = ok(await db.from("js_stores").select("id,brand,name").eq("token", b.store).maybeSingle());
  if (!row) throw new Fail(401, "매장 링크가 올바르지 않습니다. 본사에 새 링크를 요청해 주세요.");
  return row as { id: string; brand: string; name: string };
}

// ---------- 거래명세서 사진 인식 ----------
const aiReady = () => !!Deno.env.get("ANTHROPIC_API_KEY");
const INVOICE_FORMAT = {
  type: "json_schema",
  schema: {
    type: "object",
    properties: {
      is_invoice: { type: "boolean" },
      supplier: { type: "string" },
      date: { type: "string" },
      total: { type: "number" },
      category: { enum: ["food", "drink", "supplies", "repair", "misc"] },
      items: {
        type: "array",
        items: {
          type: "object",
          properties: { name: { type: "string" }, amount: { type: "number" } },
          additionalProperties: false,
          required: ["name", "amount"],
        },
      },
      note: { type: "string" },
    },
    additionalProperties: false,
    required: ["is_invoice", "supplier", "date", "total", "category", "items", "note"],
  },
};
const invoicePrompt = () =>
  `한국의 식당 매장이 거래처에서 물건을 납품받고 받은 거래명세서(또는 영수증, 세금계산서) 사진입니다. 매장 직원이 휴대폰으로 찍은 것이라 기울거나 손글씨가 섞여 있을 수 있습니다. 이 문서의 내용을 읽어 정산 장부에 넣을 값을 뽑아 주세요.

- is_invoice: 거래명세서·영수증·세금계산서처럼 구매 금액이 적힌 문서면 true, 아니면 false.
- supplier: 물건을 납품한 공급자(파는 쪽)의 상호. '공급받는자'는 우리 매장이므로 쓰지 않습니다.
- date: 거래일자를 YYYY-MM-DD 형식으로. 연도가 없으면 오늘(${todayKst()})과 가장 가까운 과거 날짜로 봅니다. 날짜를 알 수 없으면 빈 문자열.
- total: 이번 거래의 최종 합계 금액(원, 부가세 포함). 전잔금, 미수금, 누계 잔액은 이번 거래 금액이 아니므로 더하지 않습니다. 합계가 적혀 있지 않으면 품목 금액을 더한 값. 읽을 수 없으면 0.
- category: 품목이 주로 무엇인지. food=식자재, drink=주류·음료, supplies=소모품·포장재, repair=수리·설비, misc=그 밖.
- items: 품목별 이름과 금액(원). 읽히는 것만, 최대 30개.
- note: 흐리거나 가려서 확신하기 어려운 값이 있으면 무엇이 불확실한지 한국어 한 문장으로. 없으면 빈 문자열.

값을 지어내지 마세요. 잘못된 금액이 장부에 들어가는 것보다 0이나 빈 문자열로 두고 note에 이유를 적는 편이 낫습니다.`;

type Recognized = { fields?: Record<string, unknown>; note: string };
async function recognize(b64: string, mime: string): Promise<Recognized> {
  if (!aiReady()) return { note: "사진 자동 인식이 아직 설정되지 않았습니다. 금액을 직접 입력해 주세요." };
  const client = new Anthropic({ apiKey: Deno.env.get("ANTHROPIC_API_KEY"), timeout: 90_000, maxRetries: 1 });
  try {
    const res = await client.messages.create({
      model: Deno.env.get("ANTHROPIC_MODEL") ?? "claude-opus-5-5",
      max_tokens: 8000,
      output_config: { effort: "low", format: INVOICE_FORMAT },
      messages: [{
        role: "user",
        content: [
          { type: "image", source: { type: "base64", media_type: mime, data: b64 } },
          { type: "text", text: invoicePrompt() },
        ],
      }],
    } as Any);
    if (res.stop_reason === "refusal" || res.stop_reason === "max_tokens") {
      return { note: "사진을 자동으로 읽지 못했습니다. 금액을 직접 입력해 주세요." };
    }
    const text = res.content.find((c: Any) => c.type === "text")?.text ?? "";
    const o = JSON.parse(text);
    if (!o.is_invoice) return { note: "거래명세서로 보이지 않습니다. 사진을 확인하고 금액을 직접 입력해 주세요." };
    return {
      note: str(o.note, 300),
      fields: {
        supplier: str(o.supplier),
        inv_date: isDate(o.date) ? o.date : null,
        total: money(o.total),
        category: COSTS.includes(o.category) ? o.category : "food",
        items: (Array.isArray(o.items) ? o.items : []).slice(0, 30)
          .map((i: Any) => ({ name: str(i.name, 60), amount: money(i.amount) })),
      },
    };
  } catch (e) {
    console.error("recognize failed", e);
    if (e instanceof Anthropic.AuthenticationError) return { note: "AI 키가 올바르지 않습니다. 본사에 알려 주세요. 금액은 직접 입력할 수 있습니다." };
    if (e instanceof Anthropic.RateLimitError) return { note: "지금 자동 인식 요청이 많습니다. 금액을 직접 입력하거나 잠시 뒤 다시 시도해 주세요." };
    if (e instanceof Anthropic.APIError) return { note: `자동 인식에 실패했습니다(${e.status ?? "연결 오류"}). 금액을 직접 입력해 주세요.` };
    return { note: "자동 인식에 실패했습니다. 금액을 직접 입력해 주세요." };
  }
}
async function recognizeInto(id: string, b64: string, mime: string) {
  const r = await recognize(b64, mime);
  return ok(await db.from("js_invoices").update({ ...(r.fields ?? {}), ai_note: r.note }).eq("id", id).select(INV_COLS).single());
}
const outInv = (r: Any) => {
  const { image_path, ...rest } = r;
  return { ...rest, has_image: !!image_path };
};
async function signedUrl(path: string | null) {
  if (!path) throw new Fail(404, "보관 기간이 지나 사진이 삭제되었습니다.");
  const r = await db.storage.from(BUCKET).createSignedUrl(path, 600);
  if (r.error) throw new Fail(404, "사진을 찾지 못했습니다.");
  return { url: r.data.signedUrl };
}
function invoiceFields(b: Any) {
  if (!isDate(b.inv_date)) throw new Fail(400, "거래일자를 확인해 주세요.");
  if (!COSTS.includes(b.category)) throw new Fail(400, "분류를 선택해 주세요.");
  const total = money(b.total);
  if (!total) throw new Fail(400, "합계 금액을 입력해 주세요.");
  const f: Record<string, unknown> = { inv_date: b.inv_date, supplier: str(b.supplier), total, category: b.category, status: "done" };
  // 결제 상태: card = 매장에서 카드로 결제 완료, unpaid = 아직 안 냄. 보내지 않으면(예전 화면) 그대로 둔다.
  if (b.pay !== undefined) {
    if (b.pay !== "card" && b.pay !== "unpaid") throw new Fail(400, "카드로 결제했는지, 아직 안 냈는지 골라 주세요.");
    f.pay_status = b.pay;
  }
  return f;
}
// 같은 매장에 거래처·날짜·금액이 같은 명세서가 이미 있으면 멈춘다 (force 면 그래도 등록)
const normSup = (v: unknown) => String(v ?? "").toLowerCase().replace(/\(주\)|㈜|주식회사|\s/g, "");
async function checkDupInvoice(storeId: string, id: string, f: Any, force: unknown) {
  if (force === true) return;
  const rows = ok(await db.from("js_invoices").select("id,supplier").eq("store_id", storeId).eq("status", "done")
    .eq("inv_date", f.inv_date).eq("total", f.total).neq("id", id).limit(20)) as Any[];
  const me = normSup(f.supplier);
  if (rows.some((r) => !me || !normSup(r.supplier) || normSup(r.supplier) === me)) {
    throw new Fail(409, "같은 날짜·같은 금액의 명세서가 이미 등록되어 있어요. 같은 명세서를 두 번 올린 건 아닌지 확인해 주세요.", "dup");
  }
}
// 90일 지난 사진 파일은 지운다(금액 기록은 남김). 무료 저장 용량 1GB를 지키기 위함.
async function cleanupOldImages() {
  const cutoff = new Date(Date.now() - 90 * 86400e3).toISOString();
  const rows = ok(await db.from("js_invoices").select("id,image_path").not("image_path", "is", null)
    .lt("created_at", cutoff).limit(200)) as { id: string; image_path: string }[];
  if (!rows.length) return;
  await db.storage.from(BUCKET).remove(rows.map((r) => r.image_path));
  await db.from("js_invoices").update({ image_path: null }).in("id", rows.map((r) => r.id));
}
async function removeImages(filter: (q: Any) => Any) {
  const rows = ok(await filter(db.from("js_invoices").select("image_path").not("image_path", "is", null))) as { image_path: string }[];
  for (let i = 0; i < rows.length; i += 100) {
    await db.storage.from(BUCKET).remove(rows.slice(i, i + 100).map((r) => r.image_path));
  }
}

// ---------- 매입처 결제 요청 ----------
// 요청 금액은 항상 묶인 명세서 합계와 같게 유지한다.
async function recalcRequest(id: string | null | undefined) {
  if (!id) return;
  const rows = ok(await db.from("js_invoices").select("total").eq("pay_request_id", id)) as { total: number }[];
  ok(await db.from("js_pay_requests").update({ amount: rows.reduce((s, r) => s + Number(r.total), 0) }).eq("id", id));
}
async function requestsWithInvoices(reqs: Any[]) {
  if (!reqs.length) return [];
  const inv = ok(await db.from("js_invoices").select("id,inv_date,total,pay_request_id")
    .in("pay_request_id", reqs.map((r) => r.id)).order("inv_date")) as Any[];
  return reqs.map((r) => ({
    ...r, invoices: inv.filter((i) => i.pay_request_id === r.id).map(({ pay_request_id: _p, ...i }) => i),
  }));
}
async function staffPayData(storeId: string) {
  const [unpaid, reqs] = await Promise.all([
    // 카드로 이미 결제한 명세서는 결제 요청 대상이 아니다
    db.from("js_invoices").select("id,inv_date,supplier,total").eq("store_id", storeId).eq("status", "done")
      .eq("pay_status", "unpaid").is("pay_request_id", null).order("inv_date").limit(500),
    db.from("js_pay_requests").select(REQ_COLS).eq("store_id", storeId).order("created_at", { ascending: false }).limit(30),
  ]);
  return { unpaid: ok(unpaid), requests: await requestsWithInvoices(ok(reqs) as Any[]) };
}

// ---------- 요청 처리 ----------
type Handler = (b: Any) => Promise<unknown>;
const admin = (fn: Handler): Handler => async (b) => { await requireAdmin(b); return fn(b); };
const staff = (fn: (b: Any, s: { id: string; brand: string; name: string }) => Promise<unknown>): Handler =>
  async (b) => fn(b, await requireStore(b));

const actions: Record<string, Handler> = {
  status: async () => ({ setup: !!(await getAdmin()) }),
  setup: async (b) => {
    if (await getAdmin()) throw new Fail(403, "이미 본사 비밀번호가 설정되어 있습니다.");
    await setAdminPassword(b.password);
    return { session: await newSession() };
  },
  login: async (b) => {
    await checkPassword(b.password);
    return { session: await newSession() };
  },
  logout: admin(async (b) => {
    await db.from("js_sessions").delete().eq("token_hash", await sha256(b.session));
    return {};
  }),
  changePassword: admin(async (b) => {
    await checkPassword(b.password);
    await setAdminPassword(b.newPassword);
    await db.from("js_sessions").delete().neq("token_hash", await sha256(b.session));
    return {};
  }),

  load: admin(async () => {
    await cleanupOldImages().catch((e) => console.error("cleanup", e));
    const [brands, stores, settlements, sums, rules, imports, cfg, pending, payReq] = await Promise.all([
      db.from("js_brands").select("name").order("sort").order("name"),
      db.from("js_stores").select("id,brand,name,token").order("created_at"),
      db.from("js_settlements").select("store_id,ym,v,memo"),
      db.from("js_invoice_sums").select("*"),
      db.from("js_rules").select("key,cat"),
      db.from("js_imports").select("key,at"),
      db.from("js_config").select("value").eq("key", "inv_count").maybeSingle(),
      db.from("js_invoices").select("store_id").eq("status", "pending"),
      db.from("js_pay_requests").select("id").eq("status", "requested"),
    ]);
    return {
      brands: (ok(brands) as Any[]).map((x) => x.name), stores: ok(stores), settlements: ok(settlements),
      sums: ok(sums), rules: ok(rules), imports: ok(imports), pending: (ok(pending) as Any[]).map((x) => x.store_id),
      invCount: (ok(cfg) as Any)?.value !== false, ai: aiReady(), payReq: (ok(payReq) as Any[]).length,
    };
  }),
  saveRec: admin(async (b) => {
    if (!isYm(b.ym) || typeof b.store_id !== "string") throw new Fail(400, "잘못된 요청입니다.");
    const v: Record<string, number> = {};
    for (const k of ITEMS) { const n = money(b.v?.[k]); if (n) v[k] = n; }
    const memo = str(b.memo, 2000);
    if (!Object.keys(v).length && !memo) {
      ok(await db.from("js_settlements").delete().eq("store_id", b.store_id).eq("ym", b.ym));
    } else {
      ok(await db.from("js_settlements").upsert({ store_id: b.store_id, ym: b.ym, v, memo, updated_at: new Date().toISOString() }));
    }
    return {};
  }),
  addBrand: admin(async (b) => {
    const name = str(b.name, 40);
    if (!name) throw new Fail(400, "브랜드 이름을 입력해 주세요.");
    const n = ok(await db.from("js_brands").select("name")) as Any[];
    ok(await db.from("js_brands").upsert({ name, sort: n.length }, { onConflict: "name", ignoreDuplicates: true }));
    return {};
  }),
  addStore: admin(async (b) => {
    const name = str(b.name, 40);
    if (!name) throw new Fail(400, "매장 이름을 입력해 주세요.");
    return ok(await db.from("js_stores").insert({ name, brand: str(b.brand, 40), token: randomHex(12) }).select("id,brand,name,token").single());
  }),
  updateStore: admin(async (b) => {
    const name = str(b.name, 40);
    if (!name) throw new Fail(400, "매장 이름을 입력해 주세요.");
    ok(await db.from("js_stores").update({ name, brand: str(b.brand, 40) }).eq("id", b.id));
    return {};
  }),
  resetToken: admin(async (b) => {
    return ok(await db.from("js_stores").update({ token: randomHex(12) }).eq("id", b.id).select("id,token").single());
  }),
  deleteStore: admin(async (b) => {
    await removeImages((q) => q.eq("store_id", b.id));
    ok(await db.from("js_stores").delete().eq("id", b.id));
    await db.from("js_imports").delete().like("key", `${b.id}|%`);
    return {};
  }),
  setRules: admin(async (b) => {
    const set = Object.entries(b.set ?? {}).filter(([k, c]) => k.length <= 300 && (c === "x" || ITEMS.includes(c as string)))
      .map(([key, cat]) => ({ key, cat }));
    if (set.length) ok(await db.from("js_rules").upsert(set));
    if (Array.isArray(b.del) && b.del.length) ok(await db.from("js_rules").delete().in("key", b.del));
    return {};
  }),
  addImport: admin(async (b) => {
    ok(await db.from("js_imports").upsert({ key: str(b.key, 400), at: todayKst() }));
    return {};
  }),
  // 통장 거래 한 건씩: 이미 반영한 거래인지 확인 / 반영한 거래 기록
  importedTx: admin(async (b) => {
    if (!isUuid(b.store_id) || !Array.isArray(b.keys)) throw new Fail(400, "잘못된 요청입니다.");
    const keys = b.keys.filter((k: unknown) => typeof k === "string" && k.length <= 64).slice(0, 5000) as string[];
    const out: string[] = [];
    for (let i = 0; i < keys.length; i += 500) {
      const rows = ok(await db.from("js_import_tx").select("key").eq("store_id", b.store_id).in("key", keys.slice(i, i + 500))) as Any[];
      out.push(...rows.map((r) => r.key));
    }
    return { keys: out };
  }),
  addImportTx: admin(async (b) => {
    if (!isUuid(b.store_id) || !Array.isArray(b.keys)) throw new Fail(400, "잘못된 요청입니다.");
    const rows = b.keys.filter((k: unknown) => typeof k === "string" && k.length <= 64).slice(0, 5000)
      .map((key: string) => ({ store_id: b.store_id, key, at: todayKst() }));
    for (let i = 0; i < rows.length; i += 500) ok(await db.from("js_import_tx").upsert(rows.slice(i, i + 500)));
    return {};
  }),
  setInvCount: admin(async (b) => {
    ok(await db.from("js_config").upsert({ key: "inv_count", value: !!b.value }));
    return {};
  }),

  invoices: admin(async (b) => {
    if (!isYm(b.ym)) throw new Fail(400, "잘못된 요청입니다.");
    const [y, m] = b.ym.split("-").map(Number);
    const from = `${b.ym}-01`, to = new Date(Date.UTC(y, m, 1)).toISOString().slice(0, 10);
    let done = db.from("js_invoices").select(INV_COLS).eq("status", "done").gte("inv_date", from).lt("inv_date", to)
      .order("inv_date", { ascending: false }).order("created_at", { ascending: false }).limit(1000);
    let pend = db.from("js_invoices").select(INV_COLS).eq("status", "pending").order("created_at", { ascending: false }).limit(300);
    if (b.store_id) { done = done.eq("store_id", b.store_id); pend = pend.eq("store_id", b.store_id); }
    const [d, p] = await Promise.all([done, pend]);
    return { invoices: [...(ok(p) as Any[]), ...(ok(d) as Any[])].map(outInv) };
  }),
  // 통장 거래내역을 불러올 때 같은 돈이 두 번 잡히지 않게 비교할 자료:
  // 카드로 결제한 명세서, 그리고 본사가 결제 완료한 결제 요청(이체)
  dupSources: admin(async (b) => {
    if (!isUuid(b.store_id) || !isDate(b.from) || !isDate(b.to)) throw new Fail(400, "잘못된 요청입니다.");
    const [card, paid] = await Promise.all([
      db.from("js_invoices").select("id,inv_date,supplier,total").eq("store_id", b.store_id).eq("status", "done")
        .eq("pay_status", "card").gte("inv_date", b.from).lte("inv_date", b.to).limit(3000),
      db.from("js_pay_requests").select("id,supplier,amount,paid_at").eq("store_id", b.store_id).eq("status", "paid")
        .gte("paid_at", b.from).lte("paid_at", b.to + "T23:59:59+09:00").limit(3000),
    ]);
    return { card: ok(card), paid: ok(paid) };
  }),
  exportInvoices: admin(async () => {
    const rows = ok(await db.from("js_invoices").select(INV_COLS).order("created_at").limit(50000)) as Any[];
    const reqs = ok(await db.from("js_pay_requests").select(REQ_COLS).order("created_at").limit(50000));
    return { invoices: rows.map(outInv), payRequests: reqs };
  }),
  image: admin(async (b) => {
    const row = ok(await db.from("js_invoices").select("image_path").eq("id", b.id).maybeSingle()) as Any;
    if (!row) throw new Fail(404, "명세서를 찾지 못했습니다.");
    return signedUrl(row.image_path);
  }),
  updateInvoice: admin(async (b) => {
    const f = invoiceFields(b);
    if (f.pay_status === "card") {
      const cur = ok(await db.from("js_invoices").select("pay_request_id").eq("id", b.id).maybeSingle()) as Any;
      if (cur?.pay_request_id) throw new Fail(409, "결제 요청에 들어간 명세서는 카드 결제로 바꿀 수 없습니다. 결제 요청을 먼저 지워 주세요.");
    }
    const own = ok(await db.from("js_invoices").select("store_id").eq("id", b.id).maybeSingle()) as Any;
    if (!own) throw new Fail(404, "명세서를 찾지 못했습니다.");
    await checkDupInvoice(own.store_id, b.id, f, b.force);
    const row = ok(await db.from("js_invoices").update(f).eq("id", b.id).select(INV_COLS).single()) as Any;
    await recalcRequest(row.pay_request_id);
    return outInv(row);
  }),
  deleteInvoice: admin(async (b) => {
    await removeImages((q) => q.eq("id", b.id));
    const rows = ok(await db.from("js_invoices").delete().eq("id", b.id).select("pay_request_id")) as Any[];
    await recalcRequest(rows[0]?.pay_request_id);
    return {};
  }),
  rerecognize: admin(async (b) => {
    const row = ok(await db.from("js_invoices").select("image_path,pay_request_id").eq("id", b.id).maybeSingle()) as Any;
    if (!row?.image_path) throw new Fail(404, "사진이 없어 다시 읽을 수 없습니다.");
    if (row.pay_request_id) throw new Fail(409, "결제 요청에 포함된 명세서는 다시 읽을 수 없습니다. 금액은 직접 고쳐 주세요.");
    const file = await db.storage.from(BUCKET).download(row.image_path);
    if (file.error) throw new Fail(404, "사진을 찾지 못했습니다.");
    const bytes = new Uint8Array(await file.data.arrayBuffer());
    return outInv(await recognizeInto(b.id, encodeBase64(bytes), file.data.type || "image/jpeg"));
  }),

  // 결제 요청 (본사)
  payList: admin(async () => {
    const since = new Date(Date.now() - 180 * 86400e3).toISOString();
    const [open, paid, sup] = await Promise.all([
      db.from("js_pay_requests").select(REQ_COLS).eq("status", "requested").order("created_at", { ascending: false }).limit(500),
      db.from("js_pay_requests").select(REQ_COLS).eq("status", "paid").gte("created_at", since)
        .order("paid_at", { ascending: false }).limit(500),
      db.from("js_suppliers").select("name,bank,account,holder"),
    ]);
    return { requests: await requestsWithInvoices([...(ok(open) as Any[]), ...(ok(paid) as Any[])]), suppliers: ok(sup) };
  }),
  paySetStatus: admin(async (b) => {
    const paid = !!b.paid;
    const rows = ok(await db.from("js_pay_requests")
      .update({ status: paid ? "paid" : "requested", paid_at: paid ? new Date().toISOString() : null })
      .eq("id", b.id).select(REQ_COLS)) as Any[];
    if (!rows.length) throw new Fail(404, "결제 요청을 찾지 못했습니다.");
    return rows[0];
  }),
  payDelete: admin(async (b) => {
    ok(await db.from("js_pay_requests").delete().eq("id", b.id));
    return {};
  }),
  saveSupplier: admin(async (b) => {
    const name = str(b.name);
    if (!name) throw new Fail(400, "매입처 이름이 없습니다.");
    const row = { name, bank: str(b.bank, 30), account: str(b.account, 40), holder: str(b.holder, 40), updated_at: new Date().toISOString() };
    ok(await db.from("js_suppliers").upsert(row));
    return row;
  }),

  // ----- 직원(매장 링크) -----
  staffInit: staff(async (_b, s) => {
    const rows = ok(await db.from("js_invoices").select(INV_COLS).eq("store_id", s.id)
      .order("created_at", { ascending: false }).limit(30)) as Any[];
    return { store: { brand: s.brand, name: s.name }, ai: aiReady(), today: todayKst(), invoices: rows.map(outInv) };
  }),
  upload: staff(async (b, s) => {
    const mime = ["image/jpeg", "image/png", "image/webp"].includes(b.mime) ? b.mime : "";
    if (!mime || typeof b.image !== "string" || !b.image.length) throw new Fail(400, "사진 파일을 확인해 주세요.");
    if (b.image.length > 4_000_000) throw new Fail(413, "사진 용량이 너무 큽니다.");
    let bytes: Uint8Array;
    try { bytes = Uint8Array.from(atob(b.image), (c) => c.charCodeAt(0)); }
    catch { throw new Fail(400, "사진 파일을 확인해 주세요."); }
    const path = `${s.id}/${todayKst().slice(0, 7)}/${crypto.randomUUID()}.${mime.split("/")[1]}`;
    const up = await db.storage.from(BUCKET).upload(path, bytes, { contentType: mime });
    if (up.error) throw new Error(up.error.message);
    const row = ok(await db.from("js_invoices").insert({ store_id: s.id, image_path: path, inv_date: todayKst() }).select("id").single()) as Any;
    return outInv(await recognizeInto(row.id, b.image, mime));
  }),
  confirm: staff(async (b, s) => {
    const cur = ok(await db.from("js_invoices").select("pay_request_id").eq("id", b.id).eq("store_id", s.id).maybeSingle()) as Any;
    if (!cur) throw new Fail(404, "명세서를 찾지 못했습니다.");
    if (cur.pay_request_id) throw new Fail(409, "결제 요청에 포함된 명세서는 고칠 수 없습니다. 결제 요청을 먼저 취소해 주세요.");
    const f = invoiceFields(b);
    await checkDupInvoice(s.id, b.id, f, b.force);
    const rows = ok(await db.from("js_invoices").update(f).eq("id", b.id).eq("store_id", s.id)
      .is("pay_request_id", null).select(INV_COLS)) as Any[];
    if (!rows.length) throw new Fail(404, "명세서를 찾지 못했습니다.");
    return outInv(rows[0]);
  }),
  staffDelete: staff(async (b, s) => {
    const since = new Date(Date.now() - 48 * 3600e3).toISOString();
    const row = ok(await db.from("js_invoices").select("id,pay_request_id").eq("id", b.id).eq("store_id", s.id).gte("created_at", since).maybeSingle()) as Any;
    if (!row) throw new Fail(403, "등록한 지 이틀이 지난 명세서는 본사에서만 삭제할 수 있습니다.");
    if (row.pay_request_id) throw new Fail(409, "결제 요청에 포함된 명세서는 삭제할 수 없습니다. 결제 요청을 먼저 취소해 주세요.");
    await removeImages((q) => q.eq("id", b.id));
    ok(await db.from("js_invoices").delete().eq("id", b.id));
    return {};
  }),
  staffImage: staff(async (b, s) => {
    const row = ok(await db.from("js_invoices").select("image_path").eq("id", b.id).eq("store_id", s.id).maybeSingle()) as Any;
    if (!row) throw new Fail(404, "명세서를 찾지 못했습니다.");
    return signedUrl(row.image_path);
  }),

  // 결제 요청 (직원)
  staffPay: staff(async (_b, s) => staffPayData(s.id)),
  payRequest: staff(async (b, s) => {
    const ids = [...new Set(Array.isArray(b.invoice_ids) ? b.invoice_ids : [])].filter(isUuid) as string[];
    if (!ids.length || ids.length > 300) throw new Fail(400, "결제 요청할 명세서를 골라 주세요.");
    const inv = ok(await db.from("js_invoices").select("id,supplier,total").in("id", ids).eq("store_id", s.id)
      .eq("status", "done").eq("pay_status", "unpaid").is("pay_request_id", null)) as Any[];
    if (inv.length !== ids.length) throw new Fail(409, "이미 요청했거나, 카드로 결제했거나, 없는 명세서가 섞여 있습니다. 화면을 새로고침해 주세요.");
    const supplier = inv[0].supplier;
    if (!supplier) throw new Fail(400, "거래처 이름이 없는 명세서입니다. 명세서에 거래처를 먼저 입력해 주세요.");
    if (inv.some((i) => i.supplier !== supplier)) throw new Fail(400, "한 번에 한 매입처의 명세서만 요청할 수 있습니다.");
    const req = ok(await db.from("js_pay_requests").insert({
      store_id: s.id, supplier, memo: str(b.memo, 300), amount: inv.reduce((t, i) => t + Number(i.total), 0),
    }).select("id").single()) as Any;
    const tied = ok(await db.from("js_invoices").update({ pay_request_id: req.id }).in("id", ids).eq("store_id", s.id)
      .is("pay_request_id", null).select("id")) as Any[];
    if (tied.length !== ids.length) {      // 그사이 다른 요청에 묶인 명세서가 있으면 없던 일로 한다
      await db.from("js_pay_requests").delete().eq("id", req.id);
      throw new Fail(409, "방금 다른 요청에 포함된 명세서가 있습니다. 화면을 새로고침해 주세요.");
    }
    return staffPayData(s.id);
  }),
  payCancel: staff(async (b, s) => {
    const rows = ok(await db.from("js_pay_requests").delete().eq("id", b.id).eq("store_id", s.id)
      .eq("status", "requested").select("id")) as Any[];
    if (!rows.length) throw new Fail(409, "이미 결제가 끝났거나 없는 요청입니다.");
    return staffPayData(s.id);
  }),
};

Deno.serve(async (req) => {
  const cors = corsFor(req);
  const json = (body: unknown, status = 200) => jsonWith(cors, body, status);
  if (req.method === "OPTIONS") return new Response(null, { headers: cors });
  if (req.method !== "POST") return json({ error: "POST 요청만 받습니다." }, 405);
  try {
    const b = await req.json();
    const fn = Object.hasOwn(actions, b?.action) ? actions[b.action] : null;
    if (!fn) throw new Fail(400, "알 수 없는 요청입니다.");
    return json(await fn(b));
  } catch (e) {
    if (e instanceof Fail) return json(e.code ? { error: e.message, code: e.code } : { error: e.message }, e.status);
    console.error(e);
    return json({ error: "서버 오류가 발생했습니다. 잠시 뒤 다시 시도해 주세요." }, 500);
  }
});
