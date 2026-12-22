// 직영점 근로계약서 API. 정산 API(jeongsan)와 같은 본사 로그인·매장 링크를 쓰고, 테이블만 따로 쓴다.
// - 본사: 정산 프로그램 로그인 세션(js_sessions)
// - 점장: 매장 링크(js_stores.token) + 점장 비밀번호 → 12시간 입장권
// - 직원(서명하는 사람): 계약서 링크 + 휴대폰 번호 뒷 4자리
import "jsr:@supabase/functions-js/edge-runtime.d.ts";
import { createClient } from "npm:@supabase/supabase-js@2";

const db = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!, {
  auth: { persistSession: false },
});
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
  constructor(public status: number, message: string) { super(message); }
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
const str = (v: unknown, max = 100) => String(v ?? "").trim().slice(0, max);
const isUuid = (v: unknown) => typeof v === "string" && /^[0-9a-f-]{36}$/i.test(v);
const isDate = (v: unknown) => typeof v === "string" && /^\d{4}-\d{2}-\d{2}$/.test(v) && !isNaN(Date.parse(v));
const digits = (v: unknown) => String(v ?? "").replace(/\D/g, "");
const KINDS = ["regular", "fixed", "part", "minor"];
const PRIVACY_VER = "2026-12";
const LIST_COLS = "id,store_id,store_name,kind,status,name,phone,created_by,created_at,updated_at,sent_at,signed_at,fail_count";
const FULL_COLS = LIST_COLS + ",data,employer,token,worker,guardian,sign_png,guardian_sign_png,sign_meta,doc_hash,privacy_ver";

// ---------- 누가 요청했나 ----------
type Who = { role: "admin" | "manager"; storeId?: string; label: string };
async function isAdmin(b: Any) {
  if (typeof b.session !== "string" || b.session.length !== 64) return false;
  const row = ok(await db.from("js_sessions").select("expires_at").eq("token_hash", await sha256(b.session)).maybeSingle()) as Any;
  return !!row && new Date(row.expires_at) > new Date();
}
async function storeByLink(b: Any) {
  if (typeof b.store !== "string" || b.store.length < 16) throw new Fail(401, "매장 링크가 올바르지 않습니다.");
  const row = ok(await db.from("js_stores").select("id,brand,name").eq("token", b.store).maybeSingle()) as Any;
  if (!row) throw new Fail(401, "매장 링크가 올바르지 않습니다. 본사에 새 링크를 요청해 주세요.");
  return row as { id: string; brand: string; name: string };
}
async function who(b: Any): Promise<Who> {
  if (b.session) {
    if (await isAdmin(b)) return { role: "admin", label: "본사" };
    throw new Fail(401, "로그인이 필요합니다. 직영점 관리에서 다시 로그인해 주세요.");
  }
  const s = await storeByLink(b);
  if (typeof b.ticket !== "string" || b.ticket.length !== 64) throw new Fail(401, "점장 비밀번호를 입력해 주세요.");
  const t = ok(await db.from("js_staff_tickets").select("store_id,expires_at").eq("token_hash", await sha256(b.ticket)).maybeSingle()) as Any;
  if (!t || t.store_id !== s.id || new Date(t.expires_at) < new Date()) throw new Fail(401, "점장 비밀번호를 다시 입력해 주세요.");
  return { role: "manager", storeId: s.id, label: "점장" };
}
async function needAdmin(b: Any) {
  if (!(await isAdmin(b))) throw new Fail(401, "본사만 할 수 있습니다. 직영점 관리에서 로그인해 주세요.");
}
// 점장은 자기 매장 계약서만
async function getOwn(w: Who, id: unknown, cols = FULL_COLS) {
  if (!isUuid(id)) throw new Fail(400, "잘못된 요청입니다.");
  let q = db.from("js_contracts").select(cols).eq("id", id as string);
  if (w.role === "manager") q = q.eq("store_id", w.storeId!);
  const row = ok(await q.maybeSingle()) as Any;
  if (!row) throw new Fail(404, "계약서를 찾지 못했습니다.");
  return row;
}

// ---------- 사업주(매장) 정보 ----------
async function employerOf(storeId: string) {
  const [s, i] = await Promise.all([
    db.from("js_stores").select("id,brand,name").eq("id", storeId).maybeSingle(),
    db.from("js_store_info").select("*").eq("store_id", storeId).maybeSingle(),
  ]);
  const st = ok(s) as Any, info = (ok(i) as Any) ?? {};
  if (!st) throw new Fail(404, "매장을 찾지 못했습니다.");
  return {
    store_name: st.name, brand: st.brand,
    biz_name: info.biz_name || `${st.brand} ${st.name}`.trim(), biz_no: info.biz_no || "",
    address: info.address || "", phone: info.phone || "", ceo: info.owner_name || "",
  };
}
async function minWage() {
  const row = ok(await db.from("js_config").select("value").eq("key", "min_wage").maybeSingle()) as Any;
  return (row?.value ?? {}) as Record<string, number>;
}
async function storesFor(w: Who) {
  let q = db.from("js_stores").select("id,brand,name,token").order("created_at");
  if (w.role === "manager") q = q.eq("id", w.storeId!);
  const stores = ok(await q) as Any[];
  const ids = stores.map((s) => s.id);
  const [info, pins] = await Promise.all([
    db.from("js_store_info").select("*").in("store_id", ids),
    db.from("js_staff_pins").select("store_id").in("store_id", ids),
  ]);
  const im = new Map((ok(info) as Any[]).map((r) => [r.store_id, r]));
  const pm = new Set((ok(pins) as Any[]).map((r) => r.store_id));
  return stores.map((s) => {
    const i = im.get(s.id) ?? {};
    return {
      id: s.id, brand: s.brand, name: s.name, token: w.role === "admin" ? s.token : undefined,
      owner_name: i.owner_name ?? "", biz_name: i.biz_name ?? "", biz_no: i.biz_no ?? "",
      address: i.address ?? "", phone: i.phone ?? "", pin_set: pm.has(s.id),
    };
  });
}

// ---------- 점장 비밀번호 ----------
function checkPinFormat(pin: unknown) {
  if (typeof pin !== "string" || !/^\d{4,6}$/.test(pin)) throw new Fail(400, "점장 비밀번호는 숫자 4~6자리로 정해 주세요.");
  return pin;
}
async function setPin(storeId: string, pin: string) {
  const salt = randomHex(16);
  ok(await db.from("js_staff_pins").upsert({ store_id: storeId, salt, hash: await pbkdf2(pin, salt), fail: 0, lock_until: null }));
  await db.from("js_staff_tickets").delete().eq("store_id", storeId);
}

// ---------- 계약서 내용 정리 ----------
function cleanData(d: unknown) {
  if (!d || typeof d !== "object" || Array.isArray(d)) return {};
  const s = JSON.stringify(d);
  if (s.length > 20000) throw new Fail(413, "계약서 내용이 너무 깁니다.");
  return JSON.parse(s);
}
function cleanPng(v: unknown, need: string) {
  if (typeof v !== "string" || !/^data:image\/png;base64,[A-Za-z0-9+/=]+$/.test(v) || v.length < 200) throw new Fail(400, need);
  if (v.length > 400_000) throw new Fail(413, "서명 그림이 너무 큽니다. 지우고 다시 해 주세요.");
  return v;
}
const maskName = (n: string) => n.length <= 1 ? n : n.length === 2 ? n[0] + "○" : n[0] + "○".repeat(n.length - 2) + n[n.length - 1];

// 공개(직원) 쪽: 계약서 링크 + 뒷 4자리
async function openByToken(b: Any, checkLast4: boolean) {
  if (typeof b.token !== "string" || !/^[0-9a-f]{32}$/.test(b.token)) throw new Fail(404, "계약서를 찾을 수 없어요. 링크를 다시 확인해 주세요.");
  const row = ok(await db.from("js_contracts").select(FULL_COLS).eq("token", b.token).maybeSingle()) as Any;
  if (!row || row.status === "draft") throw new Fail(404, "계약서를 찾을 수 없어요. 링크를 다시 확인해 주세요.");
  if (row.status === "canceled") throw new Fail(410, "취소된 계약서예요. 매장에 새 링크를 요청해 주세요.");
  if (!checkLast4) return row;
  if (row.fail_count >= 10) throw new Fail(423, "번호를 여러 번 틀려 잠겼어요. 매장에 새 링크를 요청해 주세요.");
  if (typeof b.last4 !== "string" || b.last4 !== digits(row.phone).slice(-4)) {
    await db.from("js_contracts").update({ fail_count: row.fail_count + 1 }).eq("id", row.id);
    await sleep(800);
    const left = 9 - row.fail_count;
    throw new Fail(403, left > 0 ? `번호가 맞지 않아요. (${left}번 더 틀리면 잠겨요)` : "번호를 여러 번 틀려 잠겼어요. 매장에 새 링크를 요청해 주세요.");
  }
  if (row.fail_count) await db.from("js_contracts").update({ fail_count: 0 }).eq("id", row.id);
  return row;
}
const publicView = (r: Any) => ({
  status: r.status, kind: r.kind, name: r.name, phone: r.phone, store_name: r.store_name, data: r.data, employer: r.employer,
  worker: r.worker, guardian: r.guardian, sign_png: r.sign_png, guardian_sign_png: r.guardian_sign_png,
  signed_at: r.signed_at, doc_hash: r.doc_hash, privacy_ver: r.privacy_ver,
});

// ---------- 급여명세서 ----------
const PAY_COLS = "id,store_id,store_name,ym,contract_id,name,phone,birth,data,total_pay,total_ded,net,status,token,viewed_at,sent_at,created_at,updated_at";
const isYm = (v: unknown) => typeof v === "string" && /^\d{4}-(0[1-9]|1[0-2])$/.test(v);
const amt = (v: unknown) => Math.max(-1e10, Math.min(1e10, Math.round(Number(v) || 0)));
// 화면에서 보낸 명세서 내용을 정리하고 합계는 서버가 다시 계산한다
function cleanPay(d: Any) {
  if (!d || typeof d !== "object") d = {};
  const items = (Array.isArray(d.items) ? d.items : []).slice(0, 40)
    .map((i: Any) => ({ name: str(i?.name, 40), amount: amt(i?.amount), how: str(i?.how, 120), auto: !!i?.auto }))
    .filter((i: Any) => i.name && i.amount);
  const deds = (Array.isArray(d.deds) ? d.deds : []).slice(0, 30)
    .map((i: Any) => ({ name: str(i?.name, 40), amount: amt(i?.amount) })).filter((i: Any) => i.name && i.amount);
  const total_pay = items.reduce((s: number, i: Any) => s + i.amount, 0);
  const total_ded = deds.reduce((s: number, i: Any) => s + i.amount, 0);
  const out: Any = {
    items, deds, total_pay, total_ded, net: total_pay - total_ded,
    pay_date: isDate(d.pay_date) ? d.pay_date : "", note: str(d.note, 500),
    calc: d.calc && typeof d.calc === "object" && JSON.stringify(d.calc).length <= 3000 ? d.calc : {},
  };
  if (JSON.stringify(out).length > 20000) throw new Fail(413, "명세서 내용이 너무 깁니다.");
  return out;
}
async function payByToken(b: Any, checkLast4: boolean) {
  if (typeof b.token !== "string" || !/^[0-9a-f]{32}$/.test(b.token)) throw new Fail(404, "급여명세서를 찾을 수 없어요. 링크를 다시 확인해 주세요.");
  const row = ok(await db.from("js_payslips").select("*").eq("token", b.token).eq("status", "sent").maybeSingle()) as Any;
  if (!row) throw new Fail(404, "급여명세서를 찾을 수 없어요. 링크를 다시 확인해 주세요.");
  if (!checkLast4) return row;
  if (row.fail_count >= 10) throw new Fail(423, "번호를 여러 번 틀려 잠겼어요. 매장에 새 링크를 요청해 주세요.");
  if (typeof b.last4 !== "string" || b.last4 !== digits(row.phone).slice(-4)) {
    await db.from("js_payslips").update({ fail_count: row.fail_count + 1 }).eq("id", row.id);
    await sleep(800);
    const left = 9 - row.fail_count;
    throw new Fail(403, left > 0 ? `번호가 맞지 않아요. (${left}번 더 틀리면 잠겨요)` : "번호를 여러 번 틀려 잠겼어요. 매장에 새 링크를 요청해 주세요.");
  }
  if (row.fail_count) await db.from("js_payslips").update({ fail_count: 0 }).eq("id", row.id);
  return row;
}

type Handler = (b: Any) => Promise<unknown>;
const actions: Record<string, Handler> = {
  // ----- 점장 입장 -----
  pinState: async (b) => {
    const s = await storeByLink(b);
    const pin = ok(await db.from("js_staff_pins").select("store_id").eq("store_id", s.id).maybeSingle());
    return { store: { name: s.name, brand: s.brand }, pin_set: !!pin };
  },
  pinLogin: async (b) => {
    const s = await storeByLink(b);
    const p = ok(await db.from("js_staff_pins").select("*").eq("store_id", s.id).maybeSingle()) as Any;
    if (!p) throw new Fail(403, "아직 점장 비밀번호가 없습니다. 본사에 정해 달라고 요청해 주세요.");
    if (p.lock_until && new Date(p.lock_until) > new Date()) {
      const min = Math.ceil((new Date(p.lock_until).getTime() - Date.now()) / 60000);
      throw new Fail(423, `비밀번호를 5번 틀려 잠겼습니다. ${min}분 뒤에 다시 해 주세요.`);
    }
    if (typeof b.pin !== "string" || (await pbkdf2(b.pin, p.salt)) !== p.hash) {
      const fail = p.fail + 1;
      await db.from("js_staff_pins").update(fail >= 5
        ? { fail: 0, lock_until: new Date(Date.now() + 10 * 60e3).toISOString() } : { fail }).eq("store_id", s.id);
      await sleep(800);
      throw new Fail(403, fail >= 5 ? "비밀번호를 5번 틀려 10분 동안 잠겼습니다." : `비밀번호가 맞지 않습니다. (${5 - fail}번 더 틀리면 10분 잠김)`);
    }
    await db.from("js_staff_pins").update({ fail: 0, lock_until: null }).eq("store_id", s.id);
    const ticket = randomHex(32);
    ok(await db.from("js_staff_tickets").insert({
      token_hash: await sha256(ticket), store_id: s.id, expires_at: new Date(Date.now() + 12 * 3600e3).toISOString(),
    }));
    await db.from("js_staff_tickets").delete().lt("expires_at", new Date().toISOString());
    return { ticket };
  },
  changePin: async (b) => {
    const w = await who(b);
    if (w.role !== "manager") throw new Fail(400, "본사는 매장 정보 화면에서 바꿔 주세요.");
    await setPin(w.storeId!, checkPinFormat(b.pin));
    return {};
  },

  // ----- 본사·점장 공통 -----
  boot: async (b) => {
    const w = await who(b);
    return { role: w.role, stores: await storesFor(w), min_wage: await minWage(), privacy_ver: PRIVACY_VER };
  },
  list: async (b) => {
    const w = await who(b);
    let q = db.from("js_contracts").select(LIST_COLS).order("created_at", { ascending: false }).limit(500);
    if (w.role === "manager") q = q.eq("store_id", w.storeId!);
    else if (isUuid(b.store_id)) q = q.eq("store_id", b.store_id);
    return { contracts: ok(await q) };
  },
  get: async (b) => getOwn(await who(b), b.id),
  employer: async (b) => {
    const w = await who(b);
    const sid = w.role === "manager" ? w.storeId! : b.store_id;
    if (!isUuid(sid)) throw new Fail(400, "매장을 골라 주세요.");
    return employerOf(sid);
  },
  save: async (b) => {
    const w = await who(b);
    if (!KINDS.includes(b.kind)) throw new Fail(400, "계약서 종류를 골라 주세요.");
    const storeId = w.role === "manager" ? w.storeId! : b.store_id;
    if (!isUuid(storeId)) throw new Fail(400, "매장을 골라 주세요.");
    const emp = await employerOf(storeId);
    const row = {
      store_id: storeId, store_name: emp.store_name, kind: b.kind, name: str(b.name, 30), phone: str(b.phone, 20),
      data: cleanData(b.data), updated_at: new Date().toISOString(),
    };
    if (b.id) {
      const cur = await getOwn(w, b.id, "id,status");
      if (cur.status !== "draft") throw new Fail(409, "보낸 계약서는 고칠 수 없습니다. 취소하고 새로 만들어 주세요.");
      return ok(await db.from("js_contracts").update(row).eq("id", b.id).select(FULL_COLS).single());
    }
    return ok(await db.from("js_contracts").insert({ ...row, created_by: w.label }).select(FULL_COLS).single());
  },
  send: async (b) => {
    const w = await who(b);
    const cur = await getOwn(w, b.id);
    if (cur.status !== "draft") throw new Fail(409, "이미 보낸 계약서입니다.");
    if (!cur.name) throw new Fail(400, "직원 이름을 입력해 주세요.");
    if (digits(cur.phone).length < 10) throw new Fail(400, "직원 휴대폰 번호를 정확히 입력해 주세요. 뒷 4자리로 계약서를 엽니다.");
    const d = cur.data ?? {};
    if (!isDate(d.start)) throw new Fail(400, "근무 시작일을 입력해 주세요.");
    if ((cur.kind === "fixed" || cur.kind === "minor") && d.end && !isDate(d.end)) throw new Fail(400, "계약 종료일을 확인해 주세요.");
    if (cur.kind === "fixed" && !isDate(d.end)) throw new Fail(400, "계약직은 계약 종료일을 입력해 주세요.");
    if (!(Number(d.wage) > 0)) throw new Fail(400, "임금을 입력해 주세요.");
    const emp = await employerOf(cur.store_id);
    if (!emp.ceo) throw new Fail(400, "이 매장의 대표자 이름이 없습니다. 본사에서 매장 정보를 먼저 넣어 주세요.");
    return ok(await db.from("js_contracts").update({
      status: "sent", employer: emp, token: randomHex(16), fail_count: 0,
      sent_at: new Date().toISOString(), updated_at: new Date().toISOString(),
    }).eq("id", cur.id).eq("status", "draft").select(FULL_COLS).single());
  },
  cancel: async (b) => {
    const w = await who(b);
    const cur = await getOwn(w, b.id, "id,status");
    if (cur.status !== "sent") throw new Fail(409, "서명을 기다리는 계약서만 취소할 수 있습니다.");
    return ok(await db.from("js_contracts").update({ status: "canceled", updated_at: new Date().toISOString() })
      .eq("id", cur.id).eq("status", "sent").select(FULL_COLS).single());
  },
  remove: async (b) => {
    const w = await who(b);
    const cur = await getOwn(w, b.id, "id,status");
    // 보낸·서명한 계약서는 본사만, 「삭제」를 직접 입력한 경우에만 지울 수 있다 (연습·잘못 만든 계약서 정리용)
    if ((cur.status === "signed" || cur.status === "sent") && !(w.role === "admin" && b.confirm === "삭제"))
      throw new Fail(409, w.role === "admin" ? "지우려면 「삭제」를 정확히 입력해 주세요." : "보낸 계약서·서명한 계약서는 본사만 지울 수 있습니다.");
    ok(await db.from("js_contracts").delete().eq("id", cur.id));
    return {};
  },

  // ----- 본사만 -----
  // 직원이 휴대폰 번호 뒷 4자리를 10번 넘게 틀려 잠긴 계약서 링크의 잠금을 본사가 푼다
  unlock: async (b) => {
    await needAdmin(b);
    if (!isUuid(b.id)) throw new Fail(400, "잘못된 요청입니다.");
    const cur = ok(await db.from("js_contracts").select("id,status").eq("id", b.id).maybeSingle()) as Any;
    if (!cur) throw new Fail(404, "계약서를 찾지 못했습니다.");
    if (cur.status !== "sent" && cur.status !== "signed") throw new Fail(409, "보낸 계약서만 번호 잠금을 풀 수 있습니다.");
    return ok(await db.from("js_contracts").update({ fail_count: 0, updated_at: new Date().toISOString() })
      .eq("id", b.id).select(FULL_COLS).single());
  },
  saveStoreInfo: async (b) => {
    await needAdmin(b);
    if (!isUuid(b.store_id)) throw new Fail(400, "매장을 골라 주세요.");
    ok(await db.from("js_store_info").upsert({
      store_id: b.store_id, owner_name: str(b.owner_name, 30), biz_name: str(b.biz_name, 60), biz_no: str(b.biz_no, 20),
      address: str(b.address, 150), phone: str(b.phone, 20), updated_at: new Date().toISOString(),
    }));
    return {};
  },
  setStorePin: async (b) => {
    await needAdmin(b);
    if (!isUuid(b.store_id)) throw new Fail(400, "매장을 골라 주세요.");
    await setPin(b.store_id, checkPinFormat(b.pin));
    return {};
  },
  setMinWage: async (b) => {
    await needAdmin(b);
    const y = String(b.year), wage = Math.round(Number(b.wage));
    if (!/^20\d\d$/.test(y) || !(wage >= 5000 && wage <= 100000)) throw new Fail(400, "연도와 시급을 확인해 주세요.");
    const cur = await minWage();
    ok(await db.from("js_config").upsert({ key: "min_wage", value: { ...cur, [y]: wage } }));
    return { min_wage: { ...cur, [y]: wage } };
  },

  // ----- 서명하는 직원 -----
  peek: async (b) => {
    const r = await openByToken(b, false);
    return { status: r.status, store_name: r.store_name, name: maskName(r.name) };
  },
  open: async (b) => publicView(await openByToken(b, true)),
  sign: async (b) => {
    const r = await openByToken(b, true);
    if (r.status !== "sent") throw new Fail(409, "이미 서명한 계약서예요.");
    const address = str(b.address, 150), birth = str(b.birth, 10);
    if (!address) throw new Fail(400, "주소를 입력해 주세요.");
    if (!isDate(birth)) throw new Fail(400, "생년월일을 입력해 주세요.");
    if (b.privacy !== true) throw new Fail(400, "개인정보 수집·이용에 동의해 주세요.");
    if (b.agree !== true) throw new Fail(400, "계약 내용을 확인했다는 칸에 체크해 주세요.");
    const sign = cleanPng(b.sign, "서명을 해 주세요.");
    let guardian = null, gsign = null;
    if (r.kind === "minor") {
      const g = b.guardian ?? {};
      guardian = { name: str(g.name, 30), relation: str(g.relation, 20), phone: str(g.phone, 20) };
      if (!guardian.name || !guardian.relation || digits(guardian.phone).length < 9) throw new Fail(400, "보호자 이름·관계·연락처를 입력해 주세요.");
      gsign = cleanPng(b.guardian_sign, "보호자 서명을 받아 주세요.");
    }
    const signedAt = new Date().toISOString();
    const worker = { address, birth };
    const doc_hash = await sha256(JSON.stringify({
      kind: r.kind, name: r.name, phone: r.phone, data: r.data, employer: r.employer, worker, guardian,
      sign, gsign, signedAt, privacy: PRIVACY_VER,
    }));
    const meta = { ua: str(b.ua ?? "", 300), ip: str(b.ip ?? "", 60) };
    const rows = ok(await db.from("js_contracts").update({
      status: "signed", worker, guardian, sign_png: sign, guardian_sign_png: gsign, sign_meta: meta,
      doc_hash, privacy_ver: PRIVACY_VER, signed_at: signedAt, updated_at: signedAt,
    }).eq("id", r.id).eq("status", "sent").select(FULL_COLS)) as Any[];
    if (!rows.length) throw new Fail(409, "이미 서명한 계약서예요.");
    return publicView(rows[0]);
  },
  // ----- 급여명세서 (본사만 만들고 보냄) -----
  payList: async (b) => {
    await needAdmin(b);
    if (!isYm(b.ym)) throw new Fail(400, "잘못된 요청입니다.");
    let q = db.from("js_payslips").select(PAY_COLS).eq("ym", b.ym).order("name");
    if (isUuid(b.store_id)) q = q.eq("store_id", b.store_id);
    return { payslips: ok(await q) };
  },
  // 명세서를 만들 사람: 그 매장에서 서명을 마친 근로계약서 (같은 사람은 최근 것 하나)
  payPeople: async (b) => {
    await needAdmin(b);
    if (!isUuid(b.store_id)) throw new Fail(400, "매장을 골라 주세요.");
    const rows = ok(await db.from("js_contracts").select("id,kind,name,phone,data,worker,signed_at")
      .eq("store_id", b.store_id).eq("status", "signed").order("signed_at", { ascending: false })) as Any[];
    const seen = new Set<string>(), out: Any[] = [];
    for (const r of rows) {
      const key = r.name + "|" + digits(r.phone);
      if (seen.has(key)) continue;
      seen.add(key);
      out.push({ contract_id: r.id, kind: r.kind, name: r.name, phone: r.phone, birth: r.worker?.birth ?? "", data: r.data });
    }
    return { people: out, employer: await employerOf(b.store_id) };
  },
  paySave: async (b) => {
    await needAdmin(b);
    if (!isYm(b.ym) || !isUuid(b.store_id)) throw new Fail(400, "잘못된 요청입니다.");
    const name = str(b.name, 30);
    if (!name) throw new Fail(400, "직원 이름을 넣어 주세요.");
    const data = cleanPay(b.data);
    const emp = await employerOf(b.store_id);
    const row: Any = {
      store_id: b.store_id, store_name: emp.store_name, ym: b.ym, name, phone: digits(b.phone).slice(0, 11),
      birth: isDate(b.birth) ? b.birth : "", contract_id: isUuid(b.contract_id) ? b.contract_id : null,
      data, employer: emp, total_pay: data.total_pay, total_ded: data.total_ded, net: data.net, updated_at: new Date().toISOString(),
    };
    if (b.id) {
      if (!isUuid(b.id)) throw new Fail(400, "잘못된 요청입니다.");
      const r = ok(await db.from("js_payslips").update(row).eq("id", b.id).select(PAY_COLS)) as Any[];
      if (!r.length) throw new Fail(404, "명세서를 찾지 못했습니다.");
      return r[0];
    }
    return ok(await db.from("js_payslips").insert(row).select(PAY_COLS).single());
  },
  paySend: async (b) => {
    await needAdmin(b);
    if (!isUuid(b.id)) throw new Fail(400, "잘못된 요청입니다.");
    const cur = ok(await db.from("js_payslips").select("phone,token,total_pay").eq("id", b.id).maybeSingle()) as Any;
    if (!cur) throw new Fail(404, "명세서를 찾지 못했습니다.");
    if (digits(cur.phone).length < 10) throw new Fail(400, "직원 휴대폰 번호를 넣어 주세요. (명세서를 열 때 뒷 4자리를 확인해요)");
    if (!(cur.total_pay > 0)) throw new Fail(400, "지급 금액을 넣어 주세요.");
    const r = ok(await db.from("js_payslips").update({ status: "sent", token: cur.token || randomHex(16), sent_at: new Date().toISOString(), fail_count: 0 })
      .eq("id", b.id).select(PAY_COLS).single());
    return r;
  },
  payDelete: async (b) => {
    await needAdmin(b);
    if (!isUuid(b.id)) throw new Fail(400, "잘못된 요청입니다.");
    ok(await db.from("js_payslips").delete().eq("id", b.id));
    return {};
  },
  // ----- 명세서 받는 직원 -----
  payPeek: async (b) => {
    const r = await payByToken(b, false);
    return { store_name: r.store_name, name: maskName(r.name), ym: r.ym };
  },
  payOpen: async (b) => {
    const r = await payByToken(b, true);
    if (!r.viewed_at) await db.from("js_payslips").update({ viewed_at: new Date().toISOString() }).eq("id", r.id);
    return { ym: r.ym, name: r.name, birth: r.birth, store_name: r.store_name, employer: r.employer, data: r.data,
      total_pay: r.total_pay, total_ded: r.total_ded, net: r.net, updated_at: r.updated_at };
  },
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
    if (b.action === "sign") {
      b.ua = req.headers.get("user-agent") ?? "";
      b.ip = (req.headers.get("x-forwarded-for") ?? "").split(",")[0];
    }
    return json(await fn(b));
  } catch (e) {
    if (e instanceof Fail) return json({ error: e.message }, e.status);
    console.error(e);
    return json({ error: "서버 오류가 발생했습니다. 잠시 뒤 다시 시도해 주세요." }, 500);
  }
});
