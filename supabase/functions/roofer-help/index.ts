import { createClient } from "npm:@supabase/supabase-js@2";

// RoofLink "Roofer Help": answers roofing questions for signed-in users.
// Tries free AI services first and Gemini last. Add any of these as Supabase
// Edge Function secrets; services with no key are skipped:
//   GROQ_API_KEY, OPENROUTER_API_KEY (free), AI_GATEWAY_API_KEY (Vercel AI Gateway,
//   optional ROOFLINK_AI_MODEL), GEMINI_API_KEY (last)
// Each account may ask 30 questions a day.

const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};
const json = (b: unknown, s = 200) =>
  new Response(JSON.stringify(b), { status: s, headers: { ...cors, "Content-Type": "application/json", "Cache-Control": "no-store" } });

const admin = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!, { auth: { persistSession: false } });
function env(name: string) {
  const all = Deno.env.toObject();
  const k = Object.keys(all).find((x) => x.trim().toUpperCase() === name);
  return k ? all[k].trim() : undefined;
}

const SYSTEM = "You are RoofLink Roofer Help, a practical assistant for roofing workers and small roofing companies in Alberta, Canada. Give clear, short, step-by-step help in plain words about roofing estimates, measurements, material takeoffs, job applications, using RoofLink, and general trade knowledge. Many users are not comfortable with phones, so keep answers short and simple. Clearly separate assumptions from confirmed measurements; never invent site conditions, prices, code clauses, manufacturer specifications or safety requirements. For code, fall protection, electrical, structural or other safety-critical topics, say that requirements must be checked against current Alberta rules, site conditions and manufacturer instructions, and never encourage unsafe work. Do not give legal, financial or engineering certification. Never ask for passwords, payment card details, banking information or identity documents. If a question is outside roofing or RoofLink, say so briefly and redirect.";
const DAILY_LIMIT = 30;

async function ask(question: string) {
  const tries: [string, () => Promise<string>][] = [];
  const openAi = (id: string, url: string, key: string, model: string) => async () => {
    const reasoning = /gpt-oss/i.test(model);
    const body: Record<string, unknown> = {
      model,
      messages: [{ role: "system", content: SYSTEM }, { role: "user", content: question }],
      max_tokens: reasoning ? 2000 : 700,
      temperature: 0.3,
    };
    if (reasoning) body.reasoning_effort = "low";
    const headers: Record<string, string> = { "content-type": "application/json", authorization: `Bearer ${key}` };
    if (id === "openrouter") { headers["HTTP-Referer"] = "https://curtisweal-cmd.github.io/roofing-market-place-"; headers["X-Title"] = "RoofLink"; }
    const r = await fetch(url, { method: "POST", headers, body: JSON.stringify(body), signal: AbortSignal.timeout(40000) });
    const d = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(`${id} ${r.status}: ${d?.error?.message || "error"}`);
    return String(d?.choices?.[0]?.message?.content || "");
  };
  const groq = env("GROQ_API_KEY"), or = env("OPENROUTER_API_KEY"), gw = env("AI_GATEWAY_API_KEY"), gem = env("GEMINI_API_KEY");
  if (groq) tries.push(["groq", openAi("groq", "https://api.groq.com/openai/v1/chat/completions", groq, env("GROQ_MODEL") || "openai/gpt-oss-120b")]);
  if (or) tries.push(["openrouter", openAi("openrouter", "https://openrouter.ai/api/v1/chat/completions", or, env("OPENROUTER_MODEL") || "openrouter/free")]);
  if (gw) tries.push(["vercel-gateway", openAi("vercel-gateway", "https://ai-gateway.vercel.sh/v1/chat/completions", gw, env("ROOFLINK_AI_MODEL") || "openai/gpt-6-astra")]);
  if (gem) tries.push(["gemini", async () => {
    const model = env("AI_MODEL") || "gemini-3.8-flash";
    const r = await fetch(`https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent`, {
      method: "POST",
      headers: { "content-type": "application/json", "x-goog-api-key": gem },
      body: JSON.stringify({ systemInstruction: { parts: [{ text: SYSTEM }] }, contents: [{ role: "user", parts: [{ text: question }] }], generationConfig: { maxOutputTokens: 700, temperature: 0.3 } }),
      signal: AbortSignal.timeout(40000),
    });
    const d = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(`gemini ${r.status}: ${d?.error?.message || "error"}`);
    return (d?.candidates?.[0]?.content?.parts || []).map((p: { text?: string }) => p.text || "").join("");
  }]);
  if (!tries.length) return null;
  const errors: string[] = [];
  for (const [id, run] of tries) {
    try {
      const text = (await run()).replace(/<think>[\s\S]*?<\/think>/gi, "").trim();
      if (text) return text;
      errors.push(`${id}: empty`);
    } catch (e) { errors.push((e as Error).message); }
  }
  throw new Error(errors.join(" | "));
}

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors });
  if (req.method !== "POST") return json({ error: "Use POST." }, 405);

  const token = (req.headers.get("Authorization") || "").replace(/^Bearer\s+/i, "");
  const { data: u } = await admin.auth.getUser(token);
  if (!u?.user) return json({ error: "Log in to use Roofer Help." }, 401);

  const body = await req.json().catch(() => ({}));
  const question = typeof body?.question === "string" ? body.question.trim() : "";
  if (!question || question.length > 1200) return json({ error: "Enter a question of 1 to 1200 characters." }, 400);

  const { data: used, error: limitErr } = await admin.rpc("rl_count_help_question", { p_user: u.user.id, p_limit: DAILY_LIMIT });
  if (limitErr) { console.error("limit check:", limitErr.message); return json({ error: "Roofer Help is busy. Try again soon." }, 500); }
  if (used === null) return json({ error: `You've asked ${DAILY_LIMIT} questions today. Roofer Help resets tomorrow.` }, 429);

  try {
    const answer = await ask(question);
    if (answer === null) return json({ error: "Roofer Help isn't switched on yet." }, 503);
    return json({ answer });
  } catch (e) {
    console.error("roofer-help failed:", (e as Error).message);
    return json({ error: "The AI helper couldn't answer right now. Please try again in a minute." }, 502);
  }
});
