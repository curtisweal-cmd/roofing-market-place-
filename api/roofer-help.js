// Vercel serverless function: keeps the AI Gateway credential on the server.
const WINDOW_MS = 60_000;
const MAX_REQUESTS = 12;
const requests = new Map();

function reply(res, status, body) {
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  return res.status(status).json(body);
}

module.exports = async function handler(req, res) {
  if (req.method !== 'POST') {
    res.setHeader('Allow', 'POST');
    return reply(res, 405, { error: 'Method not allowed.' });
  }

  const question = typeof req.body?.question === 'string' ? req.body.question.trim() : '';
  if (!question || question.length > 1200) {
    return reply(res, 400, { error: 'Enter a question of 1 to 1200 characters.' });
  }

  const now = Date.now();
  const ip = String(req.headers['x-forwarded-for'] || 'unknown').split(',')[0].trim();
  const recent = (requests.get(ip) || []).filter((time) => now - time < WINDOW_MS);
  if (recent.length >= MAX_REQUESTS) {
    return reply(res, 429, { error: 'Too many questions. Please wait a minute and try again.' });
  }
  recent.push(now);
  requests.set(ip, recent);

  const apiKey = process.env.AI_GATEWAY_API_KEY;
  if (!apiKey) {
    return reply(res, 503, { error: 'Roofer Help is not configured yet. Add AI_GATEWAY_API_KEY to the Vercel project environment.' });
  }

  try {
    const upstream = await fetch('https://ai-gateway.vercel.sh/v1/chat/completions', {
      method: 'POST',
      headers: {
        Authorization: 'Bearer ' + apiKey,
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({
        model: process.env.ROOFLINK_AI_MODEL || 'openai/gpt-6-astra',
        messages: [
          {
            role: 'system',
            content: 'You are RoofLink Roofer Help, a practical assistant for roofing workers and small roofing companies in Alberta, Canada. Give clear, concise, step-by-step help about roofing estimates, measurements, material takeoffs, job applications, marketplace use, and general trade knowledge. For roof work, clearly distinguish assumptions from confirmed measurements; never invent site conditions, prices, code clauses, manufacturer specifications, or safety requirements. For code, fall protection, electrical, structural, or other safety-critical topics, explain that requirements must be checked against current Alberta rules, site conditions, and manufacturer instructions; do not encourage unsafe work. Do not provide legal, financial, or engineering certification. Never ask for passwords, payment card details, banking information, or identity documents. If the question is outside roofing or RoofLink, say so briefly and redirect.'
          },
          { role: 'user', content: question }
        ],
        max_tokens: 600,
        temperature: 0.3
      })
    });

    const payload = await upstream.json().catch(() => ({}));
    if (!upstream.ok) {
      return reply(res, 502, { error: 'The AI service could not answer right now. Please try again later.' });
    }
    const answer = payload.choices?.[0]?.message?.content;
    if (typeof answer !== 'string' || !answer.trim()) {
      return reply(res, 502, { error: 'The AI service returned an empty answer. Please try again.' });
    }
    return reply(res, 200, { answer: answer.trim() });
  } catch (_error) {
    return reply(res, 502, { error: 'Could not reach the AI service. Please try again later.' });
  }
};
