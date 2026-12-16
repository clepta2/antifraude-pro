/**
 * worker.js
 * Cloudflare Worker Anycast para AntiFraude Pro API
 * Integrado nativamente à suíte de segurança Cloudflare Edge (Bot Management, JA3/JA4, Threat Score, Turnstile & Client Hints)
 * Com Gatilho Cron Semanal de Sincronização Dinâmica de Bases no Cloudflare R2
 * 
 * @license MIT
 * @see https://github.com/clepta2/antifraude-pro
 */

import { AntiFraudePro } from './antifraude-pro.js';

const CORS_HEADERS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, cf-turnstile-response',
  'Access-Control-Expose-Headers': 'X-RateLimit-Limit, X-RateLimit-Remaining, X-RateLimit-Reset, Retry-After',
  'Access-Control-Max-Age': '86400'
};

// Antiabuso (preview): API pública somente leitura, sem chave obrigatória e
// sem elevação por chave falsa. Respostas nunca cacheáveis (podem conter PII).
const MAX_QUERY_CHARS = 2048;
const MAX_BODY_BYTES = 16384;
const PARAMS_CHAVE_PROIBIDOS = ['api_key', 'apikey', 'api-key', 'access_token', 'authorization', 'secret', 'token', 'key'];

function jsonResponse(obj, status = 200, extra = {}) {
  return new Response(JSON.stringify(obj, null, 2), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'no-referrer',
      ...CORS_HEADERS,
      ...extra
    }
  });
}

function erroJson(status, error, extra = {}) {
  return jsonResponse({ ok: false, error }, status, extra);
}

function metodoNaoPermitido(allow) {
  return erroJson(405, 'Método não permitido para este endpoint.', { Allow: allow });
}

// Lê corpo JSON com teto rígido de bytes; retorna { body } ou { resp } de erro.
async function lerCorpoJson(request) {
  const ct = (request.headers.get('content-type') || '').toLowerCase();
  if (!ct.includes('application/json')) {
    return { resp: erroJson(415, 'Content-Type deve ser application/json.') };
  }
  const declared = parseInt(request.headers.get('content-length') || '0', 10);
  if (declared > MAX_BODY_BYTES) {
    return { resp: erroJson(413, 'Corpo da requisição excede o limite permitido.') };
  }
  let text = '';
  if (request.body) {
    const reader = request.body.getReader();
    const decoder = new TextDecoder();
    let total = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > MAX_BODY_BYTES) {
        try { await reader.cancel(); } catch (_) {}
        return { resp: erroJson(413, 'Corpo da requisição excede o limite permitido.') };
      }
      text += decoder.decode(value, { stream: true });
    }
    text += decoder.decode();
  }
  if (!text.trim()) return { body: {} };
  let body;
  try { body = JSON.parse(text); } catch (_) {
    return { resp: erroJson(400, 'JSON inválido.') };
  }
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return { resp: erroJson(400, 'Corpo deve ser um objeto JSON.') };
  }
  return { body };
}

function paramLimitado(url, nomes, maxChars) {
  for (const nome of nomes) {
    const v = url.searchParams.get(nome);
    if (v !== null) {
      if (v.length > maxChars) return { resp: erroJson(414, 'Parâmetro excede o limite permitido.') };
      return { valor: v };
    }
  }
  return { valor: '' };
}

const ipBuckets = new Map();
const rateInfoByRequest = new WeakMap();
let baseR2Carregada = false;
let baseR2UltimaTentativa = 0;

function checkRateLimit(ipBruto, limit = 120, windowMs = 60000, grupo = 'geral') {
  // Privacidade: chave do bucket = hash do IP, nunca IP completo retido
  // em memoria do isolate. Janela 60s; expirados sao varridos.
  const ip = grupo + ':' + AntiFraudePro.hashSha256(String(ipBruto)).slice(0, 32);
  const now = Date.now();
  if (ipBuckets.size > 1000) {
    for (const [k, v] of ipBuckets) if (now > v.resetAt) ipBuckets.delete(k);
  }
  let entry = ipBuckets.get(ip);
  if (!entry || now > entry.resetAt) {
    if (ipBuckets.size >= 10000) {
      for (const [k, v] of ipBuckets) {
        if (now > v.resetAt) ipBuckets.delete(k);
      }
      // Mapa cheio de IPs ativos: recusa IP novo em vez de crescer sem teto.
      if (ipBuckets.size >= 10000 && !ipBuckets.has(ip)) {
        return { ok: false, remaining: 0, resetAt: now + windowMs };
      }
    }
    entry = { count: 1, resetAt: now + windowMs };
    ipBuckets.set(ip, entry);
    return { ok: true, remaining: limit - 1, resetAt: entry.resetAt };
  }
  entry.count++;
  if (entry.count > limit) {
    return { ok: false, remaining: 0, resetAt: entry.resetAt };
  }
  return { ok: true, remaining: limit - entry.count, resetAt: entry.resetAt };
}

/**
 * Sincroniza listas oficiais externas de domínios descartáveis e salva no R2
 */
async function sincronizarBases(env = {}) {
  // Sem binding R2 nao ha onde persistir: buscar a fonte externa so
  // queimaria cota e atualizaria a memoria de um isolate efemero.
  if (!env || !env.ANTIFRAUDE_R2) {
    return { ok: false, r2Status: 'R2_NAO_CONFIGURADO', timestamp: new Date().toISOString() };
  }
  const FONTES = [
    'https://raw.githubusercontent.com/disposable-email-domains/disposable-email-domains/main/disposable_email_blocklist.conf',
    'https://cdn.jsdelivr.net/gh/disposable-email-domains/disposable-email-domains@main/disposable_email_blocklist.conf'
  ];

  let dominios = null;
  let erroUltimo = null;

  for (const url of FONTES) {
    try {
      const resp = await fetch(url, {
        headers: { 'User-Agent': 'AntiFraude-Pro-Edge-Engine/1.3' },
        signal: AbortSignal.timeout(10000)
      });
      if (resp.ok) {
        const declared = parseInt(resp.headers.get('content-length') || '0', 10);
        if (declared > 3000000) continue;
        const text = await resp.text();
        if (text.length > 3000000) continue;
        const lines = text.split('\n')
          .map(l => l.trim().toLowerCase())
          .filter(l => l.length <= 253 && /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/.test(l))
          .slice(0, 200000);
        if (lines.length > 500) {
          dominios = lines;
          break;
        }
      }
    } catch (e) {
      erroUltimo = 'upstream indisponível';
    }
  }

  if (!dominios) {
    return {
      ok: false,
      error: 'Falha ao sincronizar base remota de e-mails descartáveis.',
      timestamp: new Date().toISOString()
    };
  }

  // 1. Atualiza memória viva do motor
  const total = AntiFraudePro.carregarDominiosDescartaveis(dominios);

  // 2. Persiste no R2 com o minimo de escrita (Class A): um unico put,
  // e so quando o conteudo mudou (hash no customMetadata). Sem put de log.
  let r2Status = 'R2_ERRO';
  try {
    const hash = AntiFraudePro.hashSha256(dominios.join('\n'));
    const existente = await env.ANTIFRAUDE_R2.head('listas/disposable-domains.json');
    if (existente && existente.customMetadata && existente.customMetadata.hash === hash) {
      r2Status = 'R2_SEM_MUDANCA';
    } else {
      const snapshot = JSON.stringify({
        versao: AntiFraudePro.version,
        fonte: 'disposable-email-domains/disposable-email-domains',
        atualizadoEm: new Date().toISOString(),
        totalDominios: dominios.length,
        dominios
      });
      if (snapshot.length > 5000000) throw new Error('snapshot grande');
      await env.ANTIFRAUDE_R2.put('listas/disposable-domains.json', snapshot, {
        httpMetadata: { contentType: 'application/json; charset=utf-8' },
        customMetadata: { hash }
      });
      r2Status = 'R2_ATUALIZADO_COM_SUCESSO';
    }
  } catch (err) {
    r2Status = 'R2_ERRO';
  }

  return {
    ok: true,
    mensagem: 'Sincronização semanal de bases antifraude concluída com sucesso.',
    totalDominiosSincronizados: dominios.length,
    totalAtivoMemoria: total,
    r2Status,
    timestamp: new Date().toISOString()
  };
}

/**
 * Carrega a base salva no Cloudflare R2 para a memória na inicialização
 */
async function carregarBasesR2(env = {}) {
  if (baseR2Carregada || !env || !env.ANTIFRAUDE_R2) return;
  // No maximo 1 tentativa/hora por isolate, inclusive quando o objeto
  // nao existe ou falha: sem isso cada request vira um get no R2.
  const agora = Date.now();
  if (agora - baseR2UltimaTentativa < 3600000) return;
  baseR2UltimaTentativa = agora;
  try {
    const obj = await env.ANTIFRAUDE_R2.get('listas/disposable-domains.json');
    if (obj && obj.size <= 5000000) {
      const data = await obj.json();
      if (data && Array.isArray(data.dominios)) {
        AntiFraudePro.carregarDominiosDescartaveis(
          data.dominios.filter(d => typeof d === 'string' && d.length <= 253).slice(0, 200000)
        );
        baseR2Carregada = true;
      }
    }
  } catch (_) {}
}

export default {
  /**
   * Gatilho Cron Semanal do Cloudflare Workers (Toda segunda-feira às 03:00 UTC)
   */
  async scheduled(event, env = {}, ctx) {
    console.log(`[Cron Trigger] Executando sincronização semanal de listas antifraude: ${event.cron}`);
    if (ctx && typeof ctx.waitUntil === 'function') {
      ctx.waitUntil(sincronizarBases(env));
    } else {
      await sincronizarBases(env);
    }
  },

  async fetch(request, env = {}, ctx) {
    const resp = await handleFetch(request, env, ctx);
    const info = rateInfoByRequest.get(request);
    if (!info || resp.headers.has('X-RateLimit-Limit')) return resp;
    const headers = new Headers(resp.headers);
    headers.set('X-RateLimit-Limit', String(info.limit));
    headers.set('X-RateLimit-Remaining', String(Math.max(0, info.remaining)));
    headers.set('X-RateLimit-Reset', String(Math.ceil(info.resetAt / 1000)));
    return new Response(resp.body, { status: resp.status, headers });
  }
};

async function handleFetch(request, env = {}, ctx) {
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/$/, '') || '/';

    if (url.search.length > MAX_QUERY_CHARS) {
      return erroJson(414, 'Query string excede o limite permitido.');
    }
    // Chave nunca via query (vaza em log/histórico) e nunca eleva plano.
    for (const nome of PARAMS_CHAVE_PROIBIDOS) {
      if (url.searchParams.has(nome)) {
        return erroJson(400, 'Credenciais não são aceitas via query string. Esta API pública não exige chave.');
      }
    }

    // 1. Preflight CORS (so rota conhecida; desconhecida cai no 404)
    const ROTAS_CONHECIDAS = new Set(['/', '/health', '/api/antifraude/health',
      '/api/device-id', '/api/antifraude/device-id', '/api/antifraude/sync', '/api/sync',
      '/api/antifraude/cartao', '/api/cartao/validar', '/api/antifraude/telefone',
      '/api/telefone/validar', '/api/antifraude/email', '/api/email/validar',
      '/api/reputacao-ip', '/api/antifraude/reputacao-ip', '/api/antifraude/ip',
      '/api/sanitizar-xss', '/api/antifraude/sanitizar-xss', '/api/antifraude/sanitizar',
      '/api/vazamentos', '/api/antifraude/vazamentos', '/api/antifraude/analisar',
      '/api/antifraude/transacao', '/api/analisar-fraude', '/api/transacao/analisar']);
    if (request.method === 'OPTIONS' && ROTAS_CONHECIDAS.has(path)) {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }

    // Carregamento de listas do R2 em background
    if (env.ANTIFRAUDE_R2 && !baseR2Carregada) {
      if (ctx && typeof ctx.waitUntil === 'function') {
        ctx.waitUntil(carregarBasesR2(env));
      }
    }

    // 2. Extração Profunda de Telemetria Nativa da Borda Cloudflare
    // Só o IP que a Cloudflare injeta; x-forwarded-for/x-real-ip são forjáveis.
    const clientIp = request.headers.get('cf-connecting-ip') || 'desconhecido';

    // Cota: rotas pesadas (analise/cartao/sanitizar) 30/min por IP;
    // demais 120/min. Binding nativo (por colo) + bucket local de reserva:
    // so o bucket local multiplicava o teto por isolate.
    const rotaPesada = ['/api/antifraude/analisar', '/api/antifraude/transacao',
      '/api/analisar-fraude', '/api/transacao/analisar', '/api/antifraude/cartao',
      '/api/cartao/validar', '/api/sanitizar-xss', '/api/antifraude/sanitizar-xss',
      '/api/antifraude/sanitizar'].includes(path);
    const limite = rotaPesada ? 30 : 120;
    const grupo = rotaPesada ? 'pesado' : 'geral';
    const rl = checkRateLimit(clientIp, limite, 60000, grupo);
    let rlOk = rl.ok;
    const binding = rotaPesada ? env.RATE_LIMITER_PESADO : env.RATE_LIMITER;
    if (binding && typeof binding.limit === 'function') {
      try {
        const chave = 'antifraude:' + grupo + ':' + AntiFraudePro.hashSha256(String(clientIp)).slice(0, 32);
        const { success } = await binding.limit({ key: chave });
        if (!success) rlOk = false;
      } catch (_) { /* binding indisponivel: vale o bucket local */ }
    }
    rateInfoByRequest.set(request, { limit: limite, remaining: rlOk ? rl.remaining : 0, resetAt: rl.resetAt });
    if (!rlOk) {
      return jsonResponse({
        ok: false,
        error: 'Limite de requisições excedido (Rate Limit: ' + limite + ' req/min).',
        resetAt: new Date(rl.resetAt).toISOString()
      }, 429, {
        'Retry-After': String(Math.max(1, Math.ceil((rl.resetAt - Date.now()) / 1000))),
        'X-RateLimit-Limit': String(limite),
        'X-RateLimit-Remaining': '0',
        'X-RateLimit-Reset': String(Math.ceil(rl.resetAt / 1000))
      });
    }

    // Sem chave obrigatória e sem plano elevado: qualquer x-api-key/
    // Authorization enviado é ignorado (chave falsa não vira Pro).
    const plano = 'Gratuito';

    const cf = request.cf || {};
    const asn = cf.asn || '';
    const asOrg = cf.asOrganization || '';
    const country = cf.country || '';
    const region = cf.region || cf.regionCode || '';
    const city = cf.city || '';
    const userAgent = (request.headers.get('user-agent') || '').slice(0, 512);
    const acceptLanguage = (request.headers.get('accept-language') || '').slice(0, 64);
    
    // Telemetria Criptográfica e Heurística da Cloudflare
    const httpProtocol = cf.httpProtocol || '';
    const tlsCipher = cf.tlsCipher || '';
    const tlsVersion = cf.tlsVersion || '';
    const botScore = cf.botManagement ? cf.botManagement.score : (cf.clientTrustScore !== undefined ? cf.clientTrustScore : null);
    const threatScore = cf.threatScore !== undefined ? cf.threatScore : null;
    const ja3Hash = cf.botManagement?.ja3Hash || null;
    const ja4 = cf.botManagement?.ja4 || null;
    const secChUa = (request.headers.get('sec-ch-ua') || '').slice(0, 256);
    const secChUaPlatform = (request.headers.get('sec-ch-ua-platform') || '').slice(0, 256);
    const secChUaMobile = (request.headers.get('sec-ch-ua-mobile') || '').slice(0, 256);
    const secFetchSite = (request.headers.get('sec-fetch-site') || '').slice(0, 256);

    const contextoRede = {
      ip: clientIp,
      asn,
      provedor: asOrg,
      pais: country,
      estado: region,
      cidade: city,
      userAgent,
      protocolo: httpProtocol,
      tlsCipher,
      tlsVersion,
      secChUa,
      secChUaPlatform,
      secChUaMobile,
      secFetchSite,
      cf: {
        botScore,
        threatScore,
        ja3Hash,
        ja4,
        verifiedBot: cf.botManagement?.verifiedBot || false,
        colo: cf.colo || '',
        httpProtocol,
        tlsCipher,
        tlsVersion
      },
      isHeadless: /HeadlessChrome|PhantomJS|Playwright|Puppeteer/i.test(userAgent) || (botScore !== null && botScore < 30),
      isDatacenter: /amazon|google|microsoft|azure|digitalocean|hetzner|ovh|linode|oracle|cloudflare/i.test(asOrg)
    };

    // 3. Raiz (documentacao minima, sem chave) e saude
    if (path === '/') {
      if (request.method !== 'GET' && request.method !== 'HEAD') return metodoNaoPermitido('GET, HEAD, OPTIONS');
      const r = jsonResponse({
        ok: true, servico: 'AntiFraude Pro API', semChave: true,
        rotas: ['POST /api/antifraude/analisar', 'POST /api/antifraude/cartao',
          'POST /api/antifraude/email', 'POST /api/antifraude/telefone',
          'POST /api/antifraude/sanitizar-xss', 'GET /api/antifraude/device-id',
          'GET /api/antifraude/reputacao-ip', 'GET /health']
      });
      return request.method === 'HEAD' ? new Response(null, { status: 200, headers: r.headers }) : r;
    }
    if (path === '/health' || path === '/api/antifraude/health') {
      if (request.method !== 'GET' && request.method !== 'HEAD') return metodoNaoPermitido('GET, HEAD, OPTIONS');
      const r = jsonResponse({ ok: true, status: 'online' });
      return request.method === 'HEAD' ? new Response(null, { status: 200, headers: r.headers }) : r;
    }

    // 4. Rota Expressa de DeviceId Determinístico (Zero Cookies)
    if (path === '/api/device-id' || path === '/api/antifraude/device-id') {
      if (request.method !== 'GET') return metodoNaoPermitido('GET');
      const semente = `${clientIp}||${userAgent}||${acceptLanguage}||${contextoRede.estado}`;
      const hash = AntiFraudePro.hashSha256(semente);
      return jsonResponse({
        ok: true,
        deviceId: `dev_${hash}`,
        deviceUuid: AntiFraudePro.hexParaUuid(hash),
        // IP+UA e compartilhado em NAT de loja: sinal fraco com teto,
        // nunca identidade nem motivo de bloqueio sozinho.
        uso: 'sinal_fraco_nao_identidade',
        naoUsarParaBloqueio: true,
        timestamp: new Date().toISOString()
      });
    }

    // 5. Sincronização de bases: somente cron (scheduled). Rota pública
    // fechada: antes qualquer um disparava fetch upstream e escrita no R2.
    if (path === '/api/antifraude/sync' || path === '/api/sync') {
      return erroJson(403, 'Sincronização disponível apenas via agendamento interno.');
    }

    // 6. Rota Expressa de Cartão de Crédito (Luhn + Bandeira + Teste)
    // POST apenas: PAN nunca via query string (log/histórico).
    if (path === '/api/antifraude/cartao' || path === '/api/cartao/validar') {
      if (request.method !== 'POST') return metodoNaoPermitido('POST');
      const { body, resp } = await lerCorpoJson(request);
      if (resp) return resp;
      const numero = body.cartao ?? body.numero ?? body.numeroCartao ?? body.pan ?? '';
      if (typeof numero !== 'string' && typeof numero !== 'number') {
        return erroJson(400, 'Campo de cartão inválido.');
      }
      if (String(numero).length > 25) return erroJson(400, 'Campo de cartão excede o limite permitido.');
      const resCartao = AntiFraudePro.validarCartao(String(numero));
      delete resCartao.bin;
      return jsonResponse({ ok: true, ...resCartao, plano });
    }

    // 7. Rota Expressa de Telefone & Detecção ANATEL 0303/0304
    if (path === '/api/antifraude/telefone' || path === '/api/telefone/validar') {
      // POST preferido: numero fora da URL (log/historico). GET = compat.
      if (request.method !== 'GET' && request.method !== 'POST') return metodoNaoPermitido('GET, POST');
      let valorTel = '';
      if (request.method === 'POST') {
        const { body, resp } = await lerCorpoJson(request);
        if (resp) return resp;
        valorTel = String(body.numero ?? body.telefone ?? '');
        if (valorTel.length > 20) return erroJson(414, 'Parâmetro excede o limite permitido.');
      } else {
        const p = paramLimitado(url, ['numero', 'telefone'], 20);
        if (p.resp) return p.resp;
        valorTel = p.valor;
      }
      const resTel = AntiFraudePro.analisarTelefone(valorTel);
      return jsonResponse({ ok: true, ...resTel, plano });
    }

    // 8. Rota Expressa de E-mail (Descartáveis + Entropia de Shannon)
    if (path === '/api/antifraude/email' || path === '/api/email/validar') {
      // POST preferido: e-mail fora da URL (log/historico). GET = compat.
      if (request.method !== 'GET' && request.method !== 'POST') return metodoNaoPermitido('GET, POST');
      let valorEmail = '';
      if (request.method === 'POST') {
        const { body, resp } = await lerCorpoJson(request);
        if (resp) return resp;
        valorEmail = String(body.email ?? '');
        if (valorEmail.length > 254) return erroJson(414, 'Parâmetro excede o limite permitido.');
      } else {
        const p = paramLimitado(url, ['email'], 254);
        if (p.resp) return p.resp;
        valorEmail = p.valor;
      }
      const resEmail = AntiFraudePro.analisarEmail(valorEmail);
      delete resEmail.usuario;
      return jsonResponse({ ok: true, ...resEmail, plano });
    }

    // 9. Rota de Reputação de IP (somente o IP do próprio chamador;
    // consultar IP de terceiro com dados do chamador era oráculo falso)
    if (path === '/api/reputacao-ip' || path === '/api/antifraude/reputacao-ip' || path === '/api/antifraude/ip') {
      if (request.method !== 'GET') return metodoNaoPermitido('GET');
      const p = paramLimitado(url, ['ip'], 45);
      if (p.resp) return p.resp;
      if (p.valor && p.valor !== clientIp) {
        return erroJson(400, 'Consulta disponível apenas para o IP da própria conexão.');
      }
      const isDc = /amazon|google|microsoft|azure|digitalocean|hetzner|ovh|linode|oracle|cloudflare/i.test(asOrg);
      const isKnownThreat = threatScore !== null && threatScore > 40;
      const isTorOrProxy = /tor|exit|relay|proxy|vpn/i.test(asOrg);
      return jsonResponse({
        ok: true,
        ip: clientIp,
        asn: asn || null,
        provedor: asOrg || null,
        pais: country || null,
        isDatacenter: isDc,
        isProxyOrVpn: isTorOrProxy,
        threatScore,
        reputacao: isKnownThreat ? 'ALTO_RISCO' : (isDc ? 'SUSPEITO_DATACENTER' : 'CONFIAVEL'),
        plano
      });
    }

    // 10. Sanitizador Anti-XSS e Anti-Injeção (POST apenas, com teto)
    if (path === '/api/sanitizar-xss' || path === '/api/antifraude/sanitizar-xss' || path === '/api/antifraude/sanitizar') {
      if (request.method !== 'POST') return metodoNaoPermitido('POST');
      const { body, resp } = await lerCorpoJson(request);
      if (resp) return resp;
      const input = body.html ?? body.texto ?? body.payload ?? '';
      if (typeof input !== 'string') return erroJson(400, 'Campo de texto inválido.');
      if (input.length > 8000) return erroJson(413, 'Texto excede o limite permitido.');
      const resSanitizacao = AntiFraudePro.sanitizarXss(input);
      delete resSanitizacao.original;
      return jsonResponse({
        ok: true,
        ...resSanitizacao,
        statusW3c: resSanitizacao.payloadLimpo ? 'CLEAN_PAYLOAD' : 'SANITIZED_ALERT',
        plano
      });
    }

    // 11. Vazamentos: sem fonte real conectada. Antes respondia sempre
    // "não encontrado/BAIXO" citando fontes não consultadas (oráculo falso)
    // e ecoava prefixo do documento + hash. Agora declara indisponível.
    if (path === '/api/vazamentos' || path === '/api/antifraude/vazamentos') {
      if (request.method !== 'GET') return metodoNaoPermitido('GET');
      return jsonResponse({
        ok: false,
        error: 'Consulta de vazamentos indisponível: nenhuma fonte conectada.',
        encontradoEmVazamentos: null,
        plano
      }, 501);
    }

    // 12. Rota de Avaliação Completa de Transação e Fraude (POST apenas:
    // cpf/e-mail/telefone/cartão nunca via query string)
    if (
      path === '/api/antifraude/analisar' || path === '/api/antifraude/transacao' ||
      path === '/api/analisar-fraude' || path === '/api/transacao/analisar'
    ) {
      if (request.method !== 'POST') return metodoNaoPermitido('POST');
      const { body, resp } = await lerCorpoJson(request);
      if (resp) return resp;

      const turnstileToken = body.turnstileToken || request.headers.get('cf-turnstile-response');
      let turnstileValido = null;
      if (turnstileToken) {
        if (typeof turnstileToken !== 'string' || turnstileToken.length > 2048) {
          return erroJson(400, 'Token Turnstile inválido.');
        }
        // Token sem secret configurado: NAO avaliado (null), nao falha.
        // Antes virava false e o motor somava +60 (TURNSTILE_FALHOU),
        // quase bloqueando cadastro legitimo so por falta de config.
        turnstileValido = null;
        if (env && env.TURNSTILE_SECRET_KEY) {
          const turnstileResp = await AntiFraudePro.validarTurnstile(turnstileToken, env.TURNSTILE_SECRET_KEY, clientIp);
          turnstileValido = turnstileResp.valido;
        }
      }

      const sinaisEnviados = (body.sinais && typeof body.sinais === 'object' && !Array.isArray(body.sinais)) ? body.sinais : {};
      const devInfo = AntiFraudePro.gerarDeviceId(sinaisEnviados);

      // Scores da Cloudflare vêm só de request.cf: body.botScore/
      // body.threatScore do cliente NÃO sobrescrevem (era bypass de risco).
      const contextoFinal = {
        ...contextoRede,
        deviceId: typeof body.deviceId === 'string' ? body.deviceId.slice(0, 128) : devInfo.deviceId,
        sinais: sinaisEnviados,
        biometria: body.biometria || sinaisEnviados.biometria,
        turnstileValido,
        isHeadless: contextoRede.isHeadless || !!(sinaisEnviados.seguranca && sinaisEnviados.seguranca.isHeadless)
      };

      const resultado = AntiFraudePro.avaliarTransacao(body, contextoFinal);
      resultado.deviceUuid = devInfo.deviceUuid;
      resultado.plano = plano;
      // PII mínima na resposta: sem eco de usuário de e-mail, BIN do
      // cartão, biometria bruta, fingerprints TLS nem IP/cidade.
      if (resultado.detalhes) {
        if (resultado.detalhes.emailAuditado) delete resultado.detalhes.emailAuditado.usuario;
        if (resultado.detalhes.cartaoAuditado) {
          delete resultado.detalhes.cartaoAuditado.bin;
          delete resultado.detalhes.cartaoAuditado.ultimosQuatro;
        }
        if (resultado.detalhes.cloudflare) {
          delete resultado.detalhes.cloudflare.ja3Hash;
          delete resultado.detalhes.cloudflare.ja4;
        }
        resultado.detalhes.biometria = resultado.detalhes.biometria ? { presente: true } : null;
      }
      resultado.geolocalizacao = {
        estado: region || null,
        pais: country || null,
        colo: cf.colo || null
      };
      return jsonResponse(resultado);
    }

    return jsonResponse({
      ok: false,
      error: 'Endpoint não encontrado.',
      rotasDisponiveis: [
        'POST /api/antifraude/analisar',
        'POST /api/antifraude/transacao',
        'POST /api/antifraude/cartao',
        'GET /api/antifraude/device-id',
        'POST /api/antifraude/telefone',
        'POST /api/antifraude/email',
        'GET /api/antifraude/reputacao-ip',
        'POST /api/antifraude/sanitizar-xss',
        'GET /api/antifraude/health'
      ]
    }, 404);
}