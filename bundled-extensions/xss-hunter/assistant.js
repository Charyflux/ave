// AveOne Assistant — motor de análise expert (offline, testável)
// Recebe um finding + WAF detectado e devolve análise completa em PT-BR

const WAF_TIPS = {
  "Cloudflare": "Cloudflare bloqueia padrões clássicos (<script>, alert(). Prefira: eventos novos (onbegin, ontoggle), entidades HTML dentro do handler (&#97;lert) e polyglots. Veja Arsenal → WAF Bypass Pro.",
  "Akamai": "Akamai (Kona) assina onclick/onload e alert(. Use: <svg><animate onbegin=...>, quebra de linha %0A entre atributos e case randomizado. Arsenal → WAF Bypass Pro e Quebra de Linha.",
  "Sucuri": "Sucuri filtra por blacklist de tags. SVG, details/ontoggle e mutation XSS costumam passar. Teste também encoding duplo.",
  "Imperva/Incapsula": "Imperva analisa o payload inteiro. Fragmente: use concatenação JS (window['al'+'ert']) e entidades numéricas. Teste polyglots.",
  "AWS CloudFront": "CloudFront sozinho não é WAF — mas pode haver AWS WAF atrás. Teste normalmente e observe bloqueios 403.",
  "AWS ALB (possível AWS WAF)": "AWS WAF usa managed rules: bloqueia <script> e event handlers comuns. Use encoding duplo e tags incomuns (math, svg com namespace).",
  "ModSecurity": "ModSecurity (CRS) é regex-based: case randomizado, comentários internos (/**/) e quebras de linha %0A quebram as regras. Arsenal → Ofuscação.",
  "F5 BIG-IP ASM": "F5 ASM valida assinaturas por contexto. Mutation XSS e payloads polyglot têm melhor taxa de bypass.",
  "Fortinet FortiWeb": "FortiWeb assina tags e eventos comuns. Use animate/onbegin e srcdoc.",
  "Barracuda WAF": "Barracuda é sensível a <script> e javascript:. Prefira eventos de erro (onerror) com funções alternativas (print, confirm)."
};

function tipWaf(waf) {
  if (!waf) return "Nenhum WAF detectado — payloads diretos devem funcionar. Comece pelo mais simples (<svg/onload=alert(1)>).";
  return WAF_TIPS[waf] || `WAF detectado (${waf}) — use as técnicas da categoria WAF Bypass Pro do Arsenal.`;
}

function explainFinding(f, waf) {
  const w = tipWaf(waf);
  const base = { titulo: f.title, severidade: f.severity, waf: w };

  switch (f.kind) {
    case "reflection": {
      const ctx = /contexto: (\w+)/i.exec(f.title || "")?.[1]?.toLowerCase() || "html";
      const map = {
        html: {
          resumo: "Seu input é refletido como HTML livre na resposta — o navegador vai interpretar tags que você injetar. É o cenário mais favorável.",
          passos: [
            "Copie o payload sugerido (clique nele) e cole no parâmetro da URL",
            "Abra a URL modificada no navegador e veja se o alert dispara",
            "Se o WAF bloquear (403/página de block), troque para os payloads de WAF Bypass Pro",
            "No relatório, prove impacto com alert(document.domain) — mostra que o JS roda no contexto do alvo"
          ],
          melhor: f.payload || "<svg/onload=alert(document.domain)>"
        },
        attr_double: {
          resumo: "Seu input cai dentro de um atributo com aspas duplas (ex: value=\"SEU INPUT\"). Para explorar, você precisa fechar a aspa e criar um evento.",
          passos: [
            "O payload sugerido usa \"%0a para fechar a aspa e pular linha (foge de filtros por linha)",
            "onfocus + autofocus dispara sozinho, sem precisar de clique",
            "Se o WAF bloquear onfocus, troque por onmouseover ou onanimationstart"
          ],
          melhor: f.payload
        },
        attr_single: {
          resumo: "Seu input cai dentro de atributo com aspas simples. Mesma lógica do duplo, mas fechando com '.",
          passos: [
            "Use o payload sugerido — ele fecha a aspa simples e injeta onfocus+autofocus",
            "Confirme a execução no navegador e documente o contexto exato no relatório"
          ],
          melhor: f.payload
        },
        attr_unquoted: {
          resumo: "Atributo SEM aspas — o mais fácil de quebrar: basta um espaço ou newline para criar um atributo novo.",
          passos: [
            "O payload sugerido começa com %0a (newline) — já quebra o atributo",
            "Quase qualquer evento funciona aqui; se onfocus falhar, use onmouseover"
          ],
          melhor: f.payload
        },
        script: {
          resumo: "Seu input cai DENTRO de um <script> (ex: var x = \"SEU INPUT\"). Não precisa de tags — basta fechar a string e injetar JS puro.",
          passos: [
            "O payload ';alert(document.domain)// fecha a string, executa e comenta o resto",
            "Cuidado: se o valor for passado por JSON.stringify, aspas podem estar escapadas — teste \\</script\\> para sair do bloco"
          ],
          melhor: f.payload
        },
        url: {
          resumo: "Seu input vai para um href/src. A exploração é via pseudo-protocolo javascript: — dispara quando o usuário clica.",
          passos: [
            "Use javascript:alert(document.domain) como valor do parâmetro",
            "Verifique se o site filtra o scheme (muitos bloqueiam javascript:) — se filtrar, tente entidades: javas&#99;ript:",
            "Impacto médio (requer clique) — ainda reportável"
          ],
          melhor: f.payload || "javascript:alert(document.domain)"
        }
      };
      const m = map[ctx] || map.html;
      return { ...base, resumo: m.resumo, passos: m.passos, melhorPayload: m.melhor,
               veredito: f.severity === "high" ? "EXPLORÁVEL — caracteres vivos confirmados" : "Reflete, mas com escape parcial — teste manual" };
    }

    case "dom-xss":
      return { ...base,
        resumo: "A instrumentação detectou dados controlados por você (URL, hash, referrer) fluindo para um sink de DOM perigoso em tempo real. Isso é DOM XSS real acontecendo na página.",
        passos: [
          "Veja no detalhe qual sink recebeu o dado (innerHTML, document.write...)",
          "Reproduza manualmente: coloque #<img src=x onerror=alert(document.domain)> na URL e recarregue",
          "Se o alert disparar, você tem DOM XSS confirmado — screenshot + URL para o relatório",
          "DOM XSS geralmente passa batido pelo WAF (o payload nem vai ao servidor)"
        ],
        melhorPayload: "#<img src=x onerror=alert(document.domain)>",
        veredito: "ALTA CONFIANÇA — fluxo fonte→sink observado ao vivo"
      };

    case "form-reflection":
      return { ...base,
        resumo: f.severity === "high"
          ? "O canário plantado no formulário voltou na página SEM escape — o servidor reflete aspas e <> crus. Formulário injetável."
          : "O canário voltou, mas escapado. O formulário reflete input mas sanitiza os caracteres perigosos.",
        passos: f.severity === "high" ? [
          "Identifique qual campo refletiu (o canário aparece perto dele no código-fonte)",
          "Injete o payload sugerido nesse campo e submeta",
          "Se o valor for salvo no banco e aparecer em outra página, é STORED XSS — impacto maior, prioridade no relatório"
        ] : [
          "Tente bypasses de escape: encoding duplo, entidades numéricas",
          "Se nada passar, o formulário está protegido — parta para outro ponto"
        ],
        melhorPayload: f.payload,
        veredito: f.severity === "high" ? "EXPLORÁVEL — sem sanitização" : "Sanitizado — baixa chance"
      };

    case "stored":
      return { ...base,
        resumo: "Um canário que você plantou antes reapareceu nesta página. O input foi PERSISTIDO no servidor e renderiza para qualquer visitante — Stored XSS, a classe mais valorizada nos programas.",
        passos: [
          "Confirme: o canário está no HTML sem você ter enviado nada agora?",
          "Plante o payload sugerido no mesmo campo e visite a página em aba anônima (simula vítima)",
          "Se disparar em aba anônima, você tem Stored XSS confirmado — isso vale alta severidade no relatório",
          "Documente: onde plantou, onde renderiza, e se atinge outros usuários/admins"
        ],
        melhorPayload: f.payload,
        veredito: "CRÍTICO EM POTENCIAL — confirme a execução em sessão limpa"
      };

    case "dom-sink":
      return { ...base,
        resumo: "A página tem script inline usando funções perigosas (innerHTML, eval, etc.). Se qualquer dado de URL/input chegar ali, vira DOM XSS.",
        passos: [
          "A instrumentação em tempo real já está monitorando esses sinks",
          "Teste com #<img src=x onerror=alert(1)> na URL e recarregue",
          "Se nada disparar, o dado provavelmente não chega ao sink — siga para outro alvo"
        ],
        melhorPayload: "#<img src=x onerror=alert(document.domain)>",
        veredito: "SUPERFÍCIE DE ATAQUE — precisa de confirmação"
      };

    case "param":
      return { ...base,
        resumo: "Parâmetro de URL detectado — porta de entrada clássica para XSS refletido. Ainda não sabemos se ele reflete na resposta.",
        passos: [
          "Clique em 'Testar parâmetros' (ou ligue o Auto-test) para verificar reflexão",
          "Se refletir sem escape, o achado vira HIGH com o payload exato",
          "Se não refletir, descarte e siga navegando"
        ],
        melhorPayload: f.payload,
        veredito: "NÃO CONFIRMADO — rode o teste ativo"
      };

    case "form":
      return { ...base,
        resumo: "Formulário detectado — entrada para XSS refletido (resposta do submit) e stored (se o dado for salvo).",
        passos: [
          "Clique em 'Canário em forms' e submeta manualmente",
          "A extensão detecta se o canário volta sem escape na página seguinte",
          "O canário também fica monitorado por 24h — se aparecer em outra página, é STORED"
        ],
        melhorPayload: "<img src=x onerror=alert(document.domain)>",
        veredito: "NÃO CONFIRMADO — use o canário"
      };

    case "hash":
      return { ...base,
        resumo: "A URL tem fragmento (#). Se o JavaScript da página ler location.hash e jogar no DOM, é DOM XSS — invisível para o WAF (o # nem chega ao servidor).",
        passos: [
          "Teste: adicione #<img src=x onerror=alert(1)> na URL e recarregue",
          "A instrumentação de DOM alerta se o hash fluir para um sink"
        ],
        melhorPayload: "#<img src=x onerror=alert(document.domain)>",
        veredito: "NÃO CONFIRMADO — teste manual rápido"
      };

    case "wordpress":
      return { ...base,
        resumo: f.title.includes("Contact Form 7")
          ? "Contact Form 7 envia mensagens que o admin lê no painel do WordPress. Se o campo 'mensagem' renderizar HTML/JS sem escape lá, você tem Stored XSS executando na sessão do ADMINISTRADOR — impacto máximo."
          : f.title.includes("Plugin")
          ? "Plugins de WordPress são a maior fonte de CVEs de XSS. Cada plugin detectado é um alvo: procure a versão nos assets e confira no wpscan.com."
          : f.title.includes("Busca")
          ? "A busca nativa do WP (?s=) historicamente já teve XSS refletido em temas mal codificados. Teste rápido e de alto valor."
          : "WordPress detectado. A superfície típica de XSS: busca (?s=), comentários, formulários de plugins e campos do admin.",
        passos: [
          "Anote os plugins detectados e pesquise CVEs (wpscan.com) — plugin desatualizado = XSS conhecido pronto",
          "Teste a busca: /?s=\"><svg/onload=alert(document.domain)>",
          "No CF7: plante o canário no campo mensagem e monitore 24h (stored no wp-admin)",
          "Comentários de posts (se abertos) são outro ponto de stored XSS"
        ],
        melhorPayload: f.payload || '<img src=x onerror=alert(document.domain)>',
        veredito: f.severity === "medium" ? "ALVO PRIORITÁRIO — Stored XSS em admin" : "RECON — enumere versões"
      };

    default:
      return { ...base,
        resumo: "Superfície de ataque mapeada. Handlers inline (onclick etc.) indicam que a página mistura JS com HTML — vale fuzzing manual.",
        passos: ["Use os payloads da aba Arsenal conforme o contexto", "Foque em achados HIGH/MEDIUM primeiro"],
        melhorPayload: f.payload || "<svg/onload=alert(document.domain)>",
        veredito: "INFORMATIVO"
      };
  }
}

function buildLlmPrompt(url, waf, findings) {
  const list = findings.map(f =>
    `- [${(f.severity || "").toUpperCase()}] ${f.title} | ${f.detail || ""}`).join("\n");
  return {
    system: "Você é um especialista em bug bounty com 10 anos de experiência em XSS. Responda em português brasileiro, de forma direta e prática.",
    user: `Analise estes achados de um scan XSS no alvo ${url} (WAF/CDN: ${waf || "não detectado"}):\n\n${list}\n\nPara cada achado relevante: 1) explique o que significa, 2) avalie a explorabilidade real, 3) indique o melhor payload e por quê, 4) sugira o próximo passo. Priorize os HIGH. Seja conciso.`
  };
}

if (typeof module !== "undefined" && module.exports) module.exports = { explainFinding, buildLlmPrompt, tipWaf };
