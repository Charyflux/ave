============================================================
  AveOne XSS Hunter v3.1.0
  Criado pela AveOne — uso exclusivo em bug bounty AUTORIZADO
============================================================

INSTALAÇÃO (Chrome / Edge / Brave):
1. Extraia este ZIP.
2. Abra chrome://extensions
3. Ative o "Modo do desenvolvedor".
4. Clique em "Carregar sem compactação" e selecione a pasta
   aveone-xss-hunter.

O QUE O AGENTE FAZ AUTOMATICAMENTE (em toda página):
- Mapeia formulários, inputs, parâmetros de URL, hash, sinks de
  DOM e handlers inline.
- INSTRUMENTAÇÃO DE DOM (world MAIN): hooks em innerHTML,
  outerHTML, insertAdjacentHTML, document.write, setTimeout/
  setInterval com string. Se dados de location.hash/search,
  referrer ou window.name fluírem para um sink -> alerta HIGH
  de DOM XSS.
- FINGERPRINT DE WAF pelos headers (Cloudflare, Akamai, Sucuri,
  Imperva, CloudFront, ModSecurity, F5...) mostrado no popup.
- Verifica canários persistentes: se um canário plantado antes
  reaparecer na página -> alerta HIGH de XSS ARMAZENADO.
- Alertas: badge no ícone, selo na página e notificação do
  sistema para achados HIGH.

ABA SCANNER:
- "Auto-test" (toggle): quando LIGADO, toda página com parâmetros
  na URL dispara o teste de reflexão automaticamente via fetch
  (read-only, sem navegar). Alertas HIGH chegam por notificação.
- "Testar parâmetros": probe com %0A + aspas + <> em CADA
  parâmetro individualmente; detecta contexto (HTML, atributo
  com/sem aspas, script, URL), caracteres vivos, Content-Type
  (JSON = baixa explorabilidade) e sugere o payload exato.
- "Canário em forms": preenche campos visíveis com marcador.
- "Auto-fuzz": preenche e submete o 1º formulário (cuidado em
  produção — use em ambiente de teste do programa).
- "Exportar": relatório Markdown pronto para o report do bounty.
- Histórico por domínio (achados e último scan).

ABA ARSENAL (~90 payloads):
- Quebra de Linha (%0A/%0D/%09/%0C), Polyglots, Eventos,
  Funções, Tags, Ofuscação, WAF Bypass Pro (animate onbegin,
  srcdoc, mutation XSS, entidades em handler, fromCharCode...)
  e Stored/Blind XSS (pingback e callback externo).

AVISO LEGAL:
Use somente em alvos dentro do escopo de programas de bug bounty
ou com autorização escrita. Payloads de exfiltração são para
prova de conceito em escopo — nunca contra terceiros.
A AveOne não se responsabiliza por uso indevido.
