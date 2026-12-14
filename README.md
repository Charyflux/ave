<img src="docs/ave.svg" width="100%" alt="AveBrowser Lite — Navegue. Feche. Esqueça.">

<div align="center">

**3.1.0 · Smart Protection** · Experimental · Electron 45 · Windows x64 e Linux

[Privacy Center](#privacy-center) · [Phishing](#phishing) · [Domínios](#domínios)　·　[Começar](#primeiros-passos)　·　[Windows](#windows-x64)　·　[Linux](#linux)　·　[Atalhos](#atalhos)　·　[Privacidade](#privacidade)　·　[Ajuda](#ajuda)

</div>

# AveBrowser Lite

**Antes de agir, teste e confirme as informações em fontes oficiais.** Confira o endereço por um canal independente antes de pagar, entrar em contas ou enviar dados.

- **ⓘ Guia do navegador** abre no topo, ao lado de AveSearch. Expanda cada seção para conhecer os recursos e limites. Use Esc para voltar à página.
- **Escudo na barra de endereços** mostra a análise local. Clique para ver os motivos. Cinza indica ausência de análise, verde indica que nenhum sinal foi detectado, amarelo pede atenção e vermelho indica risco elevado. Algumas grafias enganosas e envios HTTP sem criptografia na navegação principal geram avisos antes de prosseguir. A verificação de formulários ocorre no documento principal ao carregar e pode perder alterações posteriores. Há falsos positivos e falsos negativos.
- **Consulta opcional** abre o relatório de transparência do Google com o nome do site, sem caminho ou parâmetros. Evite consultar domínios internos. A análise automática não envia endereços ao serviço.
- **AveSearch** combina assunto, frase exata, site, título, palavra excluída, data e PDF. A busca abre em nova aba e envia a consulta ao Google quando você confirma.

O AveBrowser Lite combina alertas locais de phishing, sessões temporárias, visualização de código e inventário local de domínios. Abra várias abas, marque favoritos e consulte as últimas 100 páginas da sessão. Quando terminar, clique em **Limpar e sair**. Na próxima abertura, o histórico e os favoritos estarão vazios.

> [!IMPORTANT]
> **Os downloads ficam no dispositivo.** A limpeza local também não apaga registros de sites, provedores de internet ou contas conectadas.

## Privacy Center

Clique em **Privado** no canto superior direito ou em **Privacidade** na nova aba.

- **Relatório de bloqueios** — Veja as requisições agrupadas pela regra local que as bloqueou. O relatório guarda contagens na memória, sem URLs completas ou parâmetros. Uma regra pode cobrir vários subdomínios e a contagem inclui repetições. A nova sessão zera o relatório.
- **Permissões deste site** — Em uma origem HTTPS, ative ou desative a opção de perguntar. Revise as exceções em **Sites em modo Perguntar**. Use **Bloquear** para revogar pedidos futuros. Para encerrar um acesso já concedido, feche a aba.
- **Preferências e limpeza automática** — Desative a lista do histórico para esvaziá-la e parar de registrar novas visitas. As pilhas de navegação de cada aba e os favoritos continuam disponíveis. Também é possível desligar a remoção de parâmetros publicitários sem desativar a prioridade HTTPS.
- **Inatividade** — O temporizador inicia desligado. Escolha 5, 15, 30 ou 60 minutos. O Lite consulta o tempo de inatividade do computador informado pelo sistema operacional. Usar outros programas também pode adiar a limpeza. Nos 30 segundos finais aparece um aviso na barra. Para adiar, mova o mouse ou use o teclado. O comportamento depende de o sistema informar a inatividade corretamente.

> [!WARNING]
> Ao atingir o limite, o aplicativo inicia uma sessão vazia sem outro pedido de confirmação. Fecha todas as abas e o AveShield, inclusive durante leitura ou reprodução de vídeo. Salve trabalhos antes de ativar. As preferências de histórico, links e tempo continuam na nova sessão e retornam ao padrão quando o aplicativo é reiniciado. Downloads e cópias na área de transferência podem permanecer.

### Proton VPN e Mullvad

Use o aplicativo oficial do [Proton VPN](https://protonvpn.com/download) ou do [Mullvad](https://mullvad.net/download/). Conecte-o antes de navegar e verifique no próprio cliente se o AveBrowser Lite está incluído nas regras de roteamento. Após trocar de rede, confirme o estado da VPN novamente.

O indicador **Rede do sistema** mostra a configuração solicitada pelo navegador. A central não consulta serviços externos de IP, não verifica o túnel, não ativa uma VPN e não impede tráfego se a VPN cair. O modo opcional de proxy local também não confirma o circuito. A compatibilidade com esses clientes não foi testada em conexão real.

## Barra do AveShield

Os seis atalhos ficam fixos entre a estrela e **Favoritos**, à direita da barra de endereço. Passe o mouse sobre o ícone para ver seu nome.

| Ícone | Abre |
| --- | --- |
| Código verde | Visualizador local de JavaScript e JSON (Ctrl + O) |
| Globo lilás | Inventário de domínios |
| Escudo âmbar | Verificação manual de mensagens |
| Lupa azul | Campo de consulta manual de CVE |
| Mapa rosa | Web Explorer |
| Corrente verde | AveLinks |

Os atalhos reutilizam a mesma janela do AveShield. Ao sair do painel de mensagens, o texto da análise é apagado.

## AveLinks

Clique na **corrente verde** ao lado do mapa rosa. Use **Exemplo** para testar quatro entradas, três delas únicas. Selecione `.pdf` e marque **Sem duplicados** para exportar um único endereço.

- **Adicionar** aceita uma URL HTTP ou HTTPS completa por linha. **Importar arquivo** aceita TXT, CSV simples de uma coluna com cabeçalho opcional `url` ou JSON com uma lista de endereços ou um objeto com a chave `urls`.
- **Limites** — 2 MiB por arquivo, 200 mil caracteres por colagem, 10 mil entradas no total e 4.096 caracteres por endereço. A lista acumula as importações. **Limpar tudo** descarta os dados e filtros do painel.
- **Organização** — A busca funciona por palavra e extensão. Agrupe por domínio ou exiba uma lista simples. Em **Domínios ignorados**, separe os nomes por vírgula para ocultar também os subdomínios. O filtro não apaga entradas.
- **Saída** — A cópia e a exportação TXT, CSV ou JSON incluem todas as páginas do filtro atual. O painel mostra até 50 itens por página.

O AveLinks trata URLs como texto, sem abrir links ou coletar conteúdo das abas. Endereços com usuário ou senha são rejeitados. A remoção de parâmetros e fragmentos pode mudar o destino de um link ou juntar duas entradas. O caminho ainda pode conter informações privadas. Confira antes de compartilhar.

A lista dura até limpar o painel, fechar a janela AveShield ou iniciar outra sessão. O navegador não apaga a área de transferência nem arquivos salvos no dispositivo.

## Web Explorer

Clique no **mapa rosa** entre a lupa e Favoritos. Escolha **Exemplo** para testar com quatro páginas fictícias. Filtre por `.pdf` e confira a árvore, as contagens e a exportação.

- **Mapa** — Importe um sitemap XML ou TXT com uma URL HTTP ou HTTPS por linha. Cada arquivo pode ter até 2 MiB. O limite é de 5.000 endereços únicos por projeto. Parâmetros e fragmentos são removidos antes da deduplicação. Não há busca automática de páginas nem de sitemaps filhos.
- **Projetos** — Edite o nome, filtre por caminho, host e extensão e use **＋ Projeto** para manter listas e notas separadas na memória.
- **Relatório** — Registre observações e próximos passos. Markdown e JSON incluem as notas e todas as páginas do filtro atual. CSV exporta só os endereços filtrados.
- **Capturar página** — Salve em PNG a parte visível da página ativa do Lite. Confira se a imagem contém informações pessoais antes de compartilhar.
- **Comparar JSON** — Cole dois documentos de até 100 mil caracteres cada. O painel mostra até 500 diferenças em valores interpretados pelo JavaScript, com remoções em vermelho e adições em verde. Para identificadores numéricos muito longos, prefira strings.

Fechar o painel mantém os projetos na janela do AveShield. Fechar essa janela ou iniciar uma nova sessão descarta os projetos. Exporte o que deseja guardar antes de sair. Arquivos e capturas salvos no disco permanecem.

## Phishing

**Ao navegar** — O AveShield avalia localmente o endereço da página principal antes de prosseguir. Se houver um sinal de atenção, o aviso **Possível phishing** mostra o host e o motivo. Pressione **Cancelar navegação** se tiver dúvidas e use um endereço oficial conhecido. **Continuar uma vez** libera apenas aquele pedido.

As regras sinalizam alguns nomes conhecidos inseridos em outro domínio, links encurtados, endereços internacionalizados, IPs e destinos com credenciais na URL. Alguns endereços legítimos também podem gerar avisos. A análise não compara a aparência das páginas nem consulta listas externas de reputação.

**Para conferir um e-mail** — Abra **Escudo âmbar → Testar exemplo**. Para analisar outra mensagem, cole o texto sem dados sensíveis e clique em **Analisar**. O painel identifica indícios como urgência, pedidos relacionados a senhas ou pagamentos e mostra até 20 destinos explícitos. Ele não abre os links nem envia o texto para servidores. **Limpar e fechar** esvazia o painel, mas não apaga a área de transferência do sistema.

> [!WARNING]
> Uma mensagem pode ser fraudulenta mesmo sem alertas. O painel não lê sua caixa de entrada, não autentica remetentes e não examina anexos ou links ocultos no HTML. Confirme pedidos de dinheiro ou dados por um canal independente.

## Domínios

**Teste rápido da versão 2.4** — Abra **Globo lilás → Testar exemplo**. Aparecem quatro nomes fictícios. Digite `loja`, escolha o tipo `AAAA` e clique em **Exportar filtro**. O CSV terá apenas `loja.example.org`. Use **Limpar lista** antes de importar seus dados.

### Importe seu inventário

Cada arquivo UTF-8 pode ter até 2 MiB. O painel combina os arquivos em uma lista de até 10 mil nomes únicos. Maiúsculas e pontos finais são normalizados. Registros diferentes para o mesmo nome ficam agrupados. A hierarquia usa somente os nomes importados.

| Formato | Conteúdo esperado |
| --- | --- |
| TXT | Um nome completo por linha, em ASCII ou Punycode |
| CSV simples | Colunas `name,type` ou `nome;tipo`. Evite campos com delimitadores internos |
| JSON | Lista de nomes ou de objetos com `name` e `type`. Também aceita uma lista em `result` |
| Zona DNS | Exportação textual com nomes completos ou relativos a `$ORIGIN`. Use registros com nome explícito |

**Cloudflare** — Na zona que você administra, abra **DNS → Records → Import and Export** e exporte o arquivo. Em **Domínios**, escolha **Importar arquivo**. O painel lê os nomes e tipos dos registros em linhas simples. Ele não restaura zonas nem preserva os valores, TTLs ou outras configurações. Confira a contagem de linhas ignoradas.

**Exportação** — CSV e JSON incluem os tipos associados a cada nome filtrado. TXT contém apenas os nomes. A exportação inclui todas as páginas do filtro. Os arquivos salvos permanecem no dispositivo.

**Privacidade** — O painel trabalha apenas com arquivos selecionados e exemplos locais. Não consulta DNS, não examina sites nem precisa de senha ou token da Cloudflare. Voltar ao código mantém a lista em memória. Fechar a janela AveShield, limpar a lista ou iniciar outra sessão descarta o inventário.

## AveShield · Visualizador local

Clique no ícone verde de código na barra de endereço ou use **Ctrl + O** no navegador. Dentro do visualizador, use **Abrir arquivo** ou **Ctrl + O** para selecionar um arquivo UTF-8 de até 2 MiB (`.js`, `.mjs`, `.cjs` ou `.json`). O Lite formata o conteúdo automaticamente. Para trabalhar com texto colado, escolha a linguagem e clique em **Formatar**.

- Use **Ctrl + F** e as setas para navegar pelos resultados. Os marcadores junto aos números de linha recolhem blocos individuais.
- **Original** volta ao texto anterior à formatação. Editar o conteúdo redefine esse ponto de retorno. O arquivo em disco permanece intacto.
- **Copiar** envia o conteúdo à área de transferência do sistema, onde ele pode permanecer após fechar o aplicativo. **Limpar** descarta o conteúdo do visualizador.
- O editor usa CodeMirror e Prettier locais. O texto é tratado como dados. A formatação altera a apresentação e pode alterar a representação de valores. Confira o original antes de reutilizar.
- Digite um identificador como `CVE-2024-1234` e clique em **Consultar NVD**. Uma nova aba abre a ficha pública no NIST. O navegador envia o identificador na URL, sem anexar o código. O formato válido não garante que exista uma ficha. Reabra **AveShield** para retornar ao texto. Uma nova sessão fecha o visualizador.

O visualizador de código é integrado ao Lite. Ele não inspeciona páginas visitadas, não coleta scripts e não determina se um site é afetado por uma CVE.

## Nova sessão sem fechar o navegador

1. Clique em **Privado** no topo da janela ou em **Privacidade** na nova aba.
2. Confira quantas requisições foram bloqueadas, quantos pedidos de permissão foram negados e quantos itens há no histórico e nos favoritos. Os contadores são locais e incluem repetições.
3. Escolha **Nova sessão** e confirme em **Fechar abas e limpar**. Para manter as abas abertas, clique em **Cancelar** ou pressione Esc.

O Lite fecha todas as abas e cria uma sessão independente em memória. Cookies, armazenamento dos sites, histórico, favoritos e contadores anteriores deixam de estar disponíveis na nova sessão. Salve seu trabalho antes de confirmar. Downloads salvos permanecem no disco. A troca de sessão não muda seu IP nem garante anonimato.

## Privacy Shield 2.2

- **Cookies HTTP** — O Lite remove cabeçalhos Cookie e Set-Cookie de subrecursos de outros hosts, inclusive subdomínios. O contador mede cabeçalhos, não cookies individuais. Navegações principais ficam de fora. O filtro não cobre todas as formas de armazenamento por scripts e pode interferir em logins incorporados.
- **Links e HTTPS** — Na navegação principal por GET, o Lite troca HTTP por HTTPS, exceto em localhost e endereços de loopback. Sites apenas HTTP podem falhar. O Lite remove parâmetros de campanha conhecidos, como utm_source, fbclid e gclid. Preserva parâmetros em links com marcadores conhecidos de assinatura ou autenticação. Formatos personalizados ainda podem falhar. O contador inclui upgrades HTTPS e limpezas.
- **Permissões** — Abra uma página HTTPS e selecione **Privado → Permissões deste site**. Alterne entre bloquear e perguntar para câmera, microfone e localização em conjunto. O modo Perguntar não concede acesso automaticamente. Ele se aplica à origem da página principal, incluindo a porta, durante a sessão. O sistema operacional também pode impedir o acesso. Feche a aba para encerrar acessos em uso.
- **Rastreadores** — A lista local inclui mais domínios de publicidade e análise. O Lite não envia o histórico a um serviço de análise. A filtragem é parcial e não oculta seu IP.

## Primeiros passos

| Sistema | Como usar hoje | Disponibilidade |
| --- | --- | --- |
| [Windows x64](#windows-x64) | Compilar ou baixar o artefato de uma execução bem-sucedida | Instalador NSIS configurado, sem assinatura digital. Instalação em Windows ainda não validada |
| [Linux](#linux) | Executar pelo código-fonte | Teste básico em ambiente gráfico virtual. Sem pacotes AppImage, DEB ou RPM |
| macOS | Sem distribuição oficial | Execução não validada e sem DMG configurado |

**Primeira navegação** — Abra o Lite, digite `example.org` e pressione **Enter**. A seta ao lado da barra faz a mesma coisa. Domínios abrem por HTTPS por padrão. Se você digitar uma pesquisa, o Lite envia o texto ao DuckDuckGo.

**Durante a sessão** — Use **＋** para abrir uma aba, **☆** para guardar a página e **Favoritos** para voltar a ela. As setas percorrem as páginas da aba atual. O indicador **Privado** abre o relatório de bloqueios e as preferências de rede e sessão.

**Ao terminar** — Escolha **Limpar e sair**, feche a janela ou feche a última aba. As abas compartilham cookies e dados de sites enquanto a sessão estiver aberta.

## Windows x64

1. Abra [Instalador Windows no GitHub Actions](https://github.com/Charyflux/ave/actions/workflows/windows.yml).
2. Se houver uma execução concluída com sucesso, abra o resumo e procure **Artifacts**. Entre no GitHub para baixar **AveBrowser-Lite-Windows-x64**.
3. Extraia o ZIP. O arquivo `.exe` é experimental e não possui assinatura digital. Confira a origem antes de executar.

<details>
<summary><strong>Sem artefato disponível? Compile no Windows</strong></summary>

Instale [Git](https://git-scm.com/downloads) e [Node.js 24](https://nodejs.org/). Abra o PowerShell em uma pasta de trabalho e execute uma linha por vez.

```powershell
git clone https://github.com/Charyflux/ave.git
cd ave
npm ci
npm test
npm run build:win
```

O instalador fica em `dist/`. Para testar a interface sem gerar o instalador, use `npm start` após instalar as dependências.

</details>

## Linux

Use uma sessão gráfica com Git, Node.js 24 e npm. Confira a versão com `node --version`. No terminal, execute os comandos como usuário comum.

```bash
git clone https://github.com/Charyflux/ave.git
cd ave
npm ci
npm start
```

Nas próximas vezes, basta abrir o terminal na pasta `ave` e executar `npm start`. O procedimento usa o código-fonte. A compatibilidade com cada distribuição ainda precisa de validação.

## Atalhos

| Teclas | Ação |
| --- | --- |
| <kbd>Ctrl</kbd> + <kbd>L</kbd> | Selecionar o endereço |
| <kbd>Enter</kbd> | Abrir o endereço ou pesquisar |
| <kbd>Esc</kbd> | Restaurar o endereço da página enquanto edita a barra |
| <kbd>Ctrl</kbd> + <kbd>T</kbd> | Abrir uma aba |
| <kbd>Ctrl</kbd> + <kbd>W</kbd> | Fechar a aba atual. Na última aba, encerra a sessão |
| <kbd>Ctrl</kbd> + <kbd>R</kbd> | Recarregar a página |
| <kbd>Ctrl</kbd> + <kbd>D</kbd> | Adicionar ou remover um favorito temporário |
| <kbd>Ctrl</kbd> + <kbd>H</kbd> | Consultar o histórico da sessão |

## Privacidade

| O que está em jogo | Como o Lite trata os dados |
| --- | --- |
| Histórico, favoritos e cookies | Ficam na sessão em memória e são descartados ao sair |
| Cache e senhas | Cache HTTP persistente desativado. O app não oferece cofre de senhas |
| Anúncios e rastreadores | Uma [lista local](policy.js) bloqueia alguns domínios. O contador soma requisições, inclusive repetidas |
| Câmera, microfone e localização | Bloqueados por padrão. O painel permite ativar perguntas por origem HTTPS |
| Arquivos e registros | Downloads, dados de versões anteriores, registros do sistema e relatórios de falha podem permanecer |
| Identidade online | Sites podem reconhecer o usuário por login, endereço IP ou características do navegador |

### Rede do sistema, VPN e Tor

Por padrão, o Lite segue as configurações de rede do sistema. Se você usa uma VPN externa, a cobertura depende das regras dela. Verifique a conexão no aplicativo da VPN. O Lite não instala nem controla uma VPN.

O modo opcional `npm run tor` solicita um proxy SOCKS5 local em `127.0.0.1:9050`. Requer um serviço externo já em execução. Na versão instalada, a opção equivalente é `--tor`. A indicação no topo mostra a configuração solicitada. O app não verifica a identidade do proxy nem confirma o circuito. A conexão Tor ainda não foi validada.

> [!NOTE]
> O Lite não garante anonimato nem apagamento forense. Para as proteções específicas do Tor Browser, consulte o [projeto oficial](https://www.torproject.org/download/).

## Ajuda

<details>
<summary><strong>O Enter não abriu a página. O que verificar?</strong></summary>

Pressione Ctrl + L, digite um endereço completo como `https://example.org` e pressione Enter. Se a seta também falhar, confira a conexão e o modo de rede. O Lite prioriza HTTPS e rejeita endereços com credenciais embutidas.

</details>

<details>
<summary><strong>Por que meus favoritos desapareceram?</strong></summary>

Os favoritos duram uma sessão. Se precisar guardar um endereço para outro dia, copie-o antes de fechar a última aba. Essa cópia ficará fora do controle do Lite.

</details>

<details>
<summary><strong>O aplicativo não inicia no Linux</strong></summary>

Confirme que há uma sessão gráfica, que a versão do Node é 24 e que o terminal está na pasta com o arquivo `package.json`. Execute `npm ci` novamente. Se faltar uma biblioteca, consulte os pacotes da sua distribuição. Mantenha a proteção de sandbox ativada.

</details>

<details>
<summary><strong>Como atualizar e testar?</strong></summary>

O Lite não possui atualização automática. Em uma cópia clonada sem alterações locais, feche o app e execute os comandos abaixo na pasta do projeto.

```bash
git pull --ff-only
npm ci
npm test
npm start
```

Os [testes automatizados](test.js) cobrem endereços, pesquisa, rejeição de protocolos e credenciais e filtragem por domínio. Para verificar a sessão, marque uma página, abra o histórico, escolha **Limpar e sair** e reabra o app. Confira se as duas listas estão vazias.

</details>

## Desenvolvimento

- [main.js](main.js) gerencia janelas, abas, permissões e o encerramento da sessão.
- [bridge.js](bridge.js) conecta a interface ao processo principal.
- [ui.html](ui.html), [ui.css](ui.css) e [ui.js](ui.js) definem a interface e os controles.
- [policy.js](policy.js) interpreta endereços e filtra requisições.
- [package.json](package.json) define versões e comandos. O [fluxo do Windows](.github/workflows/windows.yml) executa os testes e empacota o instalador.

Para [relatar um problema](https://github.com/Charyflux/ave/issues), informe o sistema, a versão do Lite, os passos para reproduzir e o resultado esperado. Remova dados pessoais e endereços privados das capturas.

[↑ Voltar ao início](#avebrowser-lite)
