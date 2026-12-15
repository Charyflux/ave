<img src="docs/ave.svg" width="100%" alt="AveBrowser Lite — Navegue. Feche. Esqueça.">

<div align="center">

**4.1.0 · Extensões locais** · Experimental · Electron 45 · Windows x64 e Linux

[Privacy Center](#privacy-center) · [Botão direito](#botão-direito)　·　[Começar](#primeiros-passos)　·　[Windows](#windows-x64)　·　[Linux](#linux)　·　[Atalhos](#atalhos)　·　[Privacidade](#privacidade)　·　[Ajuda](#ajuda)

</div>

# AveBrowser Lite

**Antes de agir, teste e confirme as informações em fontes oficiais.** Confira o endereço por um canal independente antes de pagar, entrar em contas ou enviar dados.

- **ⓘ Guia do navegador** abre no topo, ao lado do indicador de privacidade. Expanda cada seção para conhecer os recursos e limites. Use Esc para voltar à página.
- **Escudo na barra de endereços** mostra a análise local. Clique para ver os motivos. Cinza indica ausência de análise, verde indica que nenhum sinal foi detectado, amarelo pede atenção e vermelho indica risco elevado. Algumas grafias enganosas e envios HTTP sem criptografia na navegação principal geram avisos antes de prosseguir. A verificação de formulários ocorre no documento principal ao carregar e pode perder alterações posteriores. Há falsos positivos e falsos negativos.
- **Consulta opcional** abre o relatório de transparência do Google com o nome do site, sem caminho ou parâmetros. Evite consultar domínios internos. A análise automática não envia endereços ao serviço.
## Extensões locais e modo desenvolvedor

1. Clique em **Extensões** entre Workspace e Favoritos. Ative **Modo desenvolvedor**.
2. Extraia o ZIP se necessário. Clique em **Carregar sem compactação** e escolha a pasta que contém o arquivo `manifest.json`. Em projetos compilados, normalmente é a pasta de saída.
3. Confira a origem do código, as permissões e os sites declarados antes de confirmar. O botão **Abrir popup** aparece quando há um popup declarado. A página de opções também pode ser aberta quando declarada.
4. Digite uma URL HTTP ou HTTPS completa em **Página de teste** e clique em **Abrir janela DEV**. O menu Desenvolvimento oferece as ferramentas do desenvolvedor. Depois de editar a extensão, use **Recarregar**, confirme e abra uma nova janela DEV. **Remover** descarrega a extensão sem excluir a pasta. Ambos fecham todas as janelas DEV.

**Privacidade** — O perfil DEV usa disco e rede do sistema. As extensões ficam fora das abas privadas e podem acessar informações das páginas de teste ou fazer conexões externas. Não use contas sensíveis. Fechar o painel mantém o modo ativo. Ao desativar, renovar a sessão ou sair, o aplicativo descarrega as extensões e tenta limpar os dados do perfil. Arquivos residuais podem permanecer. Carregue novamente a pasta na próxima sessão. O modo DEV fica indisponível com `--tor`.

**Compatibilidade** — O [Electron oferece suporte parcial às APIs do Chrome](https://www.electronjs.org/docs/latest/api/extensions). Não há instalação direta via Chrome Web Store ou CRX. O popup abre como janela independente, sem garantia de equivalência à aba ativa do Chrome. Downloads, novas janelas e solicitações de permissões de sites são bloqueados no perfil DEV. As proteções específicas das abas privadas não se aplicam a esse perfil.

## AveWorkspace

Clique no botão ◈ ao lado da estrela ou pressione **Ctrl+Shift+K**. Ele também mostra o estado do domínio quando um projeto tem listas de escopo. A janela separada mantém a página acessível. Escolha **Projetos e arquivos** para criar, exportar ou importar um projeto. Use o seletor lateral para mudar de projeto.

| Ferramenta | Como usar |
|---|---|
| AveNotes | Registre notas com horário e origem da aba, sem o caminho ou parâmetros. |
| AveCapture | Capture a área visível ou a página inteira, depois arraste para recortar, ocultar, circular, inserir uma seta ou comentar. Salve a cópia em PNG com cálculo de SHA-256. A captura inteira redimensiona a página temporariamente e pode falhar acima de 12 mil pixels de altura ou em páginas dinâmicas. |
| AveReport | Preencha título, descrição, impacto, evidências, recomendações e referências. Exporte em PDF ou Markdown. |
| AveSearch | Busque notícias ou documentos públicos no Google, com filtros de PDF e data. |
| AveJSON | Formate e compare dois documentos locais por linha, com chaves ordenadas. Use cópias porque a conversão pode arredondar números grandes ou descartar chaves duplicadas. |
| AveHash | Calcule SHA-256 de um arquivo de até 128 MB e compare com uma referência. |
| AveTimeline | Consulte notas, capturas e exportações ou registre eventos manualmente. |
| AveTranslate | Cole o trecho e escolha um idioma de destino no Google Tradutor. |
| AveMetadata | Confira tipo, tamanho, dimensões e data de modificação de JPEG, PNG ou WebP. Recrie um PNG a partir dos pixels, sem copiar EXIF. A imagem pode perder animação e informações de cor. |
| AveLibrary | Guarde referências HTTP ou HTTPS sem credenciais, parâmetros ou fragmentos. |
| AveMind | Organize até 150 ideias em uma árvore por projeto. |
| AveScope | Registre o programa e as regras. Liste domínios exatos, um por linha. Exclusões prevalecem. O indicador é informativo, não concede autorização e não bloqueia a navegação. |

**Privacidade** — Busca e tradução abrem uma aba externa após confirmação e enviam os termos ao Google. Abrir referências também acessa sites externos. Os outros recursos trabalham localmente. Confira a origem das páginas antes de registrar notas e revise as capturas antes de compartilhar.

**Salvamento** — Fechar o painel apenas o oculta. Renovar a sessão, atingir o limite de inatividade ou sair descarta os projetos em memória. Antes disso, exporte o projeto ativo em .ave com uma senha de pelo menos 12 caracteres. O arquivo usa AES-256-GCM e PBKDF2-SHA-256 com 600 mil iterações. Não há recuperação de senha. O limite do projeto é 8 MB. Salve separadamente as imagens. Arquivos usados para cálculo de hash, consultas, textos de tradução e comparações JSON não fazem parte do arquivo. PDF, Markdown e PNG permanecem no disco sem criptografia do aplicativo.

## Botão direito

O menu nativo acompanha o tema do sistema. A barra continua pesquisando pelo DuckDuckGo.

- Em páginas, use Voltar, Avançar, Recarregar, Imprimir (Ctrl+P), Ver código-fonte da página (Ctrl+U) ou Inspecionar. O código-fonte abre em outra janela e pode repetir a solicitação. Inspecionar abre o DevTools da página. Evite colar comandos desconhecidos no console.
- Em links HTTP ou HTTPS, copie o endereço ou abra uma nova aba. Em imagens carregadas, copie a imagem e, se o endereço for HTTP ou HTTPS, copie o endereço ou salve o arquivo.
- Em campos editáveis e na barra, use Desfazer, Refazer, Recortar, Copiar, Colar e Selecionar tudo. A disponibilidade depende da seleção e do campo.

> [!IMPORTANT]
> **Os downloads ficam no dispositivo.** A limpeza local também não apaga registros de sites, provedores de internet ou contas conectadas.

## Privacy Center

O perfil inicial é **Padrão** a cada abertura. Para mudar, clique no perfil no topo, escolha outro e confirme. Salve trabalhos antes de trocar. A troca encerra a sessão, inclusive o Workspace, favoritos e regras adicionais. Renovar a sessão mantém o perfil escolhido até sair.

| Controle | Padrão | Privado | Restrito |
|---|---|---|---|
| Câmera e microfone | Por site | Por site | Bloqueados |
| Localização | Por site | Bloqueada | Bloqueada |
| Histórico da sessão | Ligado inicialmente | Desligado inicialmente | Desativado |
| Busca na barra, reputação e links do Workspace | Disponíveis | Confirmação | Desativados |
| DEV | Só sem Tor | Desativado | Desativado |
| Downloads | Aviso na janela de destino | Confirmação adicional | Confirmação adicional |

As três opções mantêm a filtragem de cookies HTTP entre hosts. O perfil Restrito mantém a limpeza de parâmetros publicitários ligada. A navegação normal continua conectada à internet. As restrições de serviços se aplicam aos comandos do aplicativo, não ao conteúdo carregado por sites. Nenhum perfil garante anonimato.

Em **Domínios bloqueados nesta sessão**, cole até 300 domínios ASCII separados por espaços ou linhas e clique em **Aplicar lista**. A lista complementa as regras internas para novas requisições. Aplique o campo vazio para remover os extras. Não há atualização remota. Os totais do relatório incluem bloqueios anteriores da mesma sessão.


Clique no **perfil ativo** no canto superior direito ou em **Privacidade** na nova aba.

- **Relatório de bloqueios** — Veja as requisições agrupadas pela regra local que as bloqueou. O relatório guarda contagens na memória, sem URLs completas ou parâmetros. Uma regra pode cobrir vários subdomínios e a contagem inclui repetições. A nova sessão zera o relatório.
- **Permissões deste site** — Em uma origem HTTPS, ative ou desative a opção de perguntar. Revise as exceções em **Sites em modo Perguntar**. Use **Bloquear** para revogar pedidos futuros. Para encerrar um acesso já concedido, feche a aba.
- **Preferências e limpeza automática** — Desative a lista do histórico para esvaziá-la e parar de registrar novas visitas. As pilhas de navegação de cada aba e os favoritos continuam disponíveis. Também é possível desligar a remoção de parâmetros publicitários sem desativar a prioridade HTTPS.
- **Inatividade** — O temporizador inicia desligado. Escolha 5, 15, 30 ou 60 minutos. O Lite consulta o tempo de inatividade do computador informado pelo sistema operacional. Usar outros programas também pode adiar a limpeza. Nos 30 segundos finais aparece um aviso na barra. Para adiar, mova o mouse ou use o teclado. O comportamento depende de o sistema informar a inatividade corretamente.

> [!WARNING]
> Ao atingir o limite, o aplicativo inicia uma sessão vazia sem outro pedido de confirmação. Fecha todas as abas, inclusive durante leitura ou reprodução de vídeo. Salve trabalhos antes de ativar. As preferências de histórico, links e tempo continuam na nova sessão e retornam ao padrão quando o aplicativo é reiniciado. Downloads e cópias na área de transferência podem permanecer.

### Proton VPN e Mullvad

Use o aplicativo oficial do [Proton VPN](https://protonvpn.com/download) ou do [Mullvad](https://mullvad.net/download/). Conecte-o antes de navegar e verifique no próprio cliente se o AveBrowser Lite está incluído nas regras de roteamento. Após trocar de rede, confirme o estado da VPN novamente.

O indicador **Rede do sistema** mostra a configuração solicitada pelo navegador. A central não consulta serviços externos de IP, não verifica o túnel, não ativa uma VPN e não impede tráfego se a VPN cair. O modo opcional de proxy local também não confirma o circuito. A compatibilidade com esses clientes não foi testada em conexão real.

## Nova sessão sem fechar o navegador

1. Clique no **perfil ativo** no topo da janela ou em **Privacidade** na nova aba.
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

**Ctrl+Shift+K** abre o AveWorkspace.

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
